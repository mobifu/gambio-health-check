"""
tests/test_image_checker.py
===========================
Umfassende Unit-Tests für die Popup-Bilder-Größenprüfung (`core/image_checker.py`),
den Hintergrund-Worker (`PopupImageScannerWorker`) und die UI-Integration in `HealthCheckPage`.
"""

from __future__ import annotations

import csv
import ftplib
import io
import stat
import struct
import sys
from collections.abc import Generator
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from PySide6.QtWidgets import QApplication, QMessageBox

from config.config_manager import ConfigManager
from core.image_checker import (
    CSV_HEADERS,
    MIN_SHORTEST_SIDE_PX,
    POPUP_IMAGES_DIR,
    STATUS_TOO_SMALL,
    STATUS_UNREADABLE,
    PopupImageIssue,
    PopupImageScanReport,
    build_popup_image_url,
    export_popup_images_csv,
    is_supported_image_filename,
    parse_image_dimensions,
    scan_popup_images,
)
from security.master_password import MasterPasswordManager
from ui.main_window import ConfigPage, HealthCheckPage, PopupImageScannerWorker

# ---------------------------------------------------------------------------
# Hilfsfunktionen zum Erzeugen valider minimaler Bild-Header
# ---------------------------------------------------------------------------


def make_png_bytes(width: int, height: int, extra_padding: int = 0) -> bytes:
    """Erzeugt einen validen PNG-Header (IHDR-Chunk)."""
    header = b"\x89PNG\r\n\x1a\n"
    ihdr_len = struct.pack(">I", 13)
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    crc = struct.pack(">I", 0)
    return header + ihdr_len + b"IHDR" + ihdr_data + crc + (b"\x00" * extra_padding)


def make_gif_bytes(width: int, height: int, version: bytes = b"GIF89a") -> bytes:
    """Erzeugt einen validen GIF-Header."""
    return version + struct.pack("<HH", width, height) + b"\x00\x00\x00"


def make_bmp_bytes(width: int, height: int, core_header: bool = False) -> bytes:
    """Erzeugt einen validen BMP-Header (BITMAPINFOHEADER oder BITMAPCOREHEADER)."""
    file_header = b"BM" + struct.pack("<IHHI", 54, 0, 0, 54)
    if core_header:
        dib = struct.pack("<IHHHH", 12, width, height, 1, 24)
    else:
        dib = struct.pack("<IiiHH", 40, width, height, 1, 24) + (b"\x00" * 24)
    return file_header + dib


def make_jpeg_bytes(
    width: int,
    height: int,
    sof_marker: int = 0xC0,
    app1_payload_size: int = 0,
) -> bytes:
    """Erzeugt ein minimales JPEG mit optionalem APP1/EXIF-Segment vor dem SOF-Marker."""
    parts = [b"\xff\xd8"]
    if app1_payload_size > 0:
        # APP1-Segmente haben max. 65533 Bytes Payload pro Segment
        remaining = app1_payload_size
        while remaining > 0:
            chunk_len = min(remaining, 60_000)
            parts.append(b"\xff\xe1" + struct.pack(">H", chunk_len + 2) + (b"E" * chunk_len))
            remaining -= chunk_len
    # SOF-Segment: Länge (11), Precision (8), Height (2B), Width (2B), 1 Komponente (3B)
    sof_body = struct.pack(">BHHBBBB", 8, height, width, 1, 1, 0x11, 0)
    parts.append(bytes([0xFF, sof_marker]) + struct.pack(">H", len(sof_body) + 2) + sof_body)
    parts.append(b"\xff\xd9")
    return b"".join(parts)


def make_webp_vp8_bytes(width: int, height: int) -> bytes:
    """Erzeugt einen minimalen Lossy-WebP-Header (VP8 )."""
    return (
        b"RIFF"
        + struct.pack("<I", 22)
        + b"WEBP"
        + b"VP8 "
        + struct.pack("<I", 10)
        + b"\x00\x00\x00"
        + b"\x9d\x01\x2a"
        + struct.pack("<HH", width, height)
    )


def make_webp_vp8l_bytes(width: int, height: int) -> bytes:
    """Erzeugt einen minimalen Lossless-WebP-Header (VP8L)."""
    bits = ((width - 1) & 0x3FFF) | (((height - 1) & 0x3FFF) << 14)
    return (
        b"RIFF" + struct.pack("<I", 17) + b"WEBP" + b"VP8L" + struct.pack("<I", 5) + b"\x2f" + struct.pack("<I", bits)
    )


def make_webp_vp8x_bytes(width: int, height: int) -> bytes:
    """Erzeugt einen minimalen Extended-WebP-Header (VP8X)."""
    w_bytes = (width - 1).to_bytes(3, "little")
    h_bytes = (height - 1).to_bytes(3, "little")
    return (
        b"RIFF"
        + struct.pack("<I", 22)
        + b"WEBP"
        + b"VP8X"
        + struct.pack("<I", 10)
        + b"\x00\x00\x00\x00"
        + w_bytes
        + h_bytes
    )


def make_tiff_bytes(width: int, height: int, little_endian: bool = True, use_long: bool = False) -> bytes:
    """Erzeugt einen minimalen TIFF-Header mit IFD-Tags 256 (Breite) und 257 (Höhe)."""
    endian = "<" if little_endian else ">"
    magic = b"II*\x00" if little_endian else b"MM\x00*"
    ifd_offset = 8
    header = magic + struct.pack(f"{endian}I", ifd_offset)
    field_type = 4 if use_long else 3

    def _entry(tag: int, val: int) -> bytes:
        if use_long:
            raw_val = struct.pack(f"{endian}I", val)
        else:
            raw_val = struct.pack(f"{endian}H", val) + b"\x00\x00"
        return struct.pack(f"{endian}HHI", tag, field_type, 1) + raw_val

    ifd = struct.pack(f"{endian}H", 2) + _entry(256, width) + _entry(257, height) + struct.pack(f"{endian}I", 0)
    return header + ifd


def make_avif_bytes(width: int, height: int) -> bytes:
    """Erzeugt eine minimale AVIF-Struktur (ftyp + meta/iprp/ipco/ispe)."""

    def _box(box_type: bytes, payload: bytes) -> bytes:
        return struct.pack(">I4s", 8 + len(payload), box_type) + payload

    ftyp = _box(b"ftyp", b"avif" + struct.pack(">I", 0) + b"avifmif1")
    ispe = _box(b"ispe", struct.pack(">III", 0, width, height))
    ipco = _box(b"ipco", ispe)
    iprp = _box(b"iprp", ipco)
    meta = _box(b"meta", b"\x00\x00\x00\x00" + iprp)
    return ftyp + meta


# ---------------------------------------------------------------------------
# Tests: Bildgrößen-Parser & Dateivalidierung
# ---------------------------------------------------------------------------


class TestImageDimensionParser:
    """Testet den Header-Parser für alle unterstützten Bildformate."""

    @pytest.mark.parametrize(
        ("data", "expected"),
        [
            (make_png_bytes(800, 600), (800, 600)),
            (make_png_bytes(499, 1000), (499, 1000)),
            (make_gif_bytes(320, 240, b"GIF87a"), (320, 240)),
            (make_gif_bytes(600, 500, b"GIF89a"), (600, 500)),
            (make_bmp_bytes(512, 480), (512, 480)),
            (make_bmp_bytes(700, -450), (700, 450)),  # Top-Down BMP (negative Höhe)
            (make_bmp_bytes(300, 200, core_header=True), (300, 200)),
            (make_jpeg_bytes(1024, 768, sof_marker=0xC0), (1024, 768)),
            (make_jpeg_bytes(450, 900, sof_marker=0xC2, app1_payload_size=2048), (450, 900)),
            (make_webp_vp8_bytes(640, 480), (640, 480)),
            (make_webp_vp8l_bytes(500, 500), (500, 500)),
            (make_webp_vp8x_bytes(1200, 400), (1200, 400)),
            (make_tiff_bytes(800, 400, little_endian=True, use_long=False), (800, 400)),
            (make_tiff_bytes(900, 600, little_endian=False, use_long=True), (900, 600)),
            (make_avif_bytes(750, 420), (750, 420)),
        ],
    )
    def test_parse_valid_formats(self, data: bytes, expected: tuple[int, int]) -> None:
        assert parse_image_dimensions(data, use_qt_fallback=False) == expected

    def test_parse_invalid_and_empty_bytes(self) -> None:
        assert parse_image_dimensions(b"", use_qt_fallback=False) is None
        assert parse_image_dimensions(b"not an image", use_qt_fallback=False) is None
        assert parse_image_dimensions(b"\x89PNG\r\n\x1a\n", use_qt_fallback=False) is None
        assert parse_image_dimensions(b"\xff\xd8\xff\xd9", use_qt_fallback=False) is None

    def test_qt_fallback_parses_ppm_image(self) -> None:
        # PPM wird nicht vom schnellen Header-Parser unterstützt -> QImageReader-Fallback greift
        ppm_data = b"P6\n12 8\n255\n" + (b"\x00\x00\x00" * 12 * 8)
        assert parse_image_dimensions(ppm_data, use_qt_fallback=False) is None
        assert parse_image_dimensions(ppm_data, use_qt_fallback=True) == (12, 8)

    @pytest.mark.parametrize(
        ("filename", "expected"),
        [
            ("produkt_1.jpg", True),
            ("PRODUKT_2.JPEG", True),
            ("foto.jfif", True),
            ("bild.png", True),
            ("grafik.webp", True),
            ("modern.avif", True),
            ("anim.gif", True),
            ("alt.bmp", True),
            ("scan.tiff", True),
            ("vector.svg", False),
            (".htaccess", False),
            (".hidden.jpg", False),
            ("index.html", False),
            ("Thumbs.db", False),
            ("", False),
        ],
    )
    def test_is_supported_image_filename(self, filename: str, expected: bool) -> None:
        assert is_supported_image_filename(filename) is expected


# ---------------------------------------------------------------------------
# Tests: Rekursiver Remote-Scan (FTP MLSD, FTP NLST, SFTP)
# ---------------------------------------------------------------------------


class TestScanPopupImages:
    """Testet den rekursiven Scan in `images/product_images/popup_images` inkl. Unterordner."""

    def test_scan_ftp_mlsd_with_subfolders_and_boundary_500px(self) -> None:
        ftp_conn = MagicMock(spec=ftplib.FTP)
        ftp_conn.pwd.return_value = "/shop"

        tree = {
            POPUP_IMAGES_DIR: [
                ("ok_exact_500.png", {"type": "file"}),
                ("too_small_width.jpg", {"type": "file"}),
                (".htaccess", {"type": "file"}),
                ("kategorie_a", {"type": "dir"}),
            ],
            f"{POPUP_IMAGES_DIR}/kategorie_a": [
                ("ok_wide.png", {"type": "file"}),
                ("sub_deep", {"type": "dir"}),
            ],
            f"{POPUP_IMAGES_DIR}/kategorie_a/sub_deep": [
                ("too_small_height.webp", {"type": "file"}),
                ("broken.jpg", {"type": "file"}),
            ],
        }
        ftp_conn.mlsd.side_effect = lambda path: tree[path]

        files_data = {
            f"{POPUP_IMAGES_DIR}/ok_exact_500.png": make_png_bytes(500, 500),
            f"{POPUP_IMAGES_DIR}/too_small_width.jpg": make_jpeg_bytes(499, 1200),
            f"{POPUP_IMAGES_DIR}/kategorie_a/ok_wide.png": make_png_bytes(1200, 500),
            f"{POPUP_IMAGES_DIR}/kategorie_a/sub_deep/too_small_height.webp": make_webp_vp8x_bytes(900, 499),
            f"{POPUP_IMAGES_DIR}/kategorie_a/sub_deep/broken.jpg": b"corrupt-bytes",
        }

        def fake_retr(cmd: str, cb: Any) -> None:
            path = cmd.removeprefix("RETR ")
            cb(files_data[path])

        ftp_conn.retrbinary.side_effect = fake_retr

        reported_issues: list[PopupImageIssue] = []
        unreadable: list[str] = []

        report = scan_popup_images(
            ftp_conn,
            issue_cb=reported_issues.append,
            unreadable_cb=unreadable.append,
        )

        assert report.directory_missing is False
        assert report.cancelled is False
        assert report.scanned_dirs == 3
        assert report.total_images == 5
        assert report.checked_images == 4
        assert report.unreadable_files == [f"{POPUP_IMAGES_DIR}/kategorie_a/sub_deep/broken.jpg"]
        assert unreadable == report.unreadable_files

        assert len(report.too_small_images) == 2
        assert len(reported_issues) == 2

        by_name = {item.filename: item for item in report.too_small_images}
        assert by_name["too_small_width.jpg"] == PopupImageIssue(
            path=f"{POPUP_IMAGES_DIR}/too_small_width.jpg",
            filename="too_small_width.jpg",
            width=499,
            height=1200,
            shortest_side=499,
            min_required=500,
        )
        assert by_name["too_small_height.webp"] == PopupImageIssue(
            path=f"{POPUP_IMAGES_DIR}/kategorie_a/sub_deep/too_small_height.webp",
            filename="too_small_height.webp",
            width=900,
            height=499,
            shortest_side=499,
            min_required=500,
        )

    def test_scan_ftp_nlst_fallback_and_retr_cwd_fallback(self) -> None:
        ftp_conn = MagicMock(spec=ftplib.FTP)
        ftp_conn.pwd.return_value = "/shop"
        ftp_conn.mlsd.side_effect = ftplib.error_perm("500 MLSD not understood")

        valid_dirs = {
            "/shop",
            POPUP_IMAGES_DIR,
            f"{POPUP_IMAGES_DIR}/unterordner",
        }

        def fake_cwd(path: str) -> None:
            if path not in valid_dirs:
                raise ftplib.error_perm(f"550 {path}: Not a directory")

        ftp_conn.cwd.side_effect = fake_cwd

        nlst_map = {
            POPUP_IMAGES_DIR: [
                f"{POPUP_IMAGES_DIR}/index.html",
                f"{POPUP_IMAGES_DIR}/unterordner",
            ],
            f"{POPUP_IMAGES_DIR}/unterordner": [
                "mini.gif",
            ],
        }
        ftp_conn.nlst.side_effect = lambda path: nlst_map[path]

        def fake_retr(cmd: str, cb: Any) -> None:
            # Simuliere restriktiven FTP-Server, der keinen Slash in RETR erlaubt
            if "/" in cmd:
                raise ftplib.error_perm("550 Path not allowed in RETR")
            assert cmd == "RETR mini.gif"
            cb(make_gif_bytes(250, 600))

        ftp_conn.retrbinary.side_effect = fake_retr

        report = scan_popup_images(ftp_conn)

        assert report.directory_missing is False
        assert report.scanned_dirs == 2
        assert report.total_images == 1
        assert len(report.too_small_images) == 1
        assert report.too_small_images[0].path == f"{POPUP_IMAGES_DIR}/unterordner/mini.gif"
        assert report.too_small_images[0].shortest_side == 250

    def test_scan_sftp_subfolders_and_chunked_large_exif_jpeg(self) -> None:
        sftp_conn = MagicMock()

        def make_attr(filename: str, is_dir: bool) -> MagicMock:
            attr = MagicMock()
            attr.filename = filename
            attr.st_mode = stat.S_IFDIR if is_dir else stat.S_IFREG
            return attr

        dir_attr = make_attr("popup_images", is_dir=True)
        sftp_conn.stat.return_value = dir_attr

        tree = {
            POPUP_IMAGES_DIR: [
                make_attr(".", True),
                make_attr("..", True),
                make_attr("large_exif.jpg", False),
                make_attr("nested", True),
            ],
            f"{POPUP_IMAGES_DIR}/nested": [
                make_attr("huge_ok.png", False),
            ],
        }
        sftp_conn.listdir_attr.side_effect = lambda path: tree[path]

        # JPEG mit > 40 KB EXIF vor SOF -> benötigt 2 Chunks bei HEADER_CHUNK_SIZE=32768
        large_exif_jpeg = make_jpeg_bytes(480, 800, app1_payload_size=45_000)
        # PNG mit 200 KB Nutzdaten -> muss nach dem 1. Chunk abgebrochen werden!
        huge_png = make_png_bytes(1000, 1000, extra_padding=200_000)

        read_calls: dict[str, int] = {}

        class TrackingBytesIO(io.BytesIO):
            def __init__(self, key: str, initial_bytes: bytes) -> None:
                super().__init__(initial_bytes)
                self._key = key

            def read(self, size: int | None = -1) -> bytes:
                read_calls[self._key] = read_calls.get(self._key, 0) + 1
                return super().read(size)

        file_map = {
            f"{POPUP_IMAGES_DIR}/large_exif.jpg": large_exif_jpeg,
            f"{POPUP_IMAGES_DIR}/nested/huge_ok.png": huge_png,
        }
        sftp_conn.open.side_effect = lambda p, mode="rb": TrackingBytesIO(p, file_map[p])

        report = scan_popup_images(sftp_conn)

        assert report.directory_missing is False
        assert report.scanned_dirs == 2
        assert report.checked_images == 2
        assert len(report.too_small_images) == 1
        assert report.too_small_images[0].filename == "large_exif.jpg"
        assert report.too_small_images[0].width == 480
        assert report.too_small_images[0].height == 800
        # Effizienz-Nachweis: großes PNG wurde nach genau 1 Chunk erkannt (kein Voll-Download)
        assert read_calls[f"{POPUP_IMAGES_DIR}/nested/huge_ok.png"] == 1
        # Großes EXIF-JPEG benötigte mindestens 2 Chunks
        assert read_calls[f"{POPUP_IMAGES_DIR}/large_exif.jpg"] >= 2

    def test_scan_missing_directory_ftp_and_sftp(self) -> None:
        ftp_conn = MagicMock(spec=ftplib.FTP)
        ftp_conn.pwd.return_value = "/shop"
        ftp_conn.cwd.side_effect = ftplib.error_perm("550 No such directory")
        report_ftp = scan_popup_images(ftp_conn)
        assert report_ftp.directory_missing is True
        assert report_ftp.total_images == 0

        sftp_conn = MagicMock()
        sftp_conn.stat.side_effect = FileNotFoundError("No such file")
        report_sftp = scan_popup_images(sftp_conn)
        assert report_sftp.directory_missing is True
        assert report_sftp.total_images == 0

    def test_scan_rejects_path_traversal_and_invalid_min_size(self) -> None:
        conn = MagicMock()
        with pytest.raises(ValueError, match="Ungültiger Remote-Pfad"):
            scan_popup_images(conn, base_dir="../etc/passwd")
        with pytest.raises(ValueError, match="min_shortest_side"):
            scan_popup_images(conn, min_shortest_side=0)

    def test_scan_cancellation(self) -> None:
        ftp_conn = MagicMock(spec=ftplib.FTP)
        ftp_conn.pwd.return_value = "/shop"
        ftp_conn.mlsd.return_value = [
            ("a.png", {"type": "file"}),
            ("b.png", {"type": "file"}),
        ]
        cancel_after_first = {"flag": False}

        def fake_retr(cmd: str, cb: Any) -> None:
            cb(make_png_bytes(200, 200))
            cancel_after_first["flag"] = True

        ftp_conn.retrbinary.side_effect = fake_retr

        report = scan_popup_images(ftp_conn, is_cancelled=lambda: cancel_after_first["flag"])
        assert report.cancelled is True
        assert report.checked_images == 1

    def test_scan_ftp_reconnects_automatically_after_connection_drop(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("core.image_checker.RECONNECT_BACKOFF_SEC", 0.0)

        conn1 = MagicMock(spec=ftplib.FTP)
        conn1.pwd.return_value = "/shop"
        conn1.mlsd.return_value = [
            ("img1.png", {"type": "file"}),
            ("img2.png", {"type": "file"}),
            ("img3.png", {"type": "file"}),
        ]

        # conn1 liefert Bild 1 erfolgreich, bricht ab Bild 2 mit EOFError ab
        def retr_conn1(cmd: str, cb: Any) -> None:
            if "img1.png" in cmd:
                cb(make_png_bytes(600, 600))
            else:
                raise EOFError("421 Connection closed by server")

        conn1.retrbinary.side_effect = retr_conn1

        conn2 = MagicMock(spec=ftplib.FTP)
        conn2.pwd.return_value = "/shop"

        def retr_conn2(cmd: str, cb: Any) -> None:
            if "img2.png" in cmd:
                cb(make_png_bytes(350, 700))
            else:
                cb(make_png_bytes(800, 800))

        conn2.retrbinary.side_effect = retr_conn2

        reconnect_calls = 0

        def fake_reconnect() -> Any:
            nonlocal reconnect_calls
            reconnect_calls += 1
            return conn2

        report = scan_popup_images(conn1, reconnect_cb=fake_reconnect)

        assert reconnect_calls == 1
        assert report.reconnect_count == 1
        assert report.total_images == 3
        assert report.checked_images == 3
        assert report.unreadable_files == []
        assert len(report.too_small_images) == 1
        assert report.too_small_images[0].filename == "img2.png"

    def test_scan_ftp_list_fallback_and_isolated_subfolder_errors(self) -> None:
        ftp_conn = MagicMock(spec=ftplib.FTP)
        ftp_conn.pwd.return_value = "/shop"
        # MLSD nicht unterstützt -> Fallback auf LIST
        ftp_conn.mlsd.side_effect = ftplib.error_perm("500 MLSD not supported")

        current_dir = {"path": "/shop"}

        def fake_cwd(path: str) -> None:
            if path == "/shop":
                current_dir["path"] = "/shop"
            elif path in (POPUP_IMAGES_DIR, f"{POPUP_IMAGES_DIR}/Kategorie Mit Leerzeichen"):
                current_dir["path"] = path
            elif path == f"{POPUP_IMAGES_DIR}/gesperrt":
                raise ftplib.error_perm("550 Permission denied")
            else:
                raise ftplib.error_perm(f"550 Unknown dir: {path}")

        ftp_conn.cwd.side_effect = fake_cwd

        def fake_retrlines(cmd: str, cb: Any) -> None:
            assert cmd == "LIST"
            if current_dir["path"] == POPUP_IMAGES_DIR:
                cb("drwxr-xr-x 2 user group 4096 Jan 01 12:00 gesperrt")
                cb("drwxr-xr-x 2 user group 4096 Jan 01 12:00 Kategorie Mit Leerzeichen")
                cb("-rw-r--r-- 1 user group 1000 Jan 01 12:00 bild_vorher.jpg")
                cb("-rw-r--r-- 1 user group 1000 Jan 01 12:00 bild_nachher.avif")
            elif current_dir["path"] == f"{POPUP_IMAGES_DIR}/Kategorie Mit Leerzeichen":
                cb("-rw-r--r-- 1 user group 1000 Jan 01 12:00 sub_klein.png")

        ftp_conn.retrlines.side_effect = fake_retrlines

        def fake_retr(cmd: str, cb: Any) -> None:
            if "bild_vorher.jpg" in cmd:
                cb(make_jpeg_bytes(600, 600))
            elif "bild_nachher.avif" in cmd:
                cb(make_avif_bytes(420, 900))
            elif "sub_klein.png" in cmd:
                cb(make_png_bytes(300, 500))

        ftp_conn.retrbinary.side_effect = fake_retr

        report = scan_popup_images(ftp_conn)

        assert report.total_images == 3
        assert report.checked_images == 3
        found_names = {item.filename for item in report.too_small_images}
        assert found_names == {"bild_nachher.avif", "sub_klein.png"}

    def test_scan_sftp_follows_symlink_subfolder_and_diagnoses_html_image(self) -> None:
        sftp_conn = MagicMock()

        def make_attr(filename: str, mode: int) -> MagicMock:
            attr = MagicMock()
            attr.filename = filename
            attr.st_mode = mode
            return attr

        def fake_stat(path: str) -> MagicMock:
            if path in (POPUP_IMAGES_DIR, f"{POPUP_IMAGES_DIR}/linked_sub"):
                return make_attr(path, stat.S_IFDIR)
            raise FileNotFoundError(path)

        sftp_conn.stat.side_effect = fake_stat
        tree = {
            POPUP_IMAGES_DIR: [
                make_attr("linked_sub", stat.S_IFLNK),
                make_attr("fake_html.jpg", stat.S_IFREG),
            ],
            f"{POPUP_IMAGES_DIR}/linked_sub": [
                make_attr("inside_link.png", stat.S_IFREG),
            ],
        }
        sftp_conn.listdir_attr.side_effect = lambda p: tree[p]

        file_map = {
            f"{POPUP_IMAGES_DIR}/fake_html.jpg": b"<!DOCTYPE html><html><body>404</body></html>",
            f"{POPUP_IMAGES_DIR}/linked_sub/inside_link.png": make_png_bytes(400, 600),
        }
        sftp_conn.open.side_effect = lambda p, mode="rb": io.BytesIO(file_map[p])

        report = scan_popup_images(sftp_conn)

        assert report.total_images == 2
        assert len(report.too_small_images) == 1
        assert report.too_small_images[0].path == f"{POPUP_IMAGES_DIR}/linked_sub/inside_link.png"
        assert report.unreadable_files == [f"{POPUP_IMAGES_DIR}/fake_html.jpg"]
        assert "HTML/XML/SVG" in report.unreadable_reasons[f"{POPUP_IMAGES_DIR}/fake_html.jpg"]


# ---------------------------------------------------------------------------
# Tests: CSV-Export
# ---------------------------------------------------------------------------


class TestCsvExport:
    """Testet den atomaren, Excel-kompatiblen und sicheren CSV-Export."""

    def test_export_popup_images_csv_creates_sorted_utf8_bom_file(self, tmp_path: Path) -> None:
        issues = [
            PopupImageIssue(
                path=f"{POPUP_IMAGES_DIR}/sub/z_bild.jpg",
                filename="z_bild.jpg",
                width=400,
                height=800,
                shortest_side=400,
            ),
            PopupImageIssue(
                path=f"{POPUP_IMAGES_DIR}/a_bild.png",
                filename="a_bild.png",
                width=700,
                height=350,
                shortest_side=350,
            ),
        ]

        out_file = tmp_path / "export" / "kleine_bilder.csv"
        saved = export_popup_images_csv(
            issues,
            out_file,
            unreadable_files=[
                f"{POPUP_IMAGES_DIR}/sub/defekt_b.jpg",
                f"{POPUP_IMAGES_DIR}/defekt_a.png",
            ],
            shop_url="https://www.meinshop.de/",
            unreadable_reasons={
                f"{POPUP_IMAGES_DIR}/defekt_a.png": "Leere Datei (0 Bytes)",
            },
        )

        assert saved == out_file.resolve()
        assert saved.exists()
        # Keine temporären Dateien zurückgelassen
        assert list(out_file.parent.glob("*.tmp")) == []

        raw_bytes = saved.read_bytes()
        assert raw_bytes.startswith(b"\xef\xbb\xbf")  # UTF-8 BOM

        with saved.open("r", encoding="utf-8-sig", newline="") as f:
            rows = list(csv.reader(f, delimiter=";"))

        assert rows[0] == list(CSV_HEADERS)
        assert rows[1] == [
            STATUS_TOO_SMALL,
            f"https://www.meinshop.de/{POPUP_IMAGES_DIR}/a_bild.png",
            f"{POPUP_IMAGES_DIR}/a_bild.png",
            "a_bild.png",
            "700",
            "350",
            "350",
            "500",
            "",
        ]
        assert rows[2] == [
            STATUS_TOO_SMALL,
            f"https://www.meinshop.de/{POPUP_IMAGES_DIR}/sub/z_bild.jpg",
            f"{POPUP_IMAGES_DIR}/sub/z_bild.jpg",
            "z_bild.jpg",
            "400",
            "800",
            "400",
            "500",
            "",
        ]
        assert rows[3] == [
            STATUS_UNREADABLE,
            f"https://www.meinshop.de/{POPUP_IMAGES_DIR}/defekt_a.png",
            f"{POPUP_IMAGES_DIR}/defekt_a.png",
            "defekt_a.png",
            "",
            "",
            "",
            "500",
            "Leere Datei (0 Bytes)",
        ]
        assert rows[4] == [
            STATUS_UNREADABLE,
            f"https://www.meinshop.de/{POPUP_IMAGES_DIR}/sub/defekt_b.jpg",
            f"{POPUP_IMAGES_DIR}/sub/defekt_b.jpg",
            "defekt_b.jpg",
            "",
            "",
            "",
            "500",
            "",
        ]

    def test_build_popup_image_url_encoding_and_normalization(self) -> None:
        assert (
            build_popup_image_url("shop.example.de/", "images/product_images/popup_images/kat 1/öl.jpg")
            == "https://shop.example.de/images/product_images/popup_images/kat%201/%C3%B6l.jpg"
        )
        assert build_popup_image_url("", "images/product_images/popup_images/a.jpg") == ""

    def test_export_csv_prevents_formula_injection(self, tmp_path: Path) -> None:
        issues = [
            PopupImageIssue(
                path="=cmd|' /C calc'!A0.jpg",
                filename="+evil.jpg",
                width=100,
                height=100,
                shortest_side=100,
            )
        ]
        out_file = tmp_path / "safe.csv"
        export_popup_images_csv(issues, out_file, unreadable_files=["@broken.jpg"])

        with out_file.open("r", encoding="utf-8-sig", newline="") as f:
            rows = list(csv.reader(f, delimiter=";"))

        assert rows[1][2].startswith("'=")
        assert rows[1][3].startswith("'+")
        assert rows[2][0] == STATUS_UNREADABLE
        assert rows[2][2].startswith("'@")
        assert rows[2][3].startswith("'@")


# ---------------------------------------------------------------------------
# Tests: Worker & UI-Integration
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def qapp() -> Generator[QApplication, None, None]:
    app = QApplication.instance()
    if app is None:
        app = QApplication(sys.argv)
    yield app  # type: ignore[misc]


@pytest.fixture
def auth_and_config(tmp_path: Path) -> tuple[MasterPasswordManager, ConfigManager]:
    auth = MasterPasswordManager()
    auth.set_password("secret_master")
    cfg = ConfigManager(config_path=str(tmp_path / "config.dat"))
    cfg.set_profiles(
        [
            {
                "shop_name": "MeinShop",
                "host": "ftp.example.com",
                "port": 21,
                "username": "user",
                "password": "pwd",
                "protocol": "FTP",
                "shop_url": "https://example.com",
                "remote_path": "/html",
            }
        ]
    )
    return auth, cfg


class TestPopupImageWorkerAndUI:
    """Testet PopupImageScannerWorker sowie die separate Einbindung in HealthCheckPage."""

    def test_worker_runs_and_emits_report(self, qapp: QApplication) -> None:
        page = MagicMock()
        ftp_conn = MagicMock(spec=ftplib.FTP)
        ftp_conn.pwd.return_value = "/html"
        ftp_conn.mlsd.return_value = [
            ("klein.png", {"type": "file"}),
            ("gross.png", {"type": "file"}),
        ]

        def fake_retr(cmd: str, cb: Any) -> None:
            if "klein.png" in cmd:
                cb(make_png_bytes(300, 600))
            else:
                cb(make_png_bytes(800, 600))

        ftp_conn.retrbinary.side_effect = fake_retr
        page._check_connection.return_value = (ftp_conn, [])

        worker = PopupImageScannerWorker(page, {"shop_name": "MeinShop"})
        results: list[tuple[str, str]] = []
        finished_reports: list[PopupImageScanReport] = []
        worker.result_signal.connect(lambda msg, st: results.append((msg, st)))
        worker.finished_signal.connect(finished_reports.append)

        worker.run()

        assert len(finished_reports) == 1
        report = finished_reports[0]
        assert report.total_images == 2
        assert len(report.too_small_images) == 1
        assert worker.too_small_images[0].filename == "klein.png"
        assert any("Popup-Bild zu klein" in msg and st == "warn" for msg, st in results)
        ftp_conn.quit.assert_called_once()

    def test_worker_connection_failure(self, qapp: QApplication) -> None:
        page = MagicMock()
        page._check_connection.return_value = (None, [])

        worker = PopupImageScannerWorker(page, {"shop_name": "MeinShop"})
        finished_reports: list[PopupImageScanReport] = []
        worker.finished_signal.connect(finished_reports.append)
        worker.run()

        assert len(finished_reports) == 1
        assert finished_reports[0].total_images == 0

    def test_ui_separate_popup_image_check_and_csv_export(
        self,
        qapp: QApplication,
        auth_and_config: tuple[MasterPasswordManager, ConfigManager],
        tmp_path: Path,
    ) -> None:
        auth, cfg = auth_and_config
        page = HealthCheckPage(auth, cfg)
        page._load_profiles()

        assert page.btn_scan_popup_images.isEnabled() is True
        assert page.btn_export_popup_images_csv.isEnabled() is False

        csv_target = tmp_path / "ergebnis_popup.csv"
        expected_issue = PopupImageIssue(
            path=f"{POPUP_IMAGES_DIR}/sub/klein.jpg",
            filename="klein.jpg",
            width=450,
            height=900,
            shortest_side=450,
            min_required=MIN_SHORTEST_SIDE_PX,
        )
        fake_report = PopupImageScanReport(
            total_images=10,
            checked_images=9,
            scanned_dirs=2,
            too_small_images=[expected_issue],
            unreadable_files=[f"{POPUP_IMAGES_DIR}/sub/defekt.jpg"],
        )

        with (
            patch("ui.main_window.PopupImageScannerWorker.start", autospec=True) as mock_start,
            patch("PySide6.QtWidgets.QMessageBox.question", return_value=QMessageBox.StandardButton.Yes),
            patch("PySide6.QtWidgets.QMessageBox.information") as mock_info,
            patch(
                "PySide6.QtWidgets.QFileDialog.getSaveFileName", return_value=(str(csv_target), "CSV-Dateien (*.csv)")
            ),
        ):
            mock_start.side_effect = lambda *_args, **_kwargs: page._on_popup_images_scan_finished(fake_report)
            page._scan_popup_images()
            # Verzögerten QTimer.singleShot(0, ...) Event-Loop-Tick abarbeiten
            qapp.processEvents()

            assert page.btn_scan_popup_images.isEnabled() is True
            assert page.btn_export_popup_images_csv.isEnabled() is True
            assert page.current_small_popup_images == [expected_issue]
            assert page.current_unreadable_popup_images == [f"{POPUP_IMAGES_DIR}/sub/defekt.jpg"]
            assert csv_target.exists()
            mock_info.assert_called_once()

        with csv_target.open("r", encoding="utf-8-sig", newline="") as f:
            rows = list(csv.reader(f, delimiter=";"))
        assert len(rows) == 3
        assert rows[1][0] == STATUS_TOO_SMALL
        assert rows[1][1] == f"https://example.com/{POPUP_IMAGES_DIR}/sub/klein.jpg"
        assert rows[1][2] == f"{POPUP_IMAGES_DIR}/sub/klein.jpg"
        assert rows[1][6] == "450"
        assert rows[2][0] == STATUS_UNREADABLE
        assert rows[2][1] == f"https://example.com/{POPUP_IMAGES_DIR}/sub/defekt.jpg"
        assert rows[2][2] == f"{POPUP_IMAGES_DIR}/sub/defekt.jpg"

    def test_ui_exports_when_only_unreadable_images_found(
        self,
        qapp: QApplication,
        auth_and_config: tuple[MasterPasswordManager, ConfigManager],
        tmp_path: Path,
    ) -> None:
        auth, cfg = auth_and_config
        page = HealthCheckPage(auth, cfg)
        page._load_profiles()

        csv_target = tmp_path / "nur_unlesbar.csv"
        fake_report = PopupImageScanReport(
            total_images=3,
            checked_images=2,
            scanned_dirs=1,
            too_small_images=[],
            unreadable_files=[f"{POPUP_IMAGES_DIR}/kaputt.jpg"],
            unreadable_reasons={f"{POPUP_IMAGES_DIR}/kaputt.jpg": "Leere Datei (0 Bytes)"},
        )

        with (
            patch("PySide6.QtWidgets.QMessageBox.question", return_value=QMessageBox.StandardButton.Yes),
            patch("PySide6.QtWidgets.QMessageBox.information"),
            patch(
                "PySide6.QtWidgets.QFileDialog.getSaveFileName", return_value=(str(csv_target), "CSV-Dateien (*.csv)")
            ),
        ):
            page._on_popup_images_scan_finished(fake_report)
            qapp.processEvents()

        assert page.btn_export_popup_images_csv.isEnabled() is True
        assert csv_target.exists()
        with csv_target.open("r", encoding="utf-8-sig", newline="") as f:
            rows = list(csv.reader(f, delimiter=";"))
        assert len(rows) == 2
        assert rows[1][0] == STATUS_UNREADABLE
        assert rows[1][1] == f"https://example.com/{POPUP_IMAGES_DIR}/kaputt.jpg"
        assert rows[1][2] == f"{POPUP_IMAGES_DIR}/kaputt.jpg"
        assert rows[1][8] == "Leere Datei (0 Bytes)"

    def test_ui_cancel_all_cancels_running_image_worker(
        self,
        qapp: QApplication,
        auth_and_config: tuple[MasterPasswordManager, ConfigManager],
    ) -> None:
        auth, cfg = auth_and_config
        page = HealthCheckPage(auth, cfg)
        mock_worker = MagicMock()
        mock_worker.isRunning.return_value = True
        page.image_worker = mock_worker

        page.cancel_all()
        mock_worker.cancel.assert_called()

    def test_worker_limits_ui_output_but_keeps_all_issues_for_csv(self, qapp: QApplication) -> None:
        page = MagicMock()
        ftp_conn = MagicMock(spec=ftplib.FTP)
        ftp_conn.pwd.return_value = "/html"

        total_small = PopupImageScannerWorker.MAX_UI_ISSUE_LINES + 35
        total_unreadable = PopupImageScannerWorker.MAX_UI_UNREADABLE_LINES + 10
        entries = [(f"small_{i:03d}.png", {"type": "file"}) for i in range(total_small)] + [
            (f"broken_{i:03d}.jpg", {"type": "file"}) for i in range(total_unreadable)
        ]
        ftp_conn.mlsd.return_value = entries

        small_png = make_png_bytes(300, 300)

        def fake_retr(cmd: str, cb: Any) -> None:
            if "small_" in cmd:
                cb(small_png)
            else:
                cb(b"corrupt")

        ftp_conn.retrbinary.side_effect = fake_retr
        page._check_connection.return_value = (ftp_conn, [])

        worker = PopupImageScannerWorker(page, {"shop_name": "MeinShop"})
        results: list[tuple[str, str]] = []
        worker.result_signal.connect(lambda msg, st: results.append((msg, st)))
        worker.run()

        # Alle Funde bleiben vollständig für den CSV-Export erhalten
        assert len(worker.too_small_images) == total_small
        assert worker.report is not None
        assert len(worker.report.unreadable_files) == total_unreadable

        # UI-Ausgabe ist strikt begrenzt, damit das Layout bei tausenden Bildern nicht einfriert
        single_issue_msgs = [m for m, _ in results if m.startswith("Popup-Bild zu klein")]
        single_unreadable_msgs = [m for m, _ in results if m.startswith("Bildabmessungen konnten nicht")]
        assert len(single_issue_msgs) == PopupImageScannerWorker.MAX_UI_ISSUE_LINES
        assert len(single_unreadable_msgs) == PopupImageScannerWorker.MAX_UI_UNREADABLE_LINES
        assert any("sowie 35 weitere zu kleine Popup-Bilder" in m for m, _ in results)
        assert any("sowie 10 weitere nicht lesbare Bilddatei(en)" in m for m, _ in results)

    def test_emit_progress_uses_signal_from_background_thread(
        self,
        qapp: QApplication,
        auth_and_config: tuple[MasterPasswordManager, ConfigManager],
    ) -> None:
        auth, cfg = auth_and_config
        page = HealthCheckPage(auth, cfg)

        received: list[str] = []
        page.status_update_signal.connect(received.append)

        # Simuliere Aufruf aus einem Nicht-GUI-Thread
        with patch("ui.main_window.QThread.currentThread", return_value=object()):
            page._emit_progress("Verbinde im Hintergrund...")

        assert received == ["Verbinde im Hintergrund..."]

    def test_config_page_saves_min_popup_image_size_and_health_page_uses_it(
        self,
        qapp: QApplication,
        auth_and_config: tuple[MasterPasswordManager, ConfigManager],
        tmp_path: Path,
    ) -> None:
        auth, cfg = auth_and_config

        config_page = ConfigPage(auth, cfg)
        assert config_page.spin_min_popup_image_size.value() == 500

        config_page.spin_min_popup_image_size.setValue(800)
        with patch("PySide6.QtWidgets.QMessageBox.information"):
            config_page._save_general_settings()
        assert cfg.get_min_popup_image_size() == 800

        health_page = HealthCheckPage(auth, cfg)
        health_page._load_profiles()
        assert "800px" in health_page.btn_scan_popup_images.text()

        csv_target = tmp_path / "custom_min_800.csv"
        with (
            patch("ui.main_window.PopupImageScannerWorker.start", autospec=True) as mock_start,
            patch("PySide6.QtWidgets.QMessageBox.question", return_value=QMessageBox.StandardButton.Yes),
            patch("PySide6.QtWidgets.QMessageBox.information"),
            patch(
                "PySide6.QtWidgets.QFileDialog.getSaveFileName", return_value=(str(csv_target), "CSV-Dateien (*.csv)")
            ),
        ):
            mock_start.side_effect = lambda *_args, **_kwargs: health_page._on_popup_images_scan_finished(
                PopupImageScanReport(
                    min_required=800,
                    total_images=1,
                    checked_images=1,
                    scanned_dirs=1,
                    too_small_images=[
                        PopupImageIssue(
                            path=f"{POPUP_IMAGES_DIR}/mittel.jpg",
                            filename="mittel.jpg",
                            width=600,
                            height=900,
                            shortest_side=600,
                            min_required=800,
                        )
                    ],
                )
            )
            health_page._scan_popup_images()
            qapp.processEvents()

            assert health_page.image_worker is not None
            assert health_page.image_worker.min_shortest_side == 800

        with csv_target.open("r", encoding="utf-8-sig", newline="") as f:
            rows = list(csv.reader(f, delimiter=";"))
        assert rows[1][7] == "800"
