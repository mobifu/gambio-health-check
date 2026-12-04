# cython: language_level=3
"""
core/image_checker.py
=====================
Prüft Popup-Produktbilder auf dem Server (`images/product_images/popup_images`
inkl. aller Unterordner) auf eine Mindestgröße der kürzesten Bildseite (500 px)
und exportiert auffällige Bilder (zu klein sowie nicht ermittelbar) inkl.
direkt kopierbarer Bild-URL als CSV-Datei.
"""

from __future__ import annotations

import csv
import ftplib  # nosec B402 # Typ-Prüfung für FTP/FTPS-Verbindungen
import logging
import os
import re
import secrets
import stat
import struct
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

logger = logging.getLogger(__name__)

POPUP_IMAGES_DIR: str = "images/product_images/popup_images"
MIN_SHORTEST_SIDE_PX: int = 500
SUPPORTED_IMAGE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".jpg",
        ".jpeg",
        ".jfif",
        ".png",
        ".gif",
        ".webp",
        ".bmp",
        ".tif",
        ".tiff",
        ".avif",
    }
)
HEADER_CHUNK_SIZE: int = 32_768
MAX_IMAGE_READ_BYTES: int = 16 * 1024 * 1024  # 16 MB DoS-Limit pro Datei
MAX_RECURSION_DEPTH: int = 20
RECONNECT_BACKOFF_SEC: float = 0.2

_JPEG_SOF_MARKERS: frozenset[int] = frozenset(
    {
        0xC0,
        0xC1,
        0xC2,
        0xC3,
        0xC5,
        0xC6,
        0xC7,
        0xC9,
        0xCA,
        0xCB,
        0xCD,
        0xCE,
        0xCF,
    }
)

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_DOS_LIST_RE = re.compile(r"^\d{2}-\d{2}-\d{2,4}\s+\d{2}:\d{2}[AP]M\s+(<DIR>|\d+)\s+(.+)$", re.IGNORECASE)

CSV_HEADERS: tuple[str, ...] = (
    "Status",
    "URL",
    "Pfad",
    "Dateiname",
    "Breite (px)",
    "Höhe (px)",
    "Kürzeste Seite (px)",
    "Mindestgröße (px)",
    "Hinweis",
)

STATUS_TOO_SMALL: str = "Zu klein"
STATUS_UNREADABLE: str = "Größe nicht ermittelbar"

_FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")


class _RemoteConnectionLostError(OSError):
    """Internes Signal für einen unterbrochenen FTP-/SFTP-Kanal, der einen Reconnect erfordert."""


@dataclass(frozen=True)
class PopupImageIssue:
    """Repräsentiert ein Popup-Bild, dessen kürzeste Seite das Mindestmaß unterschreitet."""

    path: str
    filename: str
    width: int
    height: int
    shortest_side: int
    min_required: int = MIN_SHORTEST_SIDE_PX


@dataclass
class PopupImageScanReport:
    """Gesamtergebnis eines Popup-Bilder-Scans."""

    base_dir: str = POPUP_IMAGES_DIR
    min_required: int = MIN_SHORTEST_SIDE_PX
    total_images: int = 0
    checked_images: int = 0
    scanned_dirs: int = 0
    reconnect_count: int = 0
    too_small_images: list[PopupImageIssue] = field(default_factory=list)
    unreadable_files: list[str] = field(default_factory=list)
    unreadable_reasons: dict[str, str] = field(default_factory=dict)
    directory_missing: bool = False
    cancelled: bool = False


def is_supported_image_filename(filename: str) -> bool:
    """Prüft anhand der Dateiendung, ob es sich um eine unterstützte Raster-Bilddatei handelt."""
    name = filename.strip()
    if not name or name.startswith("."):
        return False
    return Path(name).suffix.lower() in SUPPORTED_IMAGE_EXTENSIONS


def build_popup_image_url(shop_url: str, remote_path: str) -> str:
    """
    Erzeugt aus Shop-URL und relativem Serverpfad eine direkt kopierbare,
    URL-kodierte Bild-URL (leer, falls keine Shop-URL angegeben ist).
    """
    raw_base = shop_url.strip()
    if not raw_base:
        return ""
    if not raw_base.lower().startswith(("http://", "https://")):
        raw_base = f"https://{raw_base}"
    base = raw_base.rstrip("/")
    rel = remote_path.replace("\\", "/").lstrip("/")
    encoded_rel = quote(rel, safe="/")
    return f"{base}/{encoded_rel}"


def _validate_remote_path(remote_path: str) -> str:
    """Normalisiert und prüft einen relativen Remote-Pfad gegen Directory Traversal."""
    normalized = remote_path.replace("\\", "/").strip("/")
    parts = [p for p in normalized.split("/") if p]
    if not parts or any(part in (".", "..") for part in parts) or _WINDOWS_DRIVE_RE.match(normalized):
        raise ValueError(f"Ungültiger Remote-Pfad: {remote_path!r}")
    return "/".join(parts)


def _parse_png_dimensions(data: bytes | bytearray) -> tuple[int, int] | None:
    """Liest Breite und Höhe aus dem PNG-IHDR-Header."""
    if len(data) < 24 or data[12:16] != b"IHDR":
        return None
    width, height = struct.unpack(">II", data[16:24])
    return (width, height) if width > 0 and height > 0 else None


def _parse_gif_dimensions(data: bytes | bytearray) -> tuple[int, int] | None:
    """Liest Breite und Höhe aus dem GIF87a/GIF89a-Header."""
    if len(data) < 10:
        return None
    width, height = struct.unpack("<HH", data[6:10])
    return (width, height) if width > 0 and height > 0 else None


def _parse_bmp_dimensions(data: bytes | bytearray) -> tuple[int, int] | None:
    """Liest Breite und Höhe aus einem BMP-DIB-Header."""
    if len(data) < 22:
        return None
    dib_size = struct.unpack("<I", data[14:18])[0]
    if dib_size == 12:
        width, height = struct.unpack("<HH", data[18:22])
    elif dib_size >= 40 and len(data) >= 26:
        raw_w, raw_h = struct.unpack("<ii", data[18:26])
        width, height = abs(raw_w), abs(raw_h)
    else:
        return None
    return (width, height) if width > 0 and height > 0 else None


def _parse_webp_dimensions(data: bytes | bytearray) -> tuple[int, int] | None:
    """Liest Breite und Höhe aus WebP (VP8, VP8L, VP8X)."""
    if len(data) < 25:
        return None
    chunk_type = data[12:16]
    if chunk_type == b"VP8 " and len(data) >= 30:
        if data[23:26] != b"\x9d\x01\x2a":
            return None
        raw_w, raw_h = struct.unpack("<HH", data[26:30])
        width, height = raw_w & 0x3FFF, raw_h & 0x3FFF
        return (width, height) if width > 0 and height > 0 else None
    if chunk_type == b"VP8L" and data[20] == 0x2F:
        bits = struct.unpack("<I", data[21:25])[0]
        width = (bits & 0x3FFF) + 1
        height = ((bits >> 14) & 0x3FFF) + 1
        return (width, height) if width > 0 and height > 0 else None
    if chunk_type == b"VP8X" and len(data) >= 30:
        width = int.from_bytes(data[24:27], "little") + 1
        height = int.from_bytes(data[27:30], "little") + 1
        return (width, height) if width > 0 and height > 0 else None
    return None


def _parse_jpeg_dimensions(data: bytes | bytearray) -> tuple[tuple[int, int] | None, bool]:
    """
    Parst JPEG-Segmente nach einem SOF-Marker.
    Gibt (dimensionen_oder_none, mehr_daten_erforderlich) zurück.
    """
    n = len(data)
    pos = 2
    while pos < n:
        if data[pos] != 0xFF:
            pos += 1
            continue
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            return None, True
        marker = data[pos]
        pos += 1

        # Marker ohne Längenfeld (SOI, RST0..RST7, TEM, Byte-Stuffing)
        if marker in (0x00, 0x01) or 0xD0 <= marker <= 0xD8:
            continue
        # EOI oder Start of Scan: Header-Bereich ist vorbei
        if marker in (0xD9, 0xDA):
            return None, False

        if pos + 2 > n:
            return None, True
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if seg_len < 2:
            return None, False

        if marker in _JPEG_SOF_MARKERS:
            if pos + 7 > n:
                return None, True
            height, width = struct.unpack(">HH", data[pos + 3 : pos + 7])
            if width > 0 and height > 0:
                return (width, height), False
            return None, False

        next_pos = pos + seg_len
        if next_pos > n:
            return None, True
        pos = next_pos

    return None, True


def _parse_tiff_dimensions(data: bytes | bytearray) -> tuple[tuple[int, int] | None, bool]:
    """
    Liest Breite und Höhe aus dem ersten TIFF-IFD (Tags 256 und 257).
    Gibt (dimensionen_oder_none, mehr_daten_erforderlich) zurück.
    """
    if len(data) < 8:
        return None, True
    endian = "<" if data[:2] == b"II" else ">"
    ifd_offset = struct.unpack(f"{endian}I", data[4:8])[0]
    if ifd_offset + 2 > len(data):
        return None, True
    num_entries = struct.unpack(f"{endian}H", data[ifd_offset : ifd_offset + 2])[0]
    end_offset = ifd_offset + 2 + num_entries * 12
    if end_offset > len(data):
        return None, True

    width: int | None = None
    height: int | None = None
    for idx in range(num_entries):
        entry_pos = ifd_offset + 2 + idx * 12
        tag, field_type, count = struct.unpack(f"{endian}HHI", data[entry_pos : entry_pos + 8])
        if tag not in (256, 257) or count < 1:
            continue
        val_bytes = data[entry_pos + 8 : entry_pos + 12]
        if field_type == 3:  # SHORT (2 Bytes)
            val = struct.unpack(f"{endian}H", val_bytes[:2])[0]
        elif field_type == 4:  # LONG (4 Bytes)
            val = struct.unpack(f"{endian}I", val_bytes)[0]
        else:
            continue
        if tag == 256:
            width = val
        elif tag == 257:
            height = val
        if width and height:
            return (width, height), False

    return None, False


def _parse_avif_dimensions(data: bytes | bytearray) -> tuple[tuple[int, int] | None, bool]:
    """
    Liest Breite und Höhe aus der ISO-BMFF `ispe`-Box einer AVIF-/HEIF-Datei.
    Gibt (dimensionen_oder_none, mehr_daten_erforderlich) zurück.
    """
    n = len(data)

    def _scan_boxes(start: int, end: int) -> tuple[tuple[int, int] | None, bool]:
        pos = start
        need_more = False
        while pos + 8 <= end:
            box_size, box_type = struct.unpack(">I4s", data[pos : pos + 8])
            header_size = 8
            if box_size == 1:
                if pos + 16 > end:
                    return None, True
                box_size = struct.unpack(">Q", data[pos + 8 : pos + 16])[0]
                header_size = 16
            elif box_size == 0:
                box_size = end - pos

            if box_size < header_size:
                return None, False

            box_end = pos + box_size
            if box_type == b"ispe":
                if pos + header_size + 12 > n:
                    return None, True
                width, height = struct.unpack(">II", data[pos + header_size + 4 : pos + header_size + 12])
                if width > 0 and height > 0:
                    return (width, height), False
                return None, False

            if box_type in (b"meta", b"iprp", b"ipco"):
                child_start = pos + header_size + (4 if box_type == b"meta" else 0)
                child_end = min(box_end, n)
                if child_start < child_end:
                    dims, child_need_more = _scan_boxes(child_start, child_end)
                    if dims is not None:
                        return dims, False
                    if child_need_more or box_end > n:
                        need_more = True
                elif box_end > n:
                    need_more = True

            if box_end > n:
                return None, True
            pos = box_end

        return None, need_more

    return _scan_boxes(0, n)


def _parse_header_incremental(data: bytes | bytearray) -> tuple[tuple[int, int] | None, bool]:
    """
    Schneller Header-Parser ohne externe Abhängigkeiten.
    Gibt ((width, height) | None, need_more_bytes) zurück.
    """
    if len(data) < 12:
        return None, True

    if data[:8] == b"\x89PNG\r\n\x1a\n":
        if len(data) < 24:
            return None, True
        return _parse_png_dimensions(data), False

    if data[:6] in (b"GIF87a", b"GIF89a"):
        return _parse_gif_dimensions(data), False

    if data[:2] == b"BM":
        if len(data) < 22:
            return None, True
        dib_size = struct.unpack("<I", data[14:18])[0]
        if dib_size >= 40 and len(data) < 26:
            return None, True
        return _parse_bmp_dimensions(data), False

    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        if len(data) < 16:
            return None, True
        min_len = 25 if data[12:16] == b"VP8L" else 30
        if len(data) < min_len:
            return None, True
        return _parse_webp_dimensions(data), False

    if data[:2] == b"\xff\xd8":
        return _parse_jpeg_dimensions(data)

    if data[:4] in (b"II*\x00", b"MM\x00*"):
        return _parse_tiff_dimensions(data)

    if data[4:8] == b"ftyp":
        return _parse_avif_dimensions(data)

    return None, False


def _parse_dimensions_via_qt(data: bytes) -> tuple[int, int] | None:
    """Fallback-Parser über PySide6 QImageReader (liest nur Header-Metadaten)."""
    try:
        from PySide6.QtCore import QBuffer, QByteArray, QIODevice
        from PySide6.QtGui import QImageReader
    except ImportError:
        return None

    try:
        byte_array = QByteArray(data)
        qbuf = QBuffer(byte_array)
        if not qbuf.open(QIODevice.OpenModeFlag.ReadOnly):
            return None
        try:
            reader = QImageReader(qbuf)
            size = reader.size()
            if size.isValid() and size.width() > 0 and size.height() > 0:
                return int(size.width()), int(size.height())
        finally:
            qbuf.close()
    except Exception as exc:  # noqa: BLE001
        logger.debug("QImageReader-Fallback fehlgeschlagen: %s", exc)
    return None


def parse_image_dimensions(data: bytes, use_qt_fallback: bool = True) -> tuple[int, int] | None:
    """
    Ermittelt (Breite, Höhe) eines Bildes aus dessen Binärdaten.
    Nutzt primär einen schnellen Python-Header-Parser und optional PySide6 QImageReader als Fallback.
    """
    if not data:
        return None
    dims, _need_more = _parse_header_incremental(data)
    if dims is not None:
        return dims
    if use_qt_fallback:
        return _parse_dimensions_via_qt(data)
    return None


def _diagnose_unreadable_bytes(data: bytes) -> str:
    """Erstellt einen prägnanten Hinweis, warum gelesene Bytes nicht als Bild geparst werden konnten."""
    if not data:
        return "Leere Datei (0 Bytes)"
    prefix_lower = data[:64].lstrip().lower()
    if prefix_lower.startswith((b"<!doctype html", b"<html", b"<?xml", b"<svg")):
        return "Kein Rasterbild (HTML/XML/SVG-Inhalt)"
    if data[:2] == b"\xff\xd8":
        return "JPEG-Header unvollständig oder beschädigt"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "PNG-Header unvollständig oder beschädigt"
    magic_hex = data[:8].hex()
    return f"Unbekanntes/beschädigtes Bildformat (Header: {magic_hex})"


def _is_connection_error(exc: BaseException) -> bool:
    """Prüft, ob eine Ausnahme auf eine getrennte oder gestörte Netzwerkverbindung hindeutet."""
    if isinstance(exc, (_RemoteConnectionLostError, ConnectionError, TimeoutError, EOFError, ftplib.error_temp)):
        return True
    if isinstance(exc, OSError) and not isinstance(exc, FileNotFoundError):
        return True
    exc_name = type(exc).__name__.lower()
    if any(token in exc_name for token in ("ssl", "ssh", "socket", "timeout", "eof", "connection")):
        return True
    msg = str(exc).lower()
    return any(
        token in msg
        for token in (
            "421",
            "timed out",
            "timeout",
            "broken pipe",
            "connection reset",
            "connection closed",
            "not connected",
            "eof",
            "socket is closed",
            "channel closed",
        )
    )


def _get_safe_ftp_pwd(conn: ftplib.FTP) -> str | None:
    """Liest das aktuelle FTP-Verzeichnis, sofern die Verbindung einen gültigen String liefert."""
    try:
        pwd = conn.pwd()
        if isinstance(pwd, str) and pwd:
            return pwd
    except Exception as exc:  # noqa: BLE001
        logger.debug("Konnte aktuelles FTP-Arbeitsverzeichnis nicht lesen: %s", exc)
    return None


def _restore_ftp_dir(conn: ftplib.FTP, saved_pwd: str | None, depth: int = 1) -> None:
    """Stellt nach einer FTP-Verzeichnisnavigation das Ausgangsverzeichnis wieder her."""
    try:
        if saved_pwd:
            conn.cwd(saved_pwd)
            return
        for _ in range(depth):
            conn.cwd("..")
    except Exception as exc:  # noqa: BLE001
        logger.debug("FTP-Arbeitsverzeichnis konnte nicht wiederhergestellt werden: %s", exc)


def _is_ftp_alive(conn: ftplib.FTP) -> bool:
    """Prüft via NOOP, ob eine FTP-Verbindung noch aktiv ist."""
    try:
        conn.voidcmd("NOOP")
        return True
    except Exception:  # noqa: BLE001
        return False


def _ftp_dir_exists(conn: ftplib.FTP, remote_dir: str, ftp_root: str | None = None) -> bool:
    """Prüft, ob ein Verzeichnis auf einem FTP-Server existiert."""
    saved_pwd = ftp_root or _get_safe_ftp_pwd(conn)
    depth = len([part for part in remote_dir.split("/") if part])
    try:
        conn.cwd(remote_dir)
        _restore_ftp_dir(conn, saved_pwd, depth=depth)
        return True
    except ftplib.error_perm:
        return False
    except Exception as exc:
        if _is_connection_error(exc):
            raise _RemoteConnectionLostError(str(exc)) from exc
        # Fallback: Manche Mocks implementieren cwd nicht, wohl aber mlsd/nlst
        try:
            list(conn.mlsd(remote_dir))
            return True
        except Exception:  # noqa: BLE001
            try:
                conn.nlst(remote_dir)
                return True
            except Exception:  # noqa: BLE001
                return False


def _parse_ftp_list_line(line: str) -> tuple[str, str] | None:
    """
    Parst eine FTP-LIST-Zeile (Unix- und DOS/IIS-Format).
    Gibt (name, kind) mit kind in {"dir", "file", "link"} zurück oder None.
    """
    stripped = line.strip()
    if not stripped or stripped.lower().startswith("total "):
        return None

    dos_match = _DOS_LIST_RE.match(stripped)
    if dos_match:
        marker, name = dos_match.group(1), dos_match.group(2).strip()
        if not name or name in (".", ".."):
            return None
        return name, "dir" if marker.upper() == "<DIR>" else "file"

    parts = stripped.split(None, 8)
    if len(parts) < 9:
        return None
    perms = parts[0]
    name = parts[8].strip()
    if perms.startswith("l") and " -> " in name:
        name = name.split(" -> ", 1)[0].strip()
    if not name or name in (".", ".."):
        return None
    if perms.startswith("d"):
        return name, "dir"
    if perms.startswith("l"):
        return name, "link"
    return name, "file"


def _list_ftp_directory(
    conn: ftplib.FTP,
    current_dir: str,
    ftp_root: str | None = None,
) -> tuple[list[str], list[str]]:
    """
    Listet Unterordner und Bilddateien eines FTP-Ordners robust auf.
    Strategie: 1) MLSD(path) -> 2) cwd + MLSD() -> 3) cwd + LIST -> 4) NLST(path) / cwd + NLST().
    """
    subdirs: list[str] = []
    images: list[str] = []

    def _classify_mlsd_entries(entries: list[tuple[str, dict[str, Any]]]) -> None:
        for raw_name, attrs in entries:
            name = str(raw_name).replace("\\", "/").rstrip("/").split("/")[-1]
            if not name or name in (".", ".."):
                continue
            target_type = str(attrs.get("type", "")).lower() if isinstance(attrs, dict) else ""
            if target_type in ("cdir", "pdir"):
                continue
            child_path = f"{current_dir}/{name}"
            if target_type == "dir":
                subdirs.append(child_path)
            elif is_supported_image_filename(name):
                images.append(child_path)
            elif ("link" in target_type or target_type == "") and _ftp_dir_exists(conn, child_path, ftp_root=ftp_root):
                subdirs.append(child_path)

    # Versuch 1: MLSD mit Pfadargument
    mlsd_path_ok = False
    try:
        entries = list(conn.mlsd(current_dir))
        if entries:
            _classify_mlsd_entries(entries)
            return subdirs, images
        mlsd_path_ok = True
    except Exception as exc:
        if _is_connection_error(exc):
            raise _RemoteConnectionLostError(str(exc)) from exc

    # Versuch 2: cwd(current_dir) + MLSD() ohne Pfadargument (umgeht Leerzeichen-/Pfad-Bugs)
    depth = len([p for p in current_dir.split("/") if p])
    saved_pwd = ftp_root or _get_safe_ftp_pwd(conn)
    if not mlsd_path_ok:
        try:
            conn.cwd(current_dir)
            try:
                entries = list(conn.mlsd())
                if entries:
                    _classify_mlsd_entries(entries)
                    return subdirs, images
            finally:
                _restore_ftp_dir(conn, saved_pwd, depth=depth)
        except Exception as exc:
            _restore_ftp_dir(conn, saved_pwd, depth=depth)
            if _is_connection_error(exc):
                raise _RemoteConnectionLostError(str(exc)) from exc

    # Versuch 3: LIST via cwd(current_dir) + retrlines("LIST")
    list_lines: list[str] = []
    try:
        conn.cwd(current_dir)
        try:
            conn.retrlines("LIST", list_lines.append)
        finally:
            _restore_ftp_dir(conn, saved_pwd, depth=depth)
    except Exception as exc:
        _restore_ftp_dir(conn, saved_pwd, depth=depth)
        if _is_connection_error(exc):
            raise _RemoteConnectionLostError(str(exc)) from exc

    if list_lines:
        parsed_any = False
        for line in list_lines:
            parsed = _parse_ftp_list_line(line)
            if parsed is None:
                continue
            parsed_any = True
            name, kind = parsed
            child_path = f"{current_dir}/{name}"
            if kind == "dir":
                subdirs.append(child_path)
            elif is_supported_image_filename(name):
                images.append(child_path)
            elif kind == "link" and _ftp_dir_exists(conn, child_path, ftp_root=ftp_root):
                subdirs.append(child_path)
        if parsed_any:
            return subdirs, images

    # Versuch 4: NLST-Fallback (erst mit Pfad, sonst via cwd)
    raw_names: list[str] = []
    try:
        raw_names = list(conn.nlst(current_dir))
    except Exception as exc:
        if _is_connection_error(exc):
            raise _RemoteConnectionLostError(str(exc)) from exc
        try:
            conn.cwd(current_dir)
            try:
                raw_names = list(conn.nlst())
            finally:
                _restore_ftp_dir(conn, saved_pwd, depth=depth)
        except Exception as exc2:
            _restore_ftp_dir(conn, saved_pwd, depth=depth)
            if _is_connection_error(exc2):
                raise _RemoteConnectionLostError(str(exc2)) from exc2
            return subdirs, images

    for raw_name in raw_names:
        cleaned = str(raw_name).replace("\\", "/").rstrip("/")
        if cleaned == current_dir.rstrip("/"):
            continue
        name = cleaned.split("/")[-1]
        if not name or name in (".", ".."):
            continue
        child_path = f"{current_dir}/{name}"
        if is_supported_image_filename(name):
            images.append(child_path)
        elif _ftp_dir_exists(conn, child_path, ftp_root=ftp_root):
            subdirs.append(child_path)

    return subdirs, images


def _read_remote_image_dimensions_sftp_detailed(
    conn: Any,
    remote_path: str,
    use_qt_fallback: bool = True,
) -> tuple[tuple[int, int] | None, str]:
    """Liest Bild-Dimensionen chunk-weise über SFTP inkl. Fehlergrund."""
    buf = bytearray()
    try:
        with conn.open(remote_path, "rb") as remote_file:
            while len(buf) < MAX_IMAGE_READ_BYTES:
                to_read = min(HEADER_CHUNK_SIZE, MAX_IMAGE_READ_BYTES - len(buf))
                chunk = remote_file.read(to_read)
                if not chunk:
                    break
                buf.extend(chunk)
                dims, need_more = _parse_header_incremental(buf)
                if dims is not None:
                    return dims, ""
                if not need_more:
                    break

            if use_qt_fallback and len(buf) < MAX_IMAGE_READ_BYTES:
                remaining = remote_file.read(MAX_IMAGE_READ_BYTES - len(buf))
                if remaining:
                    buf.extend(remaining)
    except Exception as exc:
        if _is_connection_error(exc):
            raise _RemoteConnectionLostError(str(exc)) from exc
        return None, f"Lesefehler: {exc}"

    raw = bytes(buf)
    dims = parse_image_dimensions(raw, use_qt_fallback=use_qt_fallback)
    if dims is not None:
        return dims, ""
    return None, _diagnose_unreadable_bytes(raw)


def _read_remote_image_dimensions_ftp_detailed(
    conn: ftplib.FTP,
    remote_path: str,
    use_qt_fallback: bool = True,
    ftp_root: str | None = None,
) -> tuple[tuple[int, int] | None, str]:
    """
    Liest Bild-Dimensionen über FTP/FTPS mit speicherschonendem Puffer und Fehlergrund.
    Erkennt Verbindungsabbrüche für automatischen Reconnect und nutzt bei restriktiven
    Servern automatisch einen cwd-Fallback.
    """

    def _download_with_retr(cmd: str) -> tuple[tuple[int, int] | None, str]:
        buf = bytearray()
        resolved_dims: tuple[int, int] | None = None

        def _on_chunk(chunk: bytes) -> None:
            nonlocal resolved_dims
            if resolved_dims is not None or len(buf) >= MAX_IMAGE_READ_BYTES:
                return
            remaining = MAX_IMAGE_READ_BYTES - len(buf)
            buf.extend(chunk[:remaining])
            dims, _need_more = _parse_header_incremental(buf)
            if dims is not None:
                resolved_dims = dims

        conn.retrbinary(cmd, _on_chunk)
        if resolved_dims is not None:
            return resolved_dims, ""
        raw = bytes(buf)
        dims = parse_image_dimensions(raw, use_qt_fallback=use_qt_fallback)
        if dims is not None:
            return dims, ""
        return None, _diagnose_unreadable_bytes(raw)

    try:
        return _download_with_retr(f"RETR {remote_path}")
    except Exception as first_err:
        if _is_connection_error(first_err):
            raise _RemoteConnectionLostError(str(first_err)) from first_err

        # Fallback für FTP-Server, die keine Pfadangaben in RETR erlauben
        parts = remote_path.split("/")
        if len(parts) <= 1:
            return None, f"FTP-Lesefehler: {first_err}"

        filename = parts[-1]
        parent_dir = "/".join(parts[:-1])
        saved_pwd = ftp_root or _get_safe_ftp_pwd(conn)
        try:
            conn.cwd(parent_dir)
            try:
                return _download_with_retr(f"RETR {filename}")
            finally:
                _restore_ftp_dir(conn, saved_pwd, depth=len(parts) - 1)
        except Exception as second_err:
            _restore_ftp_dir(conn, saved_pwd, depth=len(parts) - 1)
            if _is_connection_error(second_err) or not _is_ftp_alive(conn):
                raise _RemoteConnectionLostError(str(second_err)) from second_err
            return None, f"FTP-Lesefehler: {second_err}"


def _collect_image_paths(
    conn: Any,
    base_dir: str,
    is_cancelled: Callable[[], bool] | None = None,
    progress_cb: Callable[[str], None] | None = None,
    reconnect_cb: Callable[[], Any] | None = None,
) -> tuple[list[str], int, bool, Any, int]:
    """
    Sammelt rekursiv alle unterstützten Bildpfade ab `base_dir` inkl. aller Unterordner.
    Gibt (bildpfade, anzahl_gescannter_ordner, verzeichnis_fehlt, aktive_conn, reconnects) zurück.
    """
    safe_base = _validate_remote_path(base_dir)
    active_conn = conn
    reconnects = 0
    is_ftp = isinstance(active_conn, ftplib.FTP)
    ftp_root = _get_safe_ftp_pwd(active_conn) if is_ftp else None

    def _try_reconnect() -> bool:
        nonlocal active_conn, reconnects, is_ftp, ftp_root
        if not reconnect_cb:
            return False
        if RECONNECT_BACKOFF_SEC > 0:
            time.sleep(RECONNECT_BACKOFF_SEC)
        new_conn = reconnect_cb()
        if new_conn is None:
            return False
        active_conn = new_conn
        reconnects += 1
        is_ftp = isinstance(active_conn, ftplib.FTP)
        ftp_root = _get_safe_ftp_pwd(active_conn) if is_ftp else None
        return True

    # Existenzprüfung des Startverzeichnisses
    if is_ftp:
        try:
            exists = _ftp_dir_exists(active_conn, safe_base, ftp_root=ftp_root)
        except _RemoteConnectionLostError:
            if not _try_reconnect():
                return [], 0, True, active_conn, reconnects
            exists = _ftp_dir_exists(active_conn, safe_base, ftp_root=ftp_root)
        if not exists:
            return [], 0, True, active_conn, reconnects
    else:
        try:
            info = active_conn.stat(safe_base)
            if not stat.S_ISDIR(info.st_mode):
                return [], 0, True, active_conn, reconnects
        except Exception:  # noqa: BLE001
            return [], 0, True, active_conn, reconnects

    seen_images: set[str] = set()
    image_paths: list[str] = []
    visited_dirs: set[str] = set()
    scanned_dirs = 0

    def _list_sftp_directory(current_dir: str) -> tuple[list[str], list[str]]:
        subdirs: list[str] = []
        images: list[str] = []
        attrs_list = active_conn.listdir_attr(current_dir)
        for entry in attrs_list:
            if is_cancelled and is_cancelled():
                break
            name = str(entry.filename)
            if not name or name in (".", ".."):
                continue
            child_path = f"{current_dir}/{name}"
            mode = getattr(entry, "st_mode", 0) or 0
            if stat.S_ISDIR(mode):
                subdirs.append(child_path)
            elif stat.S_ISLNK(mode):
                try:
                    target_stat = active_conn.stat(child_path)
                    if stat.S_ISDIR(target_stat.st_mode):
                        subdirs.append(child_path)
                    elif is_supported_image_filename(name):
                        images.append(child_path)
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Symlink '%s' konnte nicht aufgelöst werden: %s", child_path, exc)
            elif is_supported_image_filename(name):
                images.append(child_path)
        return subdirs, images

    def walk(current_dir: str, depth: int) -> None:
        nonlocal scanned_dirs
        if is_cancelled and is_cancelled():
            return
        if depth > MAX_RECURSION_DEPTH or current_dir in visited_dirs:
            return
        visited_dirs.add(current_dir)
        scanned_dirs += 1

        if progress_cb:
            progress_cb(f"Durchsuche Ordner: {current_dir}")

        subdirs: list[str] = []
        images: list[str] = []
        for attempt in range(2):
            try:
                if is_ftp:
                    subdirs, images = _list_ftp_directory(active_conn, current_dir, ftp_root=ftp_root)
                else:
                    subdirs, images = _list_sftp_directory(current_dir)
                break
            except Exception as exc:  # noqa: BLE001
                if attempt == 0 and _is_connection_error(exc) and _try_reconnect():
                    logger.info("Verbindung beim Ordner-Scan wiederhergestellt für '%s'.", current_dir)
                    continue
                logger.debug("Ordner '%s' konnte nicht vollständig gelesen werden: %s", current_dir, exc)
                break

        for img in images:
            if img not in seen_images:
                seen_images.add(img)
                image_paths.append(img)

        # Unterordner erst NACH dem vollständigen Einlesen des aktuellen Ordners rekursiv besuchen,
        # damit ein Fehler in einem Unterordner niemals die restlichen Dateien im Elternordner abbricht.
        for sub in sorted(set(subdirs)):
            if is_cancelled and is_cancelled():
                return
            walk(sub, depth + 1)

    walk(safe_base, 0)
    image_paths.sort()
    return image_paths, scanned_dirs, False, active_conn, reconnects


def scan_popup_images(
    conn: Any,
    base_dir: str = POPUP_IMAGES_DIR,
    min_shortest_side: int = MIN_SHORTEST_SIDE_PX,
    is_cancelled: Callable[[], bool] | None = None,
    progress_cb: Callable[[str], None] | None = None,
    issue_cb: Callable[[PopupImageIssue], None] | None = None,
    unreadable_cb: Callable[[str], None] | None = None,
    use_qt_fallback: bool = False,
    reconnect_cb: Callable[[], Any] | None = None,
) -> PopupImageScanReport:
    """
    Durchsucht `base_dir` (inkl. aller Unterordner) nach Popup-Bildern und meldet alle Bilder,
    deren kürzeste Seite unter `min_shortest_side` (Standard: 500 px) liegt, sowie nicht
    ermittelbare Bilder. Stellt bei Verbindungsabbrüchen via `reconnect_cb` automatisch die
    Verbindung wieder her.
    """
    if min_shortest_side <= 0:
        raise ValueError("min_shortest_side muss größer als 0 sein.")

    safe_base = _validate_remote_path(base_dir)
    report = PopupImageScanReport(base_dir=safe_base, min_required=min_shortest_side)

    if is_cancelled and is_cancelled():
        report.cancelled = True
        return report

    image_paths, scanned_dirs, missing, active_conn, collect_reconnects = _collect_image_paths(
        conn=conn,
        base_dir=safe_base,
        is_cancelled=is_cancelled,
        progress_cb=progress_cb,
        reconnect_cb=reconnect_cb,
    )
    report.scanned_dirs = scanned_dirs
    report.directory_missing = missing
    report.reconnect_count = collect_reconnects

    if missing:
        return report

    if is_cancelled and is_cancelled():
        report.cancelled = True
        return report

    report.total_images = len(image_paths)
    ftp_root = _get_safe_ftp_pwd(active_conn) if isinstance(active_conn, ftplib.FTP) else None

    for index, img_path in enumerate(image_paths, start=1):
        if is_cancelled and is_cancelled():
            report.cancelled = True
            break

        if progress_cb:
            progress_cb(f"Prüfe Bild {index}/{report.total_images}: {img_path}")

        dims: tuple[int, int] | None = None
        reason = ""

        for attempt in range(2):
            try:
                if isinstance(active_conn, ftplib.FTP):
                    dims, reason = _read_remote_image_dimensions_ftp_detailed(
                        active_conn,
                        img_path,
                        use_qt_fallback=use_qt_fallback,
                        ftp_root=ftp_root,
                    )
                else:
                    dims, reason = _read_remote_image_dimensions_sftp_detailed(
                        active_conn,
                        img_path,
                        use_qt_fallback=use_qt_fallback,
                    )
                break
            except Exception as exc:  # noqa: BLE001
                if attempt == 0 and reconnect_cb and _is_connection_error(exc):
                    logger.info("Verbindung bei '%s' unterbrochen (%s) – starte Reconnect...", img_path, exc)
                    if RECONNECT_BACKOFF_SEC > 0:
                        time.sleep(RECONNECT_BACKOFF_SEC)
                    new_conn = reconnect_cb()
                    if new_conn is not None:
                        active_conn = new_conn
                        report.reconnect_count += 1
                        ftp_root = _get_safe_ftp_pwd(active_conn) if isinstance(active_conn, ftplib.FTP) else None
                        continue
                reason = f"Übertragungsfehler: {exc}"
                logger.debug("Bild '%s' konnte nicht gelesen werden: %s", img_path, exc)
                dims = None
                break

        if dims is None:
            report.unreadable_files.append(img_path)
            report.unreadable_reasons[img_path] = reason or "Bildgröße konnte nicht ermittelt werden"
            if unreadable_cb:
                unreadable_cb(img_path)
            continue

        width, height = dims
        report.checked_images += 1
        shortest_side = min(width, height)

        if shortest_side < min_shortest_side:
            issue = PopupImageIssue(
                path=img_path,
                filename=img_path.rsplit("/", 1)[-1],
                width=width,
                height=height,
                shortest_side=shortest_side,
                min_required=min_shortest_side,
            )
            report.too_small_images.append(issue)
            if issue_cb:
                issue_cb(issue)

    return report


def _sanitize_csv_cell(value: str) -> str:
    """Schützt Textzellen vor CSV-Formula-Injection beim Öffnen in Tabellenkalkulationen."""
    if value and value[0] in _FORMULA_PREFIXES:
        return f"'{value}"
    return value


def export_popup_images_csv(
    issues: Sequence[PopupImageIssue],
    output_path: str | Path,
    delimiter: str = ";",
    unreadable_files: Sequence[str] = (),
    min_required: int = MIN_SHORTEST_SIDE_PX,
    shop_url: str = "",
    unreadable_reasons: Mapping[str, str] | None = None,
) -> Path:
    """
    Speichert alle zu kleinen sowie nicht ermittelbaren Popup-Bilder inkl. vollständiger
    Bild-URL atomar in einer UTF-8-CSV-Datei (mit BOM für Excel).
    """
    target_path = Path(output_path).resolve()
    target_path.parent.mkdir(parents=True, exist_ok=True)

    sorted_issues = sorted(issues, key=lambda item: item.path)
    sorted_unreadable = sorted(unreadable_files)
    reasons_map = unreadable_reasons or {}
    tmp_name = f".{target_path.name}.{secrets.token_hex(6)}.tmp"
    tmp_path = (target_path.parent / tmp_name).resolve()

    try:
        with tmp_path.open("w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.writer(handle, delimiter=delimiter, quoting=csv.QUOTE_MINIMAL)
            writer.writerow(CSV_HEADERS)
            for item in sorted_issues:
                img_url = build_popup_image_url(shop_url, item.path)
                writer.writerow(
                    [
                        STATUS_TOO_SMALL,
                        _sanitize_csv_cell(img_url),
                        _sanitize_csv_cell(item.path),
                        _sanitize_csv_cell(item.filename),
                        item.width,
                        item.height,
                        item.shortest_side,
                        item.min_required,
                        "",
                    ]
                )
            for img_path in sorted_unreadable:
                filename = img_path.replace("\\", "/").rsplit("/", 1)[-1]
                img_url = build_popup_image_url(shop_url, img_path)
                reason = reasons_map.get(img_path, "")
                writer.writerow(
                    [
                        STATUS_UNREADABLE,
                        _sanitize_csv_cell(img_url),
                        _sanitize_csv_cell(img_path),
                        _sanitize_csv_cell(filename),
                        "",
                        "",
                        "",
                        min_required,
                        _sanitize_csv_cell(reason),
                    ]
                )
        os.replace(tmp_path, target_path)
        return target_path
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
