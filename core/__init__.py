"""
Core-Paket für das Gambio Health-Check-Modul.
Enthält Hashing-Engine, strukturiertes Logging und Reporting.
"""

from core.hash_engine import HashCheckEngine
from core.image_checker import (
    MIN_SHORTEST_SIDE_PX,
    POPUP_IMAGES_DIR,
    PopupImageIssue,
    PopupImageScanReport,
    build_popup_image_url,
    export_popup_images_csv,
    parse_image_dimensions,
    scan_popup_images,
)
from core.logger import HealthCheckLogger
from core.reporting import (
    MAX_REPORT_ENTRIES,
    generate_html_report,
    generate_pdf_report,
    load_log_entries,
)

__all__ = [
    "MAX_REPORT_ENTRIES",
    "MIN_SHORTEST_SIDE_PX",
    "POPUP_IMAGES_DIR",
    "HashCheckEngine",
    "HealthCheckLogger",
    "PopupImageIssue",
    "PopupImageScanReport",
    "build_popup_image_url",
    "export_popup_images_csv",
    "generate_html_report",
    "generate_pdf_report",
    "load_log_entries",
    "parse_image_dimensions",
    "scan_popup_images",
]
