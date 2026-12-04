"""
vulture_whitelist.py
====================
Dokumentierte False Positives für Vulture (min_confidence = 60).
Enthält ausschließlich Protokoll-Signaturen, Pytest-Fixtures, Test-Mocks und
stabile öffentliche Schnittstellenparameter.
"""

from __future__ import annotations

from typing import Any

_ref: Any = None

_: tuple[Any, ...] = (
    # Python Context-Manager-Protokoll (core/logger.py: HealthCheckLogger.__exit__)
    _ref.exc_type,
    _ref.exc_val,
    _ref.exc_tb,
    # Stabile Signatur in ui/main_window.py (_run_update_analysis_logic), von Tests genutzt
    _ref.root_files,
    # Pytest-Fixtures und autouse-Fixtures (dynamisch über Dependency Injection)
    _ref.qapp,
    _ref.mock_qmessagebox,
    # Mock-Attribute & Callback-/Patch-Signaturen in Tests (tests/*.py)
    _ref.returncode,
    _ref.blocksize,
    _ref.kw,
    _ref.other,
    _ref.sec,
    _ref.mock_dump,
    _ref.mock_qapp,
    _ref.first_file,
)
