"""Test configuration and fixtures."""

import os
import sys
from pathlib import Path

import psutil  # noqa: F401  It looks at sys.platform once: before a test changes that.
import pytest

# Add src to path for imports
src_path = Path(__file__).parent.parent / "src"
sys.path.insert(0, str(src_path))


@pytest.fixture
def qt_app():
    """The application a test of the window needs. Skips where Qt is not usable: PySide6
    is an extra the CI does not install, and it needs the system's libraries."""
    widgets = pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    return widgets.QApplication.instance() or widgets.QApplication([])


@pytest.fixture
def sample_mac_address():
    """Sample MAC address for testing."""
    return "00:0B:82:01:02:03"


@pytest.fixture
def sample_ip_address():
    """Sample IP address for testing."""
    return "192.168.1.100"


@pytest.fixture
def sample_network():
    """Sample network for testing."""
    return "192.168.1.0/24"


@pytest.fixture
def mock_scan_results():
    """Sample scan results for testing."""
    return [
        {
            "ip_address": "192.168.1.10",
            "mac_address": "00:0B:82:01:02:03",
            "vendor": "Grandstream",
            "device_type": "voip_phone",
        },
        {
            "ip_address": "192.168.1.120",
            "mac_address": "28:57:BE:AA:BB:CC",
            "vendor": "Hikvision",
            "device_type": "camera",
        },
    ]
