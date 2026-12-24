"""
Main Window for FreeSDN Agent.

The primary application window containing all UI components.
"""

import asyncio
import logging
import threading
from collections.abc import Callable
from datetime import datetime
from typing import Any

import httpx
from PySide6.QtCore import Signal, Slot
from PySide6.QtGui import QAction, QCloseEvent
from PySide6.QtWidgets import (
    QApplication,
    QMainWindow,
    QMessageBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from freesdn_agent import __app_name__, __version__
from freesdn_agent.api.client import MAX_DISCOVERED_HOSTS, SyncFreeSDNClient
from freesdn_agent.core.config import get_config
from freesdn_agent.core.constants import (
    WINDOW_MIN_HEIGHT,
    WINDOW_MIN_WIDTH,
)
from freesdn_agent.services.scan_manager import ScanType, get_scan_manager
from freesdn_agent.ui.dialogs.about import AboutDialog
from freesdn_agent.ui.dialogs.settings import SettingsDialog
from freesdn_agent.ui.styles.theme import ThemeManager, ThemeMode
from freesdn_agent.ui.widgets.connection_panel import ConnectionPanel
from freesdn_agent.ui.widgets.discovery_panel import DiscoveryPanel
from freesdn_agent.ui.widgets.inventory_panel import InventoryPanel
from freesdn_agent.ui.widgets.managed_devices_panel import ManagedDevicesPanel
from freesdn_agent.ui.widgets.progress_widget import ProgressWidget
from freesdn_agent.ui.widgets.results_table import ResultsTable
from freesdn_agent.ui.widgets.scan_panel import ScanPanel
from freesdn_agent.ui.widgets.status_bar import AgentStatusBar
from freesdn_agent.utils.export import write_csv

logger = logging.getLogger(__name__)


def _trouble_of(error: Exception) -> str:
    """Why the server gave no answer, for whoever looks at the window."""
    if isinstance(error, httpx.HTTPStatusError):
        if error.response.status_code == 401:
            return "the server refuses this login; disconnect and connect again"
        return f"the server answers with an error ({error.response.status_code})"
    if isinstance(error, httpx.TransportError):
        return "the server cannot be reached"
    return f"no usable answer from the server: {error}"


class MainWindow(QMainWindow):
    """Main application window."""

    # Signals
    scan_started = Signal()
    scan_stopped = Signal()
    scan_completed = Signal(list)  # List of discovered devices
    #: The client and the site it was asked of, and what the server said (or the error).
    _inventory_loaded = Signal(object, object, object)
    #: How many neighbours of a full scan the server could not store.
    _neighbours_left_out = Signal(int)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        # Results the Export action writes. Initialised here because the
        # action carries a Ctrl+E shortcut, which can fire before any scan
        # has run -- reading an unset attribute there would raise instead of
        # telling the operator there is nothing to export.
        self._last_results: list = []
        self._inventory_loading = False
        self._load_inventory_again = False
        self._inventory_loaded.connect(self._on_inventory_loaded)
        self._neighbours_left_out.connect(self._on_neighbours_left_out)
        # What the server said last, of which client and site, what of it could not be
        # read, and why it does not answer now.
        self._latest_managed: list[dict] = []
        self._latest_discovered: list[dict] = []
        self._inventory_place: tuple[Any, Any] = (None, None)
        self._inventory_unread: list[str] = []
        self._server_trouble = ""

        self.config = get_config()
        self.scan_manager = get_scan_manager()

        self._setup_window()
        self._create_menu_bar()
        self._create_toolbar()
        self._create_central_widget()
        self._create_status_bar()
        self._connect_scan_manager()
        self._restore_geometry()

        logger.info("Main window initialized")

    def _connect_scan_manager(self) -> None:
        """Connect scan manager signals to UI."""
        self.scan_manager.scan_started.connect(self._on_scan_started)
        self.scan_manager.scan_finished.connect(self._on_scan_finished)
        self.scan_manager.scan_error.connect(self._on_scan_error)
        self.scan_manager.scan_progress.connect(self._on_scan_progress)
        self.scan_manager.device_found.connect(self._on_device_found)
        self.scan_manager.scanner_started.connect(self._on_scanner_started)
        self.scan_manager.scanner_finished.connect(self._on_scanner_finished)

    def _setup_window(self) -> None:
        """Configure window properties."""
        self.setWindowTitle(f"{__app_name__} v{__version__}")
        self.setMinimumSize(WINDOW_MIN_WIDTH, WINDOW_MIN_HEIGHT)

        # Set window icon (if available)
        # self.setWindowIcon(QIcon(":/icons/app.png"))

    def _create_menu_bar(self) -> None:
        """Create the application menu bar."""
        menubar = self.menuBar()

        # File menu
        file_menu = menubar.addMenu("&File")

        self.action_connect = QAction("&Connect to FreeSDN...", self)
        self.action_connect.setShortcut("Ctrl+Shift+C")
        self.action_connect.triggered.connect(self._on_connect)
        file_menu.addAction(self.action_connect)

        file_menu.addSeparator()

        self.action_export = QAction("&Export Results...", self)
        self.action_export.setShortcut("Ctrl+E")
        self.action_export.setEnabled(False)
        self.action_export.triggered.connect(self._on_export)
        file_menu.addAction(self.action_export)

        file_menu.addSeparator()

        self.action_exit = QAction("E&xit", self)
        self.action_exit.setShortcut("Alt+F4")
        self.action_exit.triggered.connect(self.close)
        file_menu.addAction(self.action_exit)

        # Scan menu
        scan_menu = menubar.addMenu("&Scan")

        self.action_quick_scan = QAction("&Quick Scan", self)
        self.action_quick_scan.setShortcut("F5")
        self.action_quick_scan.triggered.connect(self._on_quick_scan)
        scan_menu.addAction(self.action_quick_scan)

        self.action_camera_scan = QAction("&Camera Scan", self)
        self.action_camera_scan.setShortcut("F6")
        self.action_camera_scan.triggered.connect(self._on_camera_scan)
        scan_menu.addAction(self.action_camera_scan)

        self.action_voip_scan = QAction("&VoIP Scan", self)
        self.action_voip_scan.setShortcut("F7")
        self.action_voip_scan.triggered.connect(self._on_voip_scan)
        scan_menu.addAction(self.action_voip_scan)

        self.action_full_scan = QAction("&Full Scan", self)
        self.action_full_scan.setShortcut("F8")
        self.action_full_scan.triggered.connect(self._on_full_scan)
        scan_menu.addAction(self.action_full_scan)

        scan_menu.addSeparator()

        self.action_stop_scan = QAction("&Stop Scan", self)
        self.action_stop_scan.setShortcut("Escape")
        self.action_stop_scan.setEnabled(False)
        self.action_stop_scan.triggered.connect(self._on_stop_scan)
        scan_menu.addAction(self.action_stop_scan)

        # Tools menu
        tools_menu = menubar.addMenu("&Tools")

        self.action_settings = QAction("&Settings...", self)
        self.action_settings.setShortcut("Ctrl+,")
        self.action_settings.triggered.connect(self._on_settings)
        tools_menu.addAction(self.action_settings)

        # View menu
        view_menu = menubar.addMenu("&View")

        theme_menu = view_menu.addMenu("Theme")

        self.action_theme_system = QAction("Follow System", self)
        self.action_theme_system.setCheckable(True)
        self.action_theme_system.triggered.connect(lambda: self._on_theme_change(ThemeMode.SYSTEM))
        theme_menu.addAction(self.action_theme_system)

        self.action_theme_dark = QAction("Dark", self)
        self.action_theme_dark.setCheckable(True)
        self.action_theme_dark.triggered.connect(lambda: self._on_theme_change(ThemeMode.DARK))
        theme_menu.addAction(self.action_theme_dark)

        self.action_theme_light = QAction("Light", self)
        self.action_theme_light.setCheckable(True)
        self.action_theme_light.triggered.connect(lambda: self._on_theme_change(ThemeMode.LIGHT))
        theme_menu.addAction(self.action_theme_light)

        # Update checkmarks based on current theme
        self._update_theme_menu()

        # Help menu
        help_menu = menubar.addMenu("&Help")

        self.action_about = QAction("&About...", self)
        self.action_about.triggered.connect(self._on_about)
        help_menu.addAction(self.action_about)

    def _create_toolbar(self) -> None:
        """Create the main toolbar."""
        # Note: Scan buttons removed from toolbar to avoid duplicate UI.
        # Use the Network Discovery panel or Scan menu instead.
        pass

    def _create_central_widget(self) -> None:
        """Create the main content area with a tabbed layout.

        The pre-tabs layout stacked ConnectionPanel + ScanPanel + a
        QSplitter (Managed | Discovery) + ProgressWidget vertically.
        That worked at wide desktop sizes but at tablet / narrower
        widths the ScanPanel got squished, the interface list collapsed
        to zero height, and the Targets textbox bled into other widgets.

        New layout — same set of widgets but reorganized:

          ┌─ Connection bar (always visible)
          ┌─ Tabs:
          │   • Scan       → ScanPanel (multi-target selector + buttons)
          │   • Discovered → DiscoveryPanel (newly-found, adopt flow)
          │   • Managed    → ManagedDevicesPanel (backend inventory)
          └─ Progress bar (always visible)

        Each tab gets the FULL window width for its content, which
        means the multi-target selector inside the Scan tab can run
        its side-by-side (>=900px) or stacked (<900px) layout cleanly
        without competing with siblings for vertical space.
        """
        central_widget = QWidget()
        self.setCentralWidget(central_widget)

        main_layout = QVBoxLayout(central_widget)
        main_layout.setContentsMargins(12, 12, 12, 12)
        main_layout.setSpacing(10)

        # ── Connection bar (always visible) ───────────────────────
        self.connection_panel = ConnectionPanel()
        self.connection_panel.connection_changed.connect(self._on_connection_changed)
        main_layout.addWidget(self.connection_panel)

        # ── Tabs ──────────────────────────────────────────────────
        self.tabs = QTabWidget()
        self.tabs.setObjectName("mainTabs")
        self.tabs.setDocumentMode(True)
        self.tabs.setTabPosition(QTabWidget.North)
        self.tabs.setStyleSheet("""
            QTabWidget#mainTabs::pane {
                border: 1px solid rgba(0,0,0,0.08);
                border-radius: 4px;
                top: -1px;
                padding: 8px;
            }
            QTabWidget#mainTabs::tab-bar {
                left: 8px;
            }
            QTabBar::tab {
                padding: 8px 16px;
                margin-right: 2px;
                border: 1px solid rgba(0,0,0,0.08);
                border-bottom: none;
                border-top-left-radius: 4px;
                border-top-right-radius: 4px;
                background: rgba(0,0,0,0.03);
            }
            QTabBar::tab:selected {
                background: white;
                font-weight: 600;
            }
            QTabBar::tab:hover:!selected {
                background: rgba(0,0,0,0.06);
            }
        """)

        # Tab 1: Scan — host for the multi-target selector + scan profile buttons
        self.scan_panel = ScanPanel()
        self.scan_panel.scan_requested.connect(self._on_scan_requested)
        self.tabs.addTab(self.scan_panel, "Scan")

        # Tab 2: Inventory — unified view of managed + discovered devices.
        # Replaces the legacy two-tab split (Discovered + Managed) so
        # the operator sees one truth: every device the system knows
        # about, tagged with its lifecycle status. The old panels are
        # still instantiated for the data-loading path (DiscoveryPanel
        # holds the most-recent scan results in memory, ManagedPanel
        # caches managed MACs for the discovery filter) but they're
        # not added as tabs anymore.
        self.inventory_panel = InventoryPanel()
        self.inventory_panel.adopt_requested.connect(self._on_inventory_adopt)
        self.inventory_panel.refresh_requested.connect(self._on_refresh_managed)
        self.tabs.addTab(self.inventory_panel, "Inventory")

        # Keep the legacy panels alive (hidden) so existing code that
        # mutates them — set_managed_macs, set_managed_ips, scan-result
        # ingestion — keeps working without a rewrite. The data flows
        # into them as before; we just don't show them.
        self.discovery_panel = DiscoveryPanel()
        self.discovery_panel.device_selected.connect(self._on_device_selected)
        self.discovery_panel.adopt_requested.connect(self._on_adopt_devices)
        self.discovery_panel.adopt_all_requested.connect(self._on_adopt_all)
        self.discovery_panel.hide()

        self.managed_panel = ManagedDevicesPanel()
        self.managed_panel.device_selected.connect(self._on_managed_device_selected)
        self.managed_panel.refresh_requested.connect(self._on_refresh_managed)
        self.managed_panel.hide()

        # Auto-switch to "Discovered" tab when a scan produces results
        # — this saves a manual click in the most common flow:
        # "click Quick Scan → wait → see what was found".
        self._autoswitch_after_scan = True

        main_layout.addWidget(self.tabs, stretch=1)

        # Keep old results table reference for compatibility but hide it
        self.results_table = ResultsTable()
        self.results_table.hide()

        # ── Progress bar (always visible) ─────────────────────────
        self.progress_widget = ProgressWidget()
        main_layout.addWidget(self.progress_widget)

    def _create_status_bar(self) -> None:
        """Create the status bar."""
        self.status_bar = AgentStatusBar()
        self.setStatusBar(self.status_bar)

    def _restore_geometry(self) -> None:
        """Restore window geometry from config."""
        ui = self.config.ui

        # Set size
        self.resize(ui.window_width, ui.window_height)

        # Set position if saved
        if ui.window_x is not None and ui.window_y is not None:
            self.move(ui.window_x, ui.window_y)
        else:
            # Center on screen
            self._center_on_screen()

    def _center_on_screen(self) -> None:
        """Center the window on the primary screen."""
        from PySide6.QtWidgets import QApplication

        screen = QApplication.primaryScreen()
        if screen:
            geometry = screen.availableGeometry()
            x = (geometry.width() - self.width()) // 2 + geometry.x()
            y = (geometry.height() - self.height()) // 2 + geometry.y()
            self.move(x, y)

    def _save_geometry(self) -> None:
        """Save window geometry to config."""
        self.config.ui.window_width = self.width()
        self.config.ui.window_height = self.height()
        self.config.ui.window_x = self.x()
        self.config.ui.window_y = self.y()
        self.config.save_from_window()

    # --- Event Handlers ---

    def closeEvent(self, event: QCloseEvent) -> None:
        """Handle window close event.

        When a system tray icon is available the close button is
        repurposed as "minimize to tray" — scheduled scans / WS
        connection keep running in the background. The user quits
        through the tray menu's Quit action (which calls
        ``QApplication.quit`` and lets ``app.exec()`` return cleanly).

        Without a tray (or in headless test environments) we fall
        back to the legacy behaviour of accepting the close.
        """
        if getattr(self, "_tray", None) is not None and self._tray.is_available():
            # First time only — let the user know where the app went.
            if not getattr(self, "_minimized_to_tray_once", False):
                try:
                    self._tray.show_message(
                        "FreeSDN Agent",
                        "The agent is still running in the system tray. "
                        "Right-click the icon to quit.",
                    )
                    self._minimized_to_tray_once = True
                except Exception:
                    logger.debug("Tray notification failed", exc_info=True)
            self._save_geometry()
            self.hide()
            event.ignore()
            return

        # TODO: Check if scan is running and prompt to stop
        self._save_geometry()
        logger.info("Application closing")
        event.accept()

    # ------------------------------------------------------------------
    # Tray bridge
    # ------------------------------------------------------------------

    @Slot()
    def trigger_quick_scan(self) -> None:
        """Public entry point for the tray's "Run quick scan" action."""
        self._on_quick_scan()

    def _notify_tray(
        self, *, connected: bool | None = None, scanning: bool | None = None,
    ) -> None:
        tray = getattr(self, "_tray", None)
        if tray is None:
            return
        try:
            tray.update_state(connected=connected, scanning=scanning)
        except Exception:
            logger.debug("Tray update failed", exc_info=True)

    # --- Action Slots ---

    @Slot()
    def _on_connect(self) -> None:
        """Handle connect action."""
        self.connection_panel.show_connect_dialog()

    @Slot()
    def _on_export(self) -> None:
        """Write the current scan results to a CSV file.

        This was a ``pass``. The menu item is not decorative -- it carries a
        Ctrl+E shortcut and ``_on_scan_finished`` ENABLES it as soon as a scan
        returns anything, so after any successful scan an operator could reach
        it, press it, and get no dialog, no file and no error.
        """
        from PySide6.QtWidgets import QFileDialog, QMessageBox

        results = list(self._last_results or [])
        if not results:
            # Reachable if the menu is triggered by shortcut between scans.
            QMessageBox.information(self, "Export Results", "There are no results to export.")
            return

        default_name = f"freesdn-scan-{datetime.now().strftime('%Y%m%d-%H%M%S')}.csv"
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Scan Results", default_name, "CSV files (*.csv);;All files (*)"
        )
        if not path:
            return  # cancelled

        try:
            # newline="" is required by the csv module. Without it Windows turns
            # each row ending into a doubled carriage return and every other row
            # of the file shows up blank in Excel.
            with open(path, "w", newline="", encoding="utf-8") as fh:
                write_csv(fh, results)
        except OSError as exc:
            QMessageBox.critical(
                self, "Export Failed", f"Could not write {path}:\n{exc}"
            )
            return

        self.progress_widget.set_status(f"Exported {len(results)} result(s) to {path}")

    @Slot()
    def _on_quick_scan(self) -> None:
        """Start a quick scan."""
        self._start_scan(ScanType.QUICK)

    @Slot()
    def _on_camera_scan(self) -> None:
        """Start a camera-focused scan."""
        self._start_scan(ScanType.CAMERA)

    @Slot()
    def _on_voip_scan(self) -> None:
        """Start a VoIP-focused scan."""
        self._start_scan(ScanType.VOIP)

    @Slot()
    def _on_full_scan(self) -> None:
        """Start a full scan."""
        self._start_scan(ScanType.FULL)

    def _start_scan(self, scan_type: ScanType) -> None:
        """Start a scan of the specified type.

        Uses the new MultiTargetSelector: ``get_selected_interfaces()``
        returns the checked interface names (for the scanners that need
        a specific NIC to send from — ARP, mDNS, SSDP, etc.) and
        ``get_targets()`` returns the resolved target CIDRs/IPs/ranges
        (either from the user's Targets textbox, or from the checked
        interfaces' auto-detected subnets if the textbox was empty).
        """
        interfaces = self.scan_panel.get_selected_interfaces()
        targets = self.scan_panel.get_targets()

        # Surface parse errors from the Targets textbox
        target_errors = self.scan_panel.target_selector.has_errors()
        if target_errors:
            QMessageBox.warning(
                self,
                "Invalid Targets",
                "Some entries in the Targets list are invalid:\n\n"
                + "\n".join(f"• {e}" for e in target_errors[:10])
                + ("\n…" if len(target_errors) > 10 else ""),
            )
            return

        if not interfaces and not targets:
            QMessageBox.warning(
                self,
                "Nothing to Scan",
                "Check at least one network interface, or type a "
                "target in the Targets box.",
            )
            return

        # Refresh managed devices if connected to FreeSDN
        client = self.connection_panel.get_client()
        site_id = self.connection_panel.get_site_id()
        if client and site_id:
            try:
                self._load_managed_devices()
            except Exception as e:
                logger.warning(f"Failed to refresh managed devices: {e}", exc_info=True)

        # Clear previous discovery results
        self.discovery_panel.clear_devices()

        # Start scan via manager. ScanJob.targets already accepts a
        # list[str] — the orchestrator was never the bottleneck; the
        # UI was.
        success = self.scan_manager.start_scan(
            scan_type=scan_type,
            interfaces=interfaces or [""],  # empty list → scanner auto-detects
            targets=targets,
        )

        if not success:
            QMessageBox.warning(
                self,
                "Scan Failed",
                "Could not start scan. A scan may already be in progress."
            )

    @Slot()
    def _on_stop_scan(self) -> None:
        """Stop the current scan."""
        self.scan_manager.stop_scan()
        self.scan_panel.stop_scan()

    @Slot(str)
    def _on_scan_started(self, scan_type: str) -> None:
        """Handle scan started from manager."""
        self.action_stop_scan.setEnabled(True)
        self.action_export.setEnabled(False)
        self.scan_panel._set_scanning(True)
        self.progress_widget.set_scanning(True)
        self.progress_widget.set_status(f"Starting {scan_type} scan...")
        self.status_bar.set_scan_status(True)
        self.scan_started.emit()
        self._notify_tray(scanning=True)

    @Slot(list)
    def _on_scan_finished(self, results: list) -> None:
        """Handle scan finished from manager."""
        self.action_stop_scan.setEnabled(False)
        self._last_results = results
        self.action_export.setEnabled(len(results) > 0)
        self.scan_panel.on_scan_completed()
        self.progress_widget.set_scanning(False)
        self.progress_widget.set_status(f"Scan complete: {len(results)} devices found")
        self.status_bar.set_scan_status(False)
        self.scan_completed.emit(results)
        self._notify_tray(scanning=False)

        # Each entry was added when the first scanner saw the host. Show, and adopt, all
        # that the scanners after it found as well.
        self.discovery_panel.clear_devices()
        for result in results:
            self.discovery_panel.add_device(self._device_dict(result))

        # Update the Discovered tab title with the new count, and
        # auto-switch to it so the user immediately sees results.
        # If the user manually navigated to a different tab during the
        # scan, respect that and don't yank them away.
        if hasattr(self, "tabs"):
            try:
                count = len(results)
                # Inventory is now the second tab (index 1) since we
                # merged Discovered + Managed into a single view.
                self.tabs.setTabText(1, f"Inventory ({count})" if count else "Inventory")
                if self._autoswitch_after_scan and self.tabs.currentIndex() == 0:
                    self.tabs.setCurrentIndex(1)
            except Exception:
                pass

        # If connected to a FreeSDN backend, push the discovery results
        # so they persist to ``devices.discovered_hosts`` and are
        # visible from the web UI / available for adoption. Before
        # this wiring, GUI-initiated scan findings only lived in the
        # agent's local panel and were lost on agent restart.
        try:
            client = self.connection_panel.get_client() if hasattr(self, "connection_panel") else None
            site_id = self.connection_panel.get_site_id() if hasattr(self, "connection_panel") else None
            if client and site_id and results:
                hosts_payload = self._results_to_payload(results)
                if hosts_payload:
                    self._push_results_to_backend(client, site_id, hosts_payload)
        except Exception:
            logger.exception("Failed to push discovery results to backend")

    def _results_to_payload(self, results: list) -> list[dict]:
        """Convert ScanResult dataclasses to the POST /discovery/results shape.

        - JSON-safe (datetimes ISO-formatted)
        - device_type enum → string value
        - discovered_via populated from ScanResult.discovered_by (scanner name)
        - merged by (mac) primary, (ip) fallback so the 6 interfaces × ping
          scanner don't produce N copies of the same host
        - drops rows whose IP matches a known FreeSDN controller (the
          discovery panel already hides them; we also avoid polluting the
          current site's discovered_hosts with hosts already managed
          elsewhere in the org)
        """
        from dataclasses import asdict as _asdict
        from datetime import date as _date
        from datetime import datetime as _dt

        def _json_safe(value):
            if isinstance(value, (_dt, _date)):
                return value.isoformat()
            if isinstance(value, dict):
                return {k: _json_safe(v) for k, v in value.items()}
            if isinstance(value, (list, tuple, set)):
                return [_json_safe(v) for v in value]
            return value

        # Build managed-IP skiplist from the discovery panel (same source
        # the UI uses; populated by _load_managed_devices).
        managed_ips: set[str] = getattr(
            self.discovery_panel, "_managed_ips", set()
        ) or set()

        def _norm_mac(m: str | None) -> str | None:
            if not m:
                return None
            return m.replace(":", "").replace("-", "").replace(".", "").upper()

        merged: dict[str, dict] = {}  # key = mac-or-ip → merged dict
        for r in results:
            if hasattr(r, "__dataclass_fields__"):
                d = _asdict(r)
            elif isinstance(r, dict):
                d = dict(r)
            else:
                continue
            d = _json_safe(d)

            ip = d.get("ip_address") or d.get("ip")
            if not ip:
                continue
            d["ip_address"] = ip

            # Skip already-managed controllers (UniFi/MikroTik/OpenWrt/etc.)
            if ip in managed_ips:
                continue

            # ``device_type`` may be an enum
            dt = d.get("device_type")
            if dt is not None and hasattr(dt, "value"):
                d["device_type"] = dt.value
            elif dt is not None:
                d["device_type"] = str(dt)

            # Source attribution: ScanResult uses `discovered_by`, older
            # code paths used `scanner` or `source`. Map whichever is set.
            scanner = (
                d.pop("discovered_by", None)
                or d.pop("scanner", None)
                or d.get("source")
            )
            if scanner and "discovered_via" not in d:
                d["discovered_via"] = [str(scanner)]

            mac_norm = _norm_mac(d.get("mac_address"))
            key = f"mac:{mac_norm}" if mac_norm else f"ip:{ip}"

            if key in merged:
                # Merge: union discovered_via, keep first non-None field
                cur = merged[key]
                cur_via = set(cur.get("discovered_via") or [])
                new_via = set(d.get("discovered_via") or [])
                cur["discovered_via"] = sorted(cur_via | new_via)
                for k, v in d.items():
                    if v in (None, "", [], {}) or k == "discovered_via":
                        continue
                    if cur.get(k) in (None, "", [], {}):
                        cur[k] = v
            else:
                merged[key] = d

        return list(merged.values())

    def _push_results_to_backend(self, client, site_id: str, hosts: list[dict]) -> None:
        """POST the host list to /api/v1/discovery/results.

        Synchronous in the GUI thread because the sync FreeSDN client is
        used (matches how the panel reads ``get_client()``). The HTTP
        call is short (<1s for a few hundred hosts) so a UI hiccup is
        acceptable; this can be moved to a worker if it ever blocks.

        After the push, reload managed + discovered so the unified
        Inventory tab reflects the new state (including any rows the
        backend's auto-adopt path just promoted to Managed).
        """
        try:
            summary = client.push_discovery_results(hosts, site_id)
            logger.info(
                "Pushed %d discoveries to backend (created=%s, updated=%s, skipped=%s, routed=%s)",
                len(hosts),
                summary.get("created"),
                summary.get("updated"),
                summary.get("skipped"),
                summary.get("routed"),
            )

            # Per-site route summary — backend auto-routes by subnet so an
            # agent scanning 192.168.1.0/24 with "Branch Office" picked
            # in the UI will see rows land in the Demo Lab site (whose
            # subnets claim that CIDR) instead. We resolve site_id →
            # name from the connection panel's cached site list so the
            # status text is human-readable.
            routed = summary.get("routed") or {}
            sites = self.connection_panel.get_sites() if hasattr(
                self.connection_panel, "get_sites"
            ) else []
            id_to_name = {str(s.get("id")): s.get("name", "?") for s in (sites or [])}

            if len(routed) > 1:
                # Multiple destination sites — show the breakdown.
                breakdown = ", ".join(
                    f"{n} → {id_to_name.get(sid, sid[:8])}"
                    for sid, n in sorted(routed.items(), key=lambda kv: -kv[1])
                )
                self.progress_widget.set_status(
                    f"Scan complete: {len(hosts)} found — {breakdown}"
                )
            else:
                # Single destination (or zero) — keep the prior compact form
                self.progress_widget.set_status(
                    f"Scan complete: {len(hosts)} found, "
                    f"{summary.get('created', 0)} new, "
                    f"{summary.get('updated', 0)} updated on backend"
                )
        except Exception as exc:
            logger.warning("Backend push failed: %s", exc)
            self.progress_widget.set_status(
                f"Scan complete locally ({len(hosts)} found) — backend push failed"
            )

        # Refresh the unified Inventory snapshot now that the backend
        # has the new discoveries (and may have auto-adopted some of
        # them). Best-effort — failures here are already user-visible
        # via the status bar.
        try:
            self._load_managed_devices()
        except Exception:
            logger.debug("Post-push inventory refresh failed", exc_info=True)

    @Slot(str)
    def _on_scan_error(self, error: str) -> None:
        """Handle scan error from manager."""
        logger.error(f"Scan error: {error}")
        self.progress_widget.set_status(f"Error: {error}")

    @Slot(object)
    def _on_scan_progress(self, progress) -> None:
        """Handle scan progress update."""
        self.progress_widget.update_progress(progress)

    @staticmethod
    def _device_dict(result) -> dict:
        """A scan result as the discovery panel keeps it."""
        if hasattr(result, '__dataclass_fields__'):
            from dataclasses import asdict
            device_dict = asdict(result)
            if hasattr(result, 'device_type') and result.device_type:
                device_dict['device_type'] = result.device_type.value if hasattr(result.device_type, 'value') else str(result.device_type)
            return device_dict
        return dict(result) if not isinstance(result, dict) else result

    @Slot(object)
    def _on_device_found(self, result) -> None:
        """Handle device found during scan."""
        device_dict = self._device_dict(result)

        mac = device_dict.get("mac_address")
        ip = device_dict.get("ip_address")

        # Add to discovery panel (it will filter out managed devices)
        added = self.discovery_panel.add_device(device_dict)

        if added:
            logger.debug(f"Device discovered: {ip} (MAC: {mac})")
        else:
            logger.debug(f"Device {ip} filtered (already managed)")

        self.progress_widget.increment_devices_found()

    @Slot(str)
    def _on_scanner_started(self, scanner_name: str) -> None:
        """Handle scanner started."""
        self.progress_widget.set_status(f"Running {scanner_name}...")

    @Slot(str)
    def _on_scanner_finished(self, scanner_name: str) -> None:
        """Handle scanner finished."""
        logger.debug(f"Scanner finished: {scanner_name}")

    @Slot()
    def _on_settings(self) -> None:
        """Open settings dialog."""
        dialog = SettingsDialog(self.config, self)
        if dialog.exec():
            # Reload config
            self.config = get_config()

    @Slot()
    def _on_about(self) -> None:
        """Show about dialog."""
        dialog = AboutDialog(self)
        dialog.exec()

    @Slot(bool)
    def _on_connection_changed(self, connected: bool) -> None:
        """Handle connection status change."""
        self.status_bar.set_connection_status(connected)
        self._notify_tray(connected=connected)
        self._server_trouble = ""
        self.connection_panel.set_trouble("")

        # Enable/disable adopt functionality
        self.discovery_panel.set_adopt_enabled(connected)

        # Load managed devices from server when connected
        if connected:
            self._load_managed_devices()
            self.managed_panel.start_auto_refresh(interval_seconds=60)
        else:
            self.managed_panel.set_devices([])
            self.managed_panel.set_status("Not connected")
            self.managed_panel.stop_auto_refresh()
            self.discovery_panel.set_managed_macs(set())
            self._show_of(None, None)
            self._refresh_inventory_panel()

    def _show_of(self, client: SyncFreeSDNClient | None, site_id: str | None) -> None:
        """Forget what another server or site said; what this one said stays."""
        if self._inventory_place != (client, site_id):
            self._inventory_place = (client, site_id)
            self._latest_managed, self._latest_discovered = [], []
            self._inventory_unread = []
            self.discovery_panel.set_managed_ips(set())

    def _say_server_trouble(self, trouble: str) -> None:
        """Show in every place that shows the connection whether the server answers.

        Only a hidden panel said so: the window and the tray stayed connected and green
        for days while the server was down or refused the login (E1132).
        """
        if trouble != self._server_trouble:
            self._server_trouble = trouble
            self.connection_panel.set_trouble(trouble)
            self.status_bar.set_connection_status(not trouble)
            self._notify_tray(connected=not trouble)

    def _load_managed_devices(self) -> None:
        """Load the site's devices and discovered hosts from the server, and show them.

        On a thread of its own: every minute up to ten requests for the hosts alone, and the
        window stood still for them. One at a time; asked again meanwhile (a device was
        adopted), it loads once more after.
        """
        client = self.connection_panel.get_client()
        site_id = self.connection_panel.get_site_id()

        if not client or not site_id:
            return
        if self._inventory_loading:
            self._load_inventory_again = True
            return

        self._inventory_loading = True
        self.managed_panel.set_status("Loading devices...")
        threading.Thread(
            target=self._fetch_inventory,
            args=(client, site_id),
            name="load-inventory",
            daemon=True,
        ).start()

    def _fetch_inventory(self, client: SyncFreeSDNClient, site_id: str) -> None:
        """Ask the server (runs in a thread); the window takes the answer in its own."""
        answer: dict[str, Any] | Exception
        try:
            answer = self._inventory_of(client, site_id)
        except Exception as exc:
            answer = exc
        try:
            self._inventory_loaded.emit(client, site_id, answer)
        except RuntimeError:
            logger.debug("The window closed while its inventory was loading")

    @staticmethod
    def _inventory_of(client: SyncFreeSDNClient, site_id: str) -> dict[str, Any]:
        """All the window shows of a site, and what it leaves out of a scan's results."""

        def items(response: Any) -> list[dict]:
            if isinstance(response, dict):  # Paginated
                return response.get("items", response.get("data", []))
            return response or []

        # Fetch devices for the selected site (for display)
        site_devices = items(client.get_devices(site_id=site_id))

        # Pull discovered hosts from the backend so the unified
        # Inventory panel shows everything the system knows about
        # this site, not just whatever's currently in the local
        # ScanPanel buffer. Best-effort: if the call fails we still
        # have the managed list and the local discoveries. None is not "no hosts":
        # the list was emptied each time the server was too slow for it (E1137).
        try:
            response = client.get_discovered_hosts(site_id=site_id, show_adopted=False)
            discovered = response if isinstance(response, list) else None
        except Exception as exc:
            logger.warning("Could not fetch discovered hosts: %s", exc)
            discovered = None

        # For MAC filtering, fetch ALL devices across all sites
        # This prevents adopting devices that exist in other sites
        macs = set()
        for device in items(client.get_devices()):  # No site filter
            # Support both 'mac' and 'mac_address' field names (API returns 'mac')
            mac = device.get("mac_address") or device.get("mac")
            if mac:
                macs.add(mac.replace(":", "").replace("-", "").replace(".", "").upper())

        # Controllers (UniFi/MikroTik/OpenWrt/...) have no MAC in the
        # schema. Pull them and feed their IPs as a secondary filter
        # so scan rows for managed gateways aren't shown as unknown.
        ips: set[str] | None = set()
        try:
            for c in items(client.get_controllers()):
                host = c.get("host") or c.get("management_ip") or c.get("ip_address")
                if host:
                    ips.add(str(host))
        except Exception as exc:
            logger.warning("Could not fetch controllers for IP filter: %s", exc)
            ips = None

        return {"managed": list(site_devices), "discovered": discovered, "macs": macs, "ips": ips}

    @Slot(object, object, object)
    def _on_inventory_loaded(
        self, client: SyncFreeSDNClient, site_id: str, answer: dict[str, Any] | Exception
    ) -> None:
        """Show what the server said, unless the window is on another server or site now."""
        self._inventory_loading = False
        still_there = (
            self.connection_panel.get_client() is client
            and self.connection_panel.get_site_id() == site_id
        )
        if still_there:
            self._show_of(client, site_id)
        if still_there and isinstance(answer, Exception):
            logger.error(f"Failed to load managed devices: {answer}")
            self.managed_panel.set_status(f"Error: {answer}")
            self._say_server_trouble(_trouble_of(answer))
            self._refresh_inventory_panel()
        elif still_there:
            self._say_server_trouble("")
            self.managed_panel.set_devices(answer["managed"])
            self.managed_panel.set_status("Connected to site")
            self._latest_managed = answer["managed"]
            self._inventory_unread = []
            if answer["discovered"] is None:
                self._inventory_unread.append("discovered hosts")
            else:
                self._latest_discovered = answer["discovered"]

            # Update discovery panel with ALL managed MACs for filtering
            self.discovery_panel.set_managed_macs(answer["macs"])
            if answer["ips"] is None:
                self._inventory_unread.append("controllers")
            else:
                self.discovery_panel.set_managed_ips(answer["ips"])
            self._refresh_inventory_panel()
            logger.info(
                f"Loaded {len(answer['managed'])} site devices, {len(answer['macs'])} total "
                f"MACs, {len(answer['ips'] or ())} controller IPs for filtering"
            )

        if self._load_inventory_again or not still_there:
            self._load_inventory_again = False
            self._load_managed_devices()

    @Slot()
    def _on_refresh_managed(self) -> None:
        """Handle refresh request for managed devices."""
        self._load_managed_devices()

    def _refresh_inventory_panel(self) -> None:
        """Push the latest managed + discovered snapshots into the
        unified Inventory panel. Safe to call repeatedly.
        """
        if not hasattr(self, "inventory_panel"):
            return
        managed = getattr(self, "_latest_managed", []) or []
        discovered = getattr(self, "_latest_discovered", []) or []
        try:
            self.inventory_panel.set_inventory(managed, discovered)
            site_name = (
                self.connection_panel.get_site_name()
                if hasattr(self.connection_panel, "get_site_name")
                else "site"
            )
            status = f"Connected to {site_name}"
            if self.connection_panel.get_client() is None:
                status = "Not connected"
            elif self._server_trouble:
                status = f"Not up to date: {self._server_trouble}"
            elif self._inventory_unread:
                unread = " and ".join(self._inventory_unread)
                status += f" (not up to date: could not read the {unread})"
            if len(discovered) >= MAX_DISCOVERED_HOSTS:
                status += f" (discovered: only the {MAX_DISCOVERED_HOSTS} hosts seen last)"
            self.inventory_panel.set_status(status)
        except Exception:
            logger.debug("Inventory panel refresh failed", exc_info=True)

    @Slot(dict)
    def _on_inventory_adopt(self, host: dict) -> None:
        """Bridge inventory-panel Adopt clicks into the existing adopt
        flow that the DiscoveryPanel already wires to ``_on_adopt_devices``.
        Keeps the bulk-adopt + driver-pick UX consistent across the
        unified view and the legacy panel.
        """
        try:
            self._on_adopt_devices([host])
        except Exception:
            logger.exception("Adopt from inventory panel failed")

    @Slot(dict)
    def _on_managed_device_selected(self, device: dict) -> None:
        """Handle device selection in managed panel."""
        # TODO: Show device details panel
        logger.debug(f"Managed device selected: {device.get('name')} ({device.get('ip_address')})")

    @Slot(str)
    def _on_scan_requested(self, scan_type: str) -> None:
        """Handle scan request from scan panel."""
        logger.info(f"Scan requested: {scan_type}")

        # Map string to ScanType enum
        type_map = {
            "quick": ScanType.QUICK,
            "camera": ScanType.CAMERA,
            "voip": ScanType.VOIP,
            "iot": ScanType.IOT,
            "port": ScanType.PORT,
            "windows": ScanType.WINDOWS,
            "full": ScanType.FULL,
        }

        scan_type_enum = type_map.get(scan_type.lower())
        if scan_type_enum:
            self._start_scan(scan_type_enum)

        # Full Scan also kicks off a brief LLDP capture window in
        # parallel. Best-effort: failures (no privileges, scapy
        # missing) log + skip without blocking the host scan.
        if scan_type.lower() == "full":
            self._capture_lldp_during_full_scan()

    def _capture_lldp_during_full_scan(self) -> None:
        """Run a 30s LLDP sniff alongside Full Scan and push edges to backend.

        On a thread of its own: the window runs Qt's event loop, and asyncio has none
        here to put a task on. What the window knows is read before the thread starts,
        since widgets belong to the window's thread.
        """
        threading.Thread(
            target=self._capture_and_push_lldp,
            args=(
                self.scan_panel.get_selected_interfaces() or None,
                self.connection_panel.get_client(),
                self.connection_panel.get_site_id(),
                self._neighbours_left_out.emit,
            ),
            name="lldp-capture-during-full-scan",
            daemon=True,
        ).start()

    @staticmethod
    def _capture_and_push_lldp(
        interfaces: list[str] | None,
        client: SyncFreeSDNClient | None,
        site_id: str | None,
        say_left_out: Callable[[int], None],
    ) -> None:
        """Listen for LLDP neighbours and send them to the server (runs in a thread)."""
        try:
            from freesdn_agent.scanners.lldp_capture import capture_lldp_edges

            edges = asyncio.run(
                capture_lldp_edges(duration_seconds=30, interfaces=interfaces)
            )
            if not edges:
                logger.info("LLDP capture finished with no edges")
                return

            if not client or not site_id:
                logger.warning("LLDP edges captured but no client/site for push")
                return

            summary = client.push_topology_edges(edges, site_id)
            logger.info(
                "LLDP edges pushed: %d captured, server says %s",
                len(edges), summary,
            )
            if summary.get("skipped"):  # An older server does not say it
                say_left_out(summary["skipped"])
        except Exception:
            logger.exception("LLDP capture-during-full-scan failed")

    @Slot(int)
    def _on_neighbours_left_out(self, count: int) -> None:
        """In the status bar, where the progress of the scan does not write over it."""
        self.status_bar.showMessage(
            f"{count} LLDP neighbour(s) could not be stored; the server's log names them",
            60_000,
        )

    @Slot(dict)
    def _on_device_selected(self, device: dict) -> None:
        """Handle device selection in discovery panel."""
        # TODO: Show device details panel
        logger.debug(f"Device selected: {device.get('ip_address')}")

    @Slot(list)
    def _on_adopt_devices(self, devices: list) -> None:
        """Handle adopt selected devices request."""
        logger.info(f"Adopt {len(devices)} selected devices requested")
        self._adopt_devices(devices)

    @Slot()
    def _on_adopt_all(self) -> None:
        """Handle adopt all devices request."""
        all_devices = self.discovery_panel.get_devices_with_mac()
        logger.info(f"Adopt all {len(all_devices)} devices requested")
        self._adopt_devices(all_devices)

    def _adopt_devices(self, devices: list) -> None:
        """Open the AdoptDialog to review + adopt selected devices.

        Routes through POST /discovery/adopt for one host and /discovery/adopt/bulk for
        several, which:
        - auto-matches driver from each row's fingerprint (or "generic" fallback)
        - marks the matching DiscoveredHost row as is_adopted on success
        - returns per-row succeeded/failed status

        The user can override the auto-matched driver inside the dialog
        before submit. After the dialog closes we refresh both the
        Discovered list (so adopted rows disappear) and the Managed list
        (so the new Device shows up).
        """
        if not devices:
            return

        client = self.connection_panel.get_client()
        site_id = self.connection_panel.get_site_id()
        site_name = self.connection_panel.get_site_name()

        if not client or not site_id:
            QMessageBox.warning(
                self,
                "Not Connected",
                "Please connect to FreeSDN first.",
            )
            return

        # Bulk endpoint caps at 100 per request — split here if needed.
        if len(devices) > 100:
            QMessageBox.warning(
                self,
                "Too Many Devices",
                f"Bulk adoption is capped at 100 devices per submit; you "
                f"selected {len(devices)}. Adopt in smaller batches.",
            )
            return

        # Fetch driver list once for the picker. Soft-fail to an empty
        # list — the dialog will still let the user submit with Auto.
        drivers: list[dict] = []
        try:
            drivers = client.list_drivers() or []
        except Exception as exc:
            logger.warning("Could not load drivers, picker will only offer Auto: %s", exc)

        from freesdn_agent.ui.dialogs.adopt import AdoptDialog

        dlg = AdoptDialog(
            devices=devices,
            drivers=drivers,
            site_id=site_id,
            site_name=site_name,
            client=client,
            parent=self,
        )
        dlg.adoption_finished.connect(self._on_adoption_finished)
        dlg.exec()

    @Slot(dict)
    def _on_adoption_finished(self, result: dict) -> None:
        """Refresh tabs after AdoptDialog completes its submit."""
        logger.info(
            "Adoption completed: %s/%s succeeded, %s failed",
            result.get("succeeded", 0),
            result.get("total", 0),
            result.get("failed", 0),
        )
        # Pull adopted IPs/MACs out of the result and remove them from
        # the Discovered panel locally so the user gets immediate
        # feedback without waiting for a backend re-fetch.
        for row in result.get("results", []):
            if row.get("status") == "adopted":
                ip = row.get("ip_address")
                # discovery_panel currently keys removal by MAC; fall back
                # to a no-op when we don't have one — the load below will
                # reconcile.
                for dev in list(self.discovery_panel.model._devices):
                    if dev.get("ip_address") == ip:
                        mac = dev.get("mac_address")
                        if mac:
                            self.discovery_panel.remove_device_by_mac(mac)
                        break

        # Re-pull managed devices so the new rows appear in the
        # Managed tab + are added to the dedup filter for future scans.
        self._load_managed_devices()

    def _on_theme_change(self, mode: ThemeMode) -> None:
        """Handle theme change from menu."""
        theme_manager = ThemeManager.instance()
        app = QApplication.instance()
        if app:
            theme_manager.apply_theme(mode, app)
            # Save preference
            self.config.ui.theme = mode.value
            self.config.save_from_window()
            self._update_theme_menu()

    def _update_theme_menu(self) -> None:
        """Update theme menu checkmarks."""
        current_mode = self.config.ui.theme
        self.action_theme_system.setChecked(current_mode == ThemeMode.SYSTEM.value)
        self.action_theme_dark.setChecked(current_mode == ThemeMode.DARK.value)
        self.action_theme_light.setChecked(current_mode == ThemeMode.LIGHT.value)
