// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

export const UI_STYLES_PY = `"""
BT-Sanitizer Pro — Minimalistisches Fluent-Dark-Theme (QSS) für PySide6 / Qt6.
"""

FLUENT_DARK_QSS = """
QMainWindow, QWidget {
    background-color: #0B0F17;
    color: #E6ECF5;
    font-family: "Segoe UI Variable", "Segoe UI", sans-serif;
    font-size: 13px;
}

QFrame#Sidebar {
    background-color: #101622;
    border-right: 1px solid #1E283B;
}

QPushButton#NavButton {
    background-color: transparent;
    color: #9AA8BF;
    text-align: left;
    padding: 10px 14px;
    border: none;
    border-radius: 6px;
    font-weight: 500;
}

QPushButton#NavButton:hover {
    background-color: #172033;
    color: #E6ECF5;
}

QPushButton#NavButton[active="true"] {
    background-color: #1B2942;
    color: #FFFFFF;
    font-weight: 600;
}

QPushButton#PrimaryButton {
    background-color: #2B7FFF;
    color: #FFFFFF;
    border: none;
    border-radius: 6px;
    padding: 8px 16px;
    font-weight: 600;
}

QPushButton#PrimaryButton:hover {
    background-color: #3B8BFF;
}

QPushButton#SecondaryButton {
    background-color: #161E2E;
    color: #E6ECF5;
    border: 1px solid #26334B;
    border-radius: 6px;
    padding: 8px 14px;
}

QPushButton#SecondaryButton:hover {
    background-color: #1D273B;
}

QFrame#PanelCard {
    background-color: #111723;
    border: 1px solid #1E283B;
    border-radius: 8px;
}

QTableWidget {
    background-color: #111723;
    alternate-background-color: #141B29;
    border: 1px solid #1E283B;
    gridline-color: #1C2537;
    selection-background-color: #1C3154;
    selection-color: #FFFFFF;
}

QHeaderView::section {
    background-color: #0E1420;
    color: #93A2BA;
    border: none;
    border-bottom: 1px solid #1E283B;
    padding: 7px 10px;
    font-weight: 600;
}

QLineEdit, QComboBox, QTextEdit {
    background-color: #0E1420;
    color: #E6ECF5;
    border: 1px solid #243148;
    border-radius: 6px;
    padding: 6px 10px;
}

QCheckBox {
    spacing: 8px;
    color: #DCE4F2;
}
"""
`;

export const UI_MAIN_WINDOW_PY = `"""
BT-Sanitizer Pro — PySide6 Hauptfenster mit QThreadPool-Workern,
Health-Index-Anzeige, Geräte-Manager, COM-Port-Matrix, 3-Schritte-Assistent & Konsolen-Drawer.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
import os
import sys
from typing import Any, Callable

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Qt, Signal
from PySide6.QtGui import QAction, QColor, QFont, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QSplitter,
    QStackedWidget,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from core.cleaner import (
    PrecisionSanitizerEngine,
    get_autostart_status,
    resolve_sanizer_data_root,
    run_uninstall_cleanup,
    set_autostart_task,
)
from core.exe_builder import ExeBuildResult, ExePackageBuilder
from core.models import BluetoothDevice, DeviceStatus, ScanReport, get_problem_info
from core.scanner import BluetoothForensicScanner
from core.troubleshooter import DeviceTroubleshooter
from ui.styles import FLUENT_DARK_QSS


class WorkerSignals(QObject):
    finished = Signal(object)
    error = Signal(str)
    log = Signal(str, int, str)


class FunctionWorker(QRunnable):
    """Non-blocking Hintergrund-Worker, damit die Qt-Oberfläche niemals einfriert."""

    def __init__(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
        super().__init__()
        self.fn = fn
        self.args = args
        self.kwargs = kwargs
        self.signals = WorkerSignals()

    def run(self) -> None:
        try:
            res = self.fn(*self.args, **self.kwargs)
            self.signals.finished.emit(res)
        except Exception as exc:  # noqa: BLE001
            self.signals.error.emit(str(exc))


def _make_tray_icon(hex_color: str) -> QIcon:
    pix = QPixmap(16, 16)
    pix.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setBrush(QColor(hex_color))
    painter.setPen(QColor("#0B0F17"))
    painter.drawEllipse(2, 2, 12, 12)
    painter.end()
    return QIcon(pix)


class MainWindow(QMainWindow):
    _console_log_signal = Signal(str, int, str)

    def __init__(self, start_in_tray: bool = False, auto_optimize: bool = False) -> None:
        super().__init__()
        self.setWindowTitle("BT-Sanitizer Pro — Windows-Bluetooth-Forensik & Auto-Engine")
        self.setMinimumSize(1200, 760)
        self.setStyleSheet(FLUENT_DARK_QSS)

        self._is_quitting = False
        self._auto_optimize_on_scan = auto_optimize
        self.pool = QThreadPool.globalInstance()
        self.report: ScanReport | None = None
        self.unlocked_hid_ids: set[str] = set()
        self._console_log_signal.connect(self._append_console_log_ui)

        self.scanner = BluetoothForensicScanner(log_cb=self.append_console_log)
        self.cleaner = PrecisionSanitizerEngine(log_cb=self.append_console_log)
        self.troubleshooter = DeviceTroubleshooter(log_cb=self.append_console_log)
        self.exe_builder = ExePackageBuilder(log_cb=self.append_console_log)

        self._build_ui()
        self._setup_tray()
        self.start_deep_scan()
        if start_in_tray:
            self.hide()

    def _setup_tray(self) -> None:
        self.tray = QSystemTrayIcon(_make_tray_icon("#22C55E"), self)
        self.tray.setToolTip("BT-Sanitizer Pro — System optimal")
        menu = QMenu(self)
        act_open = QAction("Öffnen", self)
        act_open.triggered.connect(self._show_and_raise)
        act_opt = QAction("Jetzt prüfen & optimieren", self)
        act_opt.triggered.connect(self._trigger_auto_optimize)
        act_guide = QAction("Anleitung & Hilfe", self)
        act_guide.triggered.connect(lambda: (self._show_and_raise(), self.switch_page(5)))
        act_log = QAction("Letztes Log öffnen", self)
        act_log.triggered.connect(self._open_logs_dir)
        self.tray_autostart_act = QAction("Autostart beim Windows-Start", self)
        self.tray_autostart_act.setCheckable(True)
        self.tray_autostart_act.setChecked(get_autostart_status())
        self.tray_autostart_act.triggered.connect(self._toggle_autostart)
        act_quit = QAction("Beenden", self)
        act_quit.triggered.connect(self._quit_app)
        for act in (act_open, act_opt, act_guide, act_log):
            menu.addAction(act)
        menu.addSeparator()
        menu.addAction(self.tray_autostart_act)
        menu.addSeparator()
        menu.addAction(act_quit)
        self.tray.setContextMenu(menu)
        self.tray.show()

    def _show_and_raise(self) -> None:
        self.showNormal()
        self.activateWindow()

    def _quit_app(self) -> None:
        self._is_quitting = True
        self.tray.hide()
        self.close()

    def closeEvent(self, event: Any) -> None:  # noqa: N802
        if not self._is_quitting and hasattr(self, "tray") and self.tray.isVisible():
            event.ignore()
            self.hide()
            return
        super().closeEvent(event)

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)

        # Linke Navigationsleiste
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(250)
        sb_layout = QVBoxLayout(sidebar)
        sb_layout.setContentsMargins(14, 18, 14, 14)
        sb_layout.setSpacing(6)

        brand = QLabel("BT-Sanitizer Pro")
        brand.setFont(QFont("Segoe UI", 15, QFont.Weight.Bold))
        sb_layout.addWidget(brand)
        sb_layout.addSpacing(12)

        self.nav_buttons: list[QPushButton] = []
        nav_labels = [
            "Dashboard & Auto-Engine",
            "Geräte, Audio & Ghosts",
            "COM-Ports & Fehler-Assistent",
            "Stack, Dienste & Treiber",
            "Forensik & Backups",
            "Anleitung & Hilfe",
        ]
        for idx, text in enumerate(nav_labels):
            btn = QPushButton(text)
            btn.setObjectName("NavButton")
            btn.clicked.connect(lambda _=False, i=idx: self.switch_page(i))
            sb_layout.addWidget(btn)
            self.nav_buttons.append(btn)

        sb_layout.addStretch()

        self.dry_run_cb = QCheckBox("Experten-Option: Dry-Run")
        self.dry_run_cb.setChecked(False)
        sb_layout.addWidget(self.dry_run_cb)

        self.scan_btn = QPushButton("Tiefenanalyse starten")
        self.scan_btn.setObjectName("PrimaryButton")
        self.scan_btn.clicked.connect(self.start_deep_scan)
        sb_layout.addWidget(self.scan_btn)

        body.addWidget(sidebar)

        # Seiten-Stack
        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_dashboard_page())
        self.stack.addWidget(self._build_devices_page())
        self.stack.addWidget(self._build_com_and_wizard_page())
        self.stack.addWidget(self._build_stack_page())
        self.stack.addWidget(self._build_forensics_page())
        self.stack.addWidget(self._build_guide_page())
        body.addWidget(self.stack, 1)

        root.addLayout(body, 1)

        # Einklappbarer Echtzeit-Konsolen-Drawer am unteren Rand
        drawer_bar = QHBoxLayout()
        drawer_bar.setContentsMargins(14, 6, 14, 6)
        self.toggle_console_btn = QPushButton("Echtzeit-Konsole ein-/ausklappen")
        self.toggle_console_btn.setObjectName("SecondaryButton")
        self.toggle_console_btn.clicked.connect(self._toggle_console)
        drawer_bar.addWidget(self.toggle_console_btn)
        drawer_bar.addStretch()
        root.addLayout(drawer_bar)

        self.console_output = QTextEdit()
        self.console_output.setReadOnly(True)
        self.console_output.setFixedHeight(150)
        self.console_output.setFont(QFont("Consolas", 10))
        root.addWidget(self.console_output)

        self.switch_page(0)

    def _build_dashboard_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(16)

        header = QHBoxLayout()
        title = QLabel("Bluetooth-Subsystem Übersicht")
        title.setFont(QFont("Segoe UI", 18, QFont.Weight.DemiBold))
        header.addWidget(title)
        header.addStretch()

        self.clean_recommended_btn = QPushButton("Empfohlene Tiefenbereinigung")
        self.clean_recommended_btn.setObjectName("PrimaryButton")
        self.clean_recommended_btn.clicked.connect(self.run_recommended_cleanup)
        header.addWidget(self.clean_recommended_btn)
        layout.addLayout(header)

        self.health_label = QLabel("Bluetooth Health Index: — / 100")
        self.health_label.setFont(QFont("Segoe UI", 22, QFont.Weight.Bold))
        layout.addWidget(self.health_label)

        self.kpi_labels: dict[str, QLabel] = {}
        kpi_grid = QGridLayout()
        for col, (key, caption) in enumerate(
            [
                ("active", "Aktive Geräte"),
                ("ghosts", "Ghost-/Unplugged"),
                ("com", "Blockierte COM-Ports"),
                ("audio", "Audio-/Cache-Reste"),
                ("errors", "Gerätefehler / Events"),
            ]
        ):
            card = QFrame()
            card.setObjectName("PanelCard")
            cl = QVBoxLayout(card)
            cap = QLabel(caption)
            cap.setStyleSheet("color: #8F9FB8;")
            val = QLabel("0")
            val.setFont(QFont("Consolas", 18, QFont.Weight.Bold))
            cl.addWidget(cap)
            cl.addWidget(val)
            self.kpi_labels[key] = val
            kpi_grid.addWidget(card, 0, col)
        layout.addLayout(kpi_grid)

        presets = QHBoxLayout()
        p1 = QPushButton("Pairing-Schleifen lösen")
        p1.setObjectName("SecondaryButton")
        p1.clicked.connect(lambda: self._run_preset("pairing"))
        p2 = QPushButton("Audio-Aussetzer bereinigen")
        p2.setObjectName("SecondaryButton")
        p2.clicked.connect(lambda: self._run_preset("audio"))
        p3 = QPushButton("Blockierte COM-Ports freigeben")
        p3.setObjectName("SecondaryButton")
        p3.clicked.connect(lambda: self._run_preset("com"))
        for b in (p1, p2, p3):
            presets.addWidget(b)
        layout.addLayout(presets)
        layout.addStretch()
        return page

    def _build_devices_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 20, 24, 20)

        top = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Suche nach Name, MAC-Adresse oder Instance-ID...")
        self.search_input.textChanged.connect(self._refresh_device_table)
        top.addWidget(self.search_input, 1)

        clean_sel_btn = QPushButton("Markierte bereinigen")
        clean_sel_btn.setObjectName("PrimaryButton")
        clean_sel_btn.clicked.connect(self._clean_selected_devices)
        top.addWidget(clean_sel_btn)
        layout.addLayout(top)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        self.device_table = QTableWidget(0, 6)
        self.device_table.setHorizontalHeaderLabels(
            ["Auswahl", "Gerätename", "Klasse", "MAC-Adresse", "Status", "Problemcode"]
        )
        self.device_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.device_table.itemSelectionChanged.connect(self._update_inspector)
        splitter.addWidget(self.device_table)

        self.inspector = QTextEdit()
        self.inspector.setReadOnly(True)
        self.inspector.setFont(QFont("Consolas", 10))
        splitter.addWidget(self.inspector)
        splitter.setSizes([760, 360])
        layout.addWidget(splitter, 1)
        return page

    def _build_com_and_wizard_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 20, 24, 20)

        lbl = QLabel("COM-Port-Matrix (COM1–COM64) & Gerätefehler-Assistent")
        lbl.setFont(QFont("Segoe UI", 16, QFont.Weight.DemiBold))
        layout.addWidget(lbl)

        self.com_grid_widget = QWidget()
        self.com_grid = QGridLayout(self.com_grid_widget)
        layout.addWidget(self.com_grid_widget)

        btn_row = QHBoxLayout()
        free_com_btn = QPushButton("Verwaiste BT-COM-Ports freigeben")
        free_com_btn.setObjectName("PrimaryButton")
        free_com_btn.clicked.connect(lambda: self._run_preset("com"))
        heal_btn = QPushButton("Alle erkannten Gerätefehler heilen (Assistent)")
        heal_btn.setObjectName("SecondaryButton")
        heal_btn.clicked.connect(self._run_troubleshooter_all)
        btn_row.addWidget(free_com_btn)
        btn_row.addWidget(heal_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)
        layout.addStretch()
        return page

    def _build_stack_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 20, 24, 20)

        reset_btn = QPushButton("Bluetooth-Stack sauber neu starten")
        reset_btn.setObjectName("PrimaryButton")
        reset_btn.clicked.connect(self._reset_stack)
        layout.addWidget(reset_btn)

        self.service_table = QTableWidget(0, 4)
        self.service_table.setHorizontalHeaderLabels(["Dienst", "Anzeigename", "Status", "Starttyp"])
        self.service_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.service_table, 1)

        self.driver_table = QTableWidget(0, 5)
        self.driver_table.setHorizontalHeaderLabels(["OEM-INF", "Original", "Anbieter", "Version", "Duplikat"])
        self.driver_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.driver_table, 1)
        return page

    def _build_forensics_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)

        top_row = QHBoxLayout()
        open_bak = QPushButton("Backup-Ordner öffnen")
        open_bak.setObjectName("SecondaryButton")
        open_bak.clicked.connect(self._open_backup_dir)
        top_row.addWidget(open_bak)

        self.build_exe_btn = QPushButton("Standalone .exe erstellen (PyInstaller)")
        self.build_exe_btn.setObjectName("PrimaryButton")
        self.build_exe_btn.clicked.connect(self._build_standalone_exe)
        if ExePackageBuilder.is_frozen_executable():
            self.build_exe_btn.setText("Läuft als kompilierte .exe")
            self.build_exe_btn.setEnabled(False)
        top_row.addWidget(self.build_exe_btn)
        top_row.addStretch()
        layout.addLayout(top_row)

        self.event_table = QTableWidget(0, 4)
        self.event_table.setHorizontalHeaderLabels(["Zeitstempel", "Quelle", "Event-ID", "Meldung"])
        self.event_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.event_table, 1)
        return page

    def _build_guide_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)

        title = QLabel("Anleitung & Hilfe — Evaluate -> Decide -> Act")
        title.setFont(QFont("Segoe UI", 16, QFont.Weight.DemiBold))
        layout.addWidget(title)

        self.autostart_cb = QCheckBox("Autostart beim Windows-Start (\\SanizerAutoGuard, PT15S, HighestAvailable)")
        self.autostart_cb.setChecked(get_autostart_status())
        self.autostart_cb.toggled.connect(self._toggle_autostart)
        layout.addWidget(self.autostart_cb)

        guide = QTextEdit()
        guide.setReadOnly(True)
        guide.setPlainText(
            "1. SCHNELLSTART: Evaluate -> Decide -> Act prueft sprachunabhaengig per UTF-8 & CIM.\\n"
            "2. KLASSIFIZIERUNG:\\n"
            "   - SAFE_AUTO: Abweichende NIST/Anti-KNOB-Policies, verwaiste Phantome (nicht in BTHPORT), verwaiste ComDB-Bits.\\n"
            "   - WARN_MANUAL: Veraltete unbenutzte oem*.inf Treiber (ohne /force), BTHUSB EventID 48 Kompatibilitaets-Waechter.\\n"
            "   - KEEP: Aktive Geraete, gekoppelte BTHPORT-MACs, aktive HID-Maeuse/Tastaturen, Inbox-Treiber.\\n"
            "3. BACKUP & ROLLBACK: Alle Backups liegen unter %LOCALAPPDATA%\\\\Sanizer\\\\backups.\\n"
            "4. AUTOSTART & TRAY: Schliessen (X) minimiert ins Tray; Beenden erfolgt ueber das Tray-Menue.\\n"
            "5. DATENSCHUTZ: 100 % lokal, 0 % Telemetrie, 0 % Cloud, 0 % PII."
        )
        layout.addWidget(guide, 1)

        row = QHBoxLayout()
        btn_clean = QPushButton("Autostart & Logs bereinigen (--uninstall-cleanup)")
        btn_clean.setObjectName("SecondaryButton")
        btn_clean.clicked.connect(self._run_uninstall_cleanup_ui)
        row.addWidget(btn_clean)
        row.addStretch()
        layout.addLayout(row)
        return page

    def _toggle_autostart(self, enabled: bool) -> None:
        ok, msg = set_autostart_task(enabled, log_cb=self.append_console_log)
        if hasattr(self, "tray_autostart_act"):
            self.tray_autostart_act.setChecked(enabled and ok)
        if hasattr(self, "autostart_cb"):
            self.autostart_cb.blockSignals(True)
            self.autostart_cb.setChecked(enabled and ok)
            self.autostart_cb.blockSignals(False)
        self.append_console_log("Autostart", 0 if ok else 1, msg)

    def _trigger_auto_optimize(self) -> None:
        if not self.report:
            self._auto_optimize_on_scan = True
            self.start_deep_scan()
            return
        res = self.cleaner.evaluate_decide_act(self.report, self.unlocked_hid_ids, dry_run=self.dry_run_cb.isChecked())
        color = "#F59E0B" if res["status"] == "warn" else "#22C55E"
        self.tray.setIcon(_make_tray_icon(color))
        self.tray.setToolTip(f"BT-Sanitizer Pro — {res['message']}")
        if res["changed"] > 0 or res["warn_manual"] > 0:
            self.tray.showMessage("BT-Sanitizer Pro", res["message"])

    def _run_uninstall_cleanup_ui(self) -> None:
        summary = run_uninstall_cleanup(remove_backups=False, log_cb=self.append_console_log)
        QMessageBox.information(self, "Bereinigung abgeschlossen", summary)

    def _open_logs_dir(self) -> None:
        logs_dir = resolve_sanizer_data_root() / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        if sys.platform == "win32":
            os.startfile(str(logs_dir))  # type: ignore[attr-defined]

    def switch_page(self, idx: int) -> None:
        self.stack.setCurrentIndex(idx)
        for i, btn in enumerate(self.nav_buttons):
            btn.setProperty("active", i == idx)
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def _toggle_console(self) -> None:
        self.console_output.setVisible(not self.console_output.isVisible())

    def append_console_log(self, cmd: str, rc: int, output: str) -> None:
        self._console_log_signal.emit(cmd, rc, output)

    def _append_console_log_ui(self, cmd: str, rc: int, output: str) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        self.console_output.append(f"[{stamp}] (RC={rc}) $ {cmd}\\n    {output}")

    def start_deep_scan(self) -> None:
        self.scan_btn.setEnabled(False)
        worker = FunctionWorker(self.scanner.run_full_scan)
        worker.signals.finished.connect(self._on_scan_finished)
        worker.signals.error.connect(self._on_worker_error)
        self.pool.start(worker)

    def _on_scan_finished(self, report: ScanReport) -> None:
        self.report = report
        self.scan_btn.setEnabled(True)
        self.health_label.setText(f"Bluetooth Health Index: {report.health_score} / 100")

        self.kpi_labels["active"].setText(
            str(sum(1 for d in report.devices if d.status in (DeviceStatus.ACTIVE, DeviceStatus.PROTECTED_HID)))
        )
        self.kpi_labels["ghosts"].setText(str(sum(1 for d in report.devices if d.status == DeviceStatus.GHOST)))
        self.kpi_labels["com"].setText(str(sum(1 for c in report.com_ports if c.is_orphaned_blocked)))
        self.kpi_labels["audio"].setText(str(sum(1 for d in report.devices if d.is_orphan_audio)))
        self.kpi_labels["errors"].setText(
            str(sum(1 for d in report.devices if d.problem_code not in (0, 45)) + len(report.event_logs))
        )

        self._refresh_device_table()
        self._refresh_com_matrix()
        self._refresh_stack_tables()
        self._refresh_events()

        if report.warnings:
            QMessageBox.information(self, "Systemhinweise", "\\n".join(report.warnings))

    def _on_worker_error(self, message: str) -> None:
        self.scan_btn.setEnabled(True)
        QMessageBox.warning(self, "Fehler", message)

    def _refresh_device_table(self) -> None:
        if not self.report:
            return
        q = self.search_input.text().strip().lower()
        filtered = [
            d
            for d in self.report.devices
            if not q or q in d.friendly_name.lower() or q in d.mac_address.lower() or q in d.instance_id.lower()
        ]
        self.device_table.setRowCount(len(filtered))
        for row, dev in enumerate(filtered):
            chk = QTableWidgetItem()
            chk.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled)
            chk.setCheckState(Qt.CheckState.Checked if dev.status == DeviceStatus.GHOST else Qt.CheckState.Unchecked)
            chk.setData(Qt.ItemDataRole.UserRole, dev.instance_id)
            self.device_table.setItem(row, 0, chk)
            self.device_table.setItem(row, 1, QTableWidgetItem(dev.friendly_name))
            self.device_table.setItem(row, 2, QTableWidgetItem(dev.device_class))
            self.device_table.setItem(row, 3, QTableWidgetItem(dev.mac_address))
            st_item = QTableWidgetItem(dev.status.value)
            color = "#22C55E" if dev.status == DeviceStatus.ACTIVE else ("#3B82F6" if dev.status == DeviceStatus.PROTECTED_HID else "#EF4444")
            st_item.setForeground(QColor(color))
            self.device_table.setItem(row, 4, st_item)
            self.device_table.setItem(row, 5, QTableWidgetItem(f"Code {dev.problem_code}"))

    def _update_inspector(self) -> None:
        if not self.report:
            return
        rows = self.device_table.selectionModel().selectedRows()
        if not rows:
            return
        inst_id = self.device_table.item(rows[0].row(), 0).data(Qt.ItemDataRole.UserRole)
        dev = next((d for d in self.report.devices if d.instance_id == inst_id), None)
        if not dev:
            return
        info = get_problem_info(dev.problem_code)
        self.inspector.setPlainText(
            f"Name:        {dev.friendly_name}\\n"
            f"Instance-ID: {dev.instance_id}\\n"
            f"Hardware-ID: {dev.hardware_id}\\n"
            f"MAC-Adresse: {dev.mac_address}\\n"
            f"Klasse:      {dev.device_class} ({dev.class_guid})\\n"
            f"Problemcode: {info.title}\\n"
            f"Ursache:     {info.cause}\\n"
            f"Playbook:    {info.playbook_summary}"
        )

    def _refresh_com_matrix(self) -> None:
        if not self.report:
            return
        while self.com_grid.count():
            item = self.com_grid.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        for idx, port in enumerate(self.report.com_ports[:64]):
            lbl = QLabel(f"COM{port.port_number}")
            lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            bg = "#131B2A"
            if port.is_orphaned_blocked:
                bg = "#7F1D1D"
            elif port.is_active_serialcomm:
                bg = "#14532D"
            elif port.is_reserved_comdb:
                bg = "#78350F"
            lbl.setStyleSheet(f"background:{bg}; border:1px solid #26334B; padding:5px; border-radius:4px;")
            self.com_grid.addWidget(lbl, idx // 16, idx % 16)

    def _refresh_stack_tables(self) -> None:
        if not self.report:
            return
        self.service_table.setRowCount(len(self.report.services))
        for r, s in enumerate(self.report.services):
            self.service_table.setItem(r, 0, QTableWidgetItem(s.name))
            self.service_table.setItem(r, 1, QTableWidgetItem(s.display_name))
            self.service_table.setItem(r, 2, QTableWidgetItem(s.state))
            self.service_table.setItem(r, 3, QTableWidgetItem(s.start_type))

        self.driver_table.setRowCount(len(self.report.drivers))
        for r, d in enumerate(self.report.drivers):
            self.driver_table.setItem(r, 0, QTableWidgetItem(d.published_name))
            self.driver_table.setItem(r, 1, QTableWidgetItem(d.original_name))
            self.driver_table.setItem(r, 2, QTableWidgetItem(d.provider))
            self.driver_table.setItem(r, 3, QTableWidgetItem(d.version))
            self.driver_table.setItem(r, 4, QTableWidgetItem("Veraltet" if d.is_outdated_duplicate else "Aktiv"))

    def _refresh_events(self) -> None:
        if not self.report:
            return
        self.event_table.setRowCount(len(self.report.event_logs))
        for r, e in enumerate(self.report.event_logs):
            self.event_table.setItem(r, 0, QTableWidgetItem(e.timestamp))
            self.event_table.setItem(r, 1, QTableWidgetItem(e.source))
            self.event_table.setItem(r, 2, QTableWidgetItem(str(e.event_id)))
            self.event_table.setItem(r, 3, QTableWidgetItem(e.message[:140]))

    def run_recommended_cleanup(self) -> None:
        if not self.report:
            return
        dry = self.dry_run_cb.isChecked()
        ghosts = [d for d in self.report.devices if d.status == DeviceStatus.GHOST]
        removed, skipped = self.cleaner.remove_pnp_devices(ghosts, self.unlocked_hid_ids, self.report, dry_run=dry)
        freed = self.cleaner.release_orphaned_com_ports(self.report.com_ports, self.report.comdb_raw, self.report, dry_run=dry)
        QMessageBox.information(
            self,
            "Tiefenbereinigung",
            f"Modus: {'DRY-RUN' if dry else 'LIVE'}\\nEntfernte PnP-Ghosts: {removed}\\nFreigegebene COM-Ports: {len(freed)}\\nGeschützte HID übersprungen: {skipped}",
        )
        if not dry:
            self.start_deep_scan()

    def _clean_selected_devices(self) -> None:
        if not self.report:
            return
        selected_ids: set[str] = set()
        for r in range(self.device_table.rowCount()):
            item = self.device_table.item(r, 0)
            if item and item.checkState() == Qt.CheckState.Checked:
                selected_ids.add(item.data(Qt.ItemDataRole.UserRole))
        targets = [d for d in self.report.devices if d.instance_id in selected_ids]
        removed, skipped = self.cleaner.remove_pnp_devices(targets, self.unlocked_hid_ids, self.report, dry_run=self.dry_run_cb.isChecked())
        QMessageBox.information(self, "Bereinigung", f"Verarbeitet: {removed} (Geschützt übersprungen: {skipped})")

    def _run_preset(self, preset: str) -> None:
        if not self.report:
            return
        dry = self.dry_run_cb.isChecked()
        if preset == "pairing":
            self.cleaner.restart_service_sequence(["DeviceAssociationService", "bthserv"], dry_run=dry)
        elif preset == "audio":
            audio_ghosts = [d for d in self.report.devices if d.is_orphan_audio]
            self.cleaner.remove_pnp_devices(audio_ghosts, self.unlocked_hid_ids, self.report, dry_run=dry)
            self.cleaner.restart_service_sequence(["bthserv", "BthAvctpSvc", "BTAGService", "Audiosrv"], dry_run=dry)
        elif preset == "com":
            self.cleaner.release_orphaned_com_ports(self.report.com_ports, self.report.comdb_raw, self.report, dry_run=dry)
        if not dry:
            self.start_deep_scan()

    def _run_troubleshooter_all(self) -> None:
        if not self.report:
            return
        dry = self.dry_run_cb.isChecked()
        faulty = [d for d in self.report.devices if d.problem_code not in (0, 45)]
        for dev in faulty:
            plan = self.troubleshooter.build_plan(dev)
            self.troubleshooter.execute_plan(plan, dry_run=dry)
        if not dry:
            self.start_deep_scan()

    def _reset_stack(self) -> None:
        ans = QMessageBox.warning(
            self,
            "Bluetooth-Stack neu starten",
            "Aktive Bluetooth-Peripheriegeräte (Maus/Tastatur/Audio) werden kurzzeitig getrennt. Fortfahren?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if ans == QMessageBox.StandardButton.Yes:
            self.cleaner.restart_service_sequence(
                ["bthserv", "BthAvctpSvc", "BTAGService", "DeviceAssociationService", "Audiosrv"], dry_run=self.dry_run_cb.isChecked()
            )

    def _open_backup_dir(self) -> None:
        bak_dir = resolve_sanizer_data_root() / "backups"
        bak_dir.mkdir(parents=True, exist_ok=True)
        if sys.platform == "win32":
            os.startfile(str(bak_dir))  # type: ignore[attr-defined]

    def _build_standalone_exe(self) -> None:
        self.build_exe_btn.setEnabled(False)
        self.build_exe_btn.setText(".exe wird kompiliert...")
        self.console_output.setVisible(True)
        worker = FunctionWorker(self.exe_builder.build_standalone_exe, True)
        worker.signals.finished.connect(self._on_exe_build_finished)
        worker.signals.error.connect(self._on_exe_build_error)
        self.pool.start(worker)

    def _on_exe_build_finished(self, res: ExeBuildResult) -> None:
        self.build_exe_btn.setEnabled(not ExePackageBuilder.is_frozen_executable())
        self.build_exe_btn.setText("Standalone .exe erstellen (PyInstaller)")
        if res.success:
            QMessageBox.information(self, "Windows-.exe erstellt", res.message)
            if res.exe_path and res.exe_path.parent.exists() and sys.platform == "win32":
                os.startfile(str(res.exe_path.parent))  # type: ignore[attr-defined]
        else:
            QMessageBox.warning(self, ".exe-Build fehlgeschlagen", res.message)

    def _on_exe_build_error(self, message: str) -> None:
        self.build_exe_btn.setEnabled(not ExePackageBuilder.is_frozen_executable())
        self.build_exe_btn.setText("Standalone .exe erstellen (PyInstaller)")
        QMessageBox.warning(self, ".exe-Build Fehler", message)
`;

export const MAIN_PY = `"""
BT-Sanitizer Pro — Einstiegspunkt mit Windows Named Mutex (Single-Instance),
CLI-Flags (--tray, --auto-optimize, --uninstall-cleanup, --help) und UAC-Elevation-Check.
"""
from __future__ import annotations

import argparse
import ctypes
import sys

from PySide6.QtWidgets import QApplication, QMessageBox

from core.cleaner import run_uninstall_cleanup
from core.scanner import is_user_admin
from ui.main_window import MainWindow

ERROR_ALREADY_EXISTS = 183


def acquire_single_instance_mutex() -> int | None:
    if sys.platform != "win32":
        return 1
    handle = ctypes.windll.kernel32.CreateMutexW(None, False, "Global\\\\SanizerAutoGuardSingleInstance")
    if ctypes.windll.kernel32.GetLastError() == ERROR_ALREADY_EXISTS:
        return None
    return int(handle)


def request_uac_elevation() -> bool:
    """Startet die Anwendung sauber mit Windows-UAC-Prompt als Administrator neu."""
    if sys.platform != "win32":
        return False
    params = " ".join(f'"{arg}"' for arg in sys.argv)
    ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
    return int(ret) > 32


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="sanizer",
        description="BT-Sanitizer Pro — Wissenschaftliches Windows-Bluetooth-Diagnose-, Auto-Fix- & Hardening-Tool",
    )
    parser.add_argument("--tray", action="store_true", help="Minimiert im System-Tray starten")
    parser.add_argument("--auto-optimize", action="store_true", help="Fuehrt SAFE_AUTO beim Start aus")
    parser.add_argument("--uninstall-cleanup", action="store_true", help="Entfernt Task \\\\SanizerAutoGuard und App-Logs/Config")
    parser.add_argument("--remove-backups", action="store_true", help="Loescht zusammen mit --uninstall-cleanup auch Backups")
    args = parser.parse_args()

    if args.uninstall_cleanup:
        print(run_uninstall_cleanup(remove_backups=args.remove_backups))
        return 0

    mutex_handle = acquire_single_instance_mutex()
    if mutex_handle is None:
        return 0

    app = QApplication(sys.argv)
    app.setApplicationName("BT-Sanitizer Pro")
    app.setOrganizationName("Tiktakticus")
    app.setQuitOnLastWindowClosed(False)

    if sys.platform == "win32" and not is_user_admin():
        choice = QMessageBox.question(
            None,
            "Administratorrechte erforderlich (UAC)",
            "BT-Sanitizer Pro benötigt Administratorrechte für SetupAPI/PnP-Entfernungen, "
            "ComDB-Freigaben und Dienst-Neustarts.\\n\\n"
            "Möchten Sie jetzt mit UAC-Elevation neu starten?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if choice == QMessageBox.StandardButton.Yes and request_uac_elevation():
            return 0

    window = MainWindow(start_in_tray=args.tray, auto_optimize=args.auto_optimize)
    if not args.tray:
        window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
`;

export const UAC_MANIFEST_XML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.0.0.0" processorArchitecture="*" name="Tiktakticus.BTSanitizerPro" type="win32"/>
  <description>BT-Sanitizer Pro - Wissenschaftliches Windows-Bluetooth-Diagnose- und Bereinigungstool</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
`;

export const BT_SANITIZER_PRO_SPEC = `# -*- mode: python ; coding: utf-8 -*-
# BT-Sanitizer Pro — PyInstaller Spec-Datei für die komplette Windows-.exe (One-File + UAC-Manifest)

from PyInstaller.utils.hooks import collect_submodules

hidden_modules = (
    collect_submodules("core")
    + collect_submodules("ui")
    + [
        "core.models",
        "core.scanner",
        "core.cleaner",
        "core.troubleshooter",
        "core.exe_builder",
        "ui.styles",
        "ui.main_window",
    ]
)

a = Analysis(
    ["main.py"],
    pathex=["."],
    binaries=[],
    datas=[("uac_manifest.xml", ".")],
    hiddenimports=hidden_modules,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="BT-Sanitizer-Pro",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    manifest="uac_manifest.xml",
)
`;

export const BUILD_EXE_BAT = `@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

echo ====================================================================
echo   BT-Sanitizer Pro - Komplettes Programm als .exe erstellen
echo ====================================================================
echo.

set "PY_CMD="
where py >nul 2>&1 && (
    py -3.11 -c "import sys" >nul 2>&1 && set "PY_CMD=py -3.11"
    if not defined PY_CMD (
        py -3 -c "import sys; assert sys.version_info >= (3, 11)" >nul 2>&1 && set "PY_CMD=py -3"
    )
)
if not defined PY_CMD (
    where python >nul 2>&1 && (
        python -c "import sys; assert sys.version_info >= (3, 11)" >nul 2>&1 && set "PY_CMD=python"
    )
)

if not defined PY_CMD (
    echo [FEHLER] Python 3.11 oder neuer (64-Bit) wurde nicht gefunden.
    echo Bitte installieren Sie Python 3.11+ von https://www.python.org/downloads/windows/
    echo und aktivieren Sie beim Setup "Add python.exe to PATH".
    pause
    exit /b 1
)

echo [1/4] Verwende Python: %PY_CMD%
if not exist ".venv\\Scripts\\python.exe" (
    echo [2/4] Erstelle virtuelle Umgebung (.venv)...
    %PY_CMD% -m venv .venv
    if errorlevel 1 (
        echo [FEHLER] Konnte .venv nicht erstellen.
        pause
        exit /b 1
    )
) else (
    echo [2/4] Vorhandene .venv wird verwendet.
)

echo [3/4] Installiere PySide6 ^& PyInstaller...
".venv\\Scripts\\python.exe" -m pip install --upgrade pip >nul
".venv\\Scripts\\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
    echo [FEHLER] Paket-Installation fehlgeschlagen.
    pause
    exit /b 1
)

echo [4/4] Kompiliere komplettes Programm via bt_sanitizer_pro.spec...
".venv\\Scripts\\python.exe" -m PyInstaller --noconfirm --clean bt_sanitizer_pro.spec
if errorlevel 1 (
    echo [FEHLER] PyInstaller-Kompilierung fehlgeschlagen.
    pause
    exit /b 1
)

if exist "dist\\BT-Sanitizer-Pro.exe" (
    echo.
    echo ====================================================================
    echo   FERTIG: dist\\BT-Sanitizer-Pro.exe wurde erfolgreich erstellt!
    echo   Hinweis: Die .exe fordert beim Start automatisch UAC-Adminrechte an.
    echo ====================================================================
    explorer.exe "%~dp0dist"
    pause
    exit /b 0
)

echo [FEHLER] dist\\BT-Sanitizer-Pro.exe wurde nicht erzeugt.
pause
exit /b 1
`;

export const BUILD_EXE_PS1 = `#requires -Version 5.1
<#
.SYNOPSIS
  Erstellt das gesamte BT-Sanitizer Pro Programm als eigenständige Windows-.exe
  mit eingebettetem UAC-Administrator-Manifest (dist\\BT-Sanitizer-Pro.exe).
#>
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

Write-Host "=== BT-Sanitizer Pro: Standalone-.exe-Build ===" -ForegroundColor Cyan

function Resolve-Python311 {
    $candidates = @(
        @("py", "-3.11"),
        @("py", "-3"),
        @("python")
    )
    foreach ($cand in $candidates) {
        $exe = $cand[0]
        $args = @()
        if ($cand.Count -gt 1) { $args = $cand[1..($cand.Count - 1)] }
        if (Get-Command $exe -ErrorAction SilentlyContinue) {
            try {
                & $exe @args -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" 2>$null
                if ($LASTEXITCODE -eq 0) {
                    return ,$cand
                }
            } catch {}
        }
    }
    throw "Python 3.11 oder neuer wurde nicht gefunden. Bitte Python 3.11+ installieren."
}

$pyCmd = Resolve-Python311
$pyExe = $pyCmd[0]
$pyArgs = if ($pyCmd.Count -gt 1) { $pyCmd[1..($pyCmd.Count - 1)] } else { @() }

if (-not (Test-Path ".venv\\Scripts\\python.exe")) {
    Write-Host "[1/3] Erstelle virtuelle Umgebung (.venv)..."
    & $pyExe @pyArgs -m venv .venv
}

$venvPy = Join-Path $PSScriptRoot ".venv\\Scripts\\python.exe"
Write-Host "[2/3] Installiere PySide6 & PyInstaller..."
& $venvPy -m pip install --upgrade pip | Out-Null
& $venvPy -m pip install -r requirements.txt

Write-Host "[3/3] Kompiliere BT-Sanitizer-Pro.exe via bt_sanitizer_pro.spec..."
& $venvPy -m PyInstaller --noconfirm --clean bt_sanitizer_pro.spec

$outExe = Join-Path $PSScriptRoot "dist\\BT-Sanitizer-Pro.exe"
if (-not (Test-Path $outExe)) {
    throw "Build beendet, aber dist\\BT-Sanitizer-Pro.exe fehlt."
}

$info = Get-Item $outExe
$hash = (Get-FileHash $outExe -Algorithm SHA256).Hash
Write-Host ""
Write-Host ("FERTIG: {0} ({1:N2} MB)" -f $outExe, ($info.Length / 1MB)) -ForegroundColor Green
Write-Host ("SHA-256: {0}" -f $hash) -ForegroundColor DarkGray
`;

export const README_BUILD_MD = `# BT-Sanitizer Pro — Lokaler Start & 1-Klick Windows-.exe-Build

## 1. Voraussetzungen (Windows 10 / 11)
- Python 3.11 oder neuer (64-Bit, mit Option *Add python.exe to PATH*)
- Administratorrechte (UAC) für SetupAPI-/PnP-, ComDB- und Dienst-Aktionen

## 2. Komplettes Programm direkt als .exe erstellen (1-Klick)
1. Entpacken Sie das heruntergeladene ZIP-Archiv in einen lokalen Ordner (z. B. \`C:\\Tools\\bt-sanitizer-pro\`).
2. Starten Sie **` + '`build_exe.bat`' + `** per Doppelklick (oder in PowerShell **` + '`.\\build_exe.ps1`' + `**).
3. Das Skript erstellt automatisch \`.venv\`, installiert \`PySide6\` sowie \`PyInstaller\` und kompiliert über \`bt_sanitizer_pro.spec\` alle Module (\`main.py\`, \`core/*\`, \`ui/*\`, \`uac_manifest.xml\`) zu einer einzigen ausführbaren Datei:
   - Ausgabe: \`dist\\BT-Sanitizer-Pro.exe\`
   - Eingebettetes UAC-Manifest: \`requireAdministrator\` (fordert beim Doppelklick automatisch Adminrechte an)

## 3. Alternativ: Manuell ausführen oder aus der App kompilieren
\`\`\`powershell
python -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
pip install -r requirements.txt

# Entweder direkt starten (enthält unter "Forensik & Backups" ebenfalls den .exe-Builder-Button):
python main.py

# Oder direkt über die Spec-Datei als .exe kompilieren:
pyinstaller --noconfirm --clean bt_sanitizer_pro.spec
\`\`\`
`;

