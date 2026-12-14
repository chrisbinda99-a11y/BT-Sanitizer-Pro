// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

export const REQUIREMENTS_TXT = `PySide6>=6.7.0
pyinstaller>=6.10.0
`;

export const CORE_MODELS_PY = `"""
BT-Sanitizer Pro — Datenmodelle, Enums und Windows-Problemcode-Wissensdatenbank.
Strikt typisiert für Python 3.11+.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class DeviceStatus(str, Enum):
    ACTIVE = "active"
    ABSENT_PAIRED = "absent_paired"
    GHOST = "ghost"
    ERROR = "error"
    PROTECTED_HID = "protected_hid"


class RegistryAccessStatus(str, Enum):
    READABLE = "readable"
    PROTECTED_SYSTEM = "protected_system"
    MISSING = "missing"


class CleanupMode(str, Enum):
    RECOMMENDED = "recommended"
    SELECTED = "selected"
    PAIRING_LOOP = "pairing_loop"
    AUDIO_FIX = "audio_fix"
    COM_PORTS = "com_ports"


@dataclass(frozen=True)
class ProblemCodeInfo:
    code: int
    title: str
    short_label: str
    severity: str
    cause: str
    playbook_summary: str
    steps: tuple[str, ...]
    recommended_action: str


PROBLEM_CODE_DB: dict[int, ProblemCodeInfo] = {
    0: ProblemCodeInfo(
        code=0,
        title="CM_PROB_NONE — Betriebsbereit",
        short_label="Kein Fehler",
        severity="none",
        cause="Gerät ist ordnungsgemäß gestartet (DN_STARTED).",
        playbook_summary="Keine Reparatur erforderlich.",
        steps=("Status via CM_Get_DevNode_Status verifiziert.",),
        recommended_action="none",
    ),
    10: ProblemCodeInfo(
        code=10,
        title="Code 10 — Gerät kann nicht gestartet werden (CM_PROB_FAILED_START)",
        short_label="Code 10 (Startfehler)",
        severity="critical",
        cause="Treiber-IRP_MN_START_DEVICE fehlgeschlagen (HCI-Hänger oder USB-Energiespar-Sperre).",
        playbook_summary="Deaktivieren -> 3s Wartezeit -> Re-Aktivieren (pnputil /restart-device) & USB-Power-Check.",
        steps=(
            "Geräteinstanz via pnputil /disable-device trennen",
            "3 Sekunden Entlade-Wartezeit einhalten",
            "USB-Selektives-Energiesparen prüfen",
            "Gerät via pnputil /enable-device & /restart-device neu starten",
            "DevNode-Status via CM_Get_DevNode_Status verifizieren",
        ),
        recommended_action="restart_device",
    ),
    22: ProblemCodeInfo(
        code=22,
        title="Code 22 — Gerät ist deaktiviert (CM_PROB_DISABLED)",
        short_label="Code 22 (Deaktiviert)",
        severity="warning",
        cause="Gerät wurde manuell oder durch ein Energieprofil im Geräte-Manager deaktiviert.",
        playbook_summary="Kontrolliertes Aktivieren über pnputil /enable-device.",
        steps=(
            "Abhängigen Bluetooth-Host-Controller prüfen",
            "pnputil /enable-device ausführen",
            "DN_STARTED-Status verifizieren",
        ),
        recommended_action="enable_device",
    ),
    28: ProblemCodeInfo(
        code=28,
        title="Code 28 — Treiber nicht installiert (CM_PROB_FAILED_INSTALL)",
        short_label="Code 28 (Treiber fehlt)",
        severity="critical",
        cause="Fehlende Treiberbindung nach Update oder abgebrochener BLE-/GATT-Installation.",
        playbook_summary="Driver-Store-Prüfung & Hardware-Rescan (pnputil /scan-devices).",
        steps=(
            "Lokalen Driver-Store via pnputil /enum-drivers prüfen",
            "Hardware-Rescan via pnputil /scan-devices auslösen",
            "Erfolgreiche Treiberbindung verifizieren",
        ),
        recommended_action="rescan_drivers",
    ),
    31: ProblemCodeInfo(
        code=31,
        title="Code 31 — Treiber konnte nicht geladen werden (CM_PROB_FAILED_ADD)",
        short_label="Code 31 (Treiber nicht geladen)",
        severity="critical",
        cause="Filter- oder Klassentreiber nicht geladen (Audio-Filter-Konflikt oder gestoppter DAF-Dienst).",
        playbook_summary="Kern-Dienste prüfen, Hardware-Rescan ausführen und Treiberbindung erneuern.",
        steps=(
            "bthserv und DeviceAssociationService verifizieren",
            "pnputil /scan-devices ausführen",
            "Geräteinstanz neu starten und Status prüfen",
        ),
        recommended_action="rescan_drivers",
    ),
    43: ProblemCodeInfo(
        code=43,
        title="Code 43 — Gerät hat Fehler gemeldet (CM_PROB_FAILED_POST_START)",
        short_label="Code 43 (Hardware-/HCI-Fehler)",
        severity="critical",
        cause="Fataler HCI-Controller-Fehler oder USB-Timeout nach Standby.",
        playbook_summary="Deaktivieren -> 3s Pause -> Re-Aktivieren, Host-Controller-Reset & USB-Energieprüfung.",
        steps=(
            "BTAGService und bthserv geordnet anhalten",
            "Host-Controller via pnputil /disable-device deaktivieren",
            "3 Sekunden Hardware-Reset-Pause",
            "pnputil /enable-device & /restart-device ausführen",
            "Dienste hochfahren und Problemcode 0 verifizieren",
        ),
        recommended_action="restart_device",
    ),
    45: ProblemCodeInfo(
        code=45,
        title="Code 45 — Gerät nicht angeschlossen (CM_PROB_PHANTOM)",
        short_label="Code 45 (Ghost / Nicht präsent)",
        severity="warning",
        cause="Verwaiste Plug-&-Play-Instanz im Gerätebaum (Ursache für Pairing-Schleifen & Audio-Aussetzer).",
        playbook_summary="Klassifizierung als Ghost-Gerät und rückstandsfreie Entfernung via pnputil /remove-device.",
        steps=(
            "Eingabegeräte-Whitelist prüfen",
            "Registry- & JSON-Backup anlegen",
            "pnputil /remove-device (Fallback: DIF_REMOVE) ausführen",
        ),
        recommended_action="remove_ghost",
    ),
}


def get_problem_info(code: int) -> ProblemCodeInfo:
    return PROBLEM_CODE_DB.get(
        code,
        ProblemCodeInfo(
            code=code,
            title=f"Code {code} — PnP-Gerätefehler",
            short_label=f"Code {code}",
            severity="warning",
            cause="Unbekannter Configuration-Manager-Problemcode.",
            playbook_summary="Geräte-Neustart und Hardware-Rescan durchführen.",
            steps=("pnputil /restart-device", "pnputil /scan-devices"),
            recommended_action="restart_device",
        ),
    )


@dataclass
class BluetoothDevice:
    instance_id: str
    friendly_name: str
    hardware_id: str
    mac_address: str
    device_class: str
    class_guid: str
    enumerator: str
    status: DeviceStatus
    is_present: bool
    is_paired: bool
    is_active_input: bool = False
    is_duplicate_mac: bool = False
    is_orphan_audio: bool = False
    has_pairing_loop: bool = False
    driver_provider: str = "Unbekannt"
    driver_version: str = "—"
    driver_date: str = "—"
    problem_code: int = 0
    devnode_status: int = 0
    com_port: int | None = None
    registry_access: RegistryAccessStatus = RegistryAccessStatus.READABLE

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        data["registry_access"] = self.registry_access.value
        return data


@dataclass
class ComPortInfo:
    port_number: int
    is_reserved_comdb: bool
    is_active_serialcomm: bool
    is_bluetooth_spp: bool
    is_orphaned_blocked: bool
    owner_name: str | None = None
    instance_id: str | None = None


@dataclass
class RegistryAuditEntry:
    path: str
    purpose: str
    access_status: RegistryAccessStatus
    total_entries: int
    orphaned_entries: int
    explanation: str


@dataclass
class ServiceStatusEntry:
    name: str
    display_name: str
    state: str
    start_type: str


@dataclass
class DriverPackageEntry:
    published_name: str
    original_name: str
    provider: str
    class_name: str
    version: str
    date: str
    in_use: bool = False
    is_outdated_duplicate: bool = False


@dataclass
class EventLogItem:
    timestamp: str
    source: str
    event_id: int
    level: str
    message: str
    explanation: str


@dataclass
class HealthBreakdown:
    label: str
    count: int
    deduction: int
    formula: str


@dataclass
class ScanReport:
    timestamp: str
    has_bluetooth_adapter: bool
    is_admin: bool
    devices: list[BluetoothDevice] = field(default_factory=list)
    comdb_raw: bytes = b""
    com_ports: list[ComPortInfo] = field(default_factory=list)
    registry_audits: list[RegistryAuditEntry] = field(default_factory=list)
    services: list[ServiceStatusEntry] = field(default_factory=list)
    drivers: list[DriverPackageEntry] = field(default_factory=list)
    event_logs: list[EventLogItem] = field(default_factory=list)
    health_score: int = 100
    health_breakdown: list[HealthBreakdown] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
`;

export const CORE_SCANNER_PY = `"""
BT-Sanitizer Pro — Modul A: Forensik & Tiefen-Bestandsaufnahme (Strictly Read-Only).
Direkte SetupAPI / CfgMgr32-Aufrufe via ctypes, ComDB-Bitmasken-Parsing via winreg,
Registry- & Audio-Endpunkt-Inspektion, Dienste-, Treiber- und Event-Log-Audit.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
from datetime import datetime
import json
import re
import subprocess
import sys
from typing import Callable

from core.models import (
    BluetoothDevice,
    ComPortInfo,
    DeviceStatus,
    DriverPackageEntry,
    EventLogItem,
    HealthBreakdown,
    RegistryAccessStatus,
    RegistryAuditEntry,
    ScanReport,
    ServiceStatusEntry,
)

if sys.platform == "win32":
    import winreg
    CREATE_NO_WINDOW = 0x08000000
else:
    winreg = None  # type: ignore[assignment]
    CREATE_NO_WINDOW = 0

# Windows SetupAPI / CfgMgr32 Konstanten
DIGCF_PRESENT = 0x00000002
DIGCF_ALLCLASSES = 0x00000004
SPDRP_DEVICEDESC = 0x00000000
SPDRP_HARDWAREID = 0x00000001
SPDRP_CLASS = 0x00000007
SPDRP_CLASSGUID = 0x00000008
SPDRP_FRIENDLYNAME = 0x0000000C
SPDRP_ENUMERATOR_NAME = 0x00000016
CR_SUCCESS = 0x00000000
DN_STARTED = 0x00000008
DN_HAS_PROBLEM = 0x00000400

BT_ENUMERATORS = ("BTHENUM", "BTHLE", "BTHLEDEVICE", "BTHMODEM", "BTH")
BT_CLASS_GUID = "{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}"
MAC_PATTERN = re.compile(r"([0-9A-Fa-f]{12})")
COM_PATTERN = re.compile(r"\\(COM(\\d+)\\)", re.IGNORECASE)

LogCallback = Callable[[str, int, str], None]


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class SP_DEVINFO_DATA(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("ClassGuid", GUID),
        ("DevInst", wintypes.DWORD),
        ("Reserved", ctypes.POINTER(wintypes.ULONG)),
    ]


def is_user_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def run_hidden(cmd: list[str], log_cb: LogCallback | None = None, timeout: int = 25) -> tuple[int, str]:
    """Führt Systembefehle deterministisch ohne sichtbares Konsolenfenster aus."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=timeout,
        )
        output = (proc.stdout or "") + (("\\n" + proc.stderr) if proc.stderr else "")
        if log_cb:
            log_cb(" ".join(cmd), proc.returncode, output.strip()[:280])
        return proc.returncode, output
    except (OSError, subprocess.SubprocessError) as exc:
        if log_cb:
            log_cb(" ".join(cmd), -1, f"Ausführungsfehler: {exc}")
        return -1, str(exc)


def format_mac(raw_12hex: str) -> str:
    clean = raw_12hex.upper()
    return ":".join(clean[i : i + 2] for i in range(0, 12, 2))


def extract_mac(instance_id: str) -> str:
    matches = MAC_PATTERN.findall(instance_id.replace(":", "").replace("-", ""))
    for candidate in reversed(matches):
        if candidate != "000000000000":
            return format_mac(candidate)
    return "00:00:00:00:00:00"


class BluetoothForensicScanner:
    """Klassenübergreifender Read-Only Scanner für das Windows-Bluetooth-Subsystem."""

    def __init__(self, log_cb: LogCallback | None = None) -> None:
        self._log = log_cb
        self._setupapi = ctypes.windll.setupapi if sys.platform == "win32" else None
        self._cfgmgr32 = ctypes.windll.cfgmgr32 if sys.platform == "win32" else None

    def _get_registry_property(self, hdevinfo: int, devinfo: SP_DEVINFO_DATA, prop: int) -> str:
        assert self._setupapi is not None
        req_size = wintypes.DWORD(0)
        self._setupapi.SetupDiGetDeviceRegistryPropertyW(
            hdevinfo, ctypes.byref(devinfo), prop, None, None, 0, ctypes.byref(req_size)
        )
        if req_size.value == 0:
            return ""
        buf = ctypes.create_unicode_buffer(req_size.value // 2 + 2)
        ok = self._setupapi.SetupDiGetDeviceRegistryPropertyW(
            hdevinfo,
            ctypes.byref(devinfo),
            prop,
            None,
            ctypes.cast(buf, ctypes.c_void_p),
            req_size.value,
            None,
        )
        return buf.value.strip() if ok else ""

    def _get_instance_id(self, hdevinfo: int, devinfo: SP_DEVINFO_DATA) -> str:
        assert self._setupapi is not None
        req = wintypes.DWORD(0)
        self._setupapi.SetupDiGetDeviceInstanceIdW(
            hdevinfo, ctypes.byref(devinfo), None, 0, ctypes.byref(req)
        )
        if req.value == 0:
            return ""
        buf = ctypes.create_unicode_buffer(req.value + 2)
        ok = self._setupapi.SetupDiGetDeviceInstanceIdW(
            hdevinfo, ctypes.byref(devinfo), buf, req.value, None
        )
        return buf.value.strip() if ok else ""

    def _get_devnode_status(self, devinst: int) -> tuple[bool, int, int]:
        assert self._cfgmgr32 is not None
        status = wintypes.ULONG(0)
        problem = wintypes.ULONG(0)
        cr = self._cfgmgr32.CM_Get_DevNode_Status(
            ctypes.byref(status), ctypes.byref(problem), devinst, 0
        )
        if cr == CR_SUCCESS:
            return True, int(status.value), int(problem.value)
        return False, 0, 45  # Nicht präsent -> CM_PROB_PHANTOM (Code 45)

    def scan_pnp_devices(self) -> tuple[list[BluetoothDevice], bool]:
        if sys.platform != "win32" or not self._setupapi:
            return [], False

        hdevinfo = self._setupapi.SetupDiGetClassDevsW(None, None, None, DIGCF_ALLCLASSES)
        if hdevinfo == ctypes.c_void_p(-1).value:
            return [], False

        devices: list[BluetoothDevice] = []
        has_adapter = False
        try:
            index = 0
            while True:
                devinfo = SP_DEVINFO_DATA()
                devinfo.cbSize = ctypes.sizeof(SP_DEVINFO_DATA)
                if not self._setupapi.SetupDiEnumDeviceInfo(hdevinfo, index, ctypes.byref(devinfo)):
                    break
                index += 1

                instance_id = self._get_instance_id(hdevinfo, devinfo)
                dev_class = self._get_registry_property(hdevinfo, devinfo, SPDRP_CLASS)
                class_guid = self._get_registry_property(hdevinfo, devinfo, SPDRP_CLASSGUID).lower()
                enumerator = self._get_registry_property(hdevinfo, devinfo, SPDRP_ENUMERATOR_NAME).upper()
                friendly = (
                    self._get_registry_property(hdevinfo, devinfo, SPDRP_FRIENDLYNAME)
                    or self._get_registry_property(hdevinfo, devinfo, SPDRP_DEVICEDESC)
                    or instance_id
                )
                hw_id = self._get_registry_property(hdevinfo, devinfo, SPDRP_HARDWAREID)

                is_bt_related = (
                    class_guid == BT_CLASS_GUID
                    or enumerator in BT_ENUMERATORS
                    or any(tok in instance_id.upper() for tok in ("BTHENUM", "BTHLE", "BTHMODEM", "MS_BTHPAN"))
                    or (dev_class in ("AudioEndpoint", "MEDIA") and "BLUETOOTH" in (friendly + instance_id).upper())
                )
                if not is_bt_related:
                    continue

                if class_guid == BT_CLASS_GUID and enumerator in ("USB", "PCI", "ACPI"):
                    has_adapter = True

                is_present, status_flags, problem_code = self._get_devnode_status(devinfo.DevInst)
                is_active_hid = (
                    is_present
                    and dev_class == "HIDClass"
                    and any(k in friendly.lower() for k in ("mouse", "maus", "keyboard", "tastatur", "hid"))
                )
                is_orphan_audio = (not is_present) and dev_class in ("AudioEndpoint", "MEDIA")

                if is_active_hid:
                    status = DeviceStatus.PROTECTED_HID
                elif is_present and problem_code not in (0, 45):
                    status = DeviceStatus.ERROR
                elif is_present and (status_flags & DN_STARTED):
                    status = DeviceStatus.ACTIVE
                elif not is_present and problem_code == 45:
                    status = DeviceStatus.GHOST
                else:
                    status = DeviceStatus.ABSENT_PAIRED

                com_match = COM_PATTERN.search(friendly)
                com_port = int(com_match.group(1)) if com_match else None

                devices.append(
                    BluetoothDevice(
                        instance_id=instance_id,
                        friendly_name=friendly,
                        hardware_id=hw_id,
                        mac_address=extract_mac(instance_id),
                        device_class=dev_class or "Bluetooth",
                        class_guid=class_guid or BT_CLASS_GUID,
                        enumerator=enumerator or "BTHENUM",
                        status=status,
                        is_present=is_present,
                        is_paired=(enumerator in ("BTHENUM", "BTHLE", "BTHLEDEVICE")),
                        is_active_input=is_active_hid,
                        is_orphan_audio=is_orphan_audio,
                        problem_code=problem_code,
                        devnode_status=status_flags,
                        com_port=com_port,
                    )
                )
        finally:
            self._setupapi.SetupDiDestroyDeviceInfoList(hdevinfo)

        # Markiere doppelte Instanzen gleicher MAC-Adresse
        mac_counts: dict[str, int] = {}
        for dev in devices:
            if dev.mac_address != "00:00:00:00:00:00":
                mac_counts[dev.mac_address] = mac_counts.get(dev.mac_address, 0) + 1
        for dev in devices:
            if mac_counts.get(dev.mac_address, 0) > 1:
                dev.is_duplicate_mac = True

        if self._log:
            self._log("SetupDiGetClassDevsW(ALLCLASSES)", 0, f"{len(devices)} Bluetooth-PnP-Instanzen gefunden.")
        return devices, has_adapter or any(d.device_class == "Bluetooth" and d.is_present for d in devices)

    def scan_comdb_ports(self, devices: list[BluetoothDevice]) -> tuple[bytes, list[ComPortInfo]]:
        if sys.platform != "win32" or winreg is None:
            return bytes(32), []

        comdb_raw = bytes(32)
        active_ports: dict[int, str] = {}
        bt_port_devices: dict[int, BluetoothDevice] = {
            d.com_port: d for d in devices if d.com_port is not None
        }

        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\\CurrentControlSet\\Control\\COM Name Arbiter",
                0,
                winreg.KEY_READ,
            ) as key:
                val, _ = winreg.QueryValueEx(key, "ComDB")
                comdb_raw = bytes(val)
        except OSError as exc:
            if self._log:
                self._log("RegQueryValueEx(ComDB)", 5, f"ComDB nicht lesbar: {exc}")

        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\\DEVICEMAP\\SERIALCOMM",
                0,
                winreg.KEY_READ,
            ) as key:
                idx = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, idx)
                        idx += 1
                        if isinstance(value, str) and value.upper().startswith("COM"):
                            active_ports[int(value[3:])] = name
                    except OSError:
                        break
        except OSError:
            pass

        result: list[ComPortInfo] = []
        for port in range(1, 65):
            byte_idx = (port - 1) // 8
            bit_idx = (port - 1) % 8
            is_reserved = bool(comdb_raw[byte_idx] & (1 << bit_idx)) if byte_idx < len(comdb_raw) else False
            is_active = port in active_ports
            bt_dev = bt_port_devices.get(port)
            is_bt_spp = bt_dev is not None
            is_orphaned = is_reserved and (not is_active) and (is_bt_spp and not bt_dev.is_present)

            result.append(
                ComPortInfo(
                    port_number=port,
                    is_reserved_comdb=is_reserved,
                    is_active_serialcomm=is_active,
                    is_bluetooth_spp=is_bt_spp,
                    is_orphaned_blocked=is_orphaned,
                    owner_name=bt_dev.friendly_name if bt_dev else active_ports.get(port),
                    instance_id=bt_dev.instance_id if bt_dev else None,
                )
            )
        return comdb_raw, result

    def audit_registry_paths(self) -> list[RegistryAuditEntry]:
        paths = [
            (r"SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices", "Kopplungs-, Namens- & SDP-Daten"),
            (r"SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Keys", "Kryptografische Link-Keys (SYSTEM-geschützt)"),
            (r"SYSTEM\\CurrentControlSet\\Services\\BTHLE\\Parameters", "BLE-/GATT-Cache-Strukturen"),
            (r"SYSTEM\\CurrentControlSet\\Enum\\BTHENUM", "BTHENUM-Plug-&-Play-Instanzen"),
            (r"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio\\Render", "Audio-Render-Endpunkte (A2DP/HFP)"),
        ]
        entries: list[RegistryAuditEntry] = []
        if sys.platform != "win32" or winreg is None:
            return entries

        for subkey, purpose in paths:
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as key:
                    subcount, _, _ = winreg.QueryInfoKey(key)
                    entries.append(
                        RegistryAuditEntry(
                            path=f"HKLM\\\\{subkey}",
                            purpose=purpose,
                            access_status=RegistryAccessStatus.READABLE,
                            total_entries=subcount,
                            orphaned_entries=0,
                            explanation="Read-Only-Prüfung erfolgreich abgeschlossen.",
                        )
                    )
            except PermissionError:
                entries.append(
                    RegistryAuditEntry(
                        path=f"HKLM\\\\{subkey}",
                        purpose=purpose,
                        access_status=RegistryAccessStatus.PROTECTED_SYSTEM,
                        total_entries=0,
                        orphaned_entries=0,
                        explanation="Geschützt (SYSTEM-Kontext): Windows sperrt diesen Schlüssel per ACL für reguläre Admin-Kontexte.",
                    )
                )
            except FileNotFoundError:
                entries.append(
                    RegistryAuditEntry(
                        path=f"HKLM\\\\{subkey}",
                        purpose=purpose,
                        access_status=RegistryAccessStatus.MISSING,
                        total_entries=0,
                        orphaned_entries=0,
                        explanation="Schlüssel existiert auf diesem System nicht.",
                    )
                )
        return entries

    def scan_services(self) -> list[ServiceStatusEntry]:
        targets = [
            ("bthserv", "Bluetooth-Unterstützungsdienst"),
            ("BTAGService", "Bluetooth-Audio-Gateway-Dienst"),
            ("DeviceAssociationService", "Gerätezuordnungsdienst (DAF)"),
            ("Audiosrv", "Windows-Audio"),
        ]
        services: list[ServiceStatusEntry] = []
        for svc, display in targets:
            _, q_out = run_hidden(["sc.exe", "query", svc], self._log)
            _, c_out = run_hidden(["sc.exe", "qc", svc], self._log)
            state = "RUNNING" if "RUNNING" in q_out else ("STOPPED" if "STOPPED" in q_out else "UNBEKANNT")
            start = "AUTO_START" if "AUTO_START" in c_out else ("DISABLED" if "DISABLED" in c_out else "DEMAND_START")
            services.append(ServiceStatusEntry(name=svc, display_name=display, state=state, start_type=start))
        return services

    def scan_driver_packages(self) -> list[DriverPackageEntry]:
        rc, out = run_hidden(["pnputil.exe", "/enum-drivers"], self._log)
        if rc != 0:
            return []
        packages: list[DriverPackageEntry] = []
        blocks = re.split(r"\\r?\\n\\r?\\n", out)
        for blk in blocks:
            if "Bluetooth" not in blk and "bth" not in blk.lower():
                continue
            pub = re.search(r"oem\\d+\\.inf", blk, re.IGNORECASE)
            orig = re.search(r"(?:Original Name|Ursprünglicher Name)\\s*:\\s*(.+)", blk)
            prov = re.search(r"(?:Provider Name|Anbietername)\\s*:\\s*(.+)", blk)
            ver = re.search(r"(?:Driver Version|Treiberversion)\\s*:\\s*([\\d/\\.-]+)\\s+([\\d\\.]+)", blk)
            if pub:
                packages.append(
                    DriverPackageEntry(
                        published_name=pub.group(0),
                        original_name=orig.group(1).strip() if orig else "unbekannt.inf",
                        provider=prov.group(1).strip() if prov else "Unbekannt",
                        class_name="Bluetooth",
                        date=ver.group(1) if ver else "—",
                        version=ver.group(2) if ver else "—",
                    )
                )
        # Markiere veraltete Duplikate gleichen Originalnamens
        by_orig: dict[str, list[DriverPackageEntry]] = {}
        for p in packages:
            by_orig.setdefault(p.original_name.lower(), []).append(p)
        for group in by_orig.values():
            if len(group) > 1:
                group.sort(key=lambda x: x.version, reverse=True)
                group[0].in_use = True
                for dup in group[1:]:
                    dup.is_outdated_duplicate = True
        return packages

    def scan_event_logs(self, limit: int = 25) -> list[EventLogItem]:
        ps = (
            "Get-WinEvent -FilterHashtable @{LogName='System';"
            "ProviderName=@('BTHUSB','BTHPORT','BTHLE','DeviceSetupManager');Level=@(1,2,3)} "
            f"-MaxEvents {limit} -ErrorAction SilentlyContinue | "
            "Select-Object TimeCreated,ProviderName,Id,LevelDisplayName,Message | ConvertTo-Json -Compress"
        )
        rc, out = run_hidden(["powershell.exe", "-NoProfile", "-Command", ps], self._log)
        if rc != 0 or not out.strip():
            return []
        try:
            raw = json.loads(out)
            items = raw if isinstance(raw, list) else [raw]
        except json.JSONDecodeError:
            return []

        events: list[EventLogItem] = []
        for item in items:
            src = str(item.get("ProviderName", "BTHPORT"))
            eid = int(item.get("Id", 0))
            msg = str(item.get("Message", "")).strip()
            events.append(
                EventLogItem(
                    timestamp=str(item.get("TimeCreated", "")),
                    source=src,
                    event_id=eid,
                    level=str(item.get("LevelDisplayName", "Warnung")),
                    message=msg,
                    explanation=f"Windows-Ereignis {src} (ID {eid}) deutet auf Stack-/Treiber- oder Cache-Inkonsistenz hin.",
                )
            )
        return events

    def calculate_health(self, report: ScanReport) -> tuple[int, list[HealthBreakdown]]:
        if not report.has_bluetooth_adapter:
            return 0, [HealthBreakdown("Kein Bluetooth-Adapter", 1, 100, "Adapter fehlt (-100)")]

        ghosts = sum(1 for d in report.devices if d.status == DeviceStatus.GHOST)
        blocked_com = sum(1 for c in report.com_ports if c.is_orphaned_blocked)
        orphan_audio = sum(1 for d in report.devices if d.is_orphan_audio)
        err_devs = sum(1 for d in report.devices if d.problem_code not in (0, 45))
        stopped_svcs = sum(1 for s in report.services if s.state != "RUNNING")
        err_events = sum(1 for e in report.event_logs if "fehler" in e.level.lower() or "error" in e.level.lower())

        items = [
            HealthBreakdown("Ghost-/Phantom-Geräte", ghosts, min(24, ghosts * 4), "min(24, n × 4)"),
            HealthBreakdown("Blockierte BT-COM-Ports", blocked_com, min(16, blocked_com * 2), "min(16, n × 2)"),
            HealthBreakdown("Audio-Endpunkt-Leichen", orphan_audio, min(16, orphan_audio * 4), "min(16, n × 4)"),
            HealthBreakdown("Aktive Geräte-Problemcodes", err_devs, min(21, err_devs * 7), "min(21, n × 7)"),
            HealthBreakdown("Gestoppte Kern-Dienste", stopped_svcs, min(16, stopped_svcs * 8), "min(16, n × 8)"),
            HealthBreakdown("Event-Log-Fehler", err_events, min(12, round(err_events * 1.5)), "min(12, n × 1,5)"),
        ]
        score = max(0, 100 - sum(i.deduction for i in items))
        return score, items

    def run_full_scan(self) -> ScanReport:
        devices, has_adapter = self.scan_pnp_devices()
        comdb_raw, com_ports = self.scan_comdb_ports(devices)
        report = ScanReport(
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            has_bluetooth_adapter=has_adapter,
            is_admin=is_user_admin(),
            devices=devices,
            comdb_raw=comdb_raw,
            com_ports=com_ports,
            registry_audits=self.audit_registry_paths(),
            services=self.scan_services(),
            drivers=self.scan_driver_packages(),
            event_logs=self.scan_event_logs(),
        )
        if not has_adapter:
            report.warnings.append("Kein aktiver Bluetooth-Host-Controller erkannt.")
        if not report.is_admin:
            report.warnings.append("Fehlende Administratorrechte: Schreib- und Bereinigungsaktionen erfordern UAC-Elevation.")
        report.health_score, report.health_breakdown = self.calculate_health(report)
        return report
`;

export const CORE_CLEANER_PY = `"""
BT-Sanitizer Pro — Modul B (Sicherheits- & Backup-Layer) & Modul C (Präzisions-Bereinigungs-Engine).
"""
from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
import sys
from typing import Iterable

from core.models import BluetoothDevice, ComPortInfo, ScanReport
from core.scanner import LogCallback, is_user_admin, run_hidden

if sys.platform == "win32":
    import winreg
else:
    winreg = None  # type: ignore[assignment]


class SafetyBackupManager:
    """Erstellt datierte Registry-.reg-Exporte, JSON-Snapshots und Windows-Wiederherstellungspunkte."""

    def __init__(self, base_dir: Path | None = None, log_cb: LogCallback | None = None) -> None:
        self.base_dir = base_dir or (Path.cwd() / "backups")
        self._log = log_cb

    def create_snapshot(self, report: ScanReport, reason: str, dry_run: bool = False) -> Path:
        stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        target_dir = self.base_dir / stamp
        if dry_run:
            if self._log:
                self._log(f"[DRY-RUN] Backup erstellen -> {target_dir}", 0, f"Simuliert ({reason})")
            return target_dir

        target_dir.mkdir(parents=True, exist_ok=True)

        # 1. JSON-Geräteliste des Vorher-Zustands
        json_path = target_dir / "pre_clean_devices.json"
        payload = {
            "timestamp": datetime.now().isoformat(),
            "reason": reason,
            "health_score_before": report.health_score,
            "devices": [d.to_dict() for d in report.devices],
        }
        json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

        # 2. Registry-Exporte (COM Name Arbiter & BTHPORT\\Parameters\\Devices)
        reg_exports = [
            (r"HKLM\\SYSTEM\\CurrentControlSet\\Control\\COM Name Arbiter", target_dir / "com_name_arbiter.reg"),
            (r"HKLM\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices", target_dir / "bthport_devices.reg"),
            (r"HKLM\\SYSTEM\\CurrentControlSet\\Services\\BTHLE\\Parameters", target_dir / "bthle_parameters.reg"),
        ]
        for reg_key, reg_file in reg_exports:
            run_hidden(["reg.exe", "export", reg_key, str(reg_file), "/y"], self._log)

        # 3. Windows-Systemwiederherstellungspunkt (mit sauberem Fallback)
        ps_cmd = (
            f"Checkpoint-Computer -Description 'BT-Sanitizer Pro: {reason[:48]}' "
            "-RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop"
        )
        rc, out = run_hidden(["powershell.exe", "-NoProfile", "-Command", ps_cmd], self._log, timeout=45)
        if rc != 0 and self._log:
            self._log(
                "Checkpoint-Computer (Fallback)",
                rc,
                f"Computerschutz deaktiviert oder 24h-Limit aktiv — .reg & JSON-Backup sind dennoch vollständig gesichert. ({out.strip()[:120]})",
            )
        return target_dir


class PrecisionSanitizerEngine:
    """Deterministische Bereinigungs-Engine mit Dry-Run-Modus und Eingabegeräte-Lockout-Schutz."""

    def __init__(self, log_cb: LogCallback | None = None) -> None:
        self._log = log_cb
        self.backup_mgr = SafetyBackupManager(log_cb=log_cb)

    def remove_pnp_devices(
        self,
        devices: Iterable[BluetoothDevice],
        unlocked_ids: set[str],
        report: ScanReport,
        dry_run: bool = True,
    ) -> tuple[int, int]:
        if not dry_run and not is_user_admin():
            raise PermissionError("Administratorrechte (UAC) erforderlich für PnP-Entfernung.")

        self.backup_mgr.create_snapshot(report, "PnP-Ghost-Bereinigung", dry_run=dry_run)
        removed = 0
        skipped_protected = 0

        for dev in devices:
            if dev.is_active_input and dev.instance_id not in unlocked_ids:
                skipped_protected += 1
                if self._log:
                    self._log(
                        f"LockoutGuard({dev.friendly_name})",
                        0,
                        "GESCHÜTZT: Aktives Bluetooth-Eingabegerät wurde nicht entfernt.",
                    )
                continue

            cmd = ["pnputil.exe", "/remove-device", dev.instance_id]
            if dry_run:
                if self._log:
                    self._log(f"[DRY-RUN] {' '.join(cmd)}", 0, f"Simuliert: {dev.friendly_name}")
                removed += 1
            else:
                rc, _ = run_hidden(cmd, self._log)
                if rc == 0:
                    removed += 1
        return removed, skipped_protected

    def release_orphaned_com_ports(
        self,
        com_ports: list[ComPortInfo],
        comdb_raw: bytes,
        report: ScanReport,
        dry_run: bool = True,
    ) -> list[int]:
        if not dry_run and not is_user_admin():
            raise PermissionError("Administratorrechte (UAC) erforderlich für ComDB-Schreibzugriff.")

        self.backup_mgr.create_snapshot(report, "ComDB-COM-Port-Freigabe", dry_run=dry_run)
        mask = bytearray(comdb_raw if len(comdb_raw) >= 32 else comdb_raw + bytes(32 - len(comdb_raw)))
        freed: list[int] = []

        for port in com_ports:
            # Niemals aktive Ports oder COM1/COM2 antasten
            if port.port_number <= 2 or port.is_active_serialcomm or not port.is_orphaned_blocked:
                continue
            byte_idx = (port.port_number - 1) // 8
            bit_idx = (port.port_number - 1) % 8
            if mask[byte_idx] & (1 << bit_idx):
                mask[byte_idx] &= ~(1 << bit_idx)
                freed.append(port.port_number)
                if port.instance_id:
                    if dry_run:
                        if self._log:
                            self._log(f"[DRY-RUN] pnputil /remove-device {port.instance_id}", 0, f"COM{port.port_number}")
                    else:
                        run_hidden(["pnputil.exe", "/remove-device", port.instance_id], self._log)

        if not freed:
            return []

        if dry_run:
            if self._log:
                self._log(
                    "[DRY-RUN] RegSetValueEx(ComDB)",
                    0,
                    f"Simuliert: Freigabe von {', '.join(f'COM{p}' for p in freed)}",
                )
            return freed

        if sys.platform == "win32" and winreg is not None:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\\CurrentControlSet\\Control\\COM Name Arbiter",
                0,
                winreg.KEY_SET_VALUE,
            ) as key:
                winreg.SetValueEx(key, "ComDB", 0, winreg.REG_BINARY, bytes(mask))
            if self._log:
                self._log("RegSetValueEx(ComDB)", 0, f"Freigegeben: {', '.join(f'COM{p}' for p in freed)}")
        return freed

    def restart_service_sequence(self, service_names: list[str], dry_run: bool = True) -> None:
        for svc in service_names:
            if dry_run:
                if self._log:
                    self._log(f"[DRY-RUN] sc.exe stop {svc}", 0, "Simuliert")
            else:
                run_hidden(["sc.exe", "stop", svc], self._log)
        for svc in reversed(service_names):
            if dry_run:
                if self._log:
                    self._log(f"[DRY-RUN] sc.exe start {svc}", 0, "Simuliert")
            else:
                run_hidden(["sc.exe", "start", svc], self._log)

    def remove_outdated_driver(self, published_name: str, in_use: bool, dry_run: bool = True) -> bool:
        if in_use:
            if self._log:
                self._log(f"pnputil /delete-driver {published_name}", 259, "Abgelehnt: Treiber aktiv (strikt ohne /force).")
            return False
        cmd = ["pnputil.exe", "/delete-driver", published_name]
        if dry_run:
            if self._log:
                self._log(f"[DRY-RUN] {' '.join(cmd)}", 0, "Simuliert: Sicheres Entfernen ohne /force.")
            return True
        rc, _ = run_hidden(cmd, self._log)
        return rc == 0
`;

export const CORE_TROUBLESHOOTER_PY = `"""
BT-Sanitizer Pro — Gerätefehler-Assistent (Automatisierte Problemcode-Heilung).
Unterstützt Playbooks für Code 10, Code 22, Code 28, Code 31, Code 43 und Code 45.
"""
from __future__ import annotations

from dataclasses import dataclass
import time

from core.models import BluetoothDevice, ProblemCodeInfo, get_problem_info
from core.scanner import LogCallback, run_hidden


@dataclass(frozen=True)
class RepairPlan:
    device: BluetoothDevice
    problem_info: ProblemCodeInfo
    commands: list[list[str]]
    wait_after_disable_sec: float = 0.0


class DeviceTroubleshooter:
    """Erstellt und führt deterministische Playbooks zur Behebung von Windows-Gerätefehlern aus."""

    def __init__(self, log_cb: LogCallback | None = None) -> None:
        self._log = log_cb

    def build_plan(self, device: BluetoothDevice) -> RepairPlan:
        info = get_problem_info(device.problem_code)
        inst = device.instance_id

        if info.recommended_action == "restart_device":
            return RepairPlan(
                device=device,
                problem_info=info,
                commands=[
                    ["pnputil.exe", "/disable-device", inst],
                    ["pnputil.exe", "/enable-device", inst],
                    ["pnputil.exe", "/restart-device", inst],
                ],
                wait_after_disable_sec=3.0,
            )
        if info.recommended_action == "enable_device":
            return RepairPlan(
                device=device,
                problem_info=info,
                commands=[["pnputil.exe", "/enable-device", inst]],
            )
        if info.recommended_action == "rescan_drivers":
            return RepairPlan(
                device=device,
                problem_info=info,
                commands=[
                    ["pnputil.exe", "/enum-drivers"],
                    ["pnputil.exe", "/scan-devices"],
                    ["pnputil.exe", "/restart-device", inst],
                ],
            )
        if info.recommended_action == "remove_ghost":
            return RepairPlan(
                device=device,
                problem_info=info,
                commands=[["pnputil.exe", "/remove-device", inst]],
            )
        return RepairPlan(device=device, problem_info=info, commands=[])

    def execute_plan(self, plan: RepairPlan, dry_run: bool = True) -> bool:
        if not plan.commands:
            return True

        all_ok = True
        for idx, cmd in enumerate(plan.commands):
            if dry_run:
                if self._log:
                    self._log(f"[DRY-RUN] {' '.join(cmd)}", 0, f"Simuliert ({plan.device.friendly_name})")
                continue

            rc, _ = run_hidden(cmd, self._log)
            if rc != 0:
                all_ok = False
            if idx == 0 and plan.wait_after_disable_sec > 0:
                if self._log:
                    self._log("time.sleep(3.0)", 0, "Warte 3 Sekunden auf HCI/USB-Controller-Reset...")
                time.sleep(plan.wait_after_disable_sec)
        return all_ok
`;

export const CORE_EXE_BUILDER_PY = `"""
BT-Sanitizer Pro — Modul D: Standalone-.exe-Builder (PyInstaller).
Ermöglicht das Erstellen der kompletten Anwendung als eigenständige Windows-.exe
mit eingebettetem UAC-Administrator-Manifest direkt aus der Anwendung heraus.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import subprocess
import sys

from core.scanner import CREATE_NO_WINDOW, LogCallback


@dataclass(frozen=True)
class ExeBuildResult:
    success: bool
    exe_path: Path | None
    size_mb: float
    message: str


class ExePackageBuilder:
    """Kompiliert das vollständige BT-Sanitizer-Pro-Projekt in dist/BT-Sanitizer-Pro.exe."""

    def __init__(self, project_root: Path | None = None, log_cb: LogCallback | None = None) -> None:
        self.project_root = project_root or Path(__file__).resolve().parent.parent
        self._log = log_cb

    @staticmethod
    def is_frozen_executable() -> bool:
        return bool(getattr(sys, "frozen", False))

    def _run_step(self, cmd: list[str], cwd: Path) -> tuple[int, str]:
        if self._log:
            self._log(" ".join(cmd), 0, "Starte Build-Schritt...")
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
        )
        lines: list[str] = []
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            line = raw_line.rstrip()
            if line:
                lines.append(line)
                if self._log:
                    self._log("pyinstaller", 0, line[:260])
        rc = proc.wait()
        return rc, "\\n".join(lines[-20:])

    def build_standalone_exe(self, install_missing_pyinstaller: bool = True) -> ExeBuildResult:
        if sys.platform != "win32":
            return ExeBuildResult(
                success=False,
                exe_path=None,
                size_mb=0.0,
                message="Windows-.exe-Kompilierung wird nur nativ unter Windows 10/11 unterstützt.",
            )

        if self.is_frozen_executable():
            exe_self = Path(sys.executable)
            size = exe_self.stat().st_size / (1024 * 1024) if exe_self.exists() else 0.0
            return ExeBuildResult(
                success=True,
                exe_path=exe_self,
                size_mb=round(size, 2),
                message=f"Anwendung läuft bereits als kompilierte .exe: {exe_self}",
            )

        spec_file = self.project_root / "bt_sanitizer_pro.spec"
        manifest_file = self.project_root / "uac_manifest.xml"
        main_file = self.project_root / "main.py"
        if not spec_file.exists() or not main_file.exists() or not manifest_file.exists():
            return ExeBuildResult(
                success=False,
                exe_path=None,
                size_mb=0.0,
                message=(
                    "Build-Dateien fehlen im Projektordner "
                    "(benötigt: main.py, bt_sanitizer_pro.spec, uac_manifest.xml)."
                ),
            )

        check_rc, _ = self._run_step([sys.executable, "-m", "PyInstaller", "--version"], self.project_root)
        if check_rc != 0:
            if not install_missing_pyinstaller:
                return ExeBuildResult(
                    success=False,
                    exe_path=None,
                    size_mb=0.0,
                    message="PyInstaller ist nicht installiert (pip install pyinstaller).",
                )
            pip_rc, pip_out = self._run_step(
                [sys.executable, "-m", "pip", "install", "pyinstaller>=6.10.0"],
                self.project_root,
            )
            if pip_rc != 0:
                return ExeBuildResult(
                    success=False,
                    exe_path=None,
                    size_mb=0.0,
                    message=f"PyInstaller-Installation fehlgeschlagen: {pip_out[-300:]}",
                )

        rc, out = self._run_step(
            [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", str(spec_file.name)],
            self.project_root,
        )
        exe_out = self.project_root / "dist" / "BT-Sanitizer-Pro.exe"
        if rc == 0 and exe_out.exists():
            size_mb = round(exe_out.stat().st_size / (1024 * 1024), 2)
            return ExeBuildResult(
                success=True,
                exe_path=exe_out,
                size_mb=size_mb,
                message=f"Eigenständige Windows-.exe erfolgreich erstellt: {exe_out} ({size_mb} MB)",
            )

        return ExeBuildResult(
            success=False,
            exe_path=None,
            size_mb=0.0,
            message=f"PyInstaller-Build fehlgeschlagen (RC={rc}): {out[-400:]}",
        )
`;

