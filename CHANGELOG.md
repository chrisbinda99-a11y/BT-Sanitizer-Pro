# Changelog

Alle wesentlichen Änderungen an **BT-Sanitizer Pro** werden in dieser Datei dokumentiert.

© 2026 Tiktakticus · https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

## [1.0.0] — 2026

### Neu
- **Echte Windows-Reparatur-Engine (Electron)**: Gehärtete `contextBridge`-/IPC-Brücke (`electron/preload.cjs`, `electron/repairEngine.cjs`) mit `execFile`-Ausführung ohne Shell, UAC-Admin-Prüfung, Pflicht-Backups (`./backups/YYYY-MM-DD_HH-MM-SS/`) und Dry-Run-Simulation.
- **Browser-Analyse- & Skript-Modus**: Transparenter Umgebungsmodus für GitHub Pages mit 1-Klick-Download des vollständigen PowerShell-Reparaturskripts `BT-Sanitizer-Repair.ps1` (inkl. `-DryRun` und `-RollbackSecurity`).
- **7 Reparatur- & Diagnosemodule**:
  1. Multi-Chain Ghost- & Phantom-Device-Bereinigung mit HID-Eingabegeräte-Lockout-Schutz.
  2. ComDB-Bitmasken-Heilung für verwaiste BT-SPP-Ports unter strengem Schutz von `COM1`/`COM2` und aktiven `SERIALCOMM`-Ports.
  3. Bluetooth-Audio- & Pairing-Loop-Reparatur (MMDevices, optionale `SCOEnabled=0`-HFP-Deaktivierung, geordneter Neustart von `BTAGService`, `bthserv`, `DeviceAssociationService`, `Audiosrv`).
  4. Automatisierter Gerätefehler-Assistent für Problemcodes `10`, `22`, `28`, `31`, `43` und `45`.
  5. DriverStore-Hygiene (`pnputil /delete-driver oemXX.inf` strikt ohne `/force`).
  6. Wissenschaftliches Security-Hardening nach **NIST SP 800-121 Rev. 2**, Anti-KNOB (`CVE-2019-9506`, 16 Bytes / 128-Bit oder 7 Bytes / 56-Bit), `BTHUSB Event-ID 49`-Erkennung, BlueToolkit-/BTVS-Verifikationshinweisen und 1-Klick-Rollback.
  7. Pflicht-Backup (.reg + JSON + `Checkpoint-Computer`-Fallback), Live-Vorher-Nachher-Verifikation und Audit-Export (Markdown, JSON, CSV, TXT).
- **1-Klick Portable Windows-.exe & CI/CD**: `1_KLICK_EXE_BAUEN.bat`, `packaging/build_exe.ps1` (mit Node-PATH-Fallback und EBUSY-Retry-Schutz) sowie GitHub Actions Workflows (`ci-and-pages.yml`, `build-windows-exe.yml`).
