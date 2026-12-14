# BT-Sanitizer Pro

© 2026 Tiktakticus · MIT-Lizenz

- **Repository**: https://github.com/chrisbinda99-a11y/bt-sanitizer-pro
- **GitHub Pages Demo**: https://chrisbinda99-a11y.github.io/bt-sanitizer-pro/
- **Support & Feedback**: https://github.com/chrisbinda99-a11y/bt-sanitizer-pro/issues
- **Sicherheitshinweise**: https://github.com/chrisbinda99-a11y/bt-sanitizer-pro/security/advisories

Wissenschaftliches Windows-Bluetooth-Diagnose-, Reparatur- und Tiefenbereinigungstool mit deterministischer Reparatur-Engine, NIST SP 800-121 Rev. 2 / Anti-KNOB Security-Hardening, Live-Vorher-Nachher-Verifikation sowie vollständigem Python/PySide6-Export.

## Betriebsmodi

1. **Windows Desktop-App (.exe via Electron)**:
   Führt lokale Windows-Scans und alle Reparaturmodule direkt über eine gehärtete `contextBridge`/`ipcMain`-Schnittstelle (`execFile` ohne Shell) mit UAC-Prüfung, Pflicht-Backups in `./backups/YYYY-MM-DD_HH-MM-SS/` und Live-Konsolenausgabe aus.
2. **Browser-Analyse- & Skript-Modus (Web / GitHub Pages)**:
   Da Webbrowser aus Sicherheitsgründen keinen Direktzugriff auf die Windows-Registry oder `pnputil` besitzen, erzeugt der Web-Modus ein geprüftes, direkt ausführbares PowerShell-Skript **`BT-Sanitizer-Repair.ps1`** (inklusive `-DryRun`, automatischem `.reg`-Backup und `-RollbackSecurity`).

## Die 7 Reparatur- & Sicherheitsmodule

1. **Multi-Chain Ghost- & Phantom-Device-Bereinigung** (`pnputil /remove-device`, strikter Schutz aktiver BT-HID-Eingabegeräte).
2. **COM-Port- & ComDB-Bitmasken-Heilung** (`COM Name Arbiter` mit Schutz für `COM1`/`COM2` und aktive `SERIALCOMM`-Ports).
3. **Bluetooth-Audio- & Pairing-Loop-Reparatur** (`MMDevices`, optionale `SCOEnabled=0`-Option gegen HFP-Konflikte, geordneter Neustart von `BTAGService`, `bthserv`, `DeviceAssociationService`, `Audiosrv`).
4. **Automatisierte Problemcode-Heilung** für Windows-Codes `10`, `22`, `28`, `31`, `43` und `45`.
5. **DriverStore-Hygiene** (`pnputil /delete-driver oemXX.inf` strikt **ohne** `/force`).
6. **Wissenschaftliches Security-Hardening** (NIST SP 800-121 Rev. 2, Anti-KNOB `CVE-2019-9506` mit wählbarer 16-Byte/128-Bit- oder 7-Byte/56-Bit-Schlüssellänge, `BTHUSB Event-ID 49`-Diagnose, BlueToolkit/BTVS-Verifikationshinweise & 1-Klick-Rollback).
7. **Pflicht-Backup & Live-Verifikation** (`.reg`-Exporte, JSON-Snapshot, `Checkpoint-Computer`-Fallback, Vorher-Nachher-Diff und Markdown/JSON/CSV-Audit-Bericht).

## Portable Windows-.exe erstellen

### Lokal (Windows 10 / 11)
1. Node.js (LTS, v22 empfohlen) installieren, falls noch nicht vorhanden.
2. Im Projektordner **`1_KLICK_EXE_BAUEN.bat`** per Doppelklick starten.
3. Die fertige portable Anwendung sowie `SHA256SUMS.txt` und alle Compliance-Dokumente liegen anschließend im Ordner `dist_exe\`.

### Über GitHub Actions (Cloud-Build)
1. Auf GitHub zu **Actions → Build Windows EXE → Run workflow** navigieren (oder ein Tag `v1.0.0` pushen).
2. Nach Abschluss das Artefakt **`windows-portable-exe`** herunterladen.

## Entwicklung & Tests

```bash
npm install --legacy-peer-deps
npm run dev
npm run lint
npm test
npm run build
```
