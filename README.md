# BT-Sanitizer Pro (`sanizer`)

© 2026 Tiktakticus · MIT-Lizenz

- **Repository**: https://github.com/chrisbinda99-a11y/bt-sanitizer-pro
- **GitHub Pages Demo**: https://chrisbinda99-a11y.github.io/bt-sanitizer-pro/
- **Support & Feedback**: https://github.com/chrisbinda99-a11y/bt-sanitizer-pro/issues
- **Sicherheitshinweise**: https://github.com/chrisbinda99-a11y/bt-sanitizer-pro/security/advisories

Wissenschaftliches Windows-Bluetooth-Diagnose-, Reparatur- und Tiefenbereinigungstool mit idempotenter **Evaluate → Decide → Act** Auto-Engine, NIST SP 800-121 Rev. 2 / Anti-KNOB Security-Hardening, System-Tray-Hintergrundschutz (`\SanizerAutoGuard`), integrierter Anleitung & Hilfe sowie vollständigem Python/PySide6-Export.

## Architektur & Kernfunktionen

1. **Sprachunabhängiger UTF-8-Scanner (Windows 10 / 11)**:
   - Zwingende UTF-8-Codierung für PowerShell 5.1 (`[Console]::OutputEncoding = [System.Text.Encoding]::UTF8`), strukturierte JSON-Serialisierung und explizite Fehlerdiagnose (keine stillen `0`-Ergebnisse).
   - Sprachunabhängige Treiberpaket-Abfrage via CIM `Win32_PnPSignedDriver` statt lokalisierter `pnputil`-Textauswertung.
   - Echte Pairing-Whitelist direkt aus `HKLM\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices` zum Schutz offline geschalteter gekoppelter Geräte.
2. **Idempotente Auto-Engine (`Evaluate → Decide → Act`)**:
   - Klassifiziert jeden Befund transparent in **`SAFE_AUTO`** (automatisch & sicher behebbar), **`WARN_MANUAL`** (manuelle Prüfung, z. B. alte ungenutzte OEM-Treiberpakete oder Problemcodes) und **`KEEP`** (gesund / geschützt).
   - **Single Source of Truth**: Liest vor jedem Schreibvorgang die aktuellen Registry-Policies aus und schreibt ausschließlich abweichende Werte. Bei 0 anstehenden `SAFE_AUTO`-Änderungen erfolgen 0 Schreibvorgänge und 0 redundante Backups (`System optimal`).
   - **Event-ID 48 Kompatibilitäts-Wächter**: Erkennt `BTHUSB Event-ID 48` (Gerät abgelehnt) und pausiert automatische Policy-Härtungen automatisch zum Schutz älterer Peripherie.
   - **24-Stunden-Wiederherstellungspunkt-Drosselung**: Behandelt das Windows-Limit von `Checkpoint-Computer` sauber als `[INFO]`-Hinweis statt Fehler.
3. **System-Tray, Single-Instance & Elevierter Autostart (`\SanizerAutoGuard`)**:
   - Startparameter: `--tray --auto-optimize`, `--help`, `--uninstall-cleanup` (optional `--remove-backups`).
   - Windows-Aufgabenplanung (`\SanizerAutoGuard`) mit `LogonTrigger` (`PT15S` Verzögerung), `InteractiveToken`, `HighestAvailable`, Akku-Freigabe und `IgnoreNew`.
   - Dynamisches Tray-Icon (Grün = Optimal, Gelb = Warnungen, Rot = Fehler), Fenster-Schließen minimiert in den Tray, Windows-Benachrichtigungen nur bei echten Änderungen oder Warnungen.
4. **Saubere Laufzeitpfade & Datenschutz**:
   - Alle Laufzeitdaten liegen strikt unter `%LOCALAPPDATA%\Sanizer\` (`backups\`, `logs\`, `config.json`) — niemals im Programm- oder Projektordner.
   - 100 % lokal, 0 % Telemetrie, 0 % Cloud-Übertragung.

## Release, Installer & WinGet

### Sauberer Release-Build & Zero-PII-Audit (Lokal unter Windows)
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\build_release.ps1
```
Alternativ erzeugt ein Doppelklick auf **`1_KLICK_EXE_BAUEN.bat`** direkt die portable Windows-`.exe` in `dist_exe\`.

### Verpackung & Plattform-Artefakte
- `packaging/sanizer.ico`: Mehrstufiges Windows-App-Icon (`16×16`, `32×32`, `48×48`, `256×256`).
- `packaging/uac_manifest.xml`: UAC `requireAdministrator` + `PerMonitorV2` DPI-Awareness.
- `packaging/version_info.txt`: Windows-Datei- & Versionsmetadaten (`1.0.0.0`, MIT, Tiktakticus).
- `packaging/installer.iss`: Inno Setup 6 Installer (`{autopf}\Sanizer`, Startmenü-Einträge, automatischer `--uninstall-cleanup`-Hook bei Deinstallation).
- `packaging/winget/`: WinGet-Manifeste (`Tiktakticus.Sanizer`).

## Entwicklung & Tests

```bash
npm install --legacy-peer-deps
npm run dev
npm run lint
npm test
npm run build
```
