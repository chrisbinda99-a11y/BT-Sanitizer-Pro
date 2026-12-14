# Changelog

Alle wesentlichen Änderungen an **BT-Sanitizer Pro** werden in dieser Datei dokumentiert.

© 2026 Tiktakticus · https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

## [1.0.0] — 2026

### Neu & Verbessert
- **Paket 1 — Sprachunabhängiger UTF-8-Scanner**: Zwingender UTF-8-Preamble für PowerShell 5.1 (`[Console]::OutputEncoding`), strukturierte JSON-Ausgabe, sprachunabhängige Treiberabfrage via CIM `Win32_PnPSignedDriver` statt lokalisierter `pnputil`-Textauswertung sowie explizite Fehlerdiagnose statt stiller `0`-Werte.
- **Paket 2 — Strikt idempotente Registry-Policies & Single Source of Truth**: Aktuelle Werte unter `HKLM\SYSTEM\CurrentControlSet\Policies\Hardware\Bluetooth` werden vor dem Schreiben ausgelesen; ausschließlich abweichende Schlüssel werden geändert. Backups und `Checkpoint-Computer` starten erst bei mindestens einer echten Änderung; das Windows-24-Stunden-Limit wird sauber als `[INFO]` protokolliert.
- **Paket 3 — Wissenschaftliche Auto-Engine (`Evaluate → Decide → Act`)**: Transparente Klassifizierung aller Befunde in `SAFE_AUTO`, `WARN_MANUAL` und `KEEP`, echte `BTHPORT\Parameters\Devices`-Pairing-Whitelist gegen Fehllöschung offline geschalteter gekoppelter Geräte, aktiver HID-Lockout-Schutz, `BTHUSB Event-ID 48`-Kompatibilitäts-Wächter und sichere `WARN_MANUAL`-Einstufung alter OEM-Treiberpakete.
- **Paket 4 — Elevierter Autostart (`\SanizerAutoGuard`) & Single-Instance**: Windows-Aufgabenplanung mit `LogonTrigger` (`PT15S`), `InteractiveToken`, `HighestAvailable`, Akku-Freigabe und `IgnoreNew` sowie Single-Instance-Lock (Electron `requestSingleInstanceLock` & Python Windows Named Mutex).
- **Paket 5 — System-Tray-Hintergrundmodus**: `--tray --auto-optimize`, dynamisches Ampel-Icon (Grün/Gelb/Rot), 6-Punkte-Kontextmenü, Schließen-minimiert-in-Tray und selektive Windows-Benachrichtigungen nur bei Änderungen oder Warnungen.
- **Paket 6 — Integrierte Ansicht „Anleitung & Hilfe“ & CLI `--help`**: Schnellstart, Legende (`SAFE_AUTO`/`WARN_MANUAL`/`KEEP`), Backup-/Rollback-Leitfaden, Fehlerbehebung (inkl. Event-ID 48) und Datenschutz-Erklärung.
- **Paket 7 — Hygiene, Zero-PII & `%LOCALAPPDATA%\Sanizer\`**: Alle Laufzeitdaten (Backups, Logs, Config) liegen sauber unter `%LOCALAPPDATA%\Sanizer\`; neues `build_release.ps1` mit Clean-Build, Zero-PII-Scanner und `SHA256SUMS.txt` sowie `--uninstall-cleanup`.
- **Paket 8 — Release- & Plattform-Artefakte**: Multi-Resolution `packaging/sanizer.ico`, `packaging/version_info.txt`, DPI-aware `packaging/uac_manifest.xml`, Inno Setup `packaging/installer.iss` und WinGet-Manifeste (`packaging/winget/Tiktakticus.Sanizer*.yaml`).
