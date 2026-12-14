# Sicherheitsrichtlinie (SECURITY)

© 2026 Tiktakticus · https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

## Unterstützte Versionen

| Version | Unterstützt |
| ------- | ----------- |
| 1.0.x   | Ja          |

## Sicherheitsarchitektur

- **Electron Security-by-Design**: `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, strikte URL-Validierung (`https:` vor `shell.openExternal`).
- **Command-Injection-Schutz**: Native Befehle werden ausschließlich über `execFile` ohne Shell-Interpolation ausgeführt. Alle PnP-Instance-IDs, OEM-Treiber-Namen (`oemXX.inf`), Dienstnamen und COM-Port-Nummern durchlaufen strikte Whitelist-Regex-Prüfungen.
- **Kryptografie & Systemschutz**: Aktive BT-Eingabegeräte (HID-Lockout-Guard), `COM1`/`COM2` sowie aktive `SERIALCOMM`-Ports und SYSTEM-geschützte Link-Keys bleiben strikt unangetastet.

## Sicherheitslücke melden

Bitte melden Sie Sicherheitslücken oder verdächtige Schwachstellen ausschließlich privat über **GitHub Security Advisories**:

- https://github.com/chrisbinda99-a11y/bt-sanitizer-pro/security/advisories

Für allgemeine Fehlerberichte oder Fragen nutzen Sie bitte **GitHub Issues**:

- https://github.com/chrisbinda99-a11y/bt-sanitizer-pro/issues
