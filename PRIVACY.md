# Datenschutzhinweis (PRIVACY)

© 2026 Tiktakticus · MIT-Lizenz

- **Repository**: https://github.com/chrisbinda99-a11y/bt-sanitizer-pro
- **Datenschutz- & Support-Anfragen**: https://github.com/chrisbinda99-a11y/bt-sanitizer-pro/issues

## 1. Grundsatz: 100 % lokal, 0 % Telemetrie

**BT-Sanitizer Pro (`sanizer`)** arbeitet vollständig lokal und offline auf Ihrem Windows-Gerät:

- Es werden **keine Telemetriedaten**, Diagnosestatistiken, Nutzungsprofile oder Absturzberichte an Server übermittelt.
- Es werden **keine personenbezogenen Daten**, Benutzerkonten, E-Mail-Adressen, IP-Adressen oder Standortdaten erhoben, gespeichert oder weitergegeben.
- Die Desktop-Anwendung stellt **keine eigenen Netzwerkverbindungen** her. Externe `https://`-Dokumentationslinks (z. B. GitHub-Repository oder NIST-Referenzen) werden ausschließlich auf ausdrücklichen Klick des Nutzers im Standardbrowser des Betriebssystems geöffnet.

## 2. Lokale Datenspeicherung (`%LOCALAPPDATA%\Sanizer\`)

Ausschließlich zur Nachvollziehbarkeit und Wiederherstellung Ihrer lokalen Bluetooth-Konfiguration legt die Anwendung unter `%LOCALAPPDATA%\Sanizer\` folgende Dateien lokal auf Ihrem PC ab:

- `backups\YYYY-MM-DD_HH-MM-SS\`: Automatische Registry-Exporte (`.reg`) und Zustandssnapshots vor Live-Änderungen (für 1-Klick-Rollback).
- `logs\`: Lokale Ablauf- und Diagnoseprotokolle.
- `config.json`: Lokale Anwendungseinstellungen.

Es werden keine Dateien im Programmverzeichnis (`Program Files`) oder im Projektordner gespeichert.

## 3. Vollständige Löschung & Deinstallation

- Über **Anleitung & Hilfe → Bereinigung / Zurücksetzen** oder den CLI-Befehl `BT-Sanitizer-Pro.exe --uninstall-cleanup` werden der Autostart-Task (`\SanizerAutoGuard`) sowie lokale Logs und Konfigurationen sauber entfernt. Ihre Sicherheits-Backups bleiben standardmäßig erhalten (optional mit `--remove-backups` ebenfalls entfernbar).
- Bei der Deinstallation über den Windows-Installer (`installer.iss`) wird `--uninstall-cleanup` automatisch ausgeführt.
