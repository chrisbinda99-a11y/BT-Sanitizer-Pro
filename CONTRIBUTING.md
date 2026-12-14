# Mitwirken (CONTRIBUTING)

© 2026 Tiktakticus · https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

Vielen Dank für Ihr Interesse an **BT-Sanitizer Pro**!

## Regeln für Beiträge

1. **Keine Secrets & keine E-Mail-Adressen**: Commits dürfen keine API-Keys, Token oder E-Mail-Adressen enthalten.
2. **MIT-SPDX-Header**: Jede neue oder geänderte `.ts`, `.tsx` und `.cjs`-Datei beginnt mit dem einheitlichen 3-zeiligen MIT-SPDX-Header (`© 2026 Tiktakticus`).
3. **Sicherheit vor Komfort**:
   - Niemals `shell: true` oder unvalidierte String-Interpolation bei Systemaufrufen verwenden.
   - Niemals `pnputil /delete-driver ... /force` einsetzen.
   - Aktive HID-Eingabegeräte und aktive `SERIALCOMM`-COM-Ports strikt schützen.
4. **Tests & Qualitätssicherung**: Vor jedem Pull Request müssen alle Prüfungen fehlerfrei durchlaufen:
   ```bash
   npm run lint
   npm test
   npm run build
   ```

## Fehler melden & Vorschläge einreichen

Bitte öffnen Sie ein Issue im offiziellen Repository:
- https://github.com/chrisbinda99-a11y/bt-sanitizer-pro/issues
