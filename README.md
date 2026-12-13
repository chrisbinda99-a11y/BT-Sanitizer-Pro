# BT-Sanitizer Pro

© 2026 Tiktakticus

Wissenschaftliches Windows-Bluetooth-Diagnose-, Reparatur- und Tiefenbereinigungstool mit interaktiver Forensik-Workbench sowie vollständigem Python/PySide6-Export.

## Portable Windows-.exe erstellen

### Lokal (Windows 10 / 11)
1. Node.js (LTS) installieren, falls noch nicht vorhanden.
2. Im Projektordner **`1_KLICK_EXE_BAUEN.bat`** per Doppelklick starten.
3. Die fertige portable Anwendung sowie `SHA256SUMS.txt` liegen anschließend im Ordner `dist_exe\`.

### Über GitHub Actions (Cloud-Build)
1. Auf GitHub zu **Actions → Build Windows EXE → Run workflow** navigieren.
2. Nach Abschluss das Artefakt **`windows-portable-exe`** (inklusive `.exe` und `SHA256SUMS.txt`) herunterladen.

## Entwicklung & Tests
```bash
npm install --legacy-peer-deps
npm run dev
npm run lint
npm test
npm run build
```
