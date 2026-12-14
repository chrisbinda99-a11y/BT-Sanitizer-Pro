// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import JSZip from 'jszip';
import {
  CORE_CLEANER_PY,
  CORE_EXE_BUILDER_PY,
  CORE_MODELS_PY,
  CORE_SCANNER_PY,
  CORE_TROUBLESHOOTER_PY,
  REQUIREMENTS_TXT,
} from './coreSources';
import {
  BT_SANITIZER_PRO_SPEC,
  BUILD_EXE_BAT,
  BUILD_EXE_PS1,
  MAIN_PY,
  README_BUILD_MD,
  UAC_MANIFEST_XML,
  UI_MAIN_WINDOW_PY,
  UI_STYLES_PY,
} from './uiAndEntrySources';

export interface PythonProjectFile {
  path: string;
  title: string;
  moduleGroup: 'Core' | 'UI' | 'Einstieg & Build';
  description: string;
  language: 'python' | 'text' | 'xml' | 'markdown' | 'batch' | 'powershell';
  content: string;
}

export const PYTHON_PROJECT_FILES: PythonProjectFile[] = [
  {
    path: 'build_exe.bat',
    title: 'build_exe.bat',
    moduleGroup: 'Einstieg & Build',
    description: '1-Klick Windows-Batch-Builder: erstellt .venv, installiert PySide6/PyInstaller & kompiliert dist\\BT-Sanitizer-Pro.exe',
    language: 'batch',
    content: BUILD_EXE_BAT,
  },
  {
    path: 'build_exe.ps1',
    title: 'build_exe.ps1',
    moduleGroup: 'Einstieg & Build',
    description: 'PowerShell-Build-Skript für die komplette Windows-.exe inkl. SHA-256-Prüfsumme',
    language: 'powershell',
    content: BUILD_EXE_PS1,
  },
  {
    path: 'bt_sanitizer_pro.spec',
    title: 'bt_sanitizer_pro.spec',
    moduleGroup: 'Einstieg & Build',
    description: 'PyInstaller-Spec-Datei: bündelt main.py, core/*, ui/*, PySide6 & uac_manifest.xml in eine einzige .exe',
    language: 'python',
    content: BT_SANITIZER_PRO_SPEC,
  },
  {
    path: 'requirements.txt',
    title: 'requirements.txt',
    moduleGroup: 'Einstieg & Build',
    description: 'PySide6 (Qt6) & PyInstaller Abhängigkeiten für Python 3.11+',
    language: 'text',
    content: REQUIREMENTS_TXT,
  },
  {
    path: 'core/models.py',
    title: 'core/models.py',
    moduleGroup: 'Core',
    description: 'Strikt typisierte Dataclasses, Enums & Windows-Problemcode-Wissensdatenbank (Code 10, 22, 28, 31, 43, 45)',
    language: 'python',
    content: CORE_MODELS_PY,
  },
  {
    path: 'core/scanner.py',
    title: 'core/scanner.py',
    moduleGroup: 'Core',
    description: 'Klassenübergreifender SetupAPI/CfgMgr32-PnP-Scanner, ComDB-Bitmasken-Parser, Registry-Audit, Dienste, Treiber & Event-Log',
    language: 'python',
    content: CORE_SCANNER_PY,
  },
  {
    path: 'core/cleaner.py',
    title: 'core/cleaner.py',
    moduleGroup: 'Core',
    description: 'Backup-Layer (.reg, JSON, Checkpoint-Computer), Dry-Run-Modus, HID-Lockout-Guard, PnP- & ComDB-Sanitizer',
    language: 'python',
    content: CORE_CLEANER_PY,
  },
  {
    path: 'core/troubleshooter.py',
    title: 'core/troubleshooter.py',
    moduleGroup: 'Core',
    description: 'Automatisierter Gerätefehler-Assistent mit Playbooks für Code 10, 22, 28, 31, 43 und 45',
    language: 'python',
    content: CORE_TROUBLESHOOTER_PY,
  },
  {
    path: 'core/exe_builder.py',
    title: 'core/exe_builder.py',
    moduleGroup: 'Core',
    description: 'Integrierter Standalone-.exe-Builder (kompiliert die laufende Suite direkt über PyInstaller in dist\\BT-Sanitizer-Pro.exe)',
    language: 'python',
    content: CORE_EXE_BUILDER_PY,
  },
  {
    path: 'ui/styles.py',
    title: 'ui/styles.py',
    moduleGroup: 'UI',
    description: 'Minimalistisches Windows-Fluent-Dark-Stylesheet (QSS) für Qt6',
    language: 'python',
    content: UI_STYLES_PY,
  },
  {
    path: 'ui/main_window.py',
    title: 'ui/main_window.py',
    moduleGroup: 'UI',
    description: 'PySide6 Hauptfenster mit QThreadPool-Workern, COM-Port-Matrix, Detail-Inspektor, Konsolen-Drawer & .exe-Builder',
    language: 'python',
    content: UI_MAIN_WINDOW_PY,
  },
  {
    path: 'main.py',
    title: 'main.py',
    moduleGroup: 'Einstieg & Build',
    description: 'Anwendungs-Einstiegspunkt mit nativem Windows-UAC-Elevation-Check (shell32.ShellExecuteW runas)',
    language: 'python',
    content: MAIN_PY,
  },
  {
    path: 'uac_manifest.xml',
    title: 'uac_manifest.xml',
    moduleGroup: 'Einstieg & Build',
    description: 'Windows-UAC-Manifest (requireAdministrator) für eigenständige PyInstaller-.exe',
    language: 'xml',
    content: UAC_MANIFEST_XML,
  },
  {
    path: 'README_BUILD.md',
    title: 'README_BUILD.md',
    moduleGroup: 'Einstieg & Build',
    description: 'Anleitung für lokalen Start und 1-Klick Windows-.exe-Kompilierung',
    language: 'markdown',
    content: README_BUILD_MD,
  },
];

export function createPythonProjectZip(): JSZip {
  const zip = new JSZip();
  const root = zip.folder('bt-sanitizer-pro');
  if (root) {
    root.file('core/__init__.py', '');
    root.file('ui/__init__.py', '');
    for (const file of PYTHON_PROJECT_FILES) {
      root.file(file.path, file.content);
    }
  }
  return zip;
}

export async function downloadPythonProjectZip(): Promise<void> {
  const zip = createPythonProjectZip();
  const blob = await zip.generateAsync({ type: 'blob' });
  triggerBlobDownload(blob, 'bt-sanitizer-pro-python-suite.zip');
}

export function triggerTextDownload(filename: string, content: string, mime = 'text/plain;charset=utf-8'): void {
  const blob = new Blob([content], { type: mime });
  triggerBlobDownload(blob, filename);
}

function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
