// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import { useState } from 'react';
import {
  Check,
  Copy,
  Download,
  FileCode2,
  FolderArchive,
  PackageCheck,
  Terminal,
} from 'lucide-react';
import {
  downloadPythonProjectZip,
  PYTHON_PROJECT_FILES,
  triggerTextDownload,
} from '../pythonSuite';

export function PythonSourceView() {
  const [selectedPath, setSelectedPath] = useState<string>('build_exe.bat');
  const [copiedPath, setCopiedPath] = useState<string | null>(null);
  const [zipDownloading, setZipDownloading] = useState(false);

  const activeFile =
    PYTHON_PROJECT_FILES.find((f) => f.path === selectedPath) ?? PYTHON_PROJECT_FILES[0];

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(activeFile.content);
      setCopiedPath(activeFile.path);
      setTimeout(() => setCopiedPath(null), 1800);
    } catch {
      // Fallback ignored in restricted clipboard contexts
    }
  };

  const handleZipDownload = async () => {
    setZipDownloading(true);
    try {
      await downloadPythonProjectZip();
    } finally {
      setZipDownloading(false);
    }
  };

  const lines = activeFile.content.split('\n');

  return (
    <div className="space-y-5">
      {/* Architecture & 1-Click ZIP + .exe Build Banner */}
      <div className="bg-[#111723] border border-[#1E283B] rounded-lg p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1.5">
          <h2 className="text-sm font-semibold text-[#E6ECF5]">
            Komplett-Programm als eigenständige Windows-.exe erstellen (Python 3.11+ / PySide6)
          </h2>
          <p className="text-xs text-[#8B9BB6] max-w-3xl leading-relaxed">
            Das ZIP-Paket enthält den gesamten Quellcode (<span className="font-mono text-[#B4C2D9]">main.py</span>, <span className="font-mono text-[#B4C2D9]">core/*</span>, <span className="font-mono text-[#B4C2D9]">ui/*</span>), die PyInstaller-Spec (<span className="font-mono text-[#B4C2D9]">bt_sanitizer_pro.spec</span>), das UAC-Admin-Manifest sowie <span className="font-mono text-[#B4C2D9]">build_exe.bat</span> / <span className="font-mono text-[#B4C2D9]">build_exe.ps1</span> — ein Doppelklick erzeugt automatisch <span className="font-mono text-[#CBD5E7]">dist\BT-Sanitizer-Pro.exe</span>.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setSelectedPath('bt_sanitizer_pro.spec')}
            className="px-3 py-2 text-xs font-medium bg-[#161E2E] hover:bg-[#1E2940] border border-[#26334B] text-[#DCE4F2] rounded-md transition-colors inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <PackageCheck className="w-3.5 h-3.5 text-[#60A5FA]" aria-hidden="true" />
            <span>.spec ansehen</span>
          </button>

          <button
            type="button"
            onClick={handleZipDownload}
            disabled={zipDownloading}
            className="px-4 py-2 text-xs font-semibold bg-[#2B7FFF] hover:bg-[#3A8BFF] disabled:opacity-50 text-white rounded-md transition-colors inline-flex items-center justify-center gap-2 whitespace-nowrap"
          >
            <FolderArchive className="w-4 h-4" aria-hidden="true" />
            <span>
              {zipDownloading
                ? 'ZIP wird erstellt...'
                : 'Komplett-Suite & .exe-Builder (.zip) laden'}
            </span>
          </button>
        </div>
      </div>

      {/* Modular Architecture Summary */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5 text-xs">
        <div className="bg-[#111723] border border-[#1E283B] rounded-lg p-3.5">
          <div className="font-semibold text-[#E6ECF5]">1. Entpacken & build_exe.bat starten</div>
          <p className="text-[#8B9BB6] mt-1 leading-relaxed">
            <span className="font-mono text-[#CBD5E7]">build_exe.bat</span> oder <span className="font-mono text-[#CBD5E7]">build_exe.ps1</span> richtet <span className="font-mono text-[#CBD5E7]">.venv</span> ein, installiert PySide6 + PyInstaller und baut das gesamte Projekt vollautomatisch.
          </p>
        </div>
        <div className="bg-[#111723] border border-[#1E283B] rounded-lg p-3.5">
          <div className="font-semibold text-[#E6ECF5]">2. Vollständige Module in einer .exe</div>
          <p className="text-[#8B9BB6] mt-1 leading-relaxed">
            <span className="font-mono text-[#CBD5E7]">bt_sanitizer_pro.spec</span> bündelt <span className="font-mono text-[#CBD5E7]">core/*</span>, <span className="font-mono text-[#CBD5E7]">ui/*</span>, Qt6-Abhängigkeiten und <span className="font-mono text-[#CBD5E7]">uac_manifest.xml</span> in eine einzelne Datei ohne Konsole.
          </p>
        </div>
        <div className="bg-[#111723] border border-[#1E283B] rounded-lg p-3.5">
          <div className="font-semibold text-[#E6ECF5]">3. In-App-.exe-Builder enthalten</div>
          <p className="text-[#8B9BB6] mt-1 leading-relaxed">
            Über <span className="font-mono text-[#CBD5E7]">core/exe_builder.py</span> lässt sich die Standalone-.exe auch direkt aus der laufenden Python-Oberfläche (unter <em>Forensik & Backups</em>) kompilieren.
          </p>
        </div>
      </div>

      {/* File Explorer + Source Viewer */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <div className="xl:col-span-4 bg-[#111723] border border-[#1E283B] rounded-lg overflow-hidden">
          <div className="px-3.5 py-2.5 bg-[#0D131F] border-b border-[#1E283B] text-xs font-semibold text-[#9AA8BF]">
            Projektdateien ({PYTHON_PROJECT_FILES.length} Dateien)
          </div>
          <div className="divide-y divide-[#1A2334] max-h-[540px] overflow-y-auto">
            {PYTHON_PROJECT_FILES.map((file) => {
              const active = file.path === activeFile.path;
              return (
                <button
                  key={file.path}
                  type="button"
                  onClick={() => setSelectedPath(file.path)}
                  className={`w-full text-left px-3.5 py-2.5 transition-colors ${
                    active ? 'bg-[#17243A]' : 'hover:bg-[#141C2B]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-medium text-[#E6ECF5] flex items-center gap-2 truncate">
                      <FileCode2 className="w-3.5 h-3.5 text-[#60A5FA] shrink-0" aria-hidden="true" />
                      {file.path}
                    </span>
                    <span className="text-[10px] font-mono text-[#7C8CA8] shrink-0 tabular-nums">
                      {file.content.split('\n').length} Z.
                    </span>
                  </div>
                  <p className="text-[11px] text-[#7C8CA8] mt-1 line-clamp-2">
                    {file.description}
                  </p>
                </button>
              );
            })}
          </div>
        </div>

        <div className="xl:col-span-8 bg-[#0B1019] border border-[#1E283B] rounded-lg overflow-hidden">
          <div className="px-4 py-2.5 bg-[#101622] border-b border-[#1E283B] flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0">
              <span className="font-mono text-xs font-semibold text-[#F4F7FC]">
                {activeFile.path}
              </span>
              <span className="text-[#6F809C] text-xs ml-2 tabular-nums">
                · {lines.length} Zeilen
              </span>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleCopy}
                className="px-2.5 py-1 text-xs bg-[#161E2E] hover:bg-[#1F2C45] border border-[#26334B] text-[#DCE4F2] rounded inline-flex items-center gap-1.5"
              >
                {copiedPath === activeFile.path ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-[#4ADE80]" aria-hidden="true" />
                    Kopiert
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                    Kopieren
                  </>
                )}
              </button>
              <button
                type="button"
                onClick={() =>
                  triggerTextDownload(
                    activeFile.path.split('/').pop() ?? activeFile.path,
                    activeFile.content
                  )
                }
                className="px-2.5 py-1 text-xs bg-[#161E2E] hover:bg-[#1F2C45] border border-[#26334B] text-[#DCE4F2] rounded inline-flex items-center gap-1.5"
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                Datei laden
              </button>
            </div>
          </div>

          <div className="max-h-[540px] overflow-auto p-4 font-mono text-[11.5px] leading-relaxed text-[#D7E2F4]">
            <pre className="m-0">
              {lines.map((line, idx) => (
                <div key={idx} className="table-row">
                  <span className="table-cell select-none pr-4 text-right text-[#4E5E7A] tabular-nums w-10">
                    {idx + 1}
                  </span>
                  <span className="table-cell whitespace-pre">{line}</span>
                </div>
              ))}
            </pre>
          </div>
        </div>
      </div>

      {/* Quick Start & Turnkey .exe Build Reference */}
      <div className="bg-[#111723] border border-[#1E283B] rounded-lg p-5 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-[#E6ECF5]">
          <Terminal className="w-4 h-4 text-[#60A5FA]" aria-hidden="true" />
          Eigenständige Windows-.exe erstellen (Windows 10 & 11)
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
          <div className="space-y-1.5">
            <div className="font-medium text-[#CBD5E7]">
              Option A — Vollautomatisch per Doppelklick / PowerShell
            </div>
            <pre className="bg-[#090D14] border border-[#1A2334] rounded p-3 font-mono text-[11px] text-[#C4D3EC] overflow-x-auto">
{`# ZIP entpacken und einfach starten:
.\\build_exe.bat
# oder in PowerShell:
.\\build_exe.ps1
# Ergebnis: dist\\BT-Sanitizer-Pro.exe (inkl. UAC-Manifest)`}
            </pre>
          </div>
          <div className="space-y-1.5">
            <div className="font-medium text-[#CBD5E7]">
              Option B — Direkt aus Python starten & über UI kompilieren
            </div>
            <pre className="bg-[#090D14] border border-[#1A2334] rounded p-3 font-mono text-[11px] text-[#C4D3EC] overflow-x-auto">
{`python -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
python main.py
# Oder direkt manuell bauen:
pyinstaller --noconfirm --clean bt_sanitizer_pro.spec`}
            </pre>
          </div>
        </div>
      </div>
    </div>
  );
}

