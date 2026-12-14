// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import { ChevronDown, ChevronUp, Copy, Terminal, Trash2 } from 'lucide-react';
import { ConsoleLogEntry } from '../engine/types';

interface ConsoleDrawerProps {
  logs: ConsoleLogEntry[];
  isOpen: boolean;
  onToggle: () => void;
  onClear: () => void;
  onCopyAll: () => void;
}

const MODE_COLORS: Record<ConsoleLogEntry['mode'], string> = {
  SCAN: 'text-[#60A5FA]',
  'DRY-RUN': 'text-[#FBBF24]',
  LIVE: 'text-[#4ADE80]',
  BACKUP: 'text-[#A78BFA]',
  WARN: 'text-[#F87171]',
};

export function ConsoleDrawer({
  logs,
  isOpen,
  onToggle,
  onClear,
  onCopyAll,
}: ConsoleDrawerProps) {
  return (
    <section
      aria-label="Echtzeit-Konsolen-Protokoll"
      className="border-t border-[#1E283B] bg-[#0D121C] shrink-0"
    >
      <div className="min-h-10 py-1.5 px-3 sm:px-4 flex items-center justify-between gap-2">
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={isOpen}
          className="flex items-center gap-2 min-w-0 text-xs font-medium text-[#CBD5E7] hover:text-white transition-colors"
        >
          <Terminal className="w-3.5 h-3.5 text-[#60A5FA] shrink-0" aria-hidden="true" />
          <span className="truncate">Echtzeit-Konsolen-Drawer</span>
          <span className="text-[#7C8CA8] font-mono tabular-nums whitespace-nowrap shrink-0">
            · {logs.length} Einträge
          </span>
          {isOpen ? (
            <ChevronDown className="w-3.5 h-3.5 text-[#7C8CA8] shrink-0" aria-hidden="true" />
          ) : (
            <ChevronUp className="w-3.5 h-3.5 text-[#7C8CA8] shrink-0" aria-hidden="true" />
          )}
        </button>

        {isOpen && (
          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={onCopyAll}
              className="px-2 py-1 text-xs text-[#9AA8BF] hover:text-white bg-[#141C2B] hover:bg-[#1B263B] border border-[#243148] rounded transition-colors flex items-center gap-1.5 whitespace-nowrap"
            >
              <Copy className="w-3 h-3 shrink-0" aria-hidden="true" />
              <span className="hidden sm:inline">Log kopieren</span>
              <span className="sm:hidden">Kopieren</span>
            </button>
            <button
              type="button"
              onClick={onClear}
              className="px-2 py-1 text-xs text-[#9AA8BF] hover:text-white bg-[#141C2B] hover:bg-[#1B263B] border border-[#243148] rounded transition-colors flex items-center gap-1.5 whitespace-nowrap"
            >
              <Trash2 className="w-3 h-3 shrink-0" aria-hidden="true" />
              <span>Leeren</span>
            </button>
          </div>
        )}
      </div>

      {isOpen && (
        <div
          data-testid="console-log-list"
          className="h-48 overflow-y-auto border-t border-[#1A2334] bg-[#090D14] px-4 py-2.5 font-mono text-[11.5px] leading-relaxed space-y-2"
        >
          {logs.length === 0 ? (
            <p className="text-[#6F809C]">
              Noch keine Befehle in dieser Sitzung protokolliert. Starten Sie eine Tiefenanalyse oder Bereinigung.
            </p>
          ) : (
            [...logs].reverse().map((entry) => (
              <div key={entry.id} className="border-b border-[#141C2A] pb-1.5 last:border-b-0">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                  <span className="text-[#6F809C] tabular-nums">[{entry.timestamp}]</span>
                  <span className={`font-semibold ${MODE_COLORS[entry.mode]}`}>
                    [{entry.mode}]
                  </span>
                  <span
                    className={`tabular-nums ${
                      entry.returnCode === 0 ? 'text-[#4ADE80]' : 'text-[#F87171]'
                    }`}
                  >
                    RC={entry.returnCode}
                  </span>
                  <span className="text-[#E2E8F5] break-all">{entry.command}</span>
                </div>
                <div className="text-[#93A4BE] pl-2 mt-0.5 break-words">{entry.output}</div>
              </div>
            ))
          )}
        </div>
      )}
    </section>
  );
}
