// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  FileText,
  FolderOpen,
  Lock,
  Power,
  RotateCcw,
  ShieldCheck,
  Terminal,
  Trash2,
} from 'lucide-react';

interface GuideHelpViewProps {
  isElectronWindows: boolean;
  autostartEnabled: boolean;
  backupsPath?: string;
  logsPath?: string;
  onToggleAutostart: (nextEnabled: boolean) => void;
  onOpenBackupsFolder: () => void;
  onOpenLatestLog: () => void;
  onRunUninstallCleanup: (removeBackups: boolean) => void;
}

export function GuideHelpView({
  isElectronWindows,
  autostartEnabled,
  backupsPath,
  logsPath,
  onToggleAutostart,
  onOpenBackupsFolder,
  onOpenLatestLog,
  onRunUninstallCleanup,
}: GuideHelpViewProps) {
  const effectiveBackupsPath = backupsPath || '%LOCALAPPDATA%\\Sanizer\\backups';
  const effectiveLogsPath = logsPath || '%LOCALAPPDATA%\\Sanizer\\logs';

  return (
    <div className="space-y-6" data-testid="guide-help-view">
      {/* Header Banner */}
      <section className="bg-[#111723] border border-[#1E283B] rounded-lg p-5 space-y-2">
        <div className="flex items-center gap-2.5">
          <BookOpen className="w-5 h-5 text-[#60A5FA] shrink-0" aria-hidden="true" />
          <h2 className="text-base font-bold text-[#F4F7FC]">
            Anleitung, System-Automatik &amp; Hilfe (BT-Sanitizer Pro)
          </h2>
        </div>
        <p className="text-xs text-[#9AA8BF] leading-relaxed max-w-4xl">
          BT-Sanitizer Pro arbeitet deterministisch nach dem wissenschaftlichen Prinzip{' '}
          <span className="font-mono text-[#E6ECF5]">Evaluate → Decide → Act</span>. Jeder
          Eingriff in das Windows-Bluetooth-Subsystem erfolgt idempotent, mit vorherigem
          Registry-Backup, strikter Whitelist für gekoppelte und aktive Geräte sowie vollständiger
          Protokollierung — 100 % lokal ohne Cloud oder Telemetrie.
        </p>
      </section>

      {/* Section 1: Schnellstart & Funktionsweise */}
      <section
        aria-label="Schnellstart und Funktionsweise"
        className="bg-[#111723] border border-[#1E283B] rounded-lg p-5 space-y-4"
      >
        <h3 className="text-sm font-semibold text-[#E6ECF5] flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-[#4ADE80] shrink-0" aria-hidden="true" />
          <span>1. Schnellstart &amp; Funktionsweise</span>
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="bg-[#0D131F] border border-[#1C2537] rounded-md p-3.5 space-y-1.5">
            <div className="font-mono text-[11px] text-[#60A5FA] font-semibold">
              PHASE 1 · EVALUATE (ANALYSE)
            </div>
            <p className="text-[#CBD5E7] leading-relaxed">
              Liest sprachunabhängig per UTF-8-PowerShell und CIM (
              <span className="font-mono">Win32_PnPSignedDriver</span>,{' '}
              <span className="font-mono">Get-PnpDevice</span>,{' '}
              <span className="font-mono">ComDB</span>,{' '}
              <span className="font-mono">BTHPORT\Parameters\Devices</span> und Windows-Event-Logs)
              den realen Zustand aus. Fehler werden niemals still verschluckt.
            </p>
          </div>
          <div className="bg-[#0D131F] border border-[#1C2537] rounded-md p-3.5 space-y-1.5">
            <div className="font-mono text-[11px] text-[#FBBF24] font-semibold">
              PHASE 2 · DECIDE (KLASSIFIZIERUNG)
            </div>
            <p className="text-[#CBD5E7] leading-relaxed">
              Jeder Fund wird exakt in <span className="font-mono">SAFE_AUTO</span>,{' '}
              <span className="font-mono">WARN_MANUAL</span> oder{' '}
              <span className="font-mono">KEEP</span> eingestuft. Vor dem Schreiben von
              Registry-Policies wird der Ist-Zustand geprüft — identische Werte werden nie doppelt
              geschrieben.
            </p>
          </div>
          <div className="bg-[#0D131F] border border-[#1C2537] rounded-md p-3.5 space-y-1.5">
            <div className="font-mono text-[11px] text-[#4ADE80] font-semibold">
              PHASE 3 · ACT (IDEMPOTENTER AUTO-FIX)
            </div>
            <p className="text-[#CBD5E7] leading-relaxed">
              Führt ausschließlich <span className="font-mono">SAFE_AUTO</span>-Aktionen aus und
              legt nur bei mindestens einer echten Änderung ein Backup an. Sind 0 Änderungen nötig,
              erfolgen 0 Schreibvorgänge und der Status lautet{' '}
              <span className="font-mono text-[#4ADE80]">„System optimal“</span>.
            </p>
          </div>
        </div>
      </section>

      {/* Section 2: Bedeutung der Klassifizierungen */}
      <section
        aria-label="Klassifizierungs-Legende"
        className="bg-[#111723] border border-[#1E283B] rounded-lg p-5 space-y-4"
      >
        <h3 className="text-sm font-semibold text-[#E6ECF5] flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-[#60A5FA] shrink-0" aria-hidden="true" />
          <span>2. Bedeutung der Klassifizierungen (SAFE_AUTO, WARN_MANUAL, KEEP)</span>
        </h3>
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 text-xs">
          <div className="bg-[#0E1E17] border border-[#1E4735] rounded-md p-4 space-y-2">
            <div className="font-mono font-bold text-[#4ADE80]">SAFE_AUTO · Sicher automatisch</div>
            <ul className="space-y-1.5 text-[#C6E8D4] list-disc pl-4 leading-relaxed">
              <li>
                Abweichende NIST/Anti-KNOB-Policies (sofern kein EventID-48-Konflikt vorliegt).
              </li>
              <li>
                Verwaiste Phantom-Geräte (<span className="font-mono">Present == False</span>,{' '}
                <span className="font-mono">Status == Unknown</span>, MAC nicht in{' '}
                <span className="font-mono">BTHPORT\Parameters\Devices</span>).
              </li>
              <li>
                Verifizierte verwaiste ComDB-Bits (&gt; COM2, weder in{' '}
                <span className="font-mono">SERIALCOMM</span> noch als aktiver PnP-Port vorhanden).
              </li>
              <li>Deterministische Heilung aktiver PnP-Problemcodes (Code 10, 22, 28, 31, 43).</li>
            </ul>
          </div>

          <div className="bg-[#231B0E] border border-[#4D3A18] rounded-md p-4 space-y-2">
            <div className="font-mono font-bold text-[#FBBF24]">
              WARN_MANUAL · Manuelle Prüfung
            </div>
            <ul className="space-y-1.5 text-[#E8D5B5] list-disc pl-4 leading-relaxed">
              <li>
                Veraltete, unbenutzte <span className="font-mono">oem*.inf</span>-Treiberpakete mit
                neuerer Version für dieselbe Hardware-ID (Entfernung bewusst manuell und strikt
                ohne <span className="font-mono">/force</span>).
              </li>
              <li>
                Kompatibilitäts-Wächter bei <span className="font-mono">BTHUSB EventID 48</span>:
                Weiteres Policy-Hardening wird pausiert, bis 7-Byte-Modus oder Rollback gewählt
                wird.
              </li>
            </ul>
          </div>

          <div className="bg-[#101827] border border-[#24344F] rounded-md p-4 space-y-2">
            <div className="font-mono font-bold text-[#93C5FD]">KEEP · Strikt geschützt</div>
            <ul className="space-y-1.5 text-[#CBD5E7] list-disc pl-4 leading-relaxed">
              <li>
                Alle aktiven Geräte (<span className="font-mono">Present == True</span>,{' '}
                <span className="font-mono">Status == OK</span>) sowie aktive Bluetooth-Mäuse und
                -Tastaturen (HID-Lockout-Schutz).
              </li>
              <li>
                Alle gekoppelten Geräte, deren MAC unter{' '}
                <span className="font-mono">BTHPORT\Parameters\Devices</span> existiert (auch wenn
                gerade ausgeschaltet).
              </li>
              <li>
                Windows-Inbox-Treiber (<span className="font-mono">bth.inf</span>,{' '}
                <span className="font-mono">bthleenum.inf</span>) und aktive Hardware-COM-Ports.
              </li>
            </ul>
          </div>
        </div>
      </section>

      {/* Section 3: Backup & Rollback */}
      <section
        aria-label="Backup und Rollback"
        className="bg-[#111723] border border-[#1E283B] rounded-lg p-5 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-sm font-semibold text-[#E6ECF5] flex items-center gap-2">
            <RotateCcw className="w-4 h-4 text-[#60A5FA] shrink-0" aria-hidden="true" />
            <span>3. Backup &amp; Rollback (%LOCALAPPDATA%\Sanizer\backups)</span>
          </h3>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={onOpenBackupsFolder}
              className="px-3 py-1.5 text-xs font-medium bg-[#161E2E] hover:bg-[#1E2A42] border border-[#2A3852] text-[#DCE4F2] rounded-md inline-flex items-center gap-1.5"
            >
              <FolderOpen className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Backup-Ordner öffnen</span>
            </button>
            <button
              type="button"
              onClick={onOpenLatestLog}
              className="px-3 py-1.5 text-xs font-medium bg-[#161E2E] hover:bg-[#1E2A42] border border-[#2A3852] text-[#DCE4F2] rounded-md inline-flex items-center gap-1.5"
            >
              <FileText className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Letztes Log öffnen</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs text-[#9AA8BF] leading-relaxed">
          <div className="bg-[#0D131F] border border-[#1C2537] rounded-md p-3.5 space-y-2">
            <div className="font-semibold text-[#E6ECF5]">Saubere Laufzeitpfade (Zero-PII)</div>
            <p>
              Laufzeitdaten werden niemals im Installations- oder Programmverzeichnis abgelegt,
              sondern strikt benutzerbezogen im lokalen AppData-Verzeichnis:
            </p>
            <div className="font-mono text-[11px] bg-[#080C13] border border-[#1A2334] rounded p-2.5 text-[#CBD5E7] space-y-1 break-all">
              <div>Backups: {effectiveBackupsPath}</div>
              <div>Logs: {effectiveLogsPath}</div>
              <div>Config: %LOCALAPPDATA%\Sanizer\config.json</div>
            </div>
          </div>

          <div className="bg-[#0D131F] border border-[#1C2537] rounded-md p-3.5 space-y-2">
            <div className="font-semibold text-[#E6ECF5]">
              Wiederherstellung &amp; 24h-Checkpoint-Schutz
            </div>
            <p>
              Vor jeder echten Schreibaktion exportiert BT-Sanitizer Pro{' '}
              <span className="font-mono text-[#CBD5E7]">comdb.reg</span>,{' '}
              <span className="font-mono text-[#CBD5E7]">bt_policies.reg</span> und{' '}
              <span className="font-mono text-[#CBD5E7]">bthport_devices.reg</span>. Zum manuellen
              Rollback genügt ein Doppelklick auf die gewünschte{' '}
              <span className="font-mono text-[#CBD5E7]">.reg</span>-Datei oder der{' '}
              <strong className="text-[#E6ECF5]">1-Klick-Rollback</strong> im Tab
              Security-Hardening. Windows drosselt{' '}
              <span className="font-mono text-[#CBD5E7]">Checkpoint-Computer</span> automatisch auf
              1 Punkt pro 24 Stunden — dies wird sauber als{' '}
              <span className="font-mono">[INFO]</span> ohne Fehlermeldung protokolliert.
            </p>
          </div>
        </div>
      </section>

      {/* Section 4: Autostart, System-Tray & Fehlerbehebung */}
      <section
        aria-label="Autostart, System-Tray und Fehlerbehebung"
        className="bg-[#111723] border border-[#1E283B] rounded-lg p-5 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-sm font-semibold text-[#E6ECF5] flex items-center gap-2">
            <Power className="w-4 h-4 text-[#4ADE80] shrink-0" aria-hidden="true" />
            <span>4. Autostart (\SanizerAutoGuard), System-Tray &amp; EventID-48-Hilfe</span>
          </h3>

          {/* Paket 4 Autostart Toggle */}
          <label
            data-testid="autostart-toggle-label"
            className="inline-flex items-center gap-2.5 px-3 py-1.5 rounded-md bg-[#0D131F] border border-[#24344F] text-xs cursor-pointer select-none"
          >
            <input
              type="checkbox"
              data-testid="autostart-toggle-checkbox"
              checked={autostartEnabled}
              onChange={(e) => onToggleAutostart(e.target.checked)}
              className="w-4 h-4 accent-[#2B7FFF]"
            />
            <span className="font-medium text-[#E6ECF5]">
              Autostart beim Windows-Start (\SanizerAutoGuard)
            </span>
          </label>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs text-[#9AA8BF] leading-relaxed">
          <div className="bg-[#0D131F] border border-[#1C2537] rounded-md p-3.5 space-y-2">
            <div className="font-semibold text-[#E6ECF5]">
              Windows-Aufgabenplanung &amp; Tray-Workflow
            </div>
            <p>
              Der Autostart nutzt die native Windows-Aufgabenplanung (
              <span className="font-mono text-[#CBD5E7]">\SanizerAutoGuard</span>) mit{' '}
              <span className="font-mono text-[#CBD5E7]">LogonTrigger (PT15S)</span>,{' '}
              <span className="font-mono text-[#CBD5E7]">InteractiveToken + HighestAvailable</span>,
              Akkubetrieb erlaubt, <span className="font-mono">ExecutionTimeLimit=PT0S</span> und{' '}
              <span className="font-mono">IgnoreNew</span> (Single-Instance-Schutz).
            </p>
            <ul className="space-y-1 list-disc pl-4">
              <li>
                <span className="text-[#4ADE80] font-semibold">Grünes Tray-Icon:</span> System
                optimal oder sicher bereinigt.
              </li>
              <li>
                <span className="text-[#FBBF24] font-semibold">Gelbes Tray-Icon:</span> Manuelle
                Prüfung empfohlen (z. B. EventID 48 oder veraltete OEM-Treiber).
              </li>
              <li>
                <span className="text-[#F87171] font-semibold">Rotes Tray-Icon:</span> Scan- oder
                Ausführungsfehler — Details über „Letztes Log öffnen“.
              </li>
              <li>
                Klick auf <span className="font-mono">X</span> minimiert ins System-Tray; echtes
                Beenden erfolgt über das Tray-Kontextmenü → <em>Beenden</em>.
              </li>
            </ul>
            {!isElectronWindows && (
              <p className="text-[11px] text-[#7C8CA8] pt-1">
                Hinweis: Im Browser-Modus wird der Autostart-Status lokal vorgemerkt; die echte
                Aufgabenplanungs-Registrierung erfolgt automatisch in der Windows-Desktop-.exe.
              </p>
            )}
          </div>

          <div className="bg-[#0D131F] border border-[#1C2537] rounded-md p-3.5 space-y-2">
            <div className="font-semibold text-[#E6ECF5] flex items-center gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5 text-[#FBBF24]" aria-hidden="true" />
              <span>Fehlerbehebung: Altgeräte &amp; BTHUSB EventID 48</span>
            </div>
            <p>
              Falls sich ein sehr altes Bluetooth-Gerät nach der 128-Bit-NIST-Härtung (
              <span className="font-mono text-[#CBD5E7]">MinimumEncryptionKeySize = 16</span>) nicht
              verbindet, protokolliert Windows{' '}
              <span className="font-mono text-[#FBBF24]">BTHUSB EventID 48</span>. BT-Sanitizer Pro
              erkennt dies automatisch, pausiert weiteres Hardening und empfiehlt im Tab{' '}
              <em>Security-Hardening</em> den Wechsel auf{' '}
              <strong className="text-[#E6ECF5]">7 Bytes (56-Bit Kompatibilität)</strong> oder den{' '}
              <strong className="text-[#E6ECF5]">1-Klick-Rollback</strong>.
            </p>
            <div className="pt-1">
              <div className="font-semibold text-[#E6ECF5] flex items-center gap-1.5 mb-1">
                <Terminal className="w-3.5 h-3.5 text-[#60A5FA]" aria-hidden="true" />
                <span>Unterstützte CLI-Parameter</span>
              </div>
              <div className="font-mono text-[11px] bg-[#080C13] border border-[#1A2334] rounded p-2 text-[#CBD5E7] space-y-0.5">
                <div>--tray --auto-optimize · Hintergrund-Start &amp; SAFE_AUTO</div>
                <div>--uninstall-cleanup · Entfernt \SanizerAutoGuard &amp; Logs/Config</div>
                <div>--help · Gibt diese CLI-Übersicht aus</div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Section 5: Transparenz, Datenschutz & Sauberes Zurücksetzen */}
      <section
        aria-label="Transparenz, Datenschutz und Deinstallations-Bereinigung"
        className="bg-[#111723] border border-[#1E283B] rounded-lg p-5 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-sm font-semibold text-[#E6ECF5] flex items-center gap-2">
            <Lock className="w-4 h-4 text-[#4ADE80] shrink-0" aria-hidden="true" />
            <span>5. Transparenz, Datenschutz &amp; Rückstandsfreies Zurücksetzen</span>
          </h3>
          <button
            type="button"
            data-testid="uninstall-cleanup-button"
            onClick={() => onRunUninstallCleanup(false)}
            className="px-3 py-1.5 text-xs font-medium bg-[#231519] hover:bg-[#311C22] border border-[#5A2935] text-[#FCA5A5] rounded-md inline-flex items-center gap-1.5"
          >
            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Autostart &amp; Logs bereinigen (--uninstall-cleanup)</span>
          </button>
        </div>

        <div className="text-xs text-[#9AA8BF] leading-relaxed space-y-2">
          <p>
            <strong className="text-[#E6ECF5]">100 % Lokal · 0 % Telemetrie · 0 % PII:</strong>{' '}
            BT-Sanitizer Pro baut keinerlei Netzwerk- oder Cloud-Verbindungen auf, erfasst keine
            Nutzungsdaten, speichert keine E-Mail-Adressen und verarbeitet alle Bluetooth- und
            Registry-Informationen ausschließlich lokal auf Ihrem Windows-System.
          </p>
          <p>
            Die Schaltfläche <em>„Autostart &amp; Logs bereinigen“</em> (identisch mit dem
            CLI-Aufruf <span className="font-mono text-[#CBD5E7]">--uninstall-cleanup</span>)
            entfernt den geplanten Task <span className="font-mono">\SanizerAutoGuard</span> sowie
            App-Logs und Konfigurationen sauber. Ihre Registry-Backups unter{' '}
            <span className="font-mono">%LOCALAPPDATA%\Sanizer\backups</span> bleiben dabei
            standardmäßig zur Sicherheit erhalten.
          </p>
        </div>
      </section>
    </div>
  );
}
