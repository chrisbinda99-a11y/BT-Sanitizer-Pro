// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import { ProblemCodeInfo } from './types';

export const PROBLEM_CODES: Record<number, ProblemCodeInfo> = {
  0: {
    code: 0,
    title: 'CM_PROB_NONE — Betriebsbereit',
    shortLabel: 'Kein Fehler',
    severity: 'none',
    cause: 'Gerät ist ordnungsgemäß über Plug & Play gestartet und weist keine Treiber- oder Ressourcenkonflikte auf.',
    playbookSummary: 'Keine Reparatur erforderlich.',
    steps: ['Status verifiziert via CM_Get_DevNode_Status (DN_STARTED).'],
    recommendedAction: 'none',
  },
  10: {
    code: 10,
    title: 'Code 10 — Das Gerät kann nicht gestartet werden (CM_PROB_FAILED_START)',
    shortLabel: 'Code 10 (Startfehler)',
    severity: 'critical',
    cause: 'Der Treiber hat beim IRP_MN_START_DEVICE-Aufruf einen Fehler zurückgegeben — häufig durch hängende HCI-Firmware-Zustände, USB-Selektives-Energiesparen oder korrupte BTHMODEM/BTHUSB-Initialisierung.',
    playbookSummary: 'Kontrollierter Power-Cycle: Deaktivieren → 3s Entlade-Wartezeit → Re-Aktivieren (pnputil /restart-device), Host-Controller-Reset & Prüfung der USB-Energieverwaltung.',
    steps: [
      'Geräteinstanz via pnputil /disable-device sauber trennen',
      '3 Sekunden Wartezeit zum Entladen des HCI/USB-Controller-Zustands',
      'USB-Selektives-Energiesparen für Parent-Hub prüfen (AllowIdleIrpInD3)',
      'Geräteinstanz via pnputil /enable-device und /restart-device neu initialisieren',
      'DevNode-Status via CM_Get_DevNode_Status verifizieren (Ziel: ProblemCode 0)',
    ],
    recommendedAction: 'restart_device',
  },
  22: {
    code: 22,
    title: 'Code 22 — Dieses Gerät ist deaktiviert (CM_PROB_DISABLED)',
    shortLabel: 'Code 22 (Deaktiviert)',
    severity: 'warning',
    cause: 'Das Gerät wurde administrativ, durch ein fehlerhaftes Energieprofil oder einen abgestürzten Verbindungsmanager im Geräte-Manager deaktiviert.',
    playbookSummary: 'Kontrolliertes Re-Aktivieren der PnP-Instanz über pnputil /enable-device mit anschließender Dienst-Verifikation.',
    steps: [
      'Prüfen, ob Eltern-Controller (BTHUSB / BTHPORT) aktiv ist',
      'Geräteinstanz gezielt aktivieren via pnputil /enable-device',
      'PnP-Statusflag DN_STARTED prüfen und Verbindungspfad verifizieren',
    ],
    recommendedAction: 'enable_device',
  },
  28: {
    code: 28,
    title: 'Code 28 — Treiber für dieses Gerät wurden nicht installiert (CM_PROB_FAILED_INSTALL)',
    shortLabel: 'Code 28 (Treiber fehlt)',
    severity: 'critical',
    cause: 'Für die Hardware-ID existiert kein gebundener Treiberknoten — typisch nach Windows-Feature-Updates oder abgebrochener BLE-/GATT-Profil-Installation.',
    playbookSummary: 'Driver-Store-Abgleich (pnputil /enum-drivers) und erzwungener Hardware-Rescan (pnputil /scan-devices) zur Neu-Bindung signierter Inbox-/OEM-Treiber.',
    steps: [
      'Lokalen Windows Driver Store auf passende Bluetooth-/BTHLE-.inf-Pakete prüfen',
      'Plug-&-Play-Hardware-Rescan auslösen via pnputil /scan-devices',
      'Signierten Microsoft-/OEM-Treiber erneut an Hardware-ID binden',
      'Erfolgreiche Treiberbindung und Problemcode 0 verifizieren',
    ],
    recommendedAction: 'rescan_drivers',
  },
  31: {
    code: 31,
    title: 'Code 31 — Gerät funktioniert nicht ordnungsgemäß (CM_PROB_FAILED_ADD)',
    shortLabel: 'Code 31 (Treiber nicht geladen)',
    severity: 'critical',
    cause: 'Windows konnte den erforderlichen Kernel- oder Filtertreiber nicht laden — oft verursacht durch beschädigte Audio-Filter, veraltete OEM-Treiberreste oder gestoppten DeviceAssociationService.',
    playbookSummary: 'Abhängige Bluetooth-Dienste prüfen, Hardware-Rescan ausführen und Treiberbindung gegen den lokalen Driver-Store neu aufbauen.',
    steps: [
      'Integrität von bthserv und DeviceAssociationService prüfen',
      'Lokalen Driver-Store auf konkurrierende OEM-Treiberduplikate prüfen',
      'Geräte-Rescan & Neu-Initialisierung via pnputil /scan-devices ausführen',
      'Treiberladezustand über CM_Get_DevNode_Status bestätigen',
    ],
    recommendedAction: 'rescan_drivers',
  },
  43: {
    code: 43,
    title: 'Code 43 — Gerät hat Fehler gemeldet und wurde angehalten (CM_PROB_FAILED_POST_START)',
    shortLabel: 'Code 43 (Hardware-/HCI-Fehler)',
    severity: 'critical',
    cause: 'Der Bluetooth-Host-Controller oder das USB-HCI-Interface hat einen fatalen Zustand (Command Timeout / Desynchronisierung nach Standby/Modern Standby) gemeldet.',
    playbookSummary: 'Host-Controller-Neustart (Disable → 3s Pause → Enable/Restart), Reset des Bluetooth-Stacks (bthserv/BTAGService) und USB-Power-Management-Check.',
    steps: [
      'Bluetooth-Dienste (BTAGService, bthserv) kontrolliert pausieren',
      'Host-Controller deaktivieren (pnputil /disable-device) und 3s Reset-Pause einhalten',
      'USB-Selektives-Energiesparen auf Parent-Port prüfen',
      'Controller re-aktivieren (pnputil /restart-device) und Dienste geordnet hochfahren',
      'HCI-Initialisierung und Problemcode 0 verifizieren',
    ],
    recommendedAction: 'restart_device',
  },
  45: {
    code: 45,
    title: 'Code 45 — Gerät ist derzeit nicht an den Computer angeschlossen (CM_PROB_PHANTOM)',
    shortLabel: 'Code 45 (Nicht angeschlossen / Ghost)',
    severity: 'warning',
    cause: 'Nicht-präsente (unplugged) Plug-&-Play-Instanz im Gerätebaum. In großer Zahl oder als Duplikat gleicher MAC-Adresse Ursache für Pairing-Schleifen, Audio-Aussetzer und blockierte COM-Ports.',
    playbookSummary: 'Klassifizierung als Ghost-/Phantom-Gerät und rückstandsfreie PnP-Entfernung via pnputil /remove-device (Fallback: SetupDiCallClassInstaller DIF_REMOVE).',
    steps: [
      'Prüfen, ob Gerät nicht auf der Eingabegeräte-Whitelist (HID-Lockout) steht',
      'Automatisches Registry- & JSON-Backup anlegen',
      'PnP-Instanz rückstandsfrei entfernen via pnputil /remove-device',
      'Zugehörige verwaiste ComDB-Bits / Audio-Endpunkt-Reste bereinigen',
    ],
    recommendedAction: 'remove_ghost',
  },
};

export function getProblemCodeInfo(code: number): ProblemCodeInfo {
  if (PROBLEM_CODES[code]) {
    return PROBLEM_CODES[code];
  }
  return {
    code,
    title: `Code ${code} — Unbekannter PnP-Gerätefehler`,
    shortLabel: `Code ${code}`,
    severity: 'warning',
    cause: 'Gerät meldet einen nicht standardmäßigen Configuration-Manager-Problemcode.',
    playbookSummary: 'Hardware-Rescan und Geräte-Neustart durchführen.',
    steps: [
      'Gerätestatus prüfen via CM_Get_DevNode_Status',
      'pnputil /restart-device und /scan-devices ausführen',
    ],
    recommendedAction: 'restart_device',
  };
}
