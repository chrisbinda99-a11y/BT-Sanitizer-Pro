// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import { DeviceStatus } from '../engine/types';

interface StatusTagProps {
  status: DeviceStatus;
}

const STATUS_META: Record<
  DeviceStatus,
  { label: string; className: string }
> = {
  active: {
    label: 'Aktiv',
    className: 'bg-[#12261E] text-[#4ADE80] border-[#1F4A36]',
  },
  absent_paired: {
    label: 'Abwesend',
    className: 'bg-[#271F10] text-[#FBBF24] border-[#4A3818]',
  },
  ghost: {
    label: 'Ghost / Unplugged',
    className: 'bg-[#2A1419] text-[#F87171] border-[#52222B]',
  },
  error: {
    label: 'Gerätefehler',
    className: 'bg-[#2A1419] text-[#F87171] border-[#52222B]',
  },
  protected_hid: {
    label: 'Whitelist / Eingabegerät',
    className: 'bg-[#122038] text-[#60A5FA] border-[#213B66]',
  },
};

export function StatusTag({ status }: StatusTagProps) {
  const meta = STATUS_META[status];
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 text-[11px] font-medium rounded-[4px] border whitespace-nowrap ${meta.className}`}
    >
      {meta.label}
    </span>
  );
}
