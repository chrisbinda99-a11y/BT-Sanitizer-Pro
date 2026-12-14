// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import { HealthReport } from '../engine/types';

interface HealthGaugeProps {
  report: HealthReport;
  isScanning: boolean;
}

export function HealthGauge({ report, isScanning }: HealthGaugeProps) {
  const radius = 64;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, report.score));
  const strokeDashoffset = circumference - (clamped / 100) * circumference;

  const strokeColor =
    clamped >= 85
      ? '#22C55E'
      : clamped >= 65
        ? '#3B82F6'
        : clamped >= 45
          ? '#F59E0B'
          : '#EF4444';

  const gradeTextClass =
    clamped >= 85
      ? 'text-[#4ADE80]'
      : clamped >= 65
        ? 'text-[#60A5FA]'
        : clamped >= 45
          ? 'text-[#FBBF24]'
          : 'text-[#F87171]';

  return (
    <div className="h-full bg-[#111723] border border-[#1E283B] rounded-lg p-5 flex flex-col lg:flex-row gap-6 items-start lg:items-center">
      {/* Gauge Ring */}
      <div className="relative flex items-center justify-center shrink-0 self-center lg:self-auto">
        <svg
          width="156"
          height="156"
          viewBox="0 0 156 156"
          className="-rotate-90"
          role="img"
          aria-label={`Bluetooth Health Index: ${clamped} von 100 (${report.grade})`}
        >
          <circle
            cx="78"
            cy="78"
            r={radius}
            fill="none"
            stroke="#1B2436"
            strokeWidth="11"
          />
          <circle
            cx="78"
            cy="78"
            r={radius}
            fill="none"
            stroke={strokeColor}
            strokeWidth="11"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={isScanning ? circumference * 0.72 : strokeDashoffset}
            className="transition-[stroke-dashoffset,stroke] duration-500 ease-out"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
          <span
            data-testid="health-score-value"
            className="text-3xl font-bold font-mono tabular-nums text-[#F4F7FC] leading-none"
          >
            {isScanning ? '…' : clamped}
          </span>
          <span className="text-[11px] font-mono text-[#7C8CA8] mt-1">von 100</span>
          <span className={`text-xs font-semibold mt-1 ${gradeTextClass}`}>
            {isScanning ? 'Analyse' : report.grade}
          </span>
        </div>
      </div>

      {/* Transparent Formula Breakdown */}
      <div className="flex-1 min-w-0 w-full">
        <div className="flex flex-wrap items-baseline justify-between gap-2 mb-3">
          <h2 className="text-sm font-semibold text-[#E6ECF5]">
            Bluetooth Health Index
          </h2>
          <span className="text-xs font-mono tabular-nums text-[#8B9BB6] whitespace-nowrap">
            Formel: 100 − {report.totalDeduction} = {clamped}
          </span>
        </div>

        <div className="divide-y divide-[#1A2334] border-t border-b border-[#1A2334]">
          {report.breakdown.map((item) => (
            <div
              key={item.id}
              className="py-1.5 flex items-center justify-between gap-3 text-xs"
            >
              <div className="flex items-center gap-2 min-w-0">
                <span className="text-[#CBD5E7] truncate">{item.label}</span>
                <span className="text-[#6F809C] font-mono hidden sm:inline">
                  ({item.formulaNote})
                </span>
              </div>
              <div className="flex items-center gap-4 shrink-0 font-mono tabular-nums">
                <span className="text-[#8B9BB6] w-12 text-right">n = {item.count}</span>
                <span
                  className={`w-12 text-right font-medium ${
                    item.deduction > 0 ? 'text-[#F87171]' : 'text-[#4ADE80]'
                  }`}
                >
                  {item.deduction > 0 ? `-${item.deduction}` : '0'}
                </span>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
