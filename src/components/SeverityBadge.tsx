import React from 'react';
import { AlertCircle, AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';
import type { Severity } from '@/lib/types';

interface SeverityBadgeProps {
  severity: Severity | 'passed';
  compact?: boolean;
}

const CONFIG: Record<
  Severity | 'passed',
  { label: string; classes: string; icon: React.ReactNode }
> = {
  critical: {
    label: 'Critical',
    classes: 'bg-[#FF6977]/15 text-[#FF6977] border-[#FF6977]/40',
    icon: <ShieldAlert className="h-3.5 w-3.5" />,
  },
  high: {
    label: 'High',
    classes: 'bg-[#FFAD65]/15 text-[#FFAD65] border-[#FFAD65]/40',
    icon: <AlertTriangle className="h-3.5 w-3.5" />,
  },
  medium: {
    label: 'Medium',
    classes: 'bg-[#F4D06B]/15 text-[#F4D06B] border-[#F4D06B]/40',
    icon: <AlertCircle className="h-3.5 w-3.5" />,
  },
  low: {
    label: 'Low',
    classes: 'bg-[#B2BFCD]/15 text-[#B2BFCD] border-[#B2BFCD]/35',
    icon: <Info className="h-3.5 w-3.5" />,
  },
  passed: {
    label: 'Passed',
    classes: 'bg-[#25E3A2]/15 text-[#25E3A2] border-[#25E3A2]/40',
    icon: <CheckCircle2 className="h-3.5 w-3.5" />,
  },
};

export function SeverityBadge({ severity, compact = false }: SeverityBadgeProps) {
  const cfg = CONFIG[severity];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border font-semibold ${cfg.classes} ${
        compact ? 'px-2 py-0.5 text-[11px]' : 'px-2.5 py-1 text-xs'
      }`}
    >
      {cfg.icon}
      <span>{cfg.label}</span>
    </span>
  );
}
