import React from 'react';

interface ReadinessRingProps {
  score: number;
  hasCritical?: boolean;
  size?: number;
  label?: string;
}

export function ReadinessRing({
  score,
  hasCritical = false,
  size = 112,
  label = 'READINESS',
}: ReadinessRingProps) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const strokeWidth = Math.max(7, Math.round(size * 0.085));
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;

  const strokeColor =
    hasCritical || clamped < 60
      ? clamped < 50
        ? '#FF6977'
        : '#F4B942'
      : clamped >= 85
        ? '#25E3A2'
        : '#F4D06B';

  return (
    <div
      className="relative inline-flex items-center justify-center shrink-0"
      style={{ width: size, height: size }}
      aria-label={`Readiness score ${clamped} percent`}
    >
      <svg width={size} height={size} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="#1D2B3E"
          strokeWidth={strokeWidth}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{
            transition: 'stroke-dashoffset 0.5s ease',
            filter: `drop-shadow(0 0 6px ${strokeColor}66)`,
          }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span
          className="font-bold tracking-tight text-white"
          style={{ fontSize: Math.round(size * 0.27) }}
        >
          {clamped}%
        </span>
        {label && (
          <span className="mt-0.5 text-[9px] font-semibold uppercase tracking-widest text-[#A2AFC0]">
            {label}
          </span>
        )}
      </div>
    </div>
  );
}
