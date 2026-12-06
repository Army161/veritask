import React from 'react';

interface VeriTaskLogoProps {
  subtitle?: string;
  size?: 'sm' | 'md' | 'lg';
}

export function VeriTaskLogo({ subtitle, size = 'md' }: VeriTaskLogoProps) {
  const iconSize = size === 'sm' ? 28 : size === 'lg' ? 40 : 34;
  const titleClass =
    size === 'sm'
      ? 'text-lg font-bold tracking-tight'
      : size === 'lg'
        ? 'text-2xl font-bold tracking-tight'
        : 'text-xl font-bold tracking-tight';

  return (
    <div className="flex items-center gap-2.5 select-none">
      <div
        className="relative flex items-center justify-center rounded-xl"
        style={{
          width: iconSize,
          height: iconSize,
          filter: 'drop-shadow(0 0 10px rgba(37, 227, 162, 0.35))',
        }}
      >
        <svg
          width={iconSize}
          height={iconSize}
          viewBox="0 0 36 36"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
          aria-hidden="true"
        >
          <path
            d="M18 3L5.5 8.2V17.4C5.5 25.1 10.8 31.8 18 33.8C25.2 31.8 30.5 25.1 30.5 17.4V8.2L18 3Z"
            fill="rgba(37, 227, 162, 0.14)"
            stroke="#25E3A2"
            strokeWidth="2.4"
            strokeLinejoin="round"
          />
          <path
            d="M12.5 18.2L16.3 22L24 13.8"
            stroke="#25E3A2"
            strokeWidth="2.8"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      </div>
      <div className="flex flex-col leading-none">
        <span className={titleClass}>
          <span className="text-white">Veri</span>
          <span className="text-[#25E3A2]">Task</span>
          <sup className="ml-0.5 text-[10px] font-medium text-[#A2AFC0]">®</sup>
        </span>
        {subtitle && (
          <span className="mt-0.5 text-[11px] font-medium text-[#A2AFC0]">
            {subtitle}
          </span>
        )}
      </div>
    </div>
  );
}
