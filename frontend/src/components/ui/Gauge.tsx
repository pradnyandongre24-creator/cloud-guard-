// frontend/src/components/ui/Gauge.tsx
import React from 'react';

interface GaugeProps {
  score: number; // 0 to 100
  size?: number;
  label?: string;
}

export function Gauge({ score, size = 120, label = 'Health Score' }: GaugeProps) {
  const normalizedScore = Math.min(100, Math.max(0, score));
  const strokeWidth = 10;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (normalizedScore / 100) * circumference;

  return (
    <div className="flex flex-col items-center justify-center">
      <div className="relative" style={{ width: size, height: size }}>
        <svg className="transform -rotate-90" width={size} height={size}>
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            stroke="currentColor"
            strokeWidth={strokeWidth}
            className="text-zinc-800"
            fill="transparent"
          />
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            stroke="#ffffff"
            strokeWidth={strokeWidth}
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            strokeLinecap="round"
            fill="transparent"
            className="transition-all duration-700 ease-out"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
          <span className="text-2xl font-bold tracking-tight text-white">{Math.round(score)}</span>
          <span className="text-[10px] uppercase font-semibold text-zinc-400">/ 100</span>
        </div>
      </div>
      {label && <span className="mt-2 text-xs font-medium text-zinc-400">{label}</span>}
    </div>
  );
}
