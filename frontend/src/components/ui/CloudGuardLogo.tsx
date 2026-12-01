// frontend/src/components/ui/CloudGuardLogo.tsx
import React from 'react';

interface CloudGuardLogoProps {
  className?: string;
}

export function CloudGuardLogo({ className = 'h-6 w-6' }: CloudGuardLogoProps) {
  return (
    <svg
      viewBox="0 0 36 36"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-label="CloudGuard Logo"
    >
      {/* Cloud Silhouette */}
      <path
        d="M9.5 26.5H26.2C29.4 26.5 32 23.9 32 20.8C32 17.9 29.8 15.5 27 15.1C26.2 10.5 22.2 7 17.4 7C12.3 7 8.1 10.9 7.6 15.9C5.3 16.6 3.7 18.7 3.7 21.2C3.7 24.1 6.3 26.5 9.5 26.5Z"
        stroke="currentColor"
        strokeWidth="2.3"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      {/* Inner Guard Shield */}
      <path
        d="M17.8 12.2L22.6 14.2V18.3C22.6 21.3 20.5 23.6 17.8 24.6C15.1 23.6 13 21.3 13 18.3V14.2L17.8 12.2Z"
        fill="currentColor"
      />
      {/* Sentinel Pulse Check */}
      <path
        d="M15.6 18.4L17.2 20L20.3 16.8"
        stroke="#ffffff"
        strokeWidth="1.9"
        strokeLinecap="round"
        strokeLinejoin="round"
        className="text-white"
      />
    </svg>
  );
}
