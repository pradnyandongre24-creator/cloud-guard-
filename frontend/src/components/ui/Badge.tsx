// frontend/src/components/ui/Badge.tsx
import React from 'react';
import { clsx } from 'clsx';
import { twMerge } from 'tailwind-merge';

export type BadgeVariant =
  | 'neutral'
  | 'indigo'
  | 'white'
  | 'emerald'
  | 'amber'
  | 'rose'
  | 'outline'
  | 'success'
  | 'warning'
  | 'danger';

interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  children: React.ReactNode;
  variant?: BadgeVariant;
  className?: string;
}

export function Badge({ children, variant = 'neutral', className, ...props }: BadgeProps) {
  const variantStyles: Record<BadgeVariant, string> = {
    neutral: 'bg-zinc-900 text-zinc-300 border border-zinc-800',
    indigo: 'bg-white text-black font-semibold border border-white',
    white: 'bg-white text-black font-semibold border border-white',
    emerald: 'bg-zinc-900 text-white border border-zinc-600',
    amber: 'bg-zinc-900 text-zinc-200 border border-zinc-600',
    rose: 'bg-zinc-950 text-white border border-zinc-500',
    outline: 'border border-zinc-700 text-zinc-200 bg-transparent',
    success: 'bg-zinc-900 text-white border border-zinc-600',
    warning: 'bg-zinc-900 text-zinc-200 border border-zinc-600',
    danger: 'bg-zinc-950 text-white border border-zinc-500',
  };

  return (
    <span
      className={twMerge(
        clsx(
          'inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium tracking-wide',
          variantStyles[variant],
          className
        )
      )}
      {...props}
    >
      {children}
    </span>
  );
}
