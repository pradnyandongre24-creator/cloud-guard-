// frontend/src/components/layout/Sidebar.tsx
import React from 'react';
import { NavLink } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  LayoutDashboard,
  Layers,
  Activity,
  Search,
  Cloud,
  PanelLeftClose,
  Maximize2,
  Minimize2,
  LogOut,
  Shield,
} from 'lucide-react';
import { useAuthStore } from '../../store/authStore';

const NAV_ITEMS = [
  { name: 'Cloud Threat Command', path: '/', icon: LayoutDashboard },
  { name: 'CC Detect, Solve & Cure', path: '/cloud-topics', icon: Layers, badge: '5 CC' },
  { name: 'Live AWS & Fleet', path: '/monitoring', icon: Activity },
  { name: 'Incidents & Cure Gate', path: '/rca', icon: Search },
];

interface SidebarProps {
  onCollapse?: () => void;
  isFullscreen?: boolean;
  onToggleFullscreen?: () => void;
}

export function Sidebar({ onCollapse, isFullscreen, onToggleFullscreen }: SidebarProps) {
  const { user, logout } = useAuthStore();

  const { data: hubOnline } = useQuery<boolean>({
    queryKey: ['hub-health-ping'],
    queryFn: async () => {
      const hubOrigin =
        typeof window !== 'undefined' && (window.location.port === '5173' || window.location.port === '3000')
          ? `http://${window.location.hostname}:8001`
          : '';
      try {
        const res = await fetch(`${hubOrigin}/info`, { mode: 'cors' });
        return res.ok;
      } catch {
        return false;
      }
    },
    refetchInterval: 8000,
  });

  return (
    <aside className="w-60 flex-shrink-0 border-r border-zinc-800 bg-black flex flex-col h-screen select-none">
      {/* Brand Header + Collapse / Fullscreen Options */}
      <div className="px-4 py-4 border-b border-zinc-800 flex items-center justify-between bg-black">
        <div className="flex items-center space-x-2.5 min-w-0">
          <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-white text-black shrink-0">
            <Cloud className="h-4 w-4 stroke-[2.4]" />
          </div>
          <div className="truncate">
            <span className="text-sm font-extrabold tracking-tight text-white block">CloudGuard</span>
            <span className="block text-[9px] text-zinc-400 font-mono tracking-wider uppercase">
              Cloud Threat &amp; CC
            </span>
          </div>
        </div>

        <div className="flex items-center gap-1 shrink-0">
          {onToggleFullscreen && (
            <button
              onClick={onToggleFullscreen}
              title={isFullscreen ? 'Exit Fullscreen' : 'Use Whole Screen'}
              className="p-1.5 rounded-lg text-zinc-400 hover:text-white hover:bg-zinc-900 border border-transparent hover:border-zinc-700 transition-colors"
            >
              {isFullscreen ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
            </button>
          )}
          {onCollapse && (
            <button
              onClick={onCollapse}
              title="Hide Sidebar (Whole Screen)"
              className="p-1.5 rounded-lg text-zinc-400 hover:text-white hover:bg-zinc-900 border border-transparent hover:border-zinc-700 transition-colors"
            >
              <PanelLeftClose className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Nav items */}
      <nav className="flex-1 px-3 py-4 space-y-1.5 overflow-y-auto scrollbar-thin bg-black">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.path}
              to={item.path}
              className={({ isActive }) =>
                `flex items-center justify-between px-3 py-2.5 rounded-xl text-xs font-medium transition-all ${
                  isActive
                    ? 'bg-white text-black font-bold shadow-md'
                    : 'text-zinc-400 hover:bg-zinc-900 hover:text-white'
                }`
              }
            >
              {({ isActive }) => (
                <>
                  <div className="flex items-center space-x-2.5 min-w-0">
                    <Icon className={`h-4 w-4 flex-shrink-0 ${isActive ? 'text-black' : 'text-zinc-300'}`} />
                    <span className="truncate">{item.name}</span>
                  </div>
                  {item.badge && (
                    <span
                      className={`ml-2 px-1.5 py-0.5 rounded-md text-[9px] font-mono font-bold shrink-0 ${
                        isActive ? 'bg-black text-white' : 'bg-white text-black'
                      }`}
                    >
                      {item.badge}
                    </span>
                  )}
                </>
              )}
            </NavLink>
          );
        })}
      </nav>

      {/* Hub Status, Preserved AWS Connectivity & User Sign Out */}
      <div className="p-3.5 border-t border-zinc-800 bg-[#09090b] space-y-3">
        <div className="flex items-center justify-between px-2.5 py-1.5 rounded-xl bg-black border border-zinc-800 text-[10px] font-mono">
          <span className="text-zinc-300">{hubOnline ? 'Hub Live (:8001)' : 'Standalone'}</span>
          <span className={`h-2 w-2 rounded-full ${hubOnline ? 'bg-white animate-pulse' : 'bg-zinc-600'}`} />
        </div>

        <div className="space-y-1 text-[10px] font-mono">
          <div className="flex items-center justify-between text-white font-bold uppercase">
            <span>AWS Uplink Active</span>
            <span className="h-1.5 w-1.5 rounded-full bg-white animate-pulse" />
          </div>
          <div className="flex items-center justify-between text-zinc-400">
            <span>Region</span>
            <span className="text-white font-semibold">ap-south-1</span>
          </div>
          <div className="flex items-center justify-between text-zinc-400">
            <span>EC2</span>
            <span className="text-white font-semibold">i-098c54730ff60bf4a</span>
          </div>
          <div className="flex items-center justify-between text-zinc-400">
            <span>Public IP</span>
            <span className="text-white font-semibold">13.126.201.190</span>
          </div>
        </div>

        {user && (
          <div className="pt-2.5 border-t border-zinc-800 flex items-center justify-between">
            <div className="flex items-center gap-2 min-w-0">
              <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[9px] font-bold bg-white text-black shrink-0">
                <Shield className="h-2.5 w-2.5 mr-1" />
                {((user && user.role) ? user.role : 'ADMIN').toUpperCase()}
              </span>
              <span className="text-xs font-semibold text-white truncate">{user.username}</span>
            </div>
            <button
              onClick={logout}
              title="Sign Out"
              className="p-1.5 rounded-lg text-zinc-400 hover:text-white hover:bg-zinc-800 transition-colors"
            >
              <LogOut className="h-3.5 w-3.5" />
            </button>
          </div>
        )}
      </div>
    </aside>
  );
}
