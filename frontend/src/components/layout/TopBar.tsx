// frontend/src/components/layout/TopBar.tsx
import React, { useState } from 'react';
import { NavLink } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  LayoutDashboard,
  Layers,
  Activity,
  Search,
  Cloud,
  Maximize2,
  Minimize2,
  LogOut,
  Shield,
} from 'lucide-react';
import { useAuthStore } from '../../store/authStore';
import { CloudGuardLogo } from '../ui/CloudGuardLogo';
import {
  getHubOrigin,
  getHubTargetMode,
  setHubTargetMode,
  HubTargetMode,
} from '../../api/hubConfig';

const NAV_ITEMS = [
  { name: 'Command', path: '/', icon: LayoutDashboard, roles: ['admin', 'analyst', 'viewer'] },
  { name: 'CC Detect & Cure', path: '/cloud-topics', icon: Layers, badge: '5 CC', roles: ['admin'] },
  { name: 'Live AWS & Fleet', path: '/monitoring', icon: Activity, roles: ['admin', 'analyst', 'viewer'] },
  { name: 'Incidents & Cure Gate', path: '/rca', icon: Search, roles: ['admin', 'analyst'] },
];

export { getHubOrigin };

export function TopBar() {
  const queryClient = useQueryClient();
  const { user, role, logout } = useAuthStore();
  const activeRole = (role || user?.role || 'viewer') as 'admin' | 'analyst' | 'viewer';
  const isAdmin = activeRole === 'admin';

  const [isFullscreen, setIsFullscreen] = useState(false);
  const [hubMode, setHubMode] = useState<HubTargetMode>(() => getHubTargetMode());

  const { data: hubOnline } = useQuery<boolean>({
    queryKey: ['hub-health-ping', hubMode],
    queryFn: async () => {
      try {
        const res = await fetch(`${getHubOrigin()}/info`, { mode: 'cors' });
        return res.ok;
      } catch {
        return false;
      }
    },
    refetchInterval: 5000,
  });

  const handleToggleHubTarget = () => {
    if (!isAdmin) return;
    const next: HubTargetMode = hubMode === 'local' ? 'aws' : 'local';
    setHubTargetMode(next);
    setHubMode(next);
    queryClient.invalidateQueries();
  };

  const toggleFullscreen = () => {
    if (typeof document === 'undefined') return;
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen?.().then(() => setIsFullscreen(true)).catch(() => {});
    } else {
      document.exitFullscreen?.().then(() => setIsFullscreen(false)).catch(() => {});
    }
  };

  const visibleNav = NAV_ITEMS.filter((item) => item.roles.includes(activeRole));

  return (
    <header className="h-14 border-b border-zinc-800 bg-black px-4 md:px-6 flex items-center justify-between gap-3 z-20 shrink-0">
      {/* Brand + Role-Filtered Primary Navigation */}
      <div className="flex items-center gap-4 min-w-0 overflow-x-auto scrollbar-thin">
        <div className="flex items-center gap-2.5 shrink-0 pr-2 border-r border-zinc-800">
          <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-white text-black">
            <CloudGuardLogo className="h-5 w-5" />
          </div>
          <div className="hidden sm:block">
            <span className="text-sm font-extrabold tracking-tight text-white block leading-none">
              CloudGuard
            </span>
            <span className="text-[9px] text-zinc-400 font-mono uppercase tracking-wider">
              {activeRole.toUpperCase()} CLEARANCE
            </span>
          </div>
        </div>

        <nav className="flex items-center gap-1.5">
          {visibleNav.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.path}
                to={item.path}
                className={({ isActive }) =>
                  `flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium transition-all shrink-0 ${
                    isActive
                      ? 'bg-white text-black font-bold'
                      : 'text-zinc-400 hover:bg-zinc-900 hover:text-white'
                  }`
                }
              >
                {({ isActive }) => (
                  <>
                    <Icon className={`h-3.5 w-3.5 ${isActive ? 'text-black' : 'text-zinc-300'}`} />
                    <span>{item.name}</span>
                    {item.badge && (
                      <span
                        className={`px-1.5 py-0.5 rounded text-[9px] font-mono font-bold ${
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
      </div>

      {/* Right Status: Hub Switcher (Admin Only) + Masked AWS Info + Fullscreen + Role/User */}
      <div className="flex items-center gap-2 shrink-0">
        {isAdmin ? (
          <button
            onClick={handleToggleHubTarget}
            title="Admin: Switch between Local Hub (:8001) and AWS EC2 (13.126.201.190:8001)"
            className="flex items-center gap-2 px-3 py-1 rounded-full border border-zinc-700 hover:border-white bg-[#09090b] text-[11px] font-mono text-zinc-200 transition-all"
          >
            <span className={`h-2 w-2 rounded-full ${hubOnline ? 'bg-emerald-400 animate-pulse' : 'bg-zinc-500'}`} />
            <span>{hubMode === 'aws' ? 'AWS EC2 :8001' : 'Local Hub :8001'}</span>
          </button>
        ) : (
          <div className="flex items-center gap-2 px-3 py-1 rounded-full border border-zinc-800 bg-[#09090b] text-[11px] font-mono text-zinc-400">
            <span className={`h-2 w-2 rounded-full ${hubOnline ? 'bg-emerald-400' : 'bg-zinc-600'}`} />
            <span>{hubOnline ? 'Telemetry Online' : 'Offline'}</span>
          </div>
        )}

        <div className="hidden lg:flex items-center gap-1.5 px-3 py-1 rounded-full border border-zinc-800 bg-[#09090b] text-[11px] font-mono text-zinc-300">
          <Cloud className="h-3.5 w-3.5 text-white" />
          <span className="text-white font-semibold">ap-south-1</span>
          {activeRole !== 'viewer' && (
            <>
              <span className="text-zinc-500">&bull;</span>
              <span>13.126.201.190</span>
            </>
          )}
        </div>

        <button
          onClick={toggleFullscreen}
          title={isFullscreen ? 'Exit Fullscreen' : 'Use Whole Screen'}
          className="p-1.5 rounded-lg text-zinc-400 hover:text-white hover:bg-zinc-900 border border-zinc-800 transition-colors"
        >
          {isFullscreen ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
        </button>

        {user && (
          <div className="flex items-center gap-2 pl-2 border-l border-zinc-800">
            <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-white text-black font-mono">
              <Shield className="h-2.5 w-2.5 mr-1" />
              {activeRole.toUpperCase()}
            </span>
            <button
              onClick={logout}
              title="Sign Out"
              className="p-1.5 rounded-lg text-zinc-400 hover:text-white hover:bg-zinc-900 border border-transparent hover:border-zinc-700 transition-colors"
            >
              <LogOut className="h-3.5 w-3.5" />
            </button>
          </div>
        )}
      </div>
    </header>
  );
}
