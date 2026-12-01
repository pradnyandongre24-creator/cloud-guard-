// frontend/src/components/layout/Layout.tsx
import React from 'react';
import { Outlet } from 'react-router-dom';
import { TopBar } from './TopBar';

export function Layout() {
  return (
    <div className="flex flex-col h-screen w-screen overflow-hidden bg-black text-white font-sans">
      <TopBar />
      <main className="flex-1 w-full overflow-y-auto p-4 md:p-6 space-y-6 scrollbar-thin bg-black">
        <Outlet />
      </main>
    </div>
  );
}
