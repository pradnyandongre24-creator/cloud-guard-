// frontend/src/App.tsx
import React, { Component, ErrorInfo } from 'react';
import { Navigate, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ToastProvider } from '@/components/ui/Toast';
import { Layout } from '@/components/layout/Layout';
import { useAuthStore } from '@/store/authStore';

// Active working pages
import LoginPage from '@/pages/LoginPage';
import { OverviewPage } from '@/pages/OverviewPage';
import CloudTopicsPage from '@/pages/CloudTopicsPage';
import { MonitoringPage } from '@/pages/MonitoringPage';
import { RcaPage } from '@/pages/RcaPage';

interface ErrorBoundaryProps {
  children: React.ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  error: Error | null;
}

class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, error };
  }

  componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    console.error('ErrorBoundary caught an error:', error, errorInfo);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-black text-white flex flex-col items-center justify-center p-6 text-center">
          <div className="max-w-md w-full bg-[#09090b] border border-zinc-800 rounded-2xl p-6 shadow-2xl space-y-4">
            <div className="w-12 h-12 rounded-xl bg-white text-black flex items-center justify-center mx-auto text-xl font-bold">
              !
            </div>
            <h2 className="text-lg font-bold text-white">CloudGuard UI Recovery</h2>
            <p className="text-xs text-zinc-400">
              The application encountered a transient render exception.
            </p>
            {this.state.error && (
              <div className="bg-black border border-zinc-800 rounded-lg p-3 text-[11px] font-mono text-zinc-300 text-left overflow-x-auto">
                {this.state.error.message}
              </div>
            )}
            <div className="flex gap-2 justify-center pt-2">
              <button
                onClick={() => {
                  this.setState({ hasError: false, error: null });
                  window.location.href = '/';
                }}
                className="px-4 py-2 bg-white text-black font-bold text-xs rounded-xl hover:bg-zinc-200 transition-all"
              >
                Go to Command Center
              </button>
              <button
                onClick={() => {
                  this.setState({ hasError: false, error: null });
                  window.location.reload();
                }}
                className="px-4 py-2 border border-zinc-700 hover:bg-zinc-900 text-white font-semibold text-xs rounded-xl transition-all"
              >
                Reload
              </button>
            </div>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      retry: 1,
      staleTime: 5000,
    },
  },
});

function RequireAuth({ children }: { children: React.ReactNode }) {
  const token = useAuthStore((s) => s.token || s.accessToken);
  if (!token) {
    return <Navigate to="/login" replace />;
  }
  return <>{children}</>;
}

function RequireRole({
  allowed,
  children,
}: {
  allowed: Array<'admin' | 'analyst' | 'viewer'>;
  children: React.ReactNode;
}) {
  const role = useAuthStore((s) => s.role || s.user?.role || 'viewer');
  if (!allowed.includes(role)) {
    return <Navigate to="/" replace />;
  }
  return <>{children}</>;
}

export default function App() {
  return (
    <ErrorBoundary>
      <QueryClientProvider client={queryClient}>
        <ToastProvider>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route
              element={
                <RequireAuth>
                  <Layout />
                </RequireAuth>
              }
            >
              <Route path="/" element={<OverviewPage />} />
              <Route
                path="/cloud-topics"
                element={
                  <RequireRole allowed={['admin']}>
                    <CloudTopicsPage />
                  </RequireRole>
                }
              />
              <Route path="/monitoring" element={<MonitoringPage />} />
              <Route
                path="/rca"
                element={
                  <RequireRole allowed={['admin', 'analyst']}>
                    <RcaPage />
                  </RequireRole>
                }
              />
            </Route>
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </ToastProvider>
      </QueryClientProvider>
    </ErrorBoundary>
  );
}
