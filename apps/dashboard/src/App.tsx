import { Component, lazy, Suspense, type ErrorInfo, type ReactNode } from 'react';
import { Route, Routes } from 'react-router-dom';
import { AppShell } from './components/AppShell';
import { ToastProvider } from './components/Toast';
import { LoadingBlock } from './components/ui';
import { LiveStreamContext, useLiveStreamSource } from './hooks/useLiveStream';
import { AuthProvider, useAuth } from './lib/auth';
import { LoginPage } from './pages/Login';
import { OverviewPage } from './pages/Overview';

const EventsPage = lazy(() => import('./pages/Events'));
const DetectionsPage = lazy(() => import('./pages/Detections'));
const IncidentsPage = lazy(() => import('./pages/Incidents'));
const IncidentDetailPage = lazy(() => import('./pages/IncidentDetail'));
const RulesPage = lazy(() => import('./pages/Rules'));
const DataSourcesPage = lazy(() => import('./pages/DataSources'));
const ReportsPage = lazy(() => import('./pages/Reports'));
const SystemPage = lazy(() => import('./pages/System'));
const NotFoundPage = lazy(() => import('./pages/NotFound'));

class ErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    // Logged locally for debugging only; nothing is sent anywhere.
    console.error('SENTINEL UI error', error, info.componentStack);
  }

  render() {
    if (this.state.failed) {
      return (
        <div className="page">
          <div className="banner" data-tone="danger" role="alert">
            <div className="banner-body">
              <strong>This view failed to render.</strong> Reload the page to try again. Your data is unaffected.
            </div>
            <button className="btn btn-sm" onClick={() => window.location.reload()}>
              Reload
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

function Authenticated() {
  const live = useLiveStreamSource(true);
  return (
    <LiveStreamContext.Provider value={live}>
      <AppShell>
        <ErrorBoundary>
          <Suspense fallback={<LoadingBlock rows={8} label="Loading page" />}>
            <Routes>
              <Route path="/" element={<OverviewPage />} />
              <Route path="/events" element={<EventsPage />} />
              <Route path="/detections" element={<DetectionsPage />} />
              <Route path="/incidents" element={<IncidentsPage />} />
              <Route path="/incidents/:id" element={<IncidentDetailPage />} />
              <Route path="/rules" element={<RulesPage />} />
              <Route path="/data" element={<DataSourcesPage />} />
              <Route path="/reports" element={<ReportsPage />} />
              <Route path="/system" element={<SystemPage />} />
              <Route path="*" element={<NotFoundPage />} />
            </Routes>
          </Suspense>
        </ErrorBoundary>
      </AppShell>
    </LiveStreamContext.Provider>
  );
}

function Gate() {
  const { status } = useAuth();
  if (status === 'checking') {
    return (
      <div className="login" aria-busy="true">
        <LoadingBlock rows={3} label="Checking session" />
      </div>
    );
  }
  return status === 'authenticated' ? <Authenticated /> : <LoginPage />;
}

export function App() {
  return (
    <ToastProvider>
      <AuthProvider>
        <Gate />
      </AuthProvider>
    </ToastProvider>
  );
}
