import {
  Activity,
  BookOpenCheck,
  Database,
  FileText,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Radar,
  ServerCog,
  ShieldAlert,
  SlidersHorizontal,
  Sun,
} from 'lucide-react';
import { useEffect, useState, type ReactNode } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import { api } from '../api/client';
import { useApi } from '../hooks/useApi';
import { useLiveRefresh, useLiveStream, type LiveState } from '../hooks/useLiveStream';
import { useAuth } from '../lib/auth';
import { useTheme } from '../lib/theme';
import { useLinkTransitions, useSettleViewTransition } from '../lib/transitions';
import { SwapIcon, SyntheticFlag } from './ui';
import { useToast } from './Toast';

interface NavItem {
  to: string;
  label: string;
  icon: ReactNode;
  end?: boolean;
}

const GROUPS: { label: string; items: NavItem[] }[] = [
  {
    label: 'Monitor',
    items: [
      { to: '/', label: 'Overview', icon: <LayoutDashboard size={17} />, end: true },
      { to: '/events', label: 'Live events', icon: <Activity size={17} /> },
      { to: '/detections', label: 'Detections', icon: <Radar size={17} /> },
    ],
  },
  {
    label: 'Respond',
    items: [
      { to: '/incidents', label: 'Incidents', icon: <ShieldAlert size={17} /> },
      { to: '/reports', label: 'Reports', icon: <FileText size={17} /> },
    ],
  },
  {
    label: 'Configure',
    items: [
      { to: '/rules', label: 'Detection rules', icon: <SlidersHorizontal size={17} /> },
      { to: '/data', label: 'Data sources', icon: <Database size={17} /> },
      { to: '/system', label: 'System health', icon: <ServerCog size={17} /> },
    ],
  },
];

const TITLES: [RegExp, string][] = [
  [/^\/$/, 'Overview'],
  [/^\/events/, 'Live events'],
  [/^\/detections/, 'Detections'],
  [/^\/incidents\/.+/, 'Incident investigation'],
  [/^\/incidents/, 'Incidents'],
  [/^\/reports/, 'Reports'],
  [/^\/rules/, 'Detection rules'],
  [/^\/data/, 'Data sources'],
  [/^\/system/, 'System health'],
];

const LIVE_LABEL: Record<LiveState, string> = {
  live: 'Live',
  connecting: 'Connecting',
  offline: 'Stream offline',
};

const ACTIVE = ['open', 'acknowledged', 'investigating', 'reopened'];

export function AppShell({ children }: { children: ReactNode }) {
  const [navOpen, setNavOpen] = useState(false);
  const location = useLocation();
  const { state } = useLiveStream();
  const { logout } = useAuth();
  const toast = useToast();
  const { theme, toggle } = useTheme();
  useLinkTransitions();
  useSettleViewTransition();

  const urgent = useApi(
    (signal) => api.incidents({ status: ACTIVE, severity: ['critical', 'high'], limit: 1 }, signal),
    [],
  );
  const sources = useApi((signal) => api.sources(signal), []);
  useLiveRefresh(['incident.created', 'incident.updated', 'data.purged'], urgent.reload, 3000);
  useLiveRefresh(['ingest.batch', 'data.purged'], sources.reload, 5000);
  const hasSynthetic = (sources.data ?? []).some((s) => s.is_demo && s.event_count > 0);
  const urgentCount = urgent.data?.total ?? 0;

  useEffect(() => setNavOpen(false), [location.pathname]);

  const title = TITLES.find(([re]) => re.test(location.pathname))?.[1] ?? 'SENTINEL';

  const onLogout = async () => {
    try {
      await logout();
    } catch (err) {
      toast.apiError(err, 'Sign out failed.');
    }
  };

  return (
    <div className="shell" data-alert={urgentCount > 0}>
      <div className="ambient" aria-hidden />
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <nav className="sidebar fluted" aria-label="Main" data-open={navOpen}>
        <NavLink to="/" className="brand" end>
          <img src="/favicon.svg" width={24} height={24} alt="" />
          <span className="brand-name">SENTINEL</span>
          <span className="brand-ver">v{__APP_VERSION__}</span>
        </NavLink>
        {GROUPS.map((group) => (
          <div key={group.label} className="nav">
            <div className="nav-group">{group.label}</div>
            {group.items.map((item) => (
              <NavLink key={item.to} to={item.to} end={item.end} className="nav-link">
                {({ isActive }) => (
                  <>
                    {isActive && <span className="nav-marker" aria-hidden />}
                    <span aria-hidden>{item.icon}</span>
                    {item.label}
                    {item.to === '/incidents' && urgentCount > 0 && (
                      <span className="nav-count" aria-label={`${urgentCount} active critical or high incidents`}>
                        {urgentCount}
                      </span>
                    )}
                  </>
                )}
              </NavLink>
            ))}
          </div>
        ))}
        <div className="sidebar-foot">
          <strong>
            <BookOpenCheck size={13} aria-hidden />
            Local-first lab
          </strong>
          Runs on this machine only. No telemetry leaves it.
        </div>
      </nav>
      {navOpen && <div className="drawer-backdrop" style={{ zIndex: 65 }} onClick={() => setNavOpen(false)} />}
      <div className="main-col">
        <header className="topbar">
          <button
            className="icon-btn topbar-menu"
            onClick={() => setNavOpen((o) => !o)}
            aria-label="Open navigation"
            aria-expanded={navOpen}
          >
            <Menu size={18} aria-hidden />
          </button>
          <span className="crumb">{title}</span>
          <span className="spacer" />
          {hasSynthetic && <SyntheticFlag />}
          <span className="live-pill" data-state={state} role="status" aria-live="polite">
            <span className="live-dot" aria-hidden />
            {LIVE_LABEL[state]}
          </span>
          <button
            className="icon-btn"
            onClick={toggle}
            aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          >
            <SwapIcon swapKey={theme}>{theme === 'dark' ? <Sun size={17} /> : <Moon size={17} />}</SwapIcon>
          </button>
          <button className="icon-btn" onClick={onLogout} aria-label="Sign out">
            <LogOut size={17} aria-hidden />
          </button>
        </header>
        <main id="main" tabIndex={-1} style={{ outline: 'none' }}>
          {children}
        </main>
      </div>
    </div>
  );
}
