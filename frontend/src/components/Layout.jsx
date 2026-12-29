import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  BarChart3,
  Bell,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Globe,
  History,
  Info,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Mail,
  Menu,
  Moon,
  Network,
  Palette,
  Radio,
  RefreshCw,
  Settings,
  Share2,
  ShieldAlert,
  Sparkles,
  Sun,
  UserCheck,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useScanHistory } from '../context/ScanHistoryContext';
import { useTheme } from '../context/ThemeContext';
import ThemeCustomizerModal from './ThemeCustomizerModal';
import ThreatFusionLogo from './ThreatFusionLogo';

export const NAV_GROUPS = [
  {
    title: 'Command Center',
    items: [
      { id: 'overview', label: 'Overview', desc: 'Unified SOC telemetry & smart detection', icon: LayoutDashboard },
      { id: 'universal', label: 'Universal Scanner', desc: 'Auto-route URL, Email & Network payloads', icon: Sparkles },
    ],
  },
  {
    title: 'Detection Engines',
    items: [
      { id: 'url', label: 'URL Detection', desc: 'Offline lexical phishing analysis (37 features)', icon: Globe },
      { id: 'email', label: 'Email Detection', desc: 'TF-IDF & link inspection email analyzer', icon: Mail },
      { id: 'network', label: 'Network Detection', desc: 'CIC-IDS2017 XGBoost flow intrusion scanner', icon: Network },
    ],
  },
  {
    title: 'SOC & Intelligence',
    items: [
      { id: 'intel', label: 'Threat Intel', desc: 'Correlated incidents & analyst triage', icon: ShieldAlert },
      { id: 'graph', label: 'Threat Graph', desc: 'Interactive IOC relationship topology', icon: Share2 },
      { id: 'live', label: 'Live SOC', desc: 'Real-time Socket.IO telemetry stream', icon: Radio },
    ],
  },
  {
    title: 'Audit & System',
    items: [
      { id: 'history', label: 'Scan History', desc: 'Local scan audit ledger & CSV export', icon: History },
      { id: 'analytics', label: 'Analytics', desc: 'Detection distributions & timeline trends', icon: BarChart3 },
      { id: 'health', label: 'System Health', desc: 'Flask backend & ML model diagnostics', icon: Activity },
      { id: 'about', label: 'About', desc: 'ML pipeline architecture & score semantics', icon: Info },
    ],
  },
];

export const NAV_ITEMS = NAV_GROUPS.flatMap((g) => g.items);

export default function Layout({ activePage, onNavigate, children }) {
  const [openPopover, setOpenPopover] = useState(null);
  const [customizerOpen, setCustomizerOpen] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const navRef = useRef(null);
  const controlsRef = useRef(null);
  const { health, history, refreshHealth } = useScanHistory();
  const { authRequired, authenticated, method, error: authError, openAuthModal, logout } = useAuth();
  const { theme, toggleMode } = useTheme();

  useEffect(() => {
    const onMouseDown = (event) => {
      const inNav = navRef.current && navRef.current.contains(event.target);
      const inControls = controlsRef.current && controlsRef.current.contains(event.target);
      if (!inNav && !inControls) setOpenPopover(null);
    };
    const onKeyDown = (event) => {
      if (event.key === 'Escape') { setOpenPopover(null); setMobileNavOpen(false); }
    };
    document.addEventListener('mousedown', onMouseDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onMouseDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, []);

  const activeModulesReady = Object.values(health.modules || {}).filter((module) => module?.available).length;
  const statusText = health.status === 'healthy' ? 'System Online' : health.status === 'degraded' ? 'System Degraded' : health.status === 'checking' ? 'Checking System' : 'System Offline';
  const notifications = useMemo(() => {
    const items = [];
    if (health.status !== 'healthy' && health.status !== 'checking') items.push({
      id: 'sys-health', title: 'Backend status needs attention',
      detail: health.error || `${activeModulesReady}/3 detection modules available.`, target: 'health',
    });
    if (authRequired && !authenticated) items.push({
      id: 'auth-needed', title: 'Authentication required',
      detail: 'Sign in with the configured API key to access protected endpoints.', action: 'auth',
    });
    history.filter((item) => item.isThreat).slice(0, 4).forEach((item) => items.push({
      id: item.id, title: `${String(item.module || '').toUpperCase()} threat: ${item.prediction}`,
      detail: `${item.targetSummary || item.id} · Risk ${Number(item.riskScore || 0).toFixed(1)}/100`, target: 'history',
    }));
    return items;
  }, [health, activeModulesReady, authRequired, authenticated, history]);

  const handleSelectPage = (id) => {
    onNavigate(id);
    setOpenPopover(null);
    setMobileNavOpen(false);
  };
  const dropdown = (key, items) => openPopover === key && (
    <div className="tf-reference-dropdown">
      {items.map((item) => <button type="button" key={item.id} onClick={() => handleSelectPage(item.id)}>{item.label}</button>)}
    </div>
  );

  return (
    <div className="tf-reference-shell">
      <header className="tf-reference-header">
        <button type="button" className="tf-reference-brand" onClick={() => handleSelectPage('overview')} aria-label="ThreatFusion AI dashboard">
          <ThreatFusionLogo size={29} />
          <span>ThreatFusion <b>AI</b></span>
        </button>
        <nav className="tf-reference-nav" aria-label="Main navigation" ref={navRef}>
          <button type="button" className={activePage === 'overview' ? 'active' : ''} onClick={() => handleSelectPage('overview')}><Activity size={15}/>Dashboard</button>
          <div className="tf-reference-menu"><button type="button" aria-expanded={openPopover === 'detection'} onClick={() => setOpenPopover(openPopover === 'detection' ? null : 'detection')}>Detection <ChevronDown size={13}/></button>{dropdown('detection', [...NAV_GROUPS[1].items, NAV_GROUPS[0].items[1]])}</div>
          <div className="tf-reference-menu"><button type="button" aria-expanded={openPopover === 'intelligence'} onClick={() => setOpenPopover(openPopover === 'intelligence' ? null : 'intelligence')}>Intelligence <ChevronDown size={13}/></button>{dropdown('intelligence', NAV_GROUPS[2].items)}</div>
          <button type="button" className={activePage === 'analytics' ? 'active' : ''} onClick={() => handleSelectPage('analytics')}><BarChart3 size={15}/>Analytics</button>
          <div className="tf-reference-menu"><button type="button" aria-expanded={openPopover === 'system'} onClick={() => setOpenPopover(openPopover === 'system' ? null : 'system')}>System <ChevronDown size={13}/></button>{dropdown('system', NAV_GROUPS[3].items)}</div>
        </nav>
        <div className="tf-reference-actions" ref={controlsRef}>
          <div className="tf-reference-menu">
            <button
              type="button"
              className="tf-reference-status"
              aria-expanded={openPopover === 'chrome-ext'}
              onClick={() => setOpenPopover(openPopover === 'chrome-ext' ? null : 'chrome-ext')}
              title="Chrome Extension URL & Email Dashboards"
            >
              <Globe size={14} />
              Chrome Extension
              <ChevronDown size={13} />
            </button>
            {openPopover === 'chrome-ext' && (
              <div className="tf-reference-dropdown">
                <button
                  type="button"
                  onClick={() => {
                    setOpenPopover(null);
                    let acked = false;
                    const onAck = (ev) => {
                      if (ev.source === window && ev.data?.type === 'TF_OPEN_EXTENSION_DASHBOARD_ACK' && ev.data?.ok) {
                        acked = true;
                        window.removeEventListener('message', onAck);
                      }
                    };
                    window.addEventListener('message', onAck);
                    window.postMessage({ type: 'TF_OPEN_EXTENSION_DASHBOARD', target: 'url' }, window.location.origin);
                    setTimeout(() => {
                      window.removeEventListener('message', onAck);
                      if (!acked) {
                        window.open('http://127.0.0.1:5000/extension-dashboard/dashboard.html', '_blank', 'noopener,noreferrer');
                      }
                    }, 300);
                  }}
                >
                  <Globe size={14} /> Browser Protection Console (URL)
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setOpenPopover(null);
                    window.open('http://127.0.0.1:5000/email-dashboard/dashboard.html', '_blank', 'noopener,noreferrer');
                  }}
                >
                  <Mail size={14} /> Email Scanning Console
                </button>
              </div>
            )}
          </div>
          <button type="button" className="tf-reference-status" onClick={refreshHealth} title={`${activeModulesReady}/3 ML engines available`}><i className={health.status === 'healthy' ? 'online' : 'offline'}/>{statusText}</button>
          <div className="tf-reference-menu"><button type="button" className="tf-reference-icon" aria-label={`Notifications (${notifications.length})`} onClick={() => setOpenPopover(openPopover === 'notifications' ? null : 'notifications')}><Bell size={16}/>{notifications.length > 0 && <b>{notifications.length}</b>}</button>
            {openPopover === 'notifications' && <div className="tf-reference-dropdown tf-reference-notifications"><strong>Notifications</strong>{notifications.length ? notifications.map((item) => <button type="button" key={item.id} onClick={() => item.action === 'auth' ? (setOpenPopover(null), openAuthModal()) : handleSelectPage(item.target || 'health')}><b>{item.title}</b><small>{item.detail}</small></button>) : <p>No active notifications.</p>}</div>}
          </div>
          <button type="button" className="tf-reference-icon" onClick={toggleMode} aria-label={`Switch to ${theme.mode === 'dark' ? 'light' : 'dark'} theme`} title="Toggle theme">{theme.mode === 'dark' ? <Sun size={16}/> : <Moon size={16}/>}</button>
          <div className="tf-reference-menu"><button type="button" className="tf-reference-profile" onClick={() => setOpenPopover(openPopover === 'profile' ? null : 'profile')}>{authRequired && authenticated ? <Lock size={14}/> : <UserCheck size={14}/>}<ChevronDown size={12}/></button>
            {openPopover === 'profile' && <div className="tf-reference-dropdown tf-reference-profile-menu"><strong>{authRequired ? (authenticated ? 'Authenticated session' : 'Sign in required') : 'SOC Analyst'}</strong><button type="button" onClick={() => { setOpenPopover(null); setCustomizerOpen(true); }}><Palette size={14}/>Appearance settings</button><button type="button" onClick={() => handleSelectPage('health')}><Activity size={14}/>System diagnostics</button>{authRequired && (authenticated ? <button id="dashboardAuthLogoutBtn" type="button" onClick={() => { setOpenPopover(null); logout(); }}><LogOut size={14}/>Sign out</button> : <button id="dashboardAuthOpenBtn" type="button" onClick={() => { setOpenPopover(null); openAuthModal(); }}><KeyRound size={14}/>Sign in with API key</button>)}</div>}
          </div>
        </div>
        <button type="button" className="tf-reference-mobile-menu" onClick={() => setMobileNavOpen(!mobileNavOpen)} aria-expanded={mobileNavOpen} aria-label="Toggle navigation"><Menu size={18}/></button>
      </header>
      {mobileNavOpen && <nav className="tf-reference-mobile-nav" aria-label="Mobile navigation">{NAV_ITEMS.map((item) => <button type="button" key={item.id} onClick={() => handleSelectPage(item.id)}>{item.label}</button>)}</nav>}
      <main className="tf-reference-content">
        {authRequired && !authenticated && <div id="dashboardAuthBanner" role="alert" className="auth-banner"><div><KeyRound size={16}/><span><strong>Authentication Required:</strong> {authError || 'Sign in with the configured backend API key to access protected SOC endpoints, scans, and live streams.'}</span></div><button type="button" className="btn btn-primary btn-sm" onClick={openAuthModal}>Sign In with API Key</button></div>}
        {children}
      </main>
      <ThemeCustomizerModal open={customizerOpen} onClose={() => setCustomizerOpen(false)} />
    </div>
  );
}
