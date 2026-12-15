import React, { useState } from 'react';
import { motion } from 'framer-motion';
import {
  Activity,
  BarChart3,
  Globe,
  History,
  Info,
  LayoutDashboard,
  Mail,
  Menu,
  Moon,
  Network,
  Palette,
  Radio,
  RefreshCw,
  Share2,
  Shield,
  ShieldAlert,
  Sun,
  X,
} from 'lucide-react';
import heroBanner from '../assets/hero-banner.jpg';
import { useScanHistory } from '../context/ScanHistoryContext';
import { useTheme } from '../context/ThemeContext';
import ThemeCustomizerModal from './ThemeCustomizerModal';

export const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'url', label: 'URL Detection', icon: Globe },
  { id: 'email', label: 'Email Detection', icon: Mail },
  { id: 'network', label: 'Network Detection', icon: Network },
  { id: 'intel', label: 'Threat Intel', icon: ShieldAlert },
  { id: 'graph', label: 'Threat Graph', icon: Share2 },
  { id: 'live', label: 'Live SOC', icon: Radio },
  { id: 'history', label: 'Scan History', icon: History },
  { id: 'analytics', label: 'Analytics', icon: BarChart3 },
  { id: 'health', label: 'System Health', icon: Activity },
  { id: 'about', label: 'About', icon: Info },
];

export default function Layout({ activePage, onNavigate, children }) {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [customizerOpen, setCustomizerOpen] = useState(false);
  const { health, refreshHealth } = useScanHistory();
  const { theme, toggleMode } = useTheme();

  const statusClass =
    health.status === 'healthy'
      ? 'status-healthy'
      : health.status === 'degraded'
      ? 'status-degraded'
      : 'status-unavailable';

  const statusText =
    health.status === 'healthy'
      ? 'Backend Connected'
      : health.status === 'degraded'
      ? 'Backend Degraded'
      : health.status === 'checking'
      ? 'Checking Backend...'
      : 'Backend Unavailable';

  return (
    <div className="app-wrapper">
      {/* 1. HEADER HERO IMAGE & BRANDING */}
      <header className="hero-header" style={{ backgroundImage: `url(${heroBanner})` }}>
        <div className="hero-overlay" />
        <div className="hero-inner">
          <div className="hero-topbar">
            <div className="hero-brand-row">
              <div className="brand-icon">
                <Shield size={22} />
              </div>
              <div>
                <h1 className="hero-title">ThreatFusion AI</h1>
                <p className="hero-subtitle">
                  Integrated AI-Based Cybersecurity Threat Detection — Real-time URL, Phishing Email, and Network Intrusion Intelligence.
                </p>
              </div>
            </div>

            <div className="hero-controls">
              <button
                type="button"
                className={`hero-pill-btn ${statusClass}`}
                onClick={refreshHealth}
                title="Click to refresh backend health"
              >
                <span className="status-dot" />
                <span>{statusText}</span>
                <RefreshCw size={12} />
              </button>

              <button
                type="button"
                className="hero-pill-btn"
                onClick={() => setCustomizerOpen(true)}
                title="Customize accent colors and appearance"
                aria-label="Open theme customizer"
              >
                <Palette size={14} />
                <span>Customize</span>
              </button>

              <button
                type="button"
                className="hero-pill-btn"
                onClick={toggleMode}
                title={`Switch to ${theme.mode === 'light' ? 'Dark' : 'Light'} Mode`}
                aria-label="Toggle light or dark theme"
              >
                {theme.mode === 'light' ? <Moon size={14} /> : <Sun size={14} />}
                <span>{theme.mode === 'light' ? 'Dark' : 'Light'}</span>
              </button>
            </div>
          </div>
        </div>
      </header>

      {/* 2. HORIZONTAL ICON-ABOVE-LABEL TOP NAVIGATION */}
      <nav className="top-nav-bar" aria-label="Primary Navigation">
        <div className="top-nav-inner">
          <button
            type="button"
            className="mobile-nav-toggle"
            onClick={() => setMobileNavOpen((v) => !v)}
            aria-expanded={mobileNavOpen}
          >
            {mobileNavOpen ? <X size={16} /> : <Menu size={16} />}
            <span>{NAV_ITEMS.find((n) => n.id === activePage)?.label || 'Menu'}</span>
          </button>

          <div className={`top-nav-items ${mobileNavOpen ? 'open' : ''}`}>
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activePage === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={`top-nav-btn ${isActive ? 'active' : ''}`}
                  onClick={() => {
                    onNavigate(item.id);
                    setMobileNavOpen(false);
                  }}
                >
                  <Icon size={20} strokeWidth={2} />
                  <span>{item.label}</span>
                  {isActive && (
                    <motion.span
                      layoutId="activeNavIndicator"
                      className="top-nav-indicator"
                      transition={{ type: 'spring', stiffness: 400, damping: 32 }}
                    />
                  )}
                </button>
              );
            })}
          </div>
        </div>
      </nav>

      {/* 3. MAIN CONTENT */}
      <main className="main-content">
        <motion.div
          key={activePage}
          initial={{ opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.18 }}
        >
          {children}
        </motion.div>
      </main>

      <ThemeCustomizerModal open={customizerOpen} onClose={() => setCustomizerOpen(false)} />
    </div>
  );
}
