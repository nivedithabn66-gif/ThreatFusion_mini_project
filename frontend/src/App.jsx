import React, { Suspense, lazy, useState } from 'react';
import AuthModal from './components/AuthModal';
import CopilotWidget from './components/CopilotWidget';
import Layout from './components/Layout';
import PageSkeleton from './components/PageSkeleton';
import ToastContainer from './components/ToastContainer';
import { AuthProvider } from './context/AuthContext';
import { ScanHistoryProvider } from './context/ScanHistoryContext';
import { ThemeProvider } from './context/ThemeContext';
import { ToastProvider } from './context/ToastContext';

const OverviewPage = lazy(() => import('./pages/OverviewPage'));
const UrlDetectionPage = lazy(() => import('./pages/UrlDetectionPage'));
const EmailDetectionPage = lazy(() => import('./pages/EmailDetectionPage'));
const NetworkDetectionPage = lazy(() => import('./pages/NetworkDetectionPage'));
const UniversalScannerPage = lazy(() => import('./pages/UniversalScannerPage'));
const ScanHistoryPage = lazy(() => import('./pages/ScanHistoryPage'));
const AnalyticsPage = lazy(() => import('./pages/AnalyticsPage'));
const SystemHealthPage = lazy(() => import('./pages/SystemHealthPage'));
const ThreatIntelligencePage = lazy(() => import('./pages/ThreatIntelligencePage'));
const ThreatGraphPage = lazy(() => import('./pages/ThreatGraphPage'));
const LiveSocPage = lazy(() => import('./pages/LiveSocPage'));
const AboutPage = lazy(() => import('./pages/AboutPage'));

export default function App() {
  const [activePage, setActivePage] = useState('overview');

  const renderPage = () => {
    switch (activePage) {
      case 'overview':
        return <OverviewPage onNavigate={setActivePage} />;
      case 'universal':
        return <UniversalScannerPage />;
      case 'url':
        return <UrlDetectionPage />;
      case 'email':
        return <EmailDetectionPage />;
      case 'network':
        return <NetworkDetectionPage />;
      case 'intel':
        return <ThreatIntelligencePage />;
      case 'graph':
        return <ThreatGraphPage />;
      case 'live':
        return <LiveSocPage />;
      case 'history':
        return <ScanHistoryPage />;
      case 'analytics':
        return <AnalyticsPage />;
      case 'health':
        return <SystemHealthPage />;
      case 'about':
        return <AboutPage />;
      default:
        return <OverviewPage onNavigate={setActivePage} />;
    }
  };

  return (
    <ThemeProvider>
      <ToastProvider>
        <AuthProvider>
          <ScanHistoryProvider>
            <Layout activePage={activePage} onNavigate={setActivePage}>
              <Suspense fallback={<PageSkeleton />}>{renderPage()}</Suspense>
            </Layout>
            <AuthModal />
            <CopilotWidget />
            <ToastContainer />
          </ScanHistoryProvider>
        </AuthProvider>
      </ToastProvider>
    </ThemeProvider>
  );
}
