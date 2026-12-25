import { useEffect, useState } from 'react';
import { Menu } from 'lucide-react';
import { Logo } from './components/Logo';
import { Sidebar } from './components/Sidebar';
import { api } from './lib/api';
import { LandingPage } from './pages/LandingPage';
import { MessageScanner } from './pages/MessageScanner';
import { OverviewDashboard } from './pages/OverviewDashboard';
import { ScanHistory } from './pages/ScanHistory';
import { ScreenshotScanner } from './pages/ScreenshotScanner';
import { SettingsPage } from './pages/SettingsPage';
import { UrlScanner } from './pages/UrlScanner';
import type { NavTab, ScanResult } from './types/phishnet';

export default function App() {
  const [view, setView] = useState<'landing' | 'app'>('landing');
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [mobileOpen, setMobileOpen] = useState(false);
  const [geminiConnected, setGeminiConnected] = useState(false);
  const [inspectedScan, setInspectedScan] = useState<ScanResult | null>(null);

  useEffect(() => {
    api
      .getStatus()
      .then((s) => setGeminiConnected(s.gemini_configured))
      .catch(() => setGeminiConnected(false));
  }, [view]);

  const openApp = (tab: NavTab) => {
    setActiveTab(tab);
    setView('app');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleInspectScan = (scan: ScanResult) => {
    setInspectedScan(scan);
    setActiveTab('history');
  };

  if (view === 'landing') {
    return (
      <LandingPage
        onScanNow={() => openApp('message')}
        onExploreDashboard={() => openApp('overview')}
      />
    );
  }

  return (
    <div className="flex min-h-screen bg-navy-950 text-slate-100">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={(tab) => {
          setActiveTab(tab);
          if (tab !== 'history') setInspectedScan(null);
        }}
        onGoHome={() => setView('landing')}
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
        geminiConnected={geminiConnected}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        {/* Mobile Top Bar */}
        <header className="sticky top-0 z-30 flex items-center justify-between border-b border-slate-800/80 bg-navy-950/85 px-4 py-3 backdrop-blur-md lg:hidden">
          <button onClick={() => setView('landing')}>
            <Logo />
          </button>
          <button
            onClick={() => setMobileOpen(true)}
            className="rounded-lg border border-slate-800 p-2 text-slate-300 hover:text-white"
            aria-label="Open navigation"
          >
            <Menu className="h-5 w-5" />
          </button>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
          {activeTab === 'overview' && (
            <OverviewDashboard
              onNavigate={(tab) => setActiveTab(tab)}
              onInspectScan={handleInspectScan}
            />
          )}
          {activeTab === 'message' && <MessageScanner />}
          {activeTab === 'url' && <UrlScanner />}
          {activeTab === 'screenshot' && <ScreenshotScanner />}
          {activeTab === 'history' && (
            <ScanHistory
              initialSelected={inspectedScan}
              onClearSelected={() => setInspectedScan(null)}
            />
          )}
          {activeTab === 'settings' && <SettingsPage />}
        </main>
      </div>
    </div>
  );
}
