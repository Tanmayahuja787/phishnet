import {
  History,
  Home,
  LayoutDashboard,
  Link2,
  MessageSquareWarning,
  ScanLine,
  Settings,
  X,
} from 'lucide-react';
import type { NavTab } from '../types/phishnet';
import { Logo } from './Logo';

interface SidebarProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  onGoHome: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  geminiConnected?: boolean;
}

const NAV_ITEMS: { id: NavTab; label: string; icon: typeof LayoutDashboard }[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'message', label: 'Message Scanner', icon: MessageSquareWarning },
  { id: 'url', label: 'URL Scanner', icon: Link2 },
  { id: 'screenshot', label: 'Screenshot Scanner', icon: ScanLine },
  { id: 'history', label: 'Scan History', icon: History },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export function Sidebar({
  activeTab,
  onSelectTab,
  onGoHome,
  mobileOpen,
  onCloseMobile,
  geminiConnected = false,
}: SidebarProps) {
  const content = (
    <div className="flex h-full w-64 flex-col border-r border-slate-800/80 bg-navy-900/95 backdrop-blur-xl">
      <div className="flex items-center justify-between px-5 py-5 border-b border-slate-800/70">
        <button onClick={onGoHome} className="text-left focus:outline-none">
          <Logo />
        </button>
        <button
          onClick={onCloseMobile}
          className="rounded-lg p-1.5 text-slate-400 hover:bg-navy-800 hover:text-white lg:hidden"
          aria-label="Close navigation"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <nav className="flex-1 space-y-1 px-3 py-5">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              onClick={() => {
                onSelectTab(item.id);
                onCloseMobile();
              }}
              className={`flex w-full items-center gap-3 rounded-xl px-3.5 py-2.5 text-sm font-medium transition ${
                active
                  ? 'bg-gradient-to-r from-blue-600/25 to-cyan-500/15 text-cyan-200 border border-cyan-500/30 shadow-[0_0_20px_-8px_rgba(6,182,212,0.5)]'
                  : 'text-slate-400 border border-transparent hover:bg-navy-800/80 hover:text-slate-100'
              }`}
            >
              <Icon className={`h-4 w-4 ${active ? 'text-cyan-300' : 'text-slate-500'}`} />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      <div className="space-y-3 border-t border-slate-800/70 p-4">
        <div className="rounded-xl border border-slate-800 bg-navy-950/75 p-3">
          <div className="flex items-center gap-2 text-xs font-medium text-slate-300">
            <span
              className={`h-2 w-2 rounded-full ${
                geminiConnected ? 'bg-emerald-400 animate-pulse' : 'bg-amber-400'
              }`}
            />
            {geminiConnected ? 'Gemini AI Connected' : 'Heuristic Mode Active'}
          </div>
          <p className="mt-1 text-[11px] leading-snug text-slate-500">
            {geminiConnected
              ? 'Hybrid AI & deterministic checks online.'
              : 'Add GEMINI_API_KEY in backend/.env for AI reasoning.'}
          </p>
        </div>

        <button
          onClick={onGoHome}
          className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-800 px-3 py-2 text-xs font-medium text-slate-400 hover:border-slate-700 hover:text-white transition"
        >
          <Home className="h-3.5 w-3.5" />
          Back to Landing Page
        </button>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop sidebar */}
      <aside className="hidden lg:block lg:shrink-0">{content}</aside>

      {/* Mobile overlay drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-sm"
            onClick={onCloseMobile}
          />
          <div className="relative z-10 h-full">{content}</div>
        </div>
      )}
    </>
  );
}
