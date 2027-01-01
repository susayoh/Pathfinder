import { Activity, Radar, Settings, Shield } from 'lucide-react';
import type { RuntimeMode } from '../../electron/types';

export type NavSection = 'aegis' | 'pathfinder' | 'settings';

interface SidebarProps {
  activeSection: NavSection;
  onSelectSection: (section: NavSection) => void;
  runtimeMode: RuntimeMode;
  aegisRunning: boolean;
  aegisMode: 'live' | 'demo' | 'stopped';
  pathfinderRunning: boolean;
  bridgeOnline: boolean;
}

const NAV_ITEMS: Array<{ id: NavSection; label: string; description: string; icon: typeof Shield }> = [
  { id: 'aegis', label: 'Aegis Proxy', description: 'WAF runtime & logs', icon: Shield },
  { id: 'pathfinder', label: 'Pathfinder', description: 'Regression harness', icon: Radar },
  { id: 'settings', label: 'Settings', description: 'Paths & defaults', icon: Settings },
];

export function Sidebar({
  activeSection,
  onSelectSection,
  runtimeMode,
  aegisRunning,
  aegisMode,
  pathfinderRunning,
  bridgeOnline,
}: SidebarProps) {
  return (
    <aside className="flex w-[240px] shrink-0 flex-col border-r border-[#1E293B] bg-[#0D1320]">
      <div className="flex items-center gap-2.5 border-b border-[#1E293B] px-5 py-5">
        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[#38BDF8]/30 bg-[#38BDF8]/10 text-[#38BDF8]">
          <Shield className="h-4 w-4" aria-hidden="true" />
        </div>
        <div className="min-w-0">
          <div className="truncate text-sm font-semibold tracking-tight text-slate-100">
            Aegis Suite
          </div>
          <div className="truncate text-[11px] font-mono text-slate-500">
            v1.0.0 · {runtimeMode === 'electron' ? 'desktop' : 'web bridge'}
          </div>
        </div>
      </div>

      <nav className="flex-1 space-y-1 px-3 py-4" aria-label="Primary navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activeSection === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectSection(item.id)}
              aria-current={active ? 'page' : undefined}
              className={`group flex w-full items-center gap-3 rounded-md px-3 py-2.5 text-left transition-colors ${
                active
                  ? 'bg-[#172133] text-slate-50 ring-1 ring-[#38BDF8]/25'
                  : 'text-slate-400 hover:bg-[#131C2E] hover:text-slate-200'
              }`}
            >
              <Icon
                className={`h-4 w-4 shrink-0 ${active ? 'text-[#38BDF8]' : 'text-slate-500 group-hover:text-slate-300'}`}
                aria-hidden="true"
              />
              <span className="min-w-0 flex-1">
                <span className="block truncate text-[13px] font-medium leading-tight">
                  {item.label}
                </span>
                <span className="block truncate text-[11px] text-slate-500">
                  {item.description}
                </span>
              </span>
            </button>
          );
        })}
      </nav>

      <div className="space-y-3 border-t border-[#1E293B] px-4 py-4 text-[12px]">
        <div className="flex items-center gap-2 text-[11px] font-medium uppercase tracking-wider text-slate-500">
          <Activity className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Runtime State</span>
        </div>

        <div className="space-y-2 font-mono text-[11px]">
          <div className="flex items-center justify-between">
            <span className="text-slate-400">Aegis</span>
            <span
              className={
                !aegisRunning
                  ? 'text-slate-500'
                  : aegisMode === 'live'
                    ? 'text-emerald-400'
                    : 'text-amber-400'
              }
            >
              {!aegisRunning ? 'stopped' : aegisMode === 'live' ? 'running · live' : 'running · demo'}
            </span>
          </div>

          <div className="flex items-center justify-between">
            <span className="text-slate-400">Pathfinder</span>
            <span className={pathfinderRunning ? 'text-[#38BDF8]' : bridgeOnline ? 'text-emerald-400' : 'text-amber-400'}>
              {pathfinderRunning ? 'scanning' : bridgeOnline ? 'ready' : 'demo only'}
            </span>
          </div>
        </div>

        <div className="border-t border-[#1E293B] pt-3 text-[11px] leading-relaxed text-slate-500">
          Aegis repository isn&apos;t bundled locally. Configure a local path in Settings or explore with Demo Mode.
        </div>
      </div>
    </aside>
  );
}
