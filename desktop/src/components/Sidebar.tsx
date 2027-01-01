import {
  Activity,
  BarChart3,
  BookOpen,
  History,
  Radar,
  SlidersHorizontal,
} from 'lucide-react';

export type ViewId = 'setup' | 'live' | 'results' | 'history' | 'corpus';

interface SidebarProps {
  activeView: ViewId;
  onSelect: (view: ViewId) => void;
  running: boolean;
  corpusCount: number;
  historyCount: number;
  findingsCount: number;
  isElectron: boolean;
}

const ITEMS: Array<{ id: ViewId; label: string; icon: typeof Radar }> = [
  { id: 'setup', label: 'Run Setup', icon: SlidersHorizontal },
  { id: 'live', label: 'Live Run', icon: Activity },
  { id: 'results', label: 'Results', icon: BarChart3 },
  { id: 'history', label: 'History', icon: History },
  { id: 'corpus', label: 'Corpus Browser', icon: BookOpen },
];

export function Sidebar({
  activeView,
  onSelect,
  running,
  corpusCount,
  historyCount,
  findingsCount,
  isElectron,
}: SidebarProps) {
  function countFor(id: ViewId): string | null {
    if (id === 'corpus') return String(corpusCount);
    if (id === 'history') return String(historyCount);
    if (id === 'results') return String(findingsCount);
    if (id === 'live' && running) return 'live';
    return null;
  }

  return (
    <aside className="flex w-[236px] shrink-0 flex-col border-r border-[#1E2636] bg-[#0C1018]">
      <div className="flex items-center gap-2.5 border-b border-[#1E2636] px-5 py-5">
        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[#22D3EE]/35 bg-[#22D3EE]/10 text-[#22D3EE]">
          <Radar className="h-4 w-4" aria-hidden="true" />
        </div>
        <div className="min-w-0">
          <div className="truncate text-[14px] font-semibold tracking-tight text-slate-50">
            Pathfinder
          </div>
          <div className="truncate font-mono text-[11px] text-slate-500">
            {isElectron ? 'desktop app' : 'web preview'} · v1.1.0
          </div>
        </div>
      </div>

      <nav className="flex-1 space-y-1 px-3 py-4" aria-label="Main views">
        {ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activeView === item.id;
          const meta = countFor(item.id);
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelect(item.id)}
              aria-current={active ? 'page' : undefined}
              className={`flex w-full items-center justify-between gap-2 rounded-md px-3 py-2.5 text-left text-[13px] font-medium transition-colors ${
                active
                  ? 'bg-[#141D2D] text-slate-50 ring-1 ring-[#22D3EE]/25'
                  : 'text-slate-400 hover:bg-[#111826] hover:text-slate-200'
              }`}
            >
              <span className="flex min-w-0 items-center gap-2.5">
                <Icon
                  className={`h-4 w-4 shrink-0 ${active ? 'text-[#22D3EE]' : 'text-slate-500'}`}
                  aria-hidden="true"
                />
                <span className="truncate whitespace-nowrap">{item.label}</span>
              </span>
              {meta && (
                <span
                  className={`shrink-0 font-mono text-[11px] tabular-nums ${
                    item.id === 'live' && running ? 'text-[#22D3EE]' : 'text-slate-500'
                  }`}
                >
                  {meta}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="border-t border-[#1E2636] px-5 py-4 text-[11px] leading-relaxed text-slate-500">
        Defensive WAF validation harness. Non-localhost targets require an unexpired scope file and matching host allowlist.
      </div>
    </aside>
  );
}
