import {
  Activity,
  BarChart3,
  BookOpen,
  Brain,
  History,
  ListChecks,
  Network,
  Radar,
  SlidersHorizontal,
  Terminal,
} from 'lucide-react';

export type ViewId = 'setup' | 'live' | 'graph' | 'results' | 'lab' | 'chain' | 'brain' | 'history' | 'corpus';

interface SidebarProps {
  activeView: ViewId;
  onSelect: (view: ViewId) => void;
  running: boolean;
  brainEnabled: boolean;
  labMode: boolean;
  corpusCount: number;
  historyCount: number;
  findingsCount: number;
  isElectron: boolean;
}

const ITEMS: Array<{ id: ViewId; label: string; icon: typeof Radar }> = [
  { id: 'setup', label: 'Run Setup', icon: SlidersHorizontal },
  { id: 'live', label: 'Live Run', icon: Activity },
  { id: 'graph', label: 'Exploration Graph', icon: Network },
  { id: 'results', label: 'Results', icon: BarChart3 },
  { id: 'lab', label: 'Lab Session', icon: Terminal },
  { id: 'chain', label: 'Chain Planner', icon: ListChecks },
  { id: 'brain', label: 'Brain', icon: Brain },
  { id: 'history', label: 'History', icon: History },
  { id: 'corpus', label: 'Corpus Browser', icon: BookOpen },
];

export function Sidebar({
  activeView,
  onSelect,
  running,
  brainEnabled,
  labMode,
  corpusCount,
  historyCount,
  findingsCount,
  isElectron,
}: SidebarProps) {
  function countFor(id: ViewId): string | null {
    if (id === 'corpus') return String(corpusCount);
    if (id === 'history') return String(historyCount);
    if (id === 'results') return String(findingsCount);
    if (id === 'lab') return labMode ? 'lab' : 'lock';
    if (id === 'chain') return labMode ? 'lab' : 'lock';
    if (id === 'brain') return brainEnabled ? 'on' : 'off';
    if (id === 'live' && running) return 'live';
    return null;
  }

  return (
    <aside className="flex w-[236px] shrink-0 flex-col border-r border-[#242424] bg-[#0e0e0e]">
      <div className="flex items-center gap-2.5 border-b border-[#242424] px-5 py-5">
        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[#2e2e2e] bg-[#161616] text-neutral-100">
          <Radar className="h-4 w-4" aria-hidden="true" />
        </div>
        <div className="min-w-0">
          <div className="truncate text-[14px] font-semibold tracking-tight text-neutral-100">
            Pathfinder
          </div>
          <div className="truncate font-mono text-[11px] text-neutral-500">
            {isElectron ? 'desktop app' : 'web preview'} · v1.2.0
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
                  ? 'bg-[#1c1c1c] text-neutral-50 ring-1 ring-[#333333]'
                  : 'text-neutral-400 hover:bg-[#151515] hover:text-neutral-200'
              }`}
            >
              <span className="flex min-w-0 items-center gap-2.5">
                <Icon
                  className={`h-4 w-4 shrink-0 ${active ? 'text-neutral-100' : 'text-neutral-500'}`}
                  aria-hidden="true"
                />
                <span className="truncate whitespace-nowrap">{item.label}</span>
              </span>
              {meta && (
                <span
                  className={`shrink-0 font-mono text-[11px] tabular-nums ${
                    item.id === 'live' && running
                      ? 'text-emerald-400'
                      : item.id === 'brain' && brainEnabled
                        ? 'text-neutral-200'
                        : 'text-neutral-500'
                  }`}
                >
                  {meta}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="border-t border-[#242424] px-5 py-4 text-[11px] leading-relaxed text-neutral-500">
        Defensive WAF validation harness. Non-localhost targets require Lab/CTF or Owned/Staging confirmation (or a manual scope file).
      </div>
    </aside>
  );
}
