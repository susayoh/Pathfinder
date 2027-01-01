import { useState } from 'react';
import { Check, Save, Trash2 } from 'lucide-react';
import type { AppSettings } from '../../electron/types';

interface SettingsViewProps {
  settings: AppSettings;
  onSave: (next: AppSettings) => Promise<void>;
  onClearHistory: () => Promise<void>;
}

export function SettingsView({ settings, onSave, onClearHistory }: SettingsViewProps) {
  const [draft, setDraft] = useState<AppSettings>(settings);
  const [savedNotice, setSavedNotice] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    await onSave(draft);
    setSavedNotice(true);
    setTimeout(() => setSavedNotice(false), 2000);
  }

  return (
    <div className="space-y-6">
      <header className="border-b border-[#1E293B] pb-5">
        <h1 className="text-[22px] font-semibold tracking-tight text-slate-50">Settings</h1>
        <p className="mt-1 text-[13px] text-slate-400">
          Configure local tool paths for Aegis and Pathfinder. Settings persist locally on disk (Electron) or in browser storage (web preview).
        </p>
      </header>

      <form onSubmit={(e) => void handleSubmit(e)} className="max-w-3xl space-y-5">
        <section className="space-y-4 rounded-lg border border-[#1E293B] bg-[#111827] p-5">
          <div>
            <h2 className="text-[14px] font-semibold text-slate-100">Aegis Reverse-Proxy WAF</h2>
            <p className="text-[12px] text-slate-500">
              Path to your local Aegis clone. Spawned as a child process with UPSTREAM_URL, PORT, and rate-limit env vars.
            </p>
          </div>

          <label className="block space-y-1.5">
            <span className="text-[12px] font-medium text-slate-300">Repository / Binary Path</span>
            <input
              type="text"
              value={draft.aegisRepoPath}
              onChange={(e) => setDraft({ ...draft, aegisRepoPath: e.target.value })}
              placeholder="/path/to/Aegis"
              className="w-full rounded-md border border-[#1E293B] bg-[#0B0F17] px-3 py-2 font-mono text-[12px] text-slate-100 placeholder:text-slate-600 focus:border-[#38BDF8] focus:outline-none"
            />
          </label>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <label className="block space-y-1.5">
              <span className="text-[12px] font-medium text-slate-300">Start Command</span>
              <input
                type="text"
                value={draft.aegisStartCommand}
                onChange={(e) => setDraft({ ...draft, aegisStartCommand: e.target.value })}
                className="w-full rounded-md border border-[#1E293B] bg-[#0B0F17] px-3 py-2 font-mono text-[12px] text-slate-100 focus:border-[#38BDF8] focus:outline-none"
              />
            </label>

            <label className="block space-y-1.5">
              <span className="text-[12px] font-medium text-slate-300">Optional Admin API URL</span>
              <input
                type="text"
                value={draft.aegisAdminApiUrl}
                onChange={(e) => setDraft({ ...draft, aegisAdminApiUrl: e.target.value })}
                placeholder="http://127.0.0.1:8081"
                className="w-full rounded-md border border-[#1E293B] bg-[#0B0F17] px-3 py-2 font-mono text-[12px] text-slate-100 placeholder:text-slate-600 focus:border-[#38BDF8] focus:outline-none"
              />
            </label>
          </div>
        </section>

        <section className="space-y-4 rounded-lg border border-[#1E293B] bg-[#111827] p-5">
          <div>
            <h2 className="text-[14px] font-semibold text-slate-100">Pathfinder Harness</h2>
            <p className="text-[12px] text-slate-500">
              Path to your built Pathfinder repository (must contain dist/cli.js).
            </p>
          </div>

          <label className="block space-y-1.5">
            <span className="text-[12px] font-medium text-slate-300">Repository Path</span>
            <input
              type="text"
              value={draft.pathfinderRepoPath}
              onChange={(e) => setDraft({ ...draft, pathfinderRepoPath: e.target.value })}
              className="w-full rounded-md border border-[#1E293B] bg-[#0B0F17] px-3 py-2 font-mono text-[12px] text-slate-100 focus:border-[#38BDF8] focus:outline-none"
            />
          </label>

          <label className="inline-flex cursor-pointer items-center gap-2.5 text-[13px] text-slate-300">
            <input
              type="checkbox"
              checked={draft.demoModeDefault}
              onChange={(e) => setDraft({ ...draft, demoModeDefault: e.target.checked })}
              className="h-4 w-4 accent-[#38BDF8]"
            />
            <span>Start in Demo Mode when local tools aren&apos;t running</span>
          </label>
        </section>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <button
            type="submit"
            className="inline-flex items-center gap-2 rounded-md bg-[#38BDF8] px-4 py-2 text-[13px] font-medium text-slate-950 transition-colors hover:bg-[#7DD3FC]"
          >
            {savedNotice ? (
              <>
                <Check className="h-4 w-4" aria-hidden="true" />
                Saved
              </>
            ) : (
              <>
                <Save className="h-4 w-4" aria-hidden="true" />
                Save Settings
              </>
            )}
          </button>

          <button
            type="button"
            onClick={() => void onClearHistory()}
            className="inline-flex items-center gap-2 rounded-md border border-[#1E293B] bg-[#111827] px-4 py-2 text-[13px] font-medium text-slate-300 hover:border-rose-500/40 hover:text-rose-300"
          >
            <Trash2 className="h-4 w-4" aria-hidden="true" />
            Clear Report History
          </button>
        </div>
      </form>
    </div>
  );
}
