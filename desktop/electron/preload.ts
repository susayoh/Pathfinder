import { contextBridge, ipcRenderer, type IpcRendererEvent } from 'electron';
import type {
  BrainConnectionTestRequest,
  DesktopSettings,
  LiveRunEvent,
  PathfinderDesktopApi,
  PathfinderReport,
  RunConfig,
} from './types';

const api: PathfinderDesktopApi = {
  getSettings: () => ipcRenderer.invoke('settings:get'),
  saveSettings: (settings: DesktopSettings) => ipcRenderer.invoke('settings:save', settings),
  loadCorpus: () => ipcRenderer.invoke('corpus:load'),
  pickFile: (title, filters) => ipcRenderer.invoke('dialog:pick-file', title, filters),
  startRun: (config: RunConfig) => ipcRenderer.invoke('run:start', config),
  cancelRun: () => ipcRenderer.invoke('run:cancel'),
  getHistory: () => ipcRenderer.invoke('history:list'),
  deleteHistory: (id: string) => ipcRenderer.invoke('history:delete', id),
  clearHistory: () => ipcRenderer.invoke('history:clear'),
  diffReports: (current: PathfinderReport, previous: PathfinderReport) =>
    ipcRenderer.invoke('report:diff', current, previous),
  testBrainConnection: (req: BrainConnectionTestRequest) =>
    ipcRenderer.invoke('brain:test', req),
  onRunEvent: (callback: (event: LiveRunEvent) => void) => {
    const listener = (_event: IpcRendererEvent, payload: LiveRunEvent) => callback(payload);
    ipcRenderer.on('run:event', listener);
    return () => ipcRenderer.removeListener('run:event', listener);
  },
};

contextBridge.exposeInMainWorld('pathfinderDesktop', api);
