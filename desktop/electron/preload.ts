import { contextBridge, ipcRenderer, type IpcRendererEvent } from 'electron';
import type {
  BrainConnectionTestRequest,
  ChainProposeRequest,
  DesktopSettings,
  LabSessionEvent,
  LabSessionStartRequest,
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
  listLabSessions: () => ipcRenderer.invoke('lab:list'),
  getLabSession: (id: string) => ipcRenderer.invoke('lab:get', id),
  startLabSession: (req: LabSessionStartRequest) => ipcRenderer.invoke('lab:start', req),
  sendLabCommand: (id: string, command: string) => ipcRenderer.invoke('lab:send', id, command),
  runLabHostAudit: (id: string) => ipcRenderer.invoke('lab:audit', id),
  runLabObjectiveCheck: (id: string, files: string[]) => ipcRenderer.invoke('lab:objectives', id, files),
  killLabSession: (id: string) => ipcRenderer.invoke('lab:kill', id),
  listChainPlans: () => ipcRenderer.invoke('chain:list'),
  proposeChainPlan: (req: ChainProposeRequest) => ipcRenderer.invoke('chain:propose', req),
  approveChainStep: (planId: string, stepId: string) => ipcRenderer.invoke('chain:approve', planId, stepId),
  rejectChainStep: (planId: string, stepId: string) => ipcRenderer.invoke('chain:reject', planId, stepId),
  executeChainStep: (planId: string, stepId: string) => ipcRenderer.invoke('chain:execute', planId, stepId),
  onLabSessionEvent: (callback: (event: LabSessionEvent) => void) => {
    const listener = (_event: IpcRendererEvent, payload: LabSessionEvent) => callback(payload);
    ipcRenderer.on('lab:event', listener);
    return () => ipcRenderer.removeListener('lab:event', listener);
  },
  onRunEvent: (callback: (event: LiveRunEvent) => void) => {
    const listener = (_event: IpcRendererEvent, payload: LiveRunEvent) => callback(payload);
    ipcRenderer.on('run:event', listener);
    return () => ipcRenderer.removeListener('run:event', listener);
  },
};

contextBridge.exposeInMainWorld('pathfinderDesktop', api);
