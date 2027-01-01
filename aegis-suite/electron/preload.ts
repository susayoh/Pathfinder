import { contextBridge, ipcRenderer, type IpcRendererEvent } from 'electron';
import type {
  AegisConfig,
  AegisSnapshot,
  AegisSuiteApi,
  AppSettings,
  PathfinderProgressEvent,
  PathfinderReport,
  PathfinderRunConfig,
} from './types';

const api: AegisSuiteApi = {
  getSettings: () => ipcRenderer.invoke('settings:get'),
  saveSettings: (settings: AppSettings) => ipcRenderer.invoke('settings:save', settings),

  getAegisSnapshot: () => ipcRenderer.invoke('aegis:snapshot'),
  startAegis: (config?: Partial<AegisConfig>) => ipcRenderer.invoke('aegis:start', config),
  stopAegis: () => ipcRenderer.invoke('aegis:stop'),
  updateAegisConfig: (config: Partial<AegisConfig>) => ipcRenderer.invoke('aegis:update-config', config),
  unbanIp: (ip: string) => ipcRenderer.invoke('aegis:unban', ip),

  runPathfinder: (config: PathfinderRunConfig) => ipcRenderer.invoke('pathfinder:run', config),
  cancelPathfinder: () => ipcRenderer.invoke('pathfinder:cancel'),
  getReportHistory: () => ipcRenderer.invoke('history:list'),
  deleteReportHistory: (id: string) => ipcRenderer.invoke('history:delete', id),
  clearReportHistory: () => ipcRenderer.invoke('history:clear'),
  diffReports: (current: PathfinderReport, previous: PathfinderReport) =>
    ipcRenderer.invoke('pathfinder:diff', current, previous),

  onAegisSnapshot: (callback: (snapshot: AegisSnapshot) => void) => {
    const listener = (_event: IpcRendererEvent, snapshot: AegisSnapshot) => callback(snapshot);
    ipcRenderer.on('aegis:snapshot-updated', listener);
    return () => ipcRenderer.removeListener('aegis:snapshot-updated', listener);
  },

  onPathfinderProgress: (callback: (event: PathfinderProgressEvent) => void) => {
    const listener = (_event: IpcRendererEvent, progress: PathfinderProgressEvent) => callback(progress);
    ipcRenderer.on('pathfinder:progress', listener);
    return () => ipcRenderer.removeListener('pathfinder:progress', listener);
  },
};

contextBridge.exposeInMainWorld('aegisSuite', api);
