"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const electron_1 = require("electron");
const api = {
    getSettings: () => electron_1.ipcRenderer.invoke('settings:get'),
    saveSettings: (settings) => electron_1.ipcRenderer.invoke('settings:save', settings),
    getAegisSnapshot: () => electron_1.ipcRenderer.invoke('aegis:snapshot'),
    startAegis: (config) => electron_1.ipcRenderer.invoke('aegis:start', config),
    stopAegis: () => electron_1.ipcRenderer.invoke('aegis:stop'),
    updateAegisConfig: (config) => electron_1.ipcRenderer.invoke('aegis:update-config', config),
    unbanIp: (ip) => electron_1.ipcRenderer.invoke('aegis:unban', ip),
    runPathfinder: (config) => electron_1.ipcRenderer.invoke('pathfinder:run', config),
    cancelPathfinder: () => electron_1.ipcRenderer.invoke('pathfinder:cancel'),
    getReportHistory: () => electron_1.ipcRenderer.invoke('history:list'),
    deleteReportHistory: (id) => electron_1.ipcRenderer.invoke('history:delete', id),
    clearReportHistory: () => electron_1.ipcRenderer.invoke('history:clear'),
    diffReports: (current, previous) => electron_1.ipcRenderer.invoke('pathfinder:diff', current, previous),
    onAegisSnapshot: (callback) => {
        const listener = (_event, snapshot) => callback(snapshot);
        electron_1.ipcRenderer.on('aegis:snapshot-updated', listener);
        return () => electron_1.ipcRenderer.removeListener('aegis:snapshot-updated', listener);
    },
    onPathfinderProgress: (callback) => {
        const listener = (_event, progress) => callback(progress);
        electron_1.ipcRenderer.on('pathfinder:progress', listener);
        return () => electron_1.ipcRenderer.removeListener('pathfinder:progress', listener);
    },
};
electron_1.contextBridge.exposeInMainWorld('aegisSuite', api);
