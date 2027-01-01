// Minimal ambient declarations so tsc -p tsconfig.electron.json passes
// cleanly in headless environments where the Electron binary isn't installed.
declare module 'electron' {
  export interface IpcMainInvokeEvent {
    sender: unknown;
  }

  export interface IpcRendererEvent {
    sender: unknown;
  }

  export interface WebContents {
    send(channel: string, ...args: unknown[]): void;
  }

  export interface BrowserWindowOptions {
    width?: number;
    height?: number;
    minWidth?: number;
    minHeight?: number;
    backgroundColor?: string;
    title?: string;
    autoHideMenuBar?: boolean;
    webPreferences?: {
      preload?: string;
      contextIsolation?: boolean;
      nodeIntegration?: boolean;
      sandbox?: boolean;
    };
  }

  export class BrowserWindow {
    webContents: WebContents;
    constructor(options?: BrowserWindowOptions);
    loadURL(url: string): Promise<void>;
    loadFile(filePath: string): Promise<void>;
    on(event: 'closed', listener: () => void): this;
    static getAllWindows(): BrowserWindow[];
  }

  export const app: {
    getPath(name: 'userData' | 'home' | 'temp'): string;
    whenReady(): Promise<void>;
    on(event: 'activate' | 'before-quit' | 'window-all-closed', listener: () => void): void;
    quit(): void;
  };

  export const dialog: {
    showOpenDialog(options: {
      title?: string;
      properties?: Array<'openFile' | 'openDirectory'>;
      filters?: Array<{ name: string; extensions: string[] }>;
    }): Promise<{ canceled: boolean; filePaths: string[] }>;
  };

  export const ipcMain: {
    handle(channel: string, listener: (event: IpcMainInvokeEvent, ...args: any[]) => unknown): void;
  };

  export const ipcRenderer: {
    invoke(channel: string, ...args: unknown[]): Promise<any>;
    on(channel: string, listener: (event: IpcRendererEvent, ...args: any[]) => void): void;
    removeListener(channel: string, listener: (event: IpcRendererEvent, ...args: any[]) => void): void;
  };

  export const contextBridge: {
    exposeInMainWorld(apiKey: string, api: unknown): void;
  };
}
