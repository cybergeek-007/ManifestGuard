import type { InstalledExtension } from './api';

const COMPANION_ID = import.meta.env.VITE_MANIFESTGUARD_COMPANION_ID ?? 'coeoekiamdaicaeiichfhmfdmofegoaa';

type CompanionResponse = {
  ready?: boolean;
  extensions?: InstalledExtension[];
  error?: string;
};

type ChromeRuntime = {
  lastError?: { message?: string };
  sendMessage: (id: string, message: { type: string }, callback: (response?: CompanionResponse) => void) => void;
};

function send(type: string): Promise<CompanionResponse> {
  const chrome = (window as Window & { chrome?: { runtime?: ChromeRuntime } }).chrome;
  const runtime = chrome?.runtime;
  return new Promise((resolve, reject) => {
    const unavailable = () => reject(new Error('Install or reload the ManifestGuard Companion in Chrome, then retry.'));
    if (!runtime?.sendMessage) {
      unavailable();
      return;
    }
    runtime.sendMessage(COMPANION_ID, { type }, response => {
      if (runtime.lastError || !response) unavailable();
      else if (response.error) reject(new Error(response.error));
      else resolve(response);
    });
  });
}

export async function companionReady(): Promise<boolean> {
  try {
    return Boolean((await send('manifestguard:ping')).ready);
  } catch {
    return false;
  }
}

export async function readInstalledExtensions(): Promise<InstalledExtension[]> {
  const response = await send('manifestguard:inventory');
  if (!response.extensions?.length) throw new Error('Chrome found no other extensions in this profile.');
  return response.extensions;
}
