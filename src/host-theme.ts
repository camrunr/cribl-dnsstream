import { createContext, useContext } from 'react';

export type HostTheme = 'light' | 'dark';

type ThemeListener = (theme: HostTheme) => void;

let currentTheme: HostTheme =
  typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: dark)').matches
    ? 'dark'
    : 'light';

const listeners = new Set<ThemeListener>();

function applyTheme(theme: HostTheme) {
  currentTheme = theme;
  if (typeof document !== 'undefined') {
    document.body.classList.toggle('dark', theme === 'dark');
  }
  for (const fn of listeners) {
    fn(theme);
  }
}

export function getHostTheme(): HostTheme {
  return currentTheme;
}

export function subscribeHostTheme(listener: ThemeListener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/**
 * Applies the Cribl shell's theme to this document via CRIBL_APP_LAYOUT postMessage.
 * Uses prefers-color-scheme only as a first-paint hint before the host message arrives.
 */
export function installThemeBridge(onTheme?: (theme: HostTheme) => void): () => void {
  applyTheme(currentTheme);

  const onMessage = (event: MessageEvent) => {
    if (event.source !== window.parent) return;
    const data = event.data as { type?: string; theme?: HostTheme } | null;
    if (data?.type !== 'CRIBL_APP_LAYOUT') return;
    if (data.theme !== 'light' && data.theme !== 'dark') return;
    applyTheme(data.theme);
    onTheme?.(data.theme);
  };

  window.addEventListener('message', onMessage);
  return () => {
    window.removeEventListener('message', onMessage);
  };
}

export const ThemeContext = createContext<HostTheme>('light');

export function useHostTheme(): HostTheme {
  return useContext(ThemeContext);
}
