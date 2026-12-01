import { useCallback, useEffect, useState } from 'react';
import { withViewTransition } from './transitions';

export type Theme = 'dark' | 'light';
const KEY = 'sentinel-theme';

function readStored(): Theme {
  try {
    return window.localStorage.getItem(KEY) === 'light' ? 'light' : 'dark';
  } catch {
    return 'dark';
  }
}

export function applyStoredTheme(): void {
  document.documentElement.dataset.theme = readStored();
}

export function useTheme(): { theme: Theme; toggle: () => void } {
  const [theme, setTheme] = useState<Theme>(readStored);
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      window.localStorage.setItem(KEY, theme);
    } catch {
      // Storage may be unavailable (private mode); the theme still applies for this visit.
    }
  }, [theme]);
  const toggle = useCallback(() => {
    const next: Theme = theme === 'dark' ? 'light' : 'dark';
    // Cross-fade the whole page; the attribute is set inside the update so the new snapshot has it.
    withViewTransition(() => {
      document.documentElement.dataset.theme = next;
      setTheme(next);
    }, 'theme');
  }, [theme]);
  return { theme, toggle };
}

/** Chart colours resolved from CSS custom properties so both themes stay in sync. */
export function cssVar(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}
