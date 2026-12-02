// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { useEffect, useState } from 'react';
import {
  THEME_CHANGED_EVENT,
  THEME_STORAGE_KEY,
  parseStoredPreference,
  resolveTheme,
  type ThemePreference,
} from './theme';

// One long-lived MediaQueryList: a listener on an unreferenced list can be garbage-collected with it.
let lightQueryList: MediaQueryList | undefined;
const lightQuery = () => (lightQueryList ??= window.matchMedia?.('(prefers-color-scheme: light)'));

const readPreference = (): ThemePreference => {
  try {
    return parseStoredPreference(window.localStorage.getItem(THEME_STORAGE_KEY));
  } catch {
    return 'dark';   // storage disabled: keep the default
  }
};

/** Sets <html data-theme> (the token set) and data-theme-preference (what was picked). */
const apply = (preference: ThemePreference) => {
  const root = document.documentElement;
  root.dataset.theme = resolveTheme(preference, lightQuery()?.matches ?? false);
  root.dataset.themePreference = preference;
};

/** Applies the stored theme before the first render and keeps "system" in step with the OS setting. */
export function initTheme(): void {
  apply(readPreference());
  lightQuery()?.addEventListener('change', () => {
    if (readPreference() === 'system') {
      apply('system');
      window.dispatchEvent(new Event(THEME_CHANGED_EVENT));
    }
  });
  // Another tab changed the preference.
  window.addEventListener('storage', (e) => {
    if (e.key === THEME_STORAGE_KEY) {
      apply(readPreference());
      window.dispatchEvent(new Event(THEME_CHANGED_EVENT));
    }
  });
}

export function setThemePreference(preference: ThemePreference): void {
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, preference);
  } catch {
    // storage disabled: the choice lasts for this page only
  }

  apply(preference);
  window.dispatchEvent(new Event(THEME_CHANGED_EVENT));
}

/** The current preference, updated when it changes anywhere (switcher, other tab, OS for "system"). */
export function useThemePreference(): [ThemePreference, (preference: ThemePreference) => void] {
  const [preference, setPreference] = useState<ThemePreference>(readPreference);
  useEffect(() => {
    const sync = () => setPreference(readPreference());
    window.addEventListener(THEME_CHANGED_EVENT, sync);
    return () => window.removeEventListener(THEME_CHANGED_EVENT, sync);
  }, []);
  return [preference, setThemePreference];
}

/** The applied token set ("dark" | "light" | "contrast"); re-renders when it changes, e.g. to redraw a canvas. */
export function useAppliedTheme(): string {
  const read = () => document.documentElement.dataset.theme ?? 'dark';
  const [theme, setTheme] = useState(read);
  useEffect(() => {
    const sync = () => setTheme(read());
    window.addEventListener(THEME_CHANGED_EVENT, sync);
    return () => window.removeEventListener(THEME_CHANGED_EVENT, sync);
  }, []);
  return theme;
}

/** Reads a token's current value (for canvas drawing, which cannot use var()). */
export const cssVar = (name: string, fallback = ''): string =>
  getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;

/** "#rrggbb" + alpha as rgba(), for canvas fills derived from a token. */
export function withAlpha(color: string, alpha: number): string {
  const m = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(color.trim());
  return m ? `rgba(${parseInt(m[1], 16)}, ${parseInt(m[2], 16)}, ${parseInt(m[3], 16)}, ${alpha})` : color;
}
