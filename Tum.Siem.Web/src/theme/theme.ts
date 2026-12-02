// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

/** What the user picked. */
export type ThemePreference = 'dark' | 'light' | 'contrast' | 'system';
/** What is applied: the token set on <html data-theme>. */
export type AppliedTheme = 'dark' | 'light' | 'contrast';

export const THEME_PREFERENCES: readonly ThemePreference[] = ['dark', 'light', 'contrast', 'system'];
export const THEME_STORAGE_KEY = 'tum.theme';
export const THEME_CHANGED_EVENT = 'tum:themechange';

export const isThemePreference = (value: unknown): value is ThemePreference =>
  typeof value === 'string' && (THEME_PREFERENCES as readonly string[]).includes(value);

/** System follows the OS: light when it prefers light, otherwise the SOC default (dark). */
export const resolveTheme = (preference: ThemePreference, prefersLight: boolean): AppliedTheme =>
  preference === 'system' ? (prefersLight ? 'light' : 'dark') : preference;

/** A stored value, or dark (the SOC default) when there is none or it is not a known preference. */
export const parseStoredPreference = (stored: string | null | undefined): ThemePreference =>
  isThemePreference(stored) ? stored : 'dark';
