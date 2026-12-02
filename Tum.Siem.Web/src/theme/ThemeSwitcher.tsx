// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React from 'react';
import { Contrast, Monitor, Moon, Sun } from 'lucide-react';
import type { Language } from '../i18n/translations';
import { THEME_PREFERENCES, type ThemePreference } from './theme';
import { useThemePreference } from './applyTheme';

const LABELS: Record<ThemePreference, { th: string; en: string; Icon: typeof Moon }> = {
  dark: { th: 'มืด', en: 'Dark', Icon: Moon },
  light: { th: 'สว่าง', en: 'Light', Icon: Sun },
  contrast: { th: 'คอนทราสต์สูง', en: 'High contrast', Icon: Contrast },
  system: { th: 'ตามระบบ', en: 'System', Icon: Monitor },
};

/** Four-way theme choice; `compact` shows icons only (header), otherwise icons and names (settings). */
export const ThemeSwitcher: React.FC<{ lang: Language; compact?: boolean }> = ({ lang, compact = false }) => {
  const [preference, setPreference] = useThemePreference();
  const isTh = lang === 'th';
  return (
    <div
      role="radiogroup"
      aria-label={isTh ? 'ธีมการแสดงผล' : 'Theme'}
      className="flex items-center bg-[var(--bg-well)] border border-[var(--border-hairline)] rounded-[3px] p-0.5"
    >
      {THEME_PREFERENCES.map((p) => {
        const { Icon, th, en } = LABELS[p];
        const label = isTh ? th : en;
        const active = preference === p;
        return (
          <button
            key={p}
            type="button"
            role="radio"
            aria-checked={active}
            aria-label={label}
            title={label}
            onClick={() => setPreference(p)}
            className={`px-1.5 py-1 rounded-[2px] text-[11px] inline-flex items-center gap-1 transition-colors duration-150 cursor-pointer ${
              active ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)]' : 'text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
            }`}
          >
            <Icon className="w-3.5 h-3.5" />
            {!compact && <span>{label}</span>}
          </button>
        );
      })}
    </div>
  );
};
