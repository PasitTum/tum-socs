// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

import React from 'react';
import { Shield, Search, Network, Scale, Play } from 'lucide-react';
import type { ActiveTab } from './Sidebar';
import { translations, type Language } from '../../i18n/translations';
import { TAB_ROUTES } from '../../utils/router';

interface MobileBottomNavProps {
  activeTab: ActiveTab;
  onTabChange: (tab: ActiveTab) => void;
  onOpenSimulator: () => void;
  lang: Language;
}

export const MobileBottomNav: React.FC<MobileBottomNavProps> = ({
  activeTab,
  onTabChange,
  onOpenSimulator,
  lang,
}) => {
  const t = translations[lang];

  const items = [
    { id: 'radar' as ActiveTab, label: lang === 'th' ? 'เรดาร์' : 'Radar', icon: Shield },
    { id: 'explorer' as ActiveTab, label: lang === 'th' ? 'ค้นหา' : 'Search', icon: Search },
    { id: 'graph' as ActiveTab, label: lang === 'th' ? 'กราฟ' : 'Graph', icon: Network },
    { id: 'compliance' as ActiveTab, label: lang === 'th' ? 'ม.26' : 'Audit', icon: Scale },
  ];

  return (
    <nav
      aria-label={lang === 'th' ? 'เมนูนำทางมือถือ' : 'Mobile navigation'}
      className="lg:hidden fixed bottom-0 left-0 right-0 z-40 bg-[var(--bg-rail)] border-t border-[var(--border-hairline)] px-2 pt-1.5 pb-[calc(0.375rem+env(safe-area-inset-bottom))] flex items-center justify-around"
    >
      {items.slice(0, 2).map((item) => {
        const Icon = item.icon;
        const isActive = activeTab === item.id;
        return (
          <a
            key={item.id}
            href={TAB_ROUTES[item.id]}
            onClick={(e) => {
              if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
              e.preventDefault();
              onTabChange(item.id);
            }}
            aria-current={isActive ? 'page' : undefined}
            className={`flex flex-col items-center justify-center min-w-[52px] min-h-[40px] rounded-[3px] transition-colors cursor-pointer ${
              isActive
                ? 'text-[var(--accent-dispatch)] font-semibold'
                : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
            }`}
          >
            <Icon className="w-4 h-4" />
            <span className="text-[11px] mt-0.5">{item.label}</span>
          </a>
        );
      })}

      <button
        type="button"
        onClick={onOpenSimulator}
        title={t.btnSimulate}
        aria-label={t.btnSimulate}
        className="flex flex-col items-center justify-center w-9 h-9 rounded-[3px] bg-[var(--state-critical-tint)] hover:bg-[var(--state-critical)] hover:text-white text-[var(--state-critical)] border border-[var(--state-critical-border)] cursor-pointer transition-colors"
      >
        <Play className="w-4 h-4 fill-current ml-0.5" />
      </button>

      {items.slice(2).map((item) => {
        const Icon = item.icon;
        const isActive = activeTab === item.id;
        return (
          <a
            key={item.id}
            href={TAB_ROUTES[item.id]}
            onClick={(e) => {
              if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
              e.preventDefault();
              onTabChange(item.id);
            }}
            aria-current={isActive ? 'page' : undefined}
            className={`flex flex-col items-center justify-center min-w-[52px] min-h-[40px] rounded-[3px] transition-colors cursor-pointer ${
              isActive
                ? 'text-[var(--accent-dispatch)] font-semibold'
                : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
            }`}
          >
            <Icon className="w-4 h-4" />
            <span className="text-[11px] mt-0.5">{item.label}</span>
          </a>
        );
      })}
    </nav>
  );
};
