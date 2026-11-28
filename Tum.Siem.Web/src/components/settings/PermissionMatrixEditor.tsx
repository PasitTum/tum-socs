// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

import React from 'react';
import { CheckSquare, Square, RotateCcw } from 'lucide-react';
import type { PermissionDefinition } from '../../types/auth';
import type { Language } from '../../i18n/translations';
import {
  ALL_PERMISSION_CODES,
  DEFAULT_ROLE_PRESETS,
  PERMISSION_CATALOG_META,
  type PermissionMeta,
} from '../../utils/permissions';

interface PermissionMatrixEditorProps {
  lang: Language;
  selectedPermissions: string[];
  onChange: (nextPermissions: string[]) => void;
  role: string;
  roleTemplates: Record<string, string[]>;
  catalog?: PermissionDefinition[];
  disabled?: boolean;
  compact?: boolean;
}

interface ModuleGroup {
  moduleKey: string;
  title: string;
  items: {
    code: string;
    name: string;
    description: string;
  }[];
}

function areSetsEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  const setA = new Set(a);
  return b.every((item) => setA.has(item));
}

export const PermissionMatrixEditor: React.FC<PermissionMatrixEditorProps> = ({
  lang,
  selectedPermissions,
  onChange,
  role,
  roleTemplates,
  catalog,
  disabled = false,
  compact = false,
}) => {
  const isTh = lang === 'th';
  const selectedSet = new Set(selectedPermissions);

  const presetPermissions: string[] =
    roleTemplates[role] ?? DEFAULT_ROLE_PRESETS[role] ?? [];
  const matchesPreset = areSetsEqual(selectedPermissions, presetPermissions);

  const catalogByCode = new Map<string, PermissionDefinition>(
    (catalog ?? []).map((item) => [item.code, item])
  );

  const groupsMap = new Map<string, ModuleGroup>();
  for (const meta of PERMISSION_CATALOG_META as readonly PermissionMeta[]) {
    const backendDef = catalogByCode.get(meta.code);
    const title = isTh ? meta.moduleTh : meta.moduleEn;
    let group = groupsMap.get(meta.moduleKey);
    if (!group) {
      group = { moduleKey: meta.moduleKey, title, items: [] };
      groupsMap.set(meta.moduleKey, group);
    }
    group.items.push({
      code: meta.code,
      name: isTh ? meta.nameTh : backendDef?.name || meta.nameEn,
      description: isTh ? meta.descriptionTh : backendDef?.description || meta.descriptionEn,
    });
  }

  // Include any extra backend permissions not in static catalog
  for (const extra of catalog ?? []) {
    if (PERMISSION_CATALOG_META.some((m) => m.code === extra.code)) continue;
    const key = extra.module.toLowerCase() || 'other';
    let group = groupsMap.get(key);
    if (!group) {
      group = { moduleKey: key, title: extra.module || 'Other', items: [] };
      groupsMap.set(key, group);
    }
    group.items.push({
      code: extra.code,
      name: extra.name,
      description: extra.description,
    });
  }

  const groups = Array.from(groupsMap.values());
  const allCodes = groups.flatMap((g) => g.items.map((i) => i.code));
  const totalCount = allCodes.length || ALL_PERMISSION_CODES.length;

  const togglePermission = (code: string) => {
    if (disabled) return;
    const next = new Set(selectedPermissions);
    if (next.has(code)) {
      next.delete(code);
    } else {
      next.add(code);
    }
    onChange(allCodes.filter((c) => next.has(c)));
  };

  const toggleModule = (moduleCodes: string[]) => {
    if (disabled) return;
    const allSelected = moduleCodes.every((c) => selectedSet.has(c));
    const next = new Set(selectedPermissions);
    if (allSelected) {
      for (const c of moduleCodes) next.delete(c);
    } else {
      for (const c of moduleCodes) next.add(c);
    }
    onChange(allCodes.filter((c) => next.has(c)));
  };

  const handleApplyPreset = () => {
    if (disabled) return;
    onChange([...presetPermissions]);
  };

  const handleSelectAll = () => {
    if (disabled) return;
    onChange([...allCodes]);
  };

  const handleClearAll = () => {
    if (disabled) return;
    onChange([]);
  };

  return (
    <div className="space-y-3">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-[var(--border-hairline)]">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-semibold text-[var(--ink-primary)]">
            {isTh ? 'เมทริกซ์สิทธิ์การใช้งานรายโมดูล (Permission Matrix)' : 'Granular RBAC Permission Matrix'}
          </span>
          <span className="stamp stamp-info">
            {selectedPermissions.length} / {totalCount}
          </span>
          <span className={`stamp ${matchesPreset ? 'stamp-verified' : 'stamp-warning'}`}>
            {matchesPreset
              ? `${role.toUpperCase()} PRESET`
              : isTh
              ? 'กำหนดเอง (CUSTOM)'
              : 'CUSTOM OVERRIDE'}
          </span>
        </div>

        {!disabled && (
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={handleApplyPreset}
              className="px-2 py-1 rounded-[2px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[11px] font-tabular text-[var(--ink-primary)] inline-flex items-center gap-1 cursor-pointer"
            >
              <RotateCcw className="w-3 h-3 text-[var(--accent-dispatch)]" />
              <span>{isTh ? `ใช้ค่าเริ่มต้น ${role}` : `Reset to ${role}`}</span>
            </button>
            <button
              type="button"
              onClick={handleSelectAll}
              className="px-2 py-1 rounded-[2px] bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[11px] font-tabular text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] cursor-pointer"
            >
              {isTh ? 'เลือกทั้งหมด' : 'All'}
            </button>
            <button
              type="button"
              onClick={handleClearAll}
              className="px-2 py-1 rounded-[2px] bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-[11px] font-tabular text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] cursor-pointer"
            >
              {isTh ? 'ล้างทั้งหมด' : 'None'}
            </button>
          </div>
        )}
      </div>

      {/* Module Groups */}
      <div
        className={`grid grid-cols-1 ${
          compact ? 'gap-2.5 max-h-[340px] overflow-y-auto pr-1' : 'lg:grid-cols-2 gap-3'
        }`}
      >
        {groups.map((group) => {
          const moduleCodes = group.items.map((i) => i.code);
          const grantedInModule = moduleCodes.filter((c) => selectedSet.has(c)).length;
          const allInModuleSelected = grantedInModule === moduleCodes.length;

          return (
            <div
              key={group.moduleKey}
              className="rounded-[3px] border border-[var(--border-hairline)] bg-[var(--bg-well)] overflow-hidden"
            >
              <div className="px-3 py-2 bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] flex items-center justify-between gap-2">
                <span className="text-[11px] font-semibold text-[var(--ink-primary)] truncate">
                  {group.title}
                </span>
                <div className="flex items-center gap-2 shrink-0">
                  <span className="font-tabular text-[10px] text-[var(--ink-muted)]">
                    {grantedInModule}/{moduleCodes.length}
                  </span>
                  {!disabled && (
                    <button
                      type="button"
                      onClick={() => toggleModule(moduleCodes)}
                      className="text-[10px] font-tabular text-[var(--accent-dispatch)] hover:underline inline-flex items-center gap-1 cursor-pointer"
                    >
                      {allInModuleSelected ? (
                        <>
                          <CheckSquare className="w-3 h-3" />
                          <span>{isTh ? 'ยกเลิกกลุ่ม' : 'Clear'}</span>
                        </>
                      ) : (
                        <>
                          <Square className="w-3 h-3" />
                          <span>{isTh ? 'เลือกทั้งกลุ่ม' : 'All'}</span>
                        </>
                      )}
                    </button>
                  )}
                </div>
              </div>

              <div className="divide-y divide-[var(--border-hairline)]">
                {group.items.map((item) => {
                  const checked = selectedSet.has(item.code);
                  return (
                    <label
                      key={item.code}
                      className={`px-3 py-2 flex items-start gap-2.5 transition-colors ${
                        disabled
                          ? 'opacity-70 cursor-not-allowed'
                          : 'cursor-pointer hover:bg-[var(--bg-surface)]'
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={disabled}
                        onChange={() => togglePermission(item.code)}
                        className="mt-0.5 w-3.5 h-3.5 accent-[var(--accent-dispatch)] shrink-0 cursor-pointer disabled:cursor-not-allowed"
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center justify-between gap-1.5">
                          <span className="text-xs font-medium text-[var(--ink-primary)] leading-snug">
                            {item.name}
                          </span>
                          <code className="px-1.5 py-0.5 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] font-tabular text-[10px] text-[var(--accent-dispatch)] shrink-0">
                            {item.code}
                          </code>
                        </div>
                        {!compact && (
                          <p className="text-[11px] text-[var(--ink-muted)] mt-0.5 leading-snug">
                            {item.description}
                          </p>
                        )}
                      </div>
                    </label>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
