// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback } from 'react';
import {
  ShieldAlert,
  RefreshCw,
  AlertCircle,
  CheckCircle2,
  X,
} from 'lucide-react';
import {
  waveBApi,
  type MitreMatrixResponse,
  type MitreTechniqueCell,
} from '../../api/waveBApi';
import type { Language } from '../../i18n/translations';
import type { UserProfile } from '../../types/auth';

interface MitreMatrixViewProps {
  lang: Language;
  user: UserProfile | null;
}

export const MitreMatrixView: React.FC<MitreMatrixViewProps> = ({ lang }) => {
  const isTh = lang === 'th';
  const [matrix, setMatrix] = useState<MitreMatrixResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedCell, setSelectedCell] = useState<MitreTechniqueCell | null>(null);
  const [onlyCoveredTactics, setOnlyCoveredTactics] = useState<boolean>(false);

  const loadMatrix = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await waveBApi.getMitreMatrix();
      setMatrix(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load MITRE ATT&CK matrix');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadMatrix();
    }, 0);
    return () => clearTimeout(timer);
  }, [loadMatrix]);

  const displayedTactics = (matrix?.tactics ?? []).filter((t) =>
    onlyCoveredTactics ? t.techniques.length > 0 : true
  );

  return (
    <div className="space-y-5">
      {/* KPI Strip */}
      <section className="dispatch-surface overflow-hidden grid grid-cols-2 lg:grid-cols-4 gap-px bg-[var(--border-hairline)]">
        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'Tactics ที่ตรวจจับครอบคลุม' : 'Enterprise Tactics Covered'}
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--ink-primary)] mt-1">
            {matrix ? `${matrix.tacticsCovered} / ${matrix.tactics.length}` : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">MITRE ATT&amp;CK Enterprise</span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'Techniques ที่รองรับ' : 'Distinct Techniques'}
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--accent-dispatch)] mt-1">
            {matrix ? matrix.distinctTechniquesCovered : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">From active &amp; catalog Sigma rules</span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'กฎ Sigma ที่ติด Tag MITRE' : 'Mapped Sigma Rules'}
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--state-verified)] mt-1">
            {matrix ? matrix.totalRulesMapped : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">attack.tXXXX tags compiled</span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'จำนวนเหตุการณ์ที่พบจริง' : 'Observed Live Hits'}
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--state-critical)] mt-1">
            {matrix ? matrix.totalObservedHits : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">Matched in WORM storage</span>
        </div>
      </section>

      {error && (
        <div className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Selected Technique Inspector */}
      {selectedCell && (
        <section className="dispatch-surface p-4 space-y-3 border-[var(--accent-dispatch-border)]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="stamp stamp-warning">{selectedCell.techniqueId}</span>
              <h3 className="text-sm font-semibold text-[var(--ink-primary)]">{selectedCell.techniqueName}</h3>
              <span className="text-xs font-tabular text-[var(--ink-muted)]">
                ({selectedCell.tacticId} · {selectedCell.tacticName})
              </span>
            </div>
            <button
              type="button"
              onClick={() => setSelectedCell(null)}
              aria-label="Close MITRE detail"
              className="p-1 text-[var(--ink-muted)] hover:text-[var(--ink-primary)] cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
            {selectedCell.rules.map((r) => (
              <div
                key={r.ruleId}
                className="dispatch-well p-2.5 flex items-center justify-between gap-2 font-tabular"
              >
                <div className="min-w-0">
                  <div className="font-semibold text-[var(--ink-primary)] truncate">{r.title}</div>
                  <div className="text-[10px] text-[var(--ink-muted)]">{r.ruleId}</div>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <span className={`stamp ${r.level === 'critical' ? 'stamp-critical' : r.level === 'high' ? 'stamp-warning' : 'stamp-info'}`}>
                    {r.level.toUpperCase()}
                  </span>
                  {r.enabled && <CheckCircle2 className="w-3.5 h-3.5 text-[var(--state-verified)]" />}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Matrix Board */}
      <section className="dispatch-surface overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
            <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
              {isTh
                ? 'ตารางครอบคลุม MITRE ATT&CK Enterprise Matrix (14 Tactics)'
                : 'MITRE ATT&CK Enterprise Framework Coverage (14 Tactics)'}
            </h2>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setOnlyCoveredTactics((v) => !v)}
              className={`px-2.5 py-1 rounded-[3px] text-xs font-tabular border cursor-pointer ${
                onlyCoveredTactics
                  ? 'bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] border-transparent font-semibold'
                  : 'bg-[var(--bg-well)] text-[var(--ink-secondary)] border-[var(--border-hairline)]'
              }`}
            >
              {onlyCoveredTactics ? 'Showing Covered Only' : 'Show All 14 Tactics'}
            </button>
            <button
              type="button"
              onClick={() => void loadMatrix()}
              disabled={loading}
              className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>{isTh ? 'รีเฟรช' : 'Refresh'}</span>
            </button>
          </div>
        </div>

        <div className="p-4 overflow-x-auto">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-7 gap-3 min-w-[780px]">
            {displayedTactics.map((tactic) => (
              <div
                key={tactic.tacticId}
                className="dispatch-well p-2.5 flex flex-col gap-2 min-h-[160px]"
              >
                <div className="border-b border-[var(--border-hairline)] pb-1.5">
                  <div className="flex items-center justify-between gap-1 text-[10px] font-tabular text-[var(--ink-muted)]">
                    <span>{tactic.tacticId}</span>
                    {tactic.totalAlertHits > 0 && (
                      <span className="stamp stamp-critical">{tactic.totalAlertHits} HITS</span>
                    )}
                  </div>
                  <div className="text-xs font-semibold text-[var(--ink-primary)] mt-0.5 leading-tight">
                    {tactic.tacticName}
                  </div>
                  <div className="text-[10px] font-tabular text-[var(--ink-muted)] mt-0.5">
                    {tactic.techniques.length} tech · {tactic.totalRules} rules
                  </div>
                </div>

                {tactic.techniques.length === 0 ? (
                  <div className="text-[11px] font-tabular text-[var(--ink-muted)] py-3 text-center opacity-70">
                    — No mapped rules —
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    {tactic.techniques.map((cell) => {
                      const hasHits = cell.alertHitCount > 0;
                      const isSel = selectedCell?.techniqueId === cell.techniqueId && selectedCell?.tacticId === cell.tacticId;
                      return (
                        <button
                          key={`${tactic.tacticId}-${cell.techniqueId}`}
                          type="button"
                          onClick={() => setSelectedCell(cell)}
                          className={`w-full text-left p-2 rounded-[2px] border transition-colors cursor-pointer ${
                            isSel
                              ? 'bg-[var(--accent-dispatch-tint)] border-[var(--accent-dispatch)]'
                              : hasHits
                              ? 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)]'
                              : 'bg-[var(--bg-surface)] hover:bg-[var(--bg-elevated)] border-[var(--border-hairline)]'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-1 font-tabular text-[11px]">
                            <span className="font-semibold text-[var(--accent-dispatch)]">{cell.techniqueId}</span>
                            <span className="text-[10px] text-[var(--ink-muted)]">{cell.ruleCount}R</span>
                          </div>
                          <div className="text-[11px] text-[var(--ink-primary)] truncate mt-0.5" title={cell.techniqueName}>
                            {cell.techniqueName}
                          </div>
                          {hasHits && (
                            <div className="text-[10px] font-tabular text-[var(--state-critical)] mt-0.5">
                              {cell.alertHitCount} alert hit(s)
                            </div>
                          )}
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
};
