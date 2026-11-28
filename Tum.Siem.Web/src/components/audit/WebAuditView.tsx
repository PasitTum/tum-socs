// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback } from 'react';
import {
  ClipboardList,
  RefreshCw,
  Download,
  Search,
  ShieldCheck,
  ShieldAlert,
  AlertCircle,
} from 'lucide-react';
import {
  auditApi,
  type WebAuditQueryResponse,
} from '../../api/auditApi';
import type { Language } from '../../i18n/translations';
import type { UserProfile } from '../../types/auth';

interface WebAuditViewProps {
  lang: Language;
  user: UserProfile | null;
}

function getOutcomeStamp(outcome: string, status: number): string {
  if (outcome === 'Denied' || status === 401 || status === 403) return 'stamp-critical';
  if (status >= 500) return 'stamp-critical';
  if (status >= 400) return 'stamp-warning';
  return 'stamp-verified';
}

function getMethodColor(method: string): string {
  switch (method.toUpperCase()) {
    case 'DELETE': return 'text-[var(--state-critical)]';
    case 'POST':
    case 'PUT':
    case 'PATCH': return 'text-[var(--state-warning)]';
    default: return 'text-[var(--accent-dispatch)]';
  }
}

export const WebAuditView: React.FC<WebAuditViewProps> = ({ lang }) => {
  const isTh = lang === 'th';
  const [data, setData] = useState<WebAuditQueryResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const [usernameFilter, setUsernameFilter] = useState<string>('');
  const [methodFilter, setMethodFilter] = useState<string>('');
  const [outcomeFilter, setOutcomeFilter] = useState<string>('');
  const [pathFilter, setPathFilter] = useState<string>('');
  const [exporting, setExporting] = useState<boolean>(false);

  const loadAudit = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await auditApi.queryWebAudit({
        username: usernameFilter,
        method: methodFilter,
        outcome: outcomeFilter,
        pathContains: pathFilter,
        limit: 150,
      });
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to query web activity audit log');
    } finally {
      setLoading(false);
    }
  }, [usernameFilter, methodFilter, outcomeFilter, pathFilter]);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadAudit();
    }, 0);
    return () => clearTimeout(timer);
  }, [loadAudit]);

  const handleExport = async (format: 'csv' | 'json') => {
    setExporting(true);
    try {
      await auditApi.downloadWebAuditExport(format, {
        username: usernameFilter,
        method: methodFilter,
        outcome: outcomeFilter,
        pathContains: pathFilter,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Export failed');
    } finally {
      setExporting(false);
    }
  };

  const summary = data?.summary;

  return (
    <div className="space-y-5">
      {/* KPI Summary Strip */}
      <section className="dispatch-surface overflow-hidden grid grid-cols-2 lg:grid-cols-5 gap-px bg-[var(--border-hairline)]">
        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'กิจกรรมเว็บทั้งหมด' : 'Audited Web Actions'}
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--ink-primary)] mt-1">
            {summary ? summary.totalEvents : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">
            {summary ? `${summary.last24HoursCount} in last 24h` : '—'}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'ปฏิเสธสิทธิ์ (401/403)' : 'Access Denials (401/403)'}
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--state-critical)] mt-1">
            {summary ? summary.deniedCount : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">
            {summary ? `${summary.errorCount} server errors (5xx)` : '—'}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'ผู้ใช้ / IP ที่ใช้งาน' : 'Active Actors / IPs'}
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--ink-primary)] mt-1">
            {summary ? `${summary.uniqueUsersCount} / ${summary.uniqueIpsCount}` : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">
            {isTh ? 'ผู้ปฏิบัติงานที่ยืนยันตัวตน' : 'Distinct accounts & origins'}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'บันทึกลง WORM Ledger' : 'WORM Ledger Mirrored'}
          </span>
          <div className="text-2xl font-semibold font-tabular text-[var(--accent-dispatch)] mt-1">
            {summary ? summary.wormMirroredCount : '—'}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">
            {isTh ? 'เหตุการณ์วิกฤติและ Auth' : 'Critical mutations & denials'}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 py-3.5">
          <span className="text-[11px] uppercase tracking-wider text-[var(--ink-muted)] font-semibold">
            {isTh ? 'สายโซ่ SHA-256 (Audit.NET)' : 'SHA-256 Chain Integrity'}
          </span>
          <div className="mt-1.5 flex items-center gap-1.5">
            {summary?.hashChainValid === false ? (
              <span className="stamp stamp-critical inline-flex items-center gap-1">
                <ShieldAlert className="w-3 h-3" /> TAMPER DETECTED
              </span>
            ) : (
              <span className="stamp stamp-verified inline-flex items-center gap-1">
                <ShieldCheck className="w-3 h-3" /> HASH CHAIN VALID
              </span>
            )}
          </div>
          <span className="text-[11px] font-tabular text-[var(--ink-muted)] block mt-1">
            {isTh ? 'เรียงลำดับตามเวลาไม่แก้ไข' : 'Append-only JSONL + WORM'}
          </span>
        </div>
      </section>

      {error && (
        <div className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Main Audit Table + Filters */}
      <section className="dispatch-surface overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ClipboardList className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
            <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
              {isTh
                ? `บันทึกการใช้งานเว็บและ API ของผู้ปฏิบัติงาน (${data?.totalMatched ?? 0} รายการ)`
                : `Operator Web Usage & API Activity Audit Log (${data?.totalMatched ?? 0} records)`}
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void handleExport('csv')}
              disabled={exporting}
              className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <Download className="w-3.5 h-3.5" />
              <span>CSV</span>
            </button>
            <button
              type="button"
              onClick={() => void handleExport('json')}
              disabled={exporting}
              className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] border border-[var(--border-hairline)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <Download className="w-3.5 h-3.5" />
              <span>JSON</span>
            </button>
            <button
              type="button"
              onClick={() => void loadAudit()}
              disabled={loading}
              className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>{isTh ? 'รีเฟรช' : 'Refresh'}</span>
            </button>
          </div>
        </div>

        {/* Filter Bar */}
        <div className="px-4 py-2.5 bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 text-xs">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-[var(--ink-muted)] absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={usernameFilter}
              onChange={(e) => setUsernameFilter(e.target.value)}
              placeholder={isTh ? 'กรองตาม Username...' : 'Filter username...'}
              className="w-full pl-8 pr-3 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none focus:border-[var(--accent-dispatch)]"
            />
          </div>

          <input
            type="text"
            value={pathFilter}
            onChange={(e) => setPathFilter(e.target.value)}
            placeholder={isTh ? 'ค้นหา Path หรือ Action...' : 'Filter endpoint path...'}
            className="w-full px-3 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none focus:border-[var(--accent-dispatch)]"
          />

          <select
            value={methodFilter}
            onChange={(e) => setMethodFilter(e.target.value)}
            className="w-full px-3 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
          >
            <option value="">{isTh ? 'ทุก HTTP Method' : 'All Methods'}</option>
            <option value="GET">GET</option>
            <option value="POST">POST</option>
            <option value="PUT">PUT</option>
            <option value="PATCH">PATCH</option>
            <option value="DELETE">DELETE</option>
          </select>

          <select
            value={outcomeFilter}
            onChange={(e) => setOutcomeFilter(e.target.value)}
            className="w-full px-3 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
          >
            <option value="">{isTh ? 'ทุกผลลัพธ์ (Outcome)' : 'All Outcomes'}</option>
            <option value="Success">Success (2xx/3xx)</option>
            <option value="Denied">Denied (401/403)</option>
            <option value="ClientError">Client Error (4xx)</option>
            <option value="ServerError">Server Error (5xx)</option>
          </select>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead className="bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] text-[11px] text-[var(--ink-muted)]">
              <tr>
                <th className="py-2.5 px-3.5">Timestamp (UTC)</th>
                <th className="py-2.5 px-3.5">{isTh ? 'ผู้ปฏิบัติงาน' : 'Actor / Role'}</th>
                <th className="py-2.5 px-3.5">{isTh ? 'การกระทำ (HTTP / Endpoint)' : 'Action / Endpoint'}</th>
                <th className="py-2.5 px-3.5">{isTh ? 'หมวดหมู่' : 'Category'}</th>
                <th className="py-2.5 px-3.5">{isTh ? 'สถานะ / ผลลัพธ์' : 'Outcome'}</th>
                <th className="py-2.5 px-3.5">{isTh ? 'ต้นทาง / เวลา' : 'Origin / Duration'}</th>
                <th className="py-2.5 px-3.5">SHA-256 / WORM</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-hairline)]">
              {(data?.events ?? []).length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-[var(--ink-muted)]">
                    {loading
                      ? isTh ? 'กำลังโหลดบันทึกการตรวจสอบเว็บ...' : 'Loading web activity audit logs...'
                      : isTh ? 'ไม่พบบันทึกที่ตรงกับเงื่อนไข' : 'No matching web audit events found.'}
                  </td>
                </tr>
              ) : (
                data!.events.map((ev) => (
                  <tr key={ev.eventId} className="hover:bg-[var(--bg-elevated)]/50">
                    <td className="py-2.5 px-3.5 font-tabular whitespace-nowrap text-[var(--ink-secondary)]">
                      {new Date(ev.timestampUtc).toISOString().replace('T', ' ').slice(0, 19)}
                    </td>
                    <td className="py-2.5 px-3.5 font-tabular">
                      <div className="font-semibold text-[var(--ink-primary)]">{ev.username}</div>
                      <div className="text-[10px] text-[var(--ink-muted)]">
                        {ev.userRole || ev.authScheme}
                      </div>
                    </td>
                    <td className="py-2.5 px-3.5 font-tabular max-w-[320px] break-all">
                      <div>
                        <span className={`font-semibold mr-1.5 ${getMethodColor(ev.httpMethod)}`}>
                          {ev.httpMethod}
                        </span>
                        <span className="text-[var(--ink-primary)]">{ev.requestPath}</span>
                      </div>
                      {ev.queryStringMasked && (
                        <div className="text-[10px] text-[var(--ink-muted)] truncate">
                          {ev.queryStringMasked}
                        </div>
                      )}
                    </td>
                    <td className="py-2.5 px-3.5 whitespace-nowrap">
                      <span className="stamp stamp-info">{ev.actionCategory}</span>
                    </td>
                    <td className="py-2.5 px-3.5 whitespace-nowrap">
                      <span className={`stamp ${getOutcomeStamp(ev.outcome, ev.statusCode)}`}>
                        {ev.statusCode} · {ev.outcome}
                      </span>
                    </td>
                    <td className="py-2.5 px-3.5 font-tabular whitespace-nowrap text-[var(--ink-secondary)]">
                      <div>{ev.clientIp}</div>
                      <div className="text-[10px] text-[var(--ink-muted)]">{ev.durationMs.toFixed(1)} ms</div>
                    </td>
                    <td className="py-2.5 px-3.5 font-tabular whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        {ev.wormMirrored && <span className="stamp stamp-verified">WORM</span>}
                        <span className="text-[10px] text-[var(--ink-muted)]">
                          {ev.integrityHashSha256.slice(0, 12)}…
                        </span>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
