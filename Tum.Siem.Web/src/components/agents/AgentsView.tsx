// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback } from 'react';
import {
  Server,
  Plus,
  RefreshCw,
  Copy,
  Check,
  Trash2,
  AlertCircle,
  KeyRound,
  Search,
  Terminal,
  X,
} from 'lucide-react';
import {
  operationsApi,
  ApiError,
  type AgentItem,
  type AgentsFleetSummary,
  type EnrollAgentResult,
} from '../../api/operationsApi';
import type { UserProfile } from '../../types/auth';
import type { Language } from '../../i18n/translations';

interface AgentsViewProps {
  lang: Language;
  user: UserProfile | null;
}

const AGENT_GROUPS = ['default', 'web-servers', 'database', 'endpoints'] as const;
const OS_PLATFORMS = ['Linux', 'Windows', 'macOS'] as const;

function getAgentStatusStamp(status: string): { cls: string; label: string } {
  const s = status.toLowerCase();
  if (s === 'active') return { cls: 'stamp-verified', label: 'ACTIVE' };
  if (s === 'disconnected') return { cls: 'stamp-critical', label: 'DISCONNECTED' };
  return { cls: 'stamp-warning', label: 'PENDING' };
}

function getGaugeBarClass(pct: number): string {
  if (pct >= 85) return 'bg-[var(--state-critical)]';
  if (pct >= 70) return 'bg-[var(--state-warning)]';
  return 'bg-[var(--accent-dispatch)]';
}

const ResourceGauge: React.FC<{ label: string; value?: number | null }> = ({ label, value }) => {
  const hasVal = typeof value === 'number' && Number.isFinite(value);
  const clamped = hasVal ? Math.min(100, Math.max(0, value)) : 0;

  return (
    <div className="min-w-[64px]">
      <div className="flex items-center justify-between gap-1 text-[10px] font-tabular">
        <span className="text-[var(--ink-muted)]">{label}</span>
        <span className="text-[var(--ink-primary)]">{hasVal ? `${Math.round(clamped)}%` : '—'}</span>
      </div>
      <div className="h-1.5 mt-0.5 rounded-[1px] bg-[var(--bg-well)] border border-[var(--border-hairline)] overflow-hidden">
        {hasVal && (
          <div
            className={`h-full ${getGaugeBarClass(clamped)}`}
            style={{ width: `${clamped}%` }}
          />
        )}
      </div>
    </div>
  );
};

export const AgentsView: React.FC<AgentsViewProps> = ({ lang, user }) => {
  const isTh = lang === 'th';
  const isAdmin = user?.role === 'Administrator' || user?.role === 'Admin';

  const [fleet, setFleet] = useState<AgentsFleetSummary | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'disconnected' | 'pending'>('all');
  const [searchTerm, setSearchTerm] = useState<string>('');

  // Enrollment state
  const [showEnrollPanel, setShowEnrollPanel] = useState<boolean>(false);
  const [hostname, setHostname] = useState<string>('');
  const [agentGroup, setAgentGroup] = useState<string>('default');
  const [osPlatform, setOsPlatform] = useState<string>('Linux');
  const [enrolling, setEnrolling] = useState<boolean>(false);
  const [enrollError, setEnrollError] = useState<string | null>(null);
  const [enrolledResult, setEnrolledResult] = useState<EnrollAgentResult | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Revoke / Delete state
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const loadAgents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await operationsApi.getAgents();
      setFleet(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch agents fleet');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadAgents();
    }, 0);
    return () => clearTimeout(timer);
  }, [loadAgents]);

  const handleCopy = (key: string, text: string) => {
    void navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const handleEnroll = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hostname.trim()) return;
    setEnrolling(true);
    setEnrollError(null);
    try {
      const res = await operationsApi.enrollAgent({
        hostname: hostname.trim(),
        agentGroup,
        osPlatform,
      });
      setEnrolledResult(res);
      setHostname('');
      await loadAgents();
    } catch (err) {
      const msg =
        err instanceof ApiError && err.status === 403
          ? isTh
            ? 'ต้องใช้สิทธิ์ผู้ดูแลระบบ (Administrator) เพื่อลงทะเบียน Agent'
            : 'Administrator privileges required to enroll agents.'
          : err instanceof Error
          ? err.message
          : 'Failed to enroll agent';
      setEnrollError(msg);
    } finally {
      setEnrolling(false);
    }
  };

  const handleDeleteAgent = async (agent: AgentItem) => {
    if (confirmDeleteId !== agent.agentId) {
      setConfirmDeleteId(agent.agentId);
      return;
    }
    setDeletingId(agent.agentId);
    setError(null);
    try {
      await operationsApi.deleteAgent(agent.agentId);
      setConfirmDeleteId(null);
      await loadAgents();
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 403
          ? isTh
            ? 'ต้องใช้สิทธิ์ผู้ดูแลระบบ (Administrator) เพื่อเพิกถอน Agent'
            : 'Administrator privileges required to revoke agents.'
          : err instanceof Error
          ? err.message
          : 'Failed to revoke agent'
      );
    } finally {
      setDeletingId(null);
    }
  };

  const agents = fleet?.agents ?? [];
  const filteredAgents = agents.filter((a) => {
    if (statusFilter !== 'all' && a.status.toLowerCase() !== statusFilter) return false;
    if (!searchTerm.trim()) return true;
    const q = searchTerm.toLowerCase();
    return (
      a.hostname.toLowerCase().includes(q) ||
      a.agentId.toLowerCase().includes(q) ||
      (a.ipAddress ?? '').toLowerCase().includes(q) ||
      a.agentGroup.toLowerCase().includes(q) ||
      a.osPlatform.toLowerCase().includes(q)
    );
  });

  const serverOrigin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:5000';
  const heartbeatUrl = enrolledResult
    ? `${serverOrigin}${enrolledResult.heartbeatEndpoint || `/api/agents/${enrolledResult.agentId}/heartbeat`}`
    : '';

  const curlCmd = enrolledResult
    ? enrolledResult.curlCommand ||
      `curl -X POST "${heartbeatUrl}" \\\n  -H "Content-Type: application/json" \\\n  -H "X-Agent-Token: ${enrolledResult.enrollmentToken}" \\\n  -d '{"ipAddress":"10.0.1.25","osVersion":"Ubuntu 24.04 LTS","cpuUsagePercent":18.4,"memoryUsagePercent":42.1,"diskUsagePercent":35.0,"installedPackagesCount":612}'`
    : '';

  const psCmd = enrolledResult
    ? enrolledResult.powerShellCommand ||
      `$headers = @{ "X-Agent-Token" = "${enrolledResult.enrollmentToken}" }\n$body = @{ ipAddress = "10.0.1.25"; osVersion = "Windows Server 2022"; cpuUsagePercent = 22.5; memoryUsagePercent = 48.0; diskUsagePercent = 41.2; installedPackagesCount = 148 } | ConvertTo-Json\nInvoke-RestMethod -Uri "${heartbeatUrl}" -Method Post -Headers $headers -ContentType "application/json" -Body $body`
    : '';

  return (
    <div className="space-y-5">
      {/* 4-column Summary Strip */}
      <section className="dispatch-surface overflow-hidden grid grid-cols-2 lg:grid-cols-4 gap-px bg-[var(--border-hairline)]">
        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            {isTh ? 'Agent ทั้งหมด (Total)' : 'Total Agents'}
          </span>
          <div className="text-2xl font-semibold text-[var(--ink-primary)] font-tabular mt-1">
            {fleet ? fleet.totalCount : '—'}
          </div>
          <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
            {isTh ? 'ลงทะเบียนในคลัง' : 'Registered Fleet'}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            {isTh ? 'ออนไลน์ (Active)' : 'Active'}
          </span>
          <div className="text-2xl font-semibold text-[var(--state-verified)] font-tabular mt-1">
            {fleet ? fleet.activeCount : '—'}
          </div>
          <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
            {isTh ? 'Heartbeat < 5 นาที' : 'Heartbeat < 5m'}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            {isTh ? 'ขาดการเชื่อมต่อ (Disconnected)' : 'Disconnected'}
          </span>
          <div className="text-2xl font-semibold text-[var(--state-critical)] font-tabular mt-1">
            {fleet ? fleet.disconnectedCount : '—'}
          </div>
          <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
            {isTh ? 'เกินกำหนด Heartbeat' : 'Stale Heartbeat'}
          </span>
        </div>

        <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 min-w-0">
          <span className="text-xs text-[var(--ink-secondary)]">
            {isTh ? 'รอเชื่อมต่อครั้งแรก (Pending)' : 'Pending'}
          </span>
          <div className="text-2xl font-semibold text-[var(--state-warning)] font-tabular mt-1">
            {fleet ? fleet.pendingCount : '—'}
          </div>
          <span className="text-[11px] text-[var(--ink-muted)] font-tabular">
            {isTh ? 'รอรับ Heartbeat แรก' : 'Awaiting First Check-in'}
          </span>
        </div>
      </section>

      {error && (
        <div className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2 break-words">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Enroll Agent Panel */}
      <section className="dispatch-surface overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <KeyRound className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
            <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
              {isTh ? 'ลงทะเบียน Agent ใหม่ (Enroll Endpoint Agent)' : 'Enroll New Endpoint Agent'}
            </h2>
          </div>

          <button
            type="button"
            onClick={() => setShowEnrollPanel((p) => !p)}
            className="px-3 py-1.5 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs inline-flex items-center gap-1.5 cursor-pointer transition-colors"
          >
            {showEnrollPanel ? <X className="w-3.5 h-3.5" /> : <Plus className="w-3.5 h-3.5" />}
            <span>
              {showEnrollPanel
                ? isTh
                  ? 'ซ่อนฟอร์มลงทะเบียน'
                  : 'Hide Enrollment'
                : isTh
                ? 'ลงทะเบียน Agent ใหม่ (Enroll)'
                : 'Enroll Agent'}
            </span>
          </button>
        </div>

        {(showEnrollPanel || enrolledResult) && (
          <div className="p-4 space-y-4">
            {!isAdmin && (
              <div className="px-3.5 py-2.5 rounded-[3px] bg-[var(--state-warning-tint)] border border-[var(--state-warning-border)] text-[var(--state-warning)] text-xs">
                {isTh
                  ? 'ต้องใช้สิทธิ์ผู้ดูแลระบบ (Administrator) เพื่อออก Token ลงทะเบียน Agent'
                  : 'Administrator privileges required to enroll new agents.'}
              </div>
            )}

            <form
              onSubmit={(e) => void handleEnroll(e)}
              className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 items-end text-xs"
            >
              <div>
                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  {isTh ? 'ชื่อเครื่อง (Hostname)' : 'Hostname'} *
                </label>
                <input
                  type="text"
                  required
                  value={hostname}
                  onChange={(e) => setHostname(e.target.value)}
                  placeholder="web-prod-01.corp.local"
                  className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  {isTh ? 'กลุ่มเครื่อง (Agent Group)' : 'Agent Group'}
                </label>
                <select
                  value={agentGroup}
                  onChange={(e) => setAgentGroup(e.target.value)}
                  className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                >
                  {AGENT_GROUPS.map((g) => (
                    <option key={g} value={g}>
                      {g}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                  {isTh ? 'ระบบปฏิบัติการ (OS Platform)' : 'OS Platform'}
                </label>
                <select
                  value={osPlatform}
                  onChange={(e) => setOsPlatform(e.target.value)}
                  className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                >
                  {OS_PLATFORMS.map((os) => (
                    <option key={os} value={os}>
                      {os}
                    </option>
                  ))}
                </select>
              </div>

              <button
                type="submit"
                disabled={enrolling || !isAdmin}
                className="w-full px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs cursor-pointer transition-colors disabled:opacity-50"
              >
                {enrolling
                  ? isTh
                    ? 'กำลังออก Token...'
                    : 'Issuing Token...'
                  : isTh
                  ? 'สร้าง Token ลงทะเบียน'
                  : 'Generate Enrollment Token'}
              </button>
            </form>

            {enrollError && (
              <div className="px-3 py-2 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular">
                {enrollError}
              </div>
            )}

            {enrolledResult && (
              <div className="dispatch-well p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="stamp stamp-warning">ONE-TIME TOKEN</span>
                    <span className="text-xs font-semibold text-[var(--ink-primary)]">
                      {enrolledResult.hostname} ({enrolledResult.agentId})
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setEnrolledResult(null)}
                    className="text-xs text-[var(--ink-muted)] hover:text-[var(--ink-primary)] cursor-pointer"
                  >
                    {isTh ? 'ปิดหน้าต่าง Token' : 'Dismiss'}
                  </button>
                </div>

                <p className="text-[11px] text-[var(--state-warning)]">
                  {isTh
                    ? 'คำเตือน: Token นี้แสดงเพียงครั้งเดียวและเก็บเฉพาะค่าแฮช SHA-256 บนเซิร์ฟเวอร์ กรุณาคัดลอกเก็บไว้ทันที'
                    : 'Security notice: This CSPRNG token is displayed once only; the server stores its SHA-256 digest only.'}
                </p>

                <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
                  <code className="flex-1 px-3 py-2 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-strong)] font-tabular text-xs text-[var(--accent-dispatch)] break-all">
                    {enrolledResult.enrollmentToken}
                  </code>
                  <button
                    type="button"
                    onClick={() => handleCopy('token', enrolledResult.enrollmentToken)}
                    className="px-3 py-2 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center justify-center gap-1.5 cursor-pointer shrink-0"
                  >
                    {copiedKey === 'token' ? (
                      <Check className="w-3.5 h-3.5 text-[var(--state-verified)]" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                    <span>{copiedKey === 'token' ? (isTh ? 'คัดลอกแล้ว' : 'Copied') : isTh ? 'คัดลอก Token' : 'Copy Token'}</span>
                  </button>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 pt-1">
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-tabular text-[var(--ink-secondary)] inline-flex items-center gap-1.5">
                        <Terminal className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                        Linux / macOS (curl Heartbeat)
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy('curl', curlCmd)}
                        className="text-[11px] font-tabular text-[var(--ink-secondary)] hover:text-[var(--accent-dispatch)] inline-flex items-center gap-1 cursor-pointer"
                      >
                        {copiedKey === 'curl' ? (
                          <Check className="w-3 h-3 text-[var(--state-verified)]" />
                        ) : (
                          <Copy className="w-3 h-3" />
                        )}
                        <span>{copiedKey === 'curl' ? 'Copied' : 'Copy'}</span>
                      </button>
                    </div>
                    <pre className="p-2.5 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] font-tabular text-[11px] text-[var(--ink-primary)] overflow-x-auto whitespace-pre-wrap break-all">
                      {curlCmd}
                    </pre>
                  </div>

                  <div className="space-y-1.5 min-w-0">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-tabular text-[var(--ink-secondary)] inline-flex items-center gap-1.5">
                        <Terminal className="w-3.5 h-3.5 text-[var(--state-info)]" />
                        Windows (PowerShell Heartbeat)
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy('ps', psCmd)}
                        className="text-[11px] font-tabular text-[var(--ink-secondary)] hover:text-[var(--accent-dispatch)] inline-flex items-center gap-1 cursor-pointer"
                      >
                        {copiedKey === 'ps' ? (
                          <Check className="w-3 h-3 text-[var(--state-verified)]" />
                        ) : (
                          <Copy className="w-3 h-3" />
                        )}
                        <span>{copiedKey === 'ps' ? 'Copied' : 'Copy'}</span>
                      </button>
                    </div>
                    <pre className="p-2.5 rounded-[2px] bg-[var(--bg-surface)] border border-[var(--border-hairline)] font-tabular text-[11px] text-[var(--ink-primary)] overflow-x-auto whitespace-pre-wrap break-all">
                      {psCmd}
                    </pre>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Agent Fleet Inventory */}
      <section className="dispatch-surface overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Server className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
            <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
              {isTh
                ? `รายการ Endpoint Agents (${filteredAgents.length} / ${agents.length})`
                : `Endpoint Agents Fleet (${filteredAgents.length} / ${agents.length})`}
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex flex-wrap items-center gap-1 bg-[var(--bg-well)] p-0.5 rounded-[3px] border border-[var(--border-hairline)]">
              {(['all', 'active', 'disconnected', 'pending'] as const).map((st) => (
                <button
                  key={st}
                  type="button"
                  onClick={() => setStatusFilter(st)}
                  className={`px-2 py-0.5 rounded-[2px] text-[11px] font-tabular capitalize cursor-pointer transition-colors ${
                    statusFilter === st
                      ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                      : 'text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
                  }`}
                >
                  {st}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => void loadAgents()}
              disabled={loading}
              className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>{isTh ? 'รีเฟรช' : 'Refresh'}</span>
            </button>
          </div>
        </div>

        <div className="px-4 py-2.5 border-b border-[var(--border-hairline)] bg-[var(--bg-rail)]">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-[var(--ink-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder={
                isTh
                  ? 'ค้นหา Hostname, Agent ID, IP, กลุ่ม หรือระบบปฏิบัติการ...'
                  : 'Search hostname, agent ID, IP, group, or OS...'
              }
              className="w-full pl-8 pr-3 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-[var(--ink-primary)] text-xs focus:outline-none placeholder:text-[var(--ink-muted)]"
            />
          </div>
        </div>

        {/* Mobile Stacked List */}
        <div className="md:hidden divide-y divide-[var(--border-hairline)]">
          {filteredAgents.length === 0 ? (
            <div className="py-10 px-4 text-center text-xs text-[var(--ink-muted)]">
              {loading
                ? isTh
                  ? 'กำลังโหลดรายการ Agent...'
                  : 'Loading agents...'
                : isTh
                ? 'ยังไม่มี Endpoint Agent ที่ตรงกับเงื่อนไข'
                : 'No matching endpoint agents found'}
            </div>
          ) : (
            filteredAgents.map((agent) => {
              const badge = getAgentStatusStamp(agent.status);
              const isConfirmDelete = confirmDeleteId === agent.agentId;

              return (
                <div key={agent.agentId} className="p-3.5 space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="font-tabular text-xs font-semibold text-[var(--ink-primary)] break-all">
                        {agent.hostname}
                      </div>
                      <div className="font-tabular text-[11px] text-[var(--ink-muted)] break-all">
                        {agent.ipAddress || '—'} · {agent.osPlatform}
                        {agent.osVersion ? ` (${agent.osVersion})` : ''}
                      </div>
                    </div>
                    <span className={`stamp shrink-0 ${badge.cls}`}>{badge.label}</span>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="stamp stamp-info">{agent.agentGroup}</span>
                    <span className="font-tabular text-[10px] text-[var(--ink-muted)] break-all">
                      {agent.agentId}
                    </span>
                  </div>

                  <div className="grid grid-cols-3 gap-2">
                    <ResourceGauge label="CPU" value={agent.cpuUsagePercent} />
                    <ResourceGauge label="RAM" value={agent.memoryUsagePercent} />
                    <ResourceGauge label="DISK" value={agent.diskUsagePercent} />
                  </div>

                  <div className="flex items-center justify-between gap-2 pt-1 text-[11px] font-tabular text-[var(--ink-muted)]">
                    <span className="truncate">
                      {agent.lastHeartbeatUtc
                        ? new Date(agent.lastHeartbeatUtc).toISOString().replace('T', ' ').slice(0, 19)
                        : isTh
                        ? 'ยังไม่ส่ง Heartbeat'
                        : 'Never'}
                    </span>

                    {isAdmin && (
                      <div className="flex items-center gap-1.5 shrink-0">
                        {isConfirmDelete && (
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteId(null)}
                            className="px-2 py-1 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-secondary)] cursor-pointer"
                          >
                            {isTh ? 'ยกเลิก' : 'Cancel'}
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => void handleDeleteAgent(agent)}
                          disabled={deletingId === agent.agentId}
                          className={`px-2 py-1 rounded-[3px] text-[11px] font-semibold inline-flex items-center gap-1 cursor-pointer disabled:opacity-50 ${
                            isConfirmDelete
                              ? 'bg-[var(--state-critical)] text-[var(--bg-ground)]'
                              : 'bg-[var(--state-critical-tint)] text-[var(--state-critical)] border border-[var(--state-critical-border)]'
                          }`}
                        >
                          <Trash2 className="w-3 h-3" />
                          <span>{isConfirmDelete ? (isTh ? 'ยืนยัน' : 'Confirm') : isTh ? 'เพิกถอน' : 'Revoke'}</span>
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>

        {/* Desktop Table */}
        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] text-[11px] font-medium text-[var(--ink-muted)]">
              <tr>
                <th className="py-2.5 px-3.5">{isTh ? 'โฮสต์เนม / ID' : 'Hostname / ID'}</th>
                <th className="py-2.5 px-3.5">{isTh ? 'IP / OS' : 'IP / OS'}</th>
                <th className="py-2.5 px-3.5">{isTh ? 'กลุ่ม' : 'Group'}</th>
                <th className="py-2.5 px-3.5">{isTh ? 'สถานะ' : 'Status'}</th>
                <th className="py-2.5 px-3.5">{isTh ? 'ทรัพยากร (CPU / RAM / Disk)' : 'Telemetry (CPU / RAM / Disk)'}</th>
                <th className="py-2.5 px-3.5">{isTh ? 'Heartbeat ล่าสุด' : 'Last Heartbeat'}</th>
                <th className="py-2.5 px-3.5 text-right">{isTh ? 'จัดการ' : 'Action'}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-hairline)] text-xs">
              {filteredAgents.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-[var(--ink-muted)]">
                    {loading
                      ? isTh
                        ? 'กำลังโหลดรายการ Agent...'
                        : 'Loading agents...'
                      : isTh
                      ? 'ยังไม่มี Endpoint Agent ที่ตรงกับเงื่อนไข'
                      : 'No matching endpoint agents found'}
                  </td>
                </tr>
              ) : (
                filteredAgents.map((agent) => {
                  const badge = getAgentStatusStamp(agent.status);
                  const isConfirmDelete = confirmDeleteId === agent.agentId;

                  return (
                    <tr key={agent.agentId} className="hover:bg-[var(--bg-elevated)]/60">
                      <td className="py-2.5 px-3.5 font-tabular">
                        <div className="font-semibold text-[var(--ink-primary)]">{agent.hostname}</div>
                        <div className="text-[11px] text-[var(--ink-muted)] truncate max-w-[180px]">
                          {agent.agentId}
                        </div>
                      </td>
                      <td className="py-2.5 px-3.5 font-tabular">
                        <div className="text-[var(--ink-primary)]">{agent.ipAddress || '—'}</div>
                        <div className="text-[11px] text-[var(--ink-muted)]">
                          {agent.osPlatform}
                          {agent.osVersion ? ` · ${agent.osVersion}` : ''}
                        </div>
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap">
                        <span className="stamp stamp-info">{agent.agentGroup}</span>
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap">
                        <span className={`stamp ${badge.cls}`}>{badge.label}</span>
                      </td>
                      <td className="py-2.5 px-3.5">
                        <div className="grid grid-cols-3 gap-2.5 max-w-[260px]">
                          <ResourceGauge label="CPU" value={agent.cpuUsagePercent} />
                          <ResourceGauge label="RAM" value={agent.memoryUsagePercent} />
                          <ResourceGauge label="DISK" value={agent.diskUsagePercent} />
                        </div>
                      </td>
                      <td className="py-2.5 px-3.5 font-tabular text-[11px] text-[var(--ink-secondary)] whitespace-nowrap">
                        {agent.lastHeartbeatUtc
                          ? new Date(agent.lastHeartbeatUtc).toISOString().replace('T', ' ').slice(0, 19)
                          : isTh
                          ? 'ยังไม่ส่ง'
                          : 'Never'}
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap text-right">
                        {isAdmin ? (
                          <div className="inline-flex items-center gap-1.5">
                            {isConfirmDelete && (
                              <button
                                type="button"
                                onClick={() => setConfirmDeleteId(null)}
                                className="px-2 py-1 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-secondary)] cursor-pointer"
                              >
                                {isTh ? 'ยกเลิก' : 'Cancel'}
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => void handleDeleteAgent(agent)}
                              disabled={deletingId === agent.agentId}
                              className={`px-2.5 py-1 rounded-[3px] text-[11px] font-semibold inline-flex items-center gap-1 cursor-pointer disabled:opacity-50 ${
                                isConfirmDelete
                                  ? 'bg-[var(--state-critical)] text-[var(--bg-ground)]'
                                  : 'bg-[var(--state-critical-tint)] hover:bg-[var(--state-critical)] hover:text-[var(--bg-ground)] text-[var(--state-critical)] border border-[var(--state-critical-border)]'
                              }`}
                            >
                              <Trash2 className="w-3 h-3" />
                              <span>
                                {isConfirmDelete
                                  ? isTh
                                    ? 'ยืนยันเพิกถอน'
                                    : 'Confirm'
                                  : isTh
                                  ? 'เพิกถอน'
                                  : 'Revoke'}
                              </span>
                            </button>
                          </div>
                        ) : (
                          <span className="text-[11px] font-tabular text-[var(--ink-muted)]">—</span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
