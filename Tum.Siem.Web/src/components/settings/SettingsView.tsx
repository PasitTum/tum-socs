// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback } from 'react';
import {
  Users,
  Bell,
  Sliders,
  Plus,
  Trash2,
  CheckCircle,
  AlertCircle,
  KeyRound,
  Send,
  RefreshCw,
  ShieldAlert,
  Eye,
  EyeOff,
  Save,
  X,
} from 'lucide-react';
import {
  operationsApi,
  ApiError,
  type UserAccountItem,
  type AlertChannelItem,
  type TestAlertChannelResult,
  type SystemSettingsConfig,
  type DefenseMode,
} from '../../api/operationsApi';
import type { UserProfile } from '../../types/auth';
import type { Language } from '../../i18n/translations';
import { getQueryParam, setQueryParam } from '../../utils/router';

type SettingsTab = 'users' | 'alerts' | 'system';

interface SettingsViewProps {
  lang: Language;
  user: UserProfile | null;
  onSystemSettingsUpdated?: () => void;
}

function parseInitialTab(): SettingsTab {
  const param = getQueryParam('tab');
  if (param === 'alerts' || param === 'system' || param === 'users') return param;
  return 'users';
}

function getRoleStampClass(role: string): string {
  const lower = role.toLowerCase();
  if (lower.includes('admin')) return 'stamp-warning';
  if (lower.includes('auditor')) return 'stamp-verified';
  return 'stamp-info';
}

function getSeverityStampClass(sev: string): string {
  const lower = sev.toLowerCase();
  if (lower === 'critical') return 'stamp-critical';
  if (lower === 'high') return 'stamp-warning';
  if (lower === 'medium') return 'stamp-info';
  return '';
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  lang,
  user,
  onSystemSettingsUpdated,
}) => {
  const isTh = lang === 'th';
  const isAdmin = user?.role === 'Administrator' || user?.role === 'Admin';

  const [activeTab, setActiveTab] = useState<SettingsTab>(() => parseInitialTab());

  const handleTabChange = (next: SettingsTab) => {
    setActiveTab(next);
    setQueryParam('tab', next);
  };

  // ============================================================================
  // Users & RBAC State
  // ============================================================================
  const [users, setUsers] = useState<UserAccountItem[]>([]);
  const [usersLoading, setUsersLoading] = useState<boolean>(false);
  const [usersError, setUsersError] = useState<string | null>(null);
  const [usersForbidden, setUsersForbidden] = useState<boolean>(false);
  const [userNotice, setUserNotice] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const [newUsername, setNewUsername] = useState<string>('');
  const [newFullName, setNewFullName] = useState<string>('');
  const [newRole, setNewRole] = useState<string>('SOCAnalyst');
  const [newDepartment, setNewDepartment] = useState<string>('Security Operations');
  const [newPassword, setNewPassword] = useState<string>('');
  const [showNewPassword, setShowNewPassword] = useState<boolean>(false);
  const [creatingUser, setCreatingUser] = useState<boolean>(false);

  const [editingUsername, setEditingUsername] = useState<string | null>(null);
  const [editFullName, setEditFullName] = useState<string>('');
  const [editRole, setEditRole] = useState<string>('SOCAnalyst');
  const [editDepartment, setEditDepartment] = useState<string>('');
  const [editResetPassword, setEditResetPassword] = useState<string>('');
  const [savingUser, setSavingUser] = useState<boolean>(false);

  const [confirmDeleteUser, setConfirmDeleteUser] = useState<string | null>(null);
  const [deletingUser, setDeletingUser] = useState<string | null>(null);

  const loadUsers = useCallback(async () => {
    setUsersLoading(true);
    setUsersError(null);
    setUsersForbidden(false);
    try {
      const list = await operationsApi.getUsers();
      setUsers(list);
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setUsersForbidden(true);
      } else {
        setUsersError(err instanceof Error ? err.message : 'Unable to load users');
      }
    } finally {
      setUsersLoading(false);
    }
  }, []);

  // ============================================================================
  // Alert Channels State
  // ============================================================================
  const [channels, setChannels] = useState<AlertChannelItem[]>([]);
  const [channelsLoading, setChannelsLoading] = useState<boolean>(false);
  const [channelsError, setChannelsError] = useState<string | null>(null);
  const [channelNotice, setChannelNotice] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const [chName, setChName] = useState<string>('');
  const [chType, setChType] = useState<string>('discord');
  const [chUrl, setChUrl] = useState<string>('');
  const [chMinSeverity, setChMinSeverity] = useState<string>('High');
  const [chEnabled, setChEnabled] = useState<boolean>(true);
  const [addingChannel, setAddingChannel] = useState<boolean>(false);

  const [testingChannelId, setTestingChannelId] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, TestAlertChannelResult>>({});
  const [togglingChannelId, setTogglingChannelId] = useState<string | null>(null);
  const [confirmDeleteChannel, setConfirmDeleteChannel] = useState<string | null>(null);
  const [deletingChannelId, setDeletingChannelId] = useState<string | null>(null);

  const loadChannels = useCallback(async () => {
    setChannelsLoading(true);
    setChannelsError(null);
    try {
      const list = await operationsApi.getAlertChannels();
      setChannels(list);
    } catch (err) {
      setChannelsError(err instanceof Error ? err.message : 'Unable to load alert channels');
    } finally {
      setChannelsLoading(false);
    }
  }, []);

  // ============================================================================
  // System Settings State
  // ============================================================================
  const [settings, setSettings] = useState<SystemSettingsConfig | null>(null);
  const [settingsLoading, setSettingsLoading] = useState<boolean>(false);
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const [savingSettings, setSavingSettings] = useState<boolean>(false);
  const [settingsNotice, setSettingsNotice] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const [appName, setAppName] = useState<string>('TUM-OpenSIEM');
  const [environment, setEnvironment] = useState<string>('Production');
  const [alertRiskThreshold, setAlertRiskThreshold] = useState<number>(70);
  const [wormRetentionDays, setWormRetentionDays] = useState<number>(90);
  const [ntpServerHost, setNtpServerHost] = useState<string>('time.nist.gov');
  const [defenseMode, setDefenseMode] = useState<DefenseMode>('AuditOnly');
  const [enableThreatDetection, setEnableThreatDetection] = useState<boolean>(true);
  const [enableMerkleChaining, setEnableMerkleChaining] = useState<boolean>(true);

  const hydrateSettingsForm = useCallback((cfg: SystemSettingsConfig) => {
    setAppName(cfg.applicationName || 'TUM-OpenSIEM');
    setEnvironment(cfg.environment || 'Production');
    setAlertRiskThreshold(typeof cfg.alertRiskThreshold === 'number' ? cfg.alertRiskThreshold : 70);
    setWormRetentionDays(typeof cfg.wormRetentionDays === 'number' ? cfg.wormRetentionDays : 90);
    setNtpServerHost(cfg.ntpServerHost || 'time.nist.gov');
    setDefenseMode(cfg.defenseMode || 'AuditOnly');
    setEnableThreatDetection(Boolean(cfg.enableThreatDetection));
    setEnableMerkleChaining(Boolean(cfg.enableMerkleChaining));
  }, []);

  const loadSystemSettings = useCallback(async () => {
    setSettingsLoading(true);
    setSettingsError(null);
    try {
      const cfg = await operationsApi.getSystemSettings();
      setSettings(cfg);
      hydrateSettingsForm(cfg);
    } catch (err) {
      setSettingsError(err instanceof Error ? err.message : 'Unable to load system settings');
    } finally {
      setSettingsLoading(false);
    }
  }, [hydrateSettingsForm]);

  useEffect(() => {
    const timer = setTimeout(() => {
      if (activeTab === 'users') {
        void loadUsers();
      } else if (activeTab === 'alerts') {
        void loadChannels();
      } else {
        void loadSystemSettings();
      }
    }, 0);
    return () => clearTimeout(timer);
  }, [activeTab, loadUsers, loadChannels, loadSystemSettings]);

  // ============================================================================
  // Users Handlers
  // ============================================================================
  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newUsername.trim() || !newPassword.trim()) return;
    setCreatingUser(true);
    setUserNotice(null);
    try {
      await operationsApi.createUser({
        username: newUsername.trim(),
        fullName: newFullName.trim() || newUsername.trim(),
        role: newRole,
        department: newDepartment.trim(),
        password: newPassword,
        isActive: true,
      });
      setNewUsername('');
      setNewFullName('');
      setNewPassword('');
      setUserNotice({
        type: 'success',
        text: isTh ? 'สร้างบัญชีผู้ใช้สำเร็จและบันทึกลงคลังถาวรแล้ว' : 'User account created and persisted.',
      });
      await loadUsers();
    } catch (err) {
      const msg =
        err instanceof ApiError && err.status === 403
          ? isTh
            ? 'ต้องใช้สิทธิ์ผู้ดูแลระบบ (Administrator) เพื่อสร้างผู้ใช้'
            : 'Administrator privileges required to create users.'
          : err instanceof Error
          ? err.message
          : 'Failed to create user';
      setUserNotice({ type: 'error', text: msg });
    } finally {
      setCreatingUser(false);
    }
  };

  const handleToggleUserActive = async (target: UserAccountItem) => {
    setUserNotice(null);
    try {
      await operationsApi.updateUser(target.username, {
        fullName: target.fullName,
        role: target.role,
        department: target.department,
        isActive: !target.isActive,
      });
      setUserNotice({
        type: 'success',
        text: isTh
          ? `อัปเดตสถานะผู้ใช้ "${target.username}" เป็น ${!target.isActive ? 'เปิดใช้งาน' : 'ระงับใช้งาน'} แล้ว`
          : `Updated "${target.username}" to ${!target.isActive ? 'Active' : 'Disabled'}.`,
      });
      await loadUsers();
    } catch (err) {
      setUserNotice({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to update user status',
      });
    }
  };

  const beginEditUser = (target: UserAccountItem) => {
    setEditingUsername(target.username);
    setEditFullName(target.fullName);
    setEditRole(target.role);
    setEditDepartment(target.department);
    setEditResetPassword('');
    setConfirmDeleteUser(null);
  };

  const handleSaveUserEdit = async (target: UserAccountItem) => {
    setSavingUser(true);
    setUserNotice(null);
    try {
      const payload: {
        fullName: string;
        role: string;
        department: string;
        isActive: boolean;
        password?: string;
        newPassword?: string;
      } = {
        fullName: editFullName.trim() || target.fullName,
        role: editRole,
        department: editDepartment.trim(),
        isActive: target.isActive,
      };
      if (editResetPassword.trim()) {
        payload.password = editResetPassword;
        payload.newPassword = editResetPassword;
      }
      await operationsApi.updateUser(target.username, payload);
      setEditingUsername(null);
      setEditResetPassword('');
      setUserNotice({
        type: 'success',
        text: isTh
          ? `บันทึกข้อมูลผู้ใช้ "${target.username}" เรียบร้อยแล้ว`
          : `Saved changes for "${target.username}".`,
      });
      await loadUsers();
    } catch (err) {
      setUserNotice({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to save user changes',
      });
    } finally {
      setSavingUser(false);
    }
  };

  const handleDeleteUser = async (username: string) => {
    if (confirmDeleteUser !== username) {
      setConfirmDeleteUser(username);
      return;
    }
    setDeletingUser(username);
    setUserNotice(null);
    try {
      await operationsApi.deleteUser(username);
      setConfirmDeleteUser(null);
      if (editingUsername === username) setEditingUsername(null);
      setUserNotice({
        type: 'success',
        text: isTh ? `ลบบัญชีผู้ใช้ "${username}" ออกจากระบบแล้ว` : `Deleted user "${username}".`,
      });
      await loadUsers();
    } catch (err) {
      setUserNotice({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to delete user',
      });
    } finally {
      setDeletingUser(null);
    }
  };

  // ============================================================================
  // Alert Channels Handlers
  // ============================================================================
  const handleAddChannel = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!chName.trim() || !chUrl.trim()) return;
    setAddingChannel(true);
    setChannelNotice(null);
    try {
      await operationsApi.createAlertChannel({
        name: chName.trim(),
        channelType: chType,
        endpointUrl: chUrl.trim(),
        minSeverity: chMinSeverity,
        enabled: chEnabled,
      });
      setChName('');
      setChUrl('');
      setChannelNotice({
        type: 'success',
        text: isTh ? 'เพิ่มช่องทางแจ้งเตือนเรียบร้อยแล้ว' : 'Alert channel added.',
      });
      await loadChannels();
    } catch (err) {
      const msg =
        err instanceof ApiError && err.status === 403
          ? isTh
            ? 'ต้องใช้สิทธิ์ผู้ดูแลระบบ (Administrator) เพื่อเพิ่มช่องทางแจ้งเตือน'
            : 'Administrator privileges required to add alert channels.'
          : err instanceof Error
          ? err.message
          : 'Failed to add alert channel';
      setChannelNotice({ type: 'error', text: msg });
    } finally {
      setAddingChannel(false);
    }
  };

  const handleToggleChannel = async (ch: AlertChannelItem) => {
    setTogglingChannelId(ch.id);
    setChannelNotice(null);
    try {
      await operationsApi.updateAlertChannel(ch.id, {
        name: ch.name,
        channelType: ch.channelType,
        minSeverity: ch.minSeverity,
        enabled: !ch.enabled,
      });
      await loadChannels();
    } catch (err) {
      setChannelNotice({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to toggle channel',
      });
    } finally {
      setTogglingChannelId(null);
    }
  };

  const handleTestChannel = async (ch: AlertChannelItem) => {
    setTestingChannelId(ch.id);
    setChannelNotice(null);
    try {
      const result = await operationsApi.testAlertChannel(ch.id);
      setTestResults((prev) => ({ ...prev, [ch.id]: result }));
    } catch (err) {
      setTestResults((prev) => ({
        ...prev,
        [ch.id]: {
          success: false,
          statusCode: err instanceof ApiError ? err.status : 0,
          latencyMs: 0,
          message: err instanceof Error ? err.message : 'Test request failed',
        },
      }));
    } finally {
      setTestingChannelId(null);
    }
  };

  const handleDeleteChannel = async (id: string) => {
    if (confirmDeleteChannel !== id) {
      setConfirmDeleteChannel(id);
      return;
    }
    setDeletingChannelId(id);
    setChannelNotice(null);
    try {
      await operationsApi.deleteAlertChannel(id);
      setConfirmDeleteChannel(null);
      setChannelNotice({
        type: 'success',
        text: isTh ? 'ลบช่องทางแจ้งเตือนแล้ว' : 'Alert channel removed.',
      });
      await loadChannels();
    } catch (err) {
      setChannelNotice({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to delete alert channel',
      });
    } finally {
      setDeletingChannelId(null);
    }
  };

  // ============================================================================
  // System Settings Handlers
  // ============================================================================
  const handleSaveSystemSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    if (wormRetentionDays < 90) {
      setSettingsNotice({
        type: 'error',
        text: isTh
          ? 'ระยะเวลาจัดเก็บ WORM ต้องไม่น้อยกว่า 90 วันตาม พ.ร.บ.คอมพิวเตอร์ฯ ม.26'
          : 'WORM retention must be at least 90 days per Thai CCA Sec. 26.',
      });
      return;
    }
    setSavingSettings(true);
    setSettingsNotice(null);
    try {
      const updated = await operationsApi.updateSystemSettings({
        applicationName: appName.trim() || 'TUM-OpenSIEM',
        environment: environment.trim() || 'Production',
        alertRiskThreshold: Math.min(100, Math.max(10, Number(alertRiskThreshold) || 70)),
        wormRetentionDays: Math.max(90, Number(wormRetentionDays) || 90),
        ntpServerHost: ntpServerHost.trim() || 'time.nist.gov',
        defenseMode,
        enableThreatDetection,
        enableMerkleChaining,
      });
      setSettings(updated);
      hydrateSettingsForm(updated);
      setSettingsNotice({
        type: 'success',
        text: isTh
          ? 'บันทึกการตั้งค่าระบบและเอนจินลงดิสก์เรียบร้อยแล้ว'
          : 'Runtime system settings saved and persisted.',
      });
      onSystemSettingsUpdated?.();
    } catch (err) {
      const msg =
        err instanceof ApiError && err.status === 403
          ? isTh
            ? 'ต้องใช้สิทธิ์ผู้ดูแลระบบ (Administrator) เพื่อแก้ไขการตั้งค่าระบบ'
            : 'Administrator privileges required to modify system settings.'
          : err instanceof Error
          ? err.message
          : 'Failed to save system settings';
      setSettingsNotice({ type: 'error', text: msg });
    } finally {
      setSavingSettings(false);
    }
  };

  const activeUsersCount = users.filter((u) => u.isActive).length;
  const adminUsersCount = users.filter((u) => u.role.toLowerCase().includes('admin')).length;
  const enabledChannelsCount = channels.filter((c) => c.enabled).length;

  return (
    <div className="space-y-5">
      {/* Sub-navigation bar */}
      <section className="dispatch-surface px-4 py-3 flex flex-wrap items-center justify-between gap-3">
        <div
          role="tablist"
          aria-label={isTh ? 'หมวดหมู่การตั้งค่าระบบ' : 'Settings sections'}
          className="flex flex-wrap items-center gap-1 bg-[var(--bg-well)] p-0.5 rounded-[3px] border border-[var(--border-hairline)] max-w-full"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'users'}
            onClick={() => handleTabChange('users')}
            className={`px-3 py-1.5 rounded-[2px] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
              activeTab === 'users'
                ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
            }`}
          >
            <Users className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
            <span>{isTh ? 'ผู้ใช้งาน & สิทธิ์ (RBAC)' : 'Users & RBAC'}</span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'alerts'}
            onClick={() => handleTabChange('alerts')}
            className={`px-3 py-1.5 rounded-[2px] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
              activeTab === 'alerts'
                ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
            }`}
          >
            <Bell className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
            <span>{isTh ? 'ช่องทางแจ้งเตือน' : 'Alert Channels'}</span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'system'}
            onClick={() => handleTabChange('system')}
            className={`px-3 py-1.5 rounded-[2px] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
              activeTab === 'system'
                ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)] font-semibold'
                : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)]'
            }`}
          >
            <Sliders className="w-3.5 h-3.5 text-[var(--accent-dispatch)] shrink-0" />
            <span>{isTh ? 'ตั้งค่าระบบ & เอนจิน' : 'System Settings'}</span>
          </button>
        </div>

        <div className="flex items-center gap-2 text-xs font-tabular">
          <span className={`stamp ${isAdmin ? 'stamp-verified' : 'stamp-warning'}`}>
            {isAdmin ? 'ADMIN ACCESS' : 'READ-ONLY ROLE'}
          </span>
        </div>
      </section>

      {/* ==================================================================== */}
      {/* TAB 1: USERS & RBAC                                                  */}
      {/* ==================================================================== */}
      {activeTab === 'users' && (
        <div className="space-y-5">
          {usersForbidden ? (
            <section className="dispatch-surface p-6 space-y-2">
              <div className="flex items-center gap-2 text-[var(--state-warning)]">
                <ShieldAlert className="w-5 h-5 shrink-0" />
                <h2 className="text-sm font-semibold">
                  {isTh
                    ? 'จำกัดสิทธิ์เฉพาะผู้ดูแลระบบ (Administrator Only)'
                    : 'Administrator Privileges Required (HTTP 403)'}
                </h2>
              </div>
              <p className="text-xs text-[var(--ink-secondary)] leading-relaxed">
                {isTh
                  ? 'บัญชีปัจจุบันของคุณไม่มีสิทธิ์เข้าถึงการจัดการผู้ใช้งานและ RBAC กรุณาเข้าสู่ระบบด้วยบัญชีที่มีบทบาท Administrator'
                  : 'Your current account does not have permission to view or manage RBAC accounts. Sign in with an Administrator account.'}
              </p>
            </section>
          ) : (
            <>
              {/* Users KPI Strip */}
              <section className="dispatch-surface overflow-hidden grid grid-cols-1 sm:grid-cols-3 gap-px bg-[var(--border-hairline)]">
                <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-3.5 min-w-0">
                  <span className="text-xs text-[var(--ink-secondary)]">
                    {isTh ? 'บัญชีผู้ใช้ทั้งหมด' : 'Total Accounts'}
                  </span>
                  <div className="text-2xl font-semibold text-[var(--ink-primary)] font-tabular mt-1">
                    {users.length}
                  </div>
                </div>
                <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-3.5 min-w-0">
                  <span className="text-xs text-[var(--ink-secondary)]">
                    {isTh ? 'เปิดใช้งานอยู่' : 'Active Accounts'}
                  </span>
                  <div className="text-2xl font-semibold text-[var(--state-verified)] font-tabular mt-1">
                    {activeUsersCount}
                  </div>
                </div>
                <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-3.5 min-w-0">
                  <span className="text-xs text-[var(--ink-secondary)]">
                    {isTh ? 'ผู้ดูแลระบบ (Admins)' : 'Administrators'}
                  </span>
                  <div className="text-2xl font-semibold text-[var(--accent-dispatch)] font-tabular mt-1">
                    {adminUsersCount}
                  </div>
                </div>
              </section>

              {usersError && (
                <div className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2 break-words">
                  <AlertCircle className="w-4 h-4 shrink-0" />
                  <span>{usersError}</span>
                </div>
              )}

              {userNotice && (
                <div
                  className={`px-4 py-3 rounded-[3px] border text-xs font-tabular flex items-start gap-2 break-words ${
                    userNotice.type === 'success'
                      ? 'bg-[var(--state-verified-tint)] border-[var(--state-verified-border)] text-[var(--state-verified)]'
                      : 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)] text-[var(--state-critical)]'
                  }`}
                >
                  {userNotice.type === 'success' ? (
                    <CheckCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  ) : (
                    <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  )}
                  <span>{userNotice.text}</span>
                </div>
              )}

              <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
                {/* Users Directory */}
                <section className="xl:col-span-8 dispatch-surface overflow-hidden min-w-0">
                  <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex items-center justify-between gap-2">
                    <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                      {isTh ? 'รายชื่อผู้ใช้งานในระบบ (RBAC Directory)' : 'RBAC User Directory'}
                    </h2>
                    <button
                      type="button"
                      onClick={() => void loadUsers()}
                      disabled={usersLoading}
                      className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                    >
                      <RefreshCw className={`w-3.5 h-3.5 ${usersLoading ? 'animate-spin' : ''}`} />
                      <span>{isTh ? 'รีเฟรช' : 'Refresh'}</span>
                    </button>
                  </div>

                  {/* Mobile stacked list */}
                  <div className="md:hidden divide-y divide-[var(--border-hairline)]">
                    {users.length === 0 ? (
                      <div className="py-10 px-4 text-center text-xs text-[var(--ink-muted)]">
                        {usersLoading
                          ? isTh
                            ? 'กำลังโหลดรายชื่อผู้ใช้งาน...'
                            : 'Loading users...'
                          : isTh
                          ? 'ไม่พบบัญชีผู้ใช้'
                          : 'No user accounts found'}
                      </div>
                    ) : (
                      users.map((u) => {
                        const isSelf = user?.username.toLowerCase() === u.username.toLowerCase();
                        const isEditing = editingUsername === u.username;
                        const isConfirmDelete = confirmDeleteUser === u.username;

                        return (
                          <div key={u.username} className="p-3.5 space-y-2.5">
                            <div className="flex items-start justify-between gap-2">
                              <div className="min-w-0">
                                <div className="font-tabular text-xs font-semibold text-[var(--ink-primary)] break-all">
                                  {u.username}{' '}
                                  {isSelf && (
                                    <span className="text-[10px] text-[var(--accent-dispatch)]">(YOU)</span>
                                  )}
                                </div>
                                <div className="text-xs text-[var(--ink-secondary)] truncate">{u.fullName}</div>
                                <div className="text-[11px] text-[var(--ink-muted)] truncate">
                                  {u.department || '—'}
                                </div>
                              </div>
                              <div className="flex flex-col items-end gap-1 shrink-0">
                                <span className={`stamp ${getRoleStampClass(u.role)}`}>{u.role}</span>
                                <span className={`stamp ${u.isActive ? 'stamp-verified' : 'stamp-critical'}`}>
                                  {u.isActive ? 'ACTIVE' : 'DISABLED'}
                                </span>
                              </div>
                            </div>

                            <div className="flex flex-wrap items-center gap-1.5 pt-1">
                              <button
                                type="button"
                                onClick={() => void handleToggleUserActive(u)}
                                disabled={isSelf}
                                className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-primary)] cursor-pointer disabled:opacity-40"
                              >
                                {u.isActive ? (isTh ? 'ระงับ' : 'Disable') : isTh ? 'เปิดใช้งาน' : 'Enable'}
                              </button>
                              <button
                                type="button"
                                onClick={() => (isEditing ? setEditingUsername(null) : beginEditUser(u))}
                                className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-primary)] inline-flex items-center gap-1 cursor-pointer"
                              >
                                <KeyRound className="w-3 h-3 text-[var(--accent-dispatch)]" />
                                <span>{isTh ? 'แก้ไข / รีเซ็ตรหัส' : 'Edit / Reset'}</span>
                              </button>
                              {!isSelf && (
                                <>
                                  {isConfirmDelete && (
                                    <button
                                      type="button"
                                      onClick={() => setConfirmDeleteUser(null)}
                                      className="px-2 py-1 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-secondary)] cursor-pointer"
                                    >
                                      {isTh ? 'ยกเลิก' : 'Cancel'}
                                    </button>
                                  )}
                                  <button
                                    type="button"
                                    onClick={() => void handleDeleteUser(u.username)}
                                    disabled={deletingUser === u.username}
                                    className={`px-2.5 py-1 rounded-[3px] text-[11px] font-semibold inline-flex items-center gap-1 cursor-pointer disabled:opacity-50 ${
                                      isConfirmDelete
                                        ? 'bg-[var(--state-critical)] text-[var(--bg-ground)]'
                                        : 'bg-[var(--state-critical-tint)] text-[var(--state-critical)] border border-[var(--state-critical-border)]'
                                    }`}
                                  >
                                    <Trash2 className="w-3 h-3" />
                                    <span>{isConfirmDelete ? (isTh ? 'ยืนยันลบ' : 'Confirm') : isTh ? 'ลบ' : 'Delete'}</span>
                                  </button>
                                </>
                              )}
                            </div>

                            {isEditing && (
                              <div className="p-3 rounded-[3px] bg-[var(--bg-well)] border border-[var(--border-hairline)] space-y-2.5">
                                <div className="grid grid-cols-1 gap-2">
                                  <input
                                    type="text"
                                    value={editFullName}
                                    onChange={(e) => setEditFullName(e.target.value)}
                                    placeholder={isTh ? 'ชื่อ-นามสกุล' : 'Full Name'}
                                    className="w-full px-2.5 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)]"
                                  />
                                  <select
                                    value={editRole}
                                    onChange={(e) => setEditRole(e.target.value)}
                                    className="w-full px-2.5 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)]"
                                  >
                                    <option value="Administrator">Administrator</option>
                                    <option value="SOCAnalyst">SOCAnalyst</option>
                                    <option value="ComplianceAuditor">ComplianceAuditor</option>
                                  </select>
                                  <input
                                    type="text"
                                    value={editDepartment}
                                    onChange={(e) => setEditDepartment(e.target.value)}
                                    placeholder={isTh ? 'แผนก' : 'Department'}
                                    className="w-full px-2.5 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)]"
                                  />
                                  <input
                                    type="password"
                                    value={editResetPassword}
                                    onChange={(e) => setEditResetPassword(e.target.value)}
                                    placeholder={isTh ? 'รหัสผ่านใหม่ (เว้นว่างหากไม่เปลี่ยน)' : 'New password (optional)'}
                                    className="w-full px-2.5 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)]"
                                  />
                                </div>
                                <div className="flex justify-end gap-2">
                                  <button
                                    type="button"
                                    onClick={() => setEditingUsername(null)}
                                    className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-xs text-[var(--ink-secondary)] cursor-pointer"
                                  >
                                    {isTh ? 'ยกเลิก' : 'Cancel'}
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => void handleSaveUserEdit(u)}
                                    disabled={savingUser}
                                    className="px-3 py-1 rounded-[3px] bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] font-semibold text-xs cursor-pointer disabled:opacity-50"
                                  >
                                    {savingUser ? (isTh ? 'กำลังบันทึก...' : 'Saving...') : isTh ? 'บันทึก' : 'Save'}
                                  </button>
                                </div>
                              </div>
                            )}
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
                          <th className="py-2.5 px-3.5">{isTh ? 'ชื่อผู้ใช้' : 'Username'}</th>
                          <th className="py-2.5 px-3.5">{isTh ? 'ชื่อ-นามสกุล' : 'Full Name'}</th>
                          <th className="py-2.5 px-3.5">{isTh ? 'บทบาท' : 'Role'}</th>
                          <th className="py-2.5 px-3.5">{isTh ? 'แผนก' : 'Department'}</th>
                          <th className="py-2.5 px-3.5">{isTh ? 'สถานะ' : 'Status'}</th>
                          <th className="py-2.5 px-3.5 text-right">{isTh ? 'จัดการ' : 'Actions'}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--border-hairline)] text-xs">
                        {users.length === 0 ? (
                          <tr>
                            <td colSpan={6} className="py-10 text-center text-[var(--ink-muted)]">
                              {usersLoading
                                ? isTh
                                  ? 'กำลังโหลดรายชื่อผู้ใช้งาน...'
                                  : 'Loading users...'
                                : isTh
                                ? 'ไม่พบบัญชีผู้ใช้'
                                : 'No user accounts found'}
                            </td>
                          </tr>
                        ) : (
                          users.map((u) => {
                            const isSelf = user?.username.toLowerCase() === u.username.toLowerCase();
                            const isEditing = editingUsername === u.username;
                            const isConfirmDelete = confirmDeleteUser === u.username;

                            return (
                              <React.Fragment key={u.username}>
                                <tr className={isEditing ? 'bg-[var(--bg-elevated)]' : 'hover:bg-[var(--bg-elevated)]/60'}>
                                  <td className="py-2.5 px-3.5 font-tabular font-semibold text-[var(--ink-primary)] whitespace-nowrap">
                                    {u.username}
                                    {isSelf && (
                                      <span className="ml-1.5 text-[10px] text-[var(--accent-dispatch)]">(YOU)</span>
                                    )}
                                  </td>
                                  <td className="py-2.5 px-3.5 text-[var(--ink-primary)]">{u.fullName}</td>
                                  <td className="py-2.5 px-3.5 whitespace-nowrap">
                                    <span className={`stamp ${getRoleStampClass(u.role)}`}>{u.role}</span>
                                  </td>
                                  <td className="py-2.5 px-3.5 text-[var(--ink-secondary)]">
                                    {u.department || '—'}
                                  </td>
                                  <td className="py-2.5 px-3.5 whitespace-nowrap">
                                    <span className={`stamp ${u.isActive ? 'stamp-verified' : 'stamp-critical'}`}>
                                      {u.isActive ? 'ACTIVE' : 'DISABLED'}
                                    </span>
                                  </td>
                                  <td className="py-2.5 px-3.5 whitespace-nowrap text-right">
                                    <div className="inline-flex items-center gap-1.5">
                                      <button
                                        type="button"
                                        onClick={() => void handleToggleUserActive(u)}
                                        disabled={isSelf}
                                        className="px-2 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-primary)] cursor-pointer disabled:opacity-40"
                                      >
                                        {u.isActive ? (isTh ? 'ระงับ' : 'Disable') : isTh ? 'เปิด' : 'Enable'}
                                      </button>
                                      <button
                                        type="button"
                                        onClick={() => (isEditing ? setEditingUsername(null) : beginEditUser(u))}
                                        className="px-2 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-primary)] inline-flex items-center gap-1 cursor-pointer"
                                      >
                                        <KeyRound className="w-3 h-3 text-[var(--accent-dispatch)]" />
                                        <span>{isTh ? 'แก้ไข' : 'Edit'}</span>
                                      </button>
                                      {!isSelf && (
                                        <>
                                          {isConfirmDelete && (
                                            <button
                                              type="button"
                                              onClick={() => setConfirmDeleteUser(null)}
                                              className="px-2 py-1 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-secondary)] cursor-pointer"
                                            >
                                              {isTh ? 'ยกเลิก' : 'Cancel'}
                                            </button>
                                          )}
                                          <button
                                            type="button"
                                            onClick={() => void handleDeleteUser(u.username)}
                                            disabled={deletingUser === u.username}
                                            className={`px-2 py-1 rounded-[3px] text-[11px] font-semibold inline-flex items-center gap-1 cursor-pointer disabled:opacity-50 ${
                                              isConfirmDelete
                                                ? 'bg-[var(--state-critical)] text-[var(--bg-ground)]'
                                                : 'bg-[var(--state-critical-tint)] hover:bg-[var(--state-critical)] hover:text-[var(--bg-ground)] text-[var(--state-critical)] border border-[var(--state-critical-border)]'
                                            }`}
                                          >
                                            <Trash2 className="w-3 h-3" />
                                            <span>{isConfirmDelete ? (isTh ? 'ยืนยัน' : 'Confirm') : isTh ? 'ลบ' : 'Delete'}</span>
                                          </button>
                                        </>
                                      )}
                                    </div>
                                  </td>
                                </tr>
                                {isEditing && (
                                  <tr className="bg-[var(--bg-well)]">
                                    <td colSpan={6} className="p-3.5 border-b border-[var(--border-hairline)]">
                                      <div className="grid grid-cols-1 sm:grid-cols-4 gap-2.5">
                                        <div>
                                          <label className="block text-[11px] text-[var(--ink-muted)] mb-1">
                                            {isTh ? 'ชื่อ-นามสกุล' : 'Full Name'}
                                          </label>
                                          <input
                                            type="text"
                                            value={editFullName}
                                            onChange={(e) => setEditFullName(e.target.value)}
                                            className="w-full px-2.5 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)]"
                                          />
                                        </div>
                                        <div>
                                          <label className="block text-[11px] text-[var(--ink-muted)] mb-1">
                                            {isTh ? 'บทบาท (Role)' : 'Role'}
                                          </label>
                                          <select
                                            value={editRole}
                                            onChange={(e) => setEditRole(e.target.value)}
                                            className="w-full px-2.5 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)]"
                                          >
                                            <option value="Administrator">Administrator</option>
                                            <option value="SOCAnalyst">SOCAnalyst</option>
                                            <option value="ComplianceAuditor">ComplianceAuditor</option>
                                          </select>
                                        </div>
                                        <div>
                                          <label className="block text-[11px] text-[var(--ink-muted)] mb-1">
                                            {isTh ? 'แผนก' : 'Department'}
                                          </label>
                                          <input
                                            type="text"
                                            value={editDepartment}
                                            onChange={(e) => setEditDepartment(e.target.value)}
                                            className="w-full px-2.5 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)]"
                                          />
                                        </div>
                                        <div>
                                          <label className="block text-[11px] text-[var(--ink-muted)] mb-1">
                                            {isTh ? 'รีเซ็ตรหัสผ่าน (ไม่บังคับ)' : 'Reset Password (optional)'}
                                          </label>
                                          <input
                                            type="password"
                                            value={editResetPassword}
                                            onChange={(e) => setEditResetPassword(e.target.value)}
                                            placeholder="••••••••"
                                            className="w-full px-2.5 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)]"
                                          />
                                        </div>
                                      </div>
                                      <div className="flex justify-end gap-2 mt-3">
                                        <button
                                          type="button"
                                          onClick={() => setEditingUsername(null)}
                                          className="px-3 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-xs text-[var(--ink-secondary)] cursor-pointer"
                                        >
                                          {isTh ? 'ยกเลิก' : 'Cancel'}
                                        </button>
                                        <button
                                          type="button"
                                          onClick={() => void handleSaveUserEdit(u)}
                                          disabled={savingUser}
                                          className="px-3.5 py-1.5 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs cursor-pointer disabled:opacity-50"
                                        >
                                          {savingUser
                                            ? isTh
                                              ? 'กำลังบันทึก...'
                                              : 'Saving...'
                                            : isTh
                                            ? 'บันทึกการเปลี่ยนแปลง'
                                            : 'Save Changes'}
                                        </button>
                                      </div>
                                    </td>
                                  </tr>
                                )}
                              </React.Fragment>
                            );
                          })
                        )}
                      </tbody>
                    </table>
                  </div>
                </section>

                {/* Create User Form */}
                <section className="xl:col-span-4 dispatch-surface overflow-hidden min-w-0">
                  <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex items-center gap-2">
                    <Plus className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
                    <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                      {isTh ? 'สร้างบัญชีผู้ใช้ใหม่' : 'Create User Account'}
                    </h2>
                  </div>

                  <form onSubmit={(e) => void handleCreateUser(e)} className="p-4 space-y-3 text-xs">
                    <div>
                      <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                        {isTh ? 'ชื่อผู้ใช้งาน (Username)' : 'Username'} *
                      </label>
                      <input
                        type="text"
                        required
                        value={newUsername}
                        onChange={(e) => setNewUsername(e.target.value)}
                        placeholder="soc_operator_01"
                        className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                      />
                    </div>

                    <div>
                      <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                        {isTh ? 'ชื่อ-นามสกุล (Full Name)' : 'Full Name'} *
                      </label>
                      <input
                        type="text"
                        required
                        value={newFullName}
                        onChange={(e) => setNewFullName(e.target.value)}
                        placeholder={isTh ? 'สมชาย รักษาความปลอดภัย' : 'Somchai SecOps'}
                        className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                      />
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                          {isTh ? 'บทบาท (RBAC Role)' : 'Role'}
                        </label>
                        <select
                          value={newRole}
                          onChange={(e) => setNewRole(e.target.value)}
                          className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                        >
                          <option value="SOCAnalyst">SOCAnalyst</option>
                          <option value="ComplianceAuditor">ComplianceAuditor</option>
                          <option value="Administrator">Administrator</option>
                        </select>
                      </div>
                      <div>
                        <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                          {isTh ? 'หน่วยงาน / แผนก' : 'Department'}
                        </label>
                        <input
                          type="text"
                          value={newDepartment}
                          onChange={(e) => setNewDepartment(e.target.value)}
                          placeholder="SOC Team"
                          className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                        />
                      </div>
                    </div>

                    <div>
                      <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                        {isTh ? 'รหัสผ่าน (PBKDF2-SHA256)' : 'Password (PBKDF2-SHA256)'} *
                      </label>
                      <div className="relative">
                        <input
                          type={showNewPassword ? 'text' : 'password'}
                          required
                          minLength={8}
                          value={newPassword}
                          onChange={(e) => setNewPassword(e.target.value)}
                          placeholder={isTh ? 'อย่างน้อย 8 ตัวอักษร' : 'Minimum 8 characters'}
                          className="w-full pl-3 pr-9 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                        />
                        <button
                          type="button"
                          onClick={() => setShowNewPassword((p) => !p)}
                          aria-label={showNewPassword ? 'Hide password' : 'Show password'}
                          className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--ink-muted)] hover:text-[var(--ink-primary)] cursor-pointer"
                        >
                          {showNewPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                        </button>
                      </div>
                    </div>

                    <button
                      type="submit"
                      disabled={creatingUser || !isAdmin}
                      className="w-full px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs cursor-pointer transition-colors disabled:opacity-50"
                    >
                      {creatingUser
                        ? isTh
                          ? 'กำลังสร้างบัญชี...'
                          : 'Creating Account...'
                        : isTh
                        ? 'เพิ่มผู้ใช้งานใหม่'
                        : 'Create User'}
                    </button>
                  </form>
                </section>
              </div>
            </>
          )}
        </div>
      )}

      {/* ==================================================================== */}
      {/* TAB 2: ALERT CHANNELS                                                */}
      {/* ==================================================================== */}
      {activeTab === 'alerts' && (
        <div className="space-y-5">
          <section className="dispatch-surface overflow-hidden grid grid-cols-1 sm:grid-cols-3 gap-px bg-[var(--border-hairline)]">
            <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-3.5 min-w-0">
              <span className="text-xs text-[var(--ink-secondary)]">
                {isTh ? 'ช่องทางแจ้งเตือนที่ตั้งค่าไว้' : 'Configured Channels'}
              </span>
              <div className="text-2xl font-semibold text-[var(--ink-primary)] font-tabular mt-1">
                {channels.length}
              </div>
            </div>
            <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-3.5 min-w-0">
              <span className="text-xs text-[var(--ink-secondary)]">
                {isTh ? 'เปิดใช้งานอยู่' : 'Enabled Channels'}
              </span>
              <div className="text-2xl font-semibold text-[var(--state-verified)] font-tabular mt-1">
                {enabledChannelsCount}
              </div>
            </div>
            <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-3.5 min-w-0">
              <span className="text-xs text-[var(--ink-secondary)]">
                {isTh ? 'การป้องกัน SSRF' : 'SSRF Egress Guard'}
              </span>
              <div className="mt-2">
                <span className="stamp stamp-verified">ENFORCED</span>
              </div>
            </div>
          </section>

          {channelsError && (
            <div className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2 break-words">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{channelsError}</span>
            </div>
          )}

          {channelNotice && (
            <div
              className={`px-4 py-3 rounded-[3px] border text-xs font-tabular flex items-start gap-2 break-words ${
                channelNotice.type === 'success'
                  ? 'bg-[var(--state-verified-tint)] border-[var(--state-verified-border)] text-[var(--state-verified)]'
                  : 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)] text-[var(--state-critical)]'
              }`}
            >
              {channelNotice.type === 'success' ? (
                <CheckCircle className="w-4 h-4 shrink-0 mt-0.5" />
              ) : (
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              )}
              <span>{channelNotice.text}</span>
            </div>
          )}

          <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
            {/* Channels List */}
            <section className="xl:col-span-8 dispatch-surface overflow-hidden min-w-0">
              <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                  {isTh ? 'ช่องทางแจ้งเตือนภายนอก (Discord / Slack / Webhook)' : 'Alert Notification Channels'}
                </h2>
                <button
                  type="button"
                  onClick={() => void loadChannels()}
                  disabled={channelsLoading}
                  className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${channelsLoading ? 'animate-spin' : ''}`} />
                  <span>{isTh ? 'รีเฟรช' : 'Refresh'}</span>
                </button>
              </div>

              <div className="divide-y divide-[var(--border-hairline)]">
                {channels.length === 0 ? (
                  <div className="py-12 px-6 text-center text-xs text-[var(--ink-muted)]">
                    {channelsLoading
                      ? isTh
                        ? 'กำลังโหลดช่องทางแจ้งเตือน...'
                        : 'Loading alert channels...'
                      : isTh
                      ? 'ยังไม่มีช่องทางแจ้งเตือน เพิ่ม Webhook ทางด้านขวาเพื่อส่งแจ้งเตือนแบบเรียลไทม์'
                      : 'No alert channels configured yet. Add a Discord, Slack, or Webhook endpoint on the right.'}
                  </div>
                ) : (
                  channels.map((ch) => {
                    const testRes = testResults[ch.id];
                    const isConfirmDelete = confirmDeleteChannel === ch.id;

                    return (
                      <div key={ch.id} className="p-4 space-y-2.5">
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-xs font-semibold text-[var(--ink-primary)]">
                                {ch.name}
                              </span>
                              <span className="stamp stamp-info uppercase">{ch.channelType}</span>
                              <span className={`stamp ${getSeverityStampClass(ch.minSeverity)}`}>
                                {'>='} {ch.minSeverity}
                              </span>
                              <span className={`stamp ${ch.enabled ? 'stamp-verified' : ''}`}>
                                {ch.enabled ? 'ENABLED' : 'PAUSED'}
                              </span>
                            </div>
                            <div className="font-tabular text-[11px] text-[var(--ink-muted)] break-all mt-1">
                              {ch.endpointUrlMasked || '—'}
                            </div>
                          </div>

                          <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                            <button
                              type="button"
                              onClick={() => void handleTestChannel(ch)}
                              disabled={testingChannelId === ch.id || !isAdmin}
                              className="px-2.5 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-40"
                            >
                              <Send className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
                              <span>
                                {testingChannelId === ch.id
                                  ? isTh
                                    ? 'กำลังทดสอบ...'
                                    : 'Testing...'
                                  : isTh
                                  ? 'ทดสอบยิงแจ้งเตือน'
                                  : 'Send Test'}
                              </span>
                            </button>

                            <button
                              type="button"
                              onClick={() => void handleToggleChannel(ch)}
                              disabled={togglingChannelId === ch.id || !isAdmin}
                              className="px-2.5 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] cursor-pointer disabled:opacity-40"
                            >
                              {ch.enabled ? (isTh ? 'ปิดชั่วคราว' : 'Disable') : isTh ? 'เปิดใช้งาน' : 'Enable'}
                            </button>

                            {isAdmin && (
                              <>
                                {isConfirmDelete && (
                                  <button
                                    type="button"
                                    onClick={() => setConfirmDeleteChannel(null)}
                                    className="px-2 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-xs text-[var(--ink-secondary)] cursor-pointer"
                                  >
                                    <X className="w-3.5 h-3.5" />
                                  </button>
                                )}
                                <button
                                  type="button"
                                  onClick={() => void handleDeleteChannel(ch.id)}
                                  disabled={deletingChannelId === ch.id}
                                  className={`px-2.5 py-1.5 rounded-[3px] text-xs font-semibold inline-flex items-center gap-1 cursor-pointer disabled:opacity-50 ${
                                    isConfirmDelete
                                      ? 'bg-[var(--state-critical)] text-[var(--bg-ground)]'
                                      : 'bg-[var(--state-critical-tint)] text-[var(--state-critical)] border border-[var(--state-critical-border)]'
                                  }`}
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                  <span>{isConfirmDelete ? (isTh ? 'ยืนยันลบ' : 'Confirm') : isTh ? 'ลบ' : 'Delete'}</span>
                                </button>
                              </>
                            )}
                          </div>
                        </div>

                        {testRes && (
                          <div
                            className={`px-3 py-2 rounded-[2px] border font-tabular text-[11px] flex flex-wrap items-center justify-between gap-2 ${
                              testRes.success
                                ? 'bg-[var(--state-verified-tint)] border-[var(--state-verified-border)] text-[var(--state-verified)]'
                                : 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)] text-[var(--state-critical)]'
                            }`}
                          >
                            <span className="break-words">{testRes.message}</span>
                            <span className="shrink-0">
                              HTTP {testRes.statusCode || 'ERR'} · {testRes.latencyMs} ms
                            </span>
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            </section>

            {/* Add Channel Form */}
            <section className="xl:col-span-4 dispatch-surface overflow-hidden min-w-0">
              <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex items-center gap-2">
                <Plus className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
                <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                  {isTh ? 'เพิ่มช่องทางแจ้งเตือนใหม่' : 'Add Alert Channel'}
                </h2>
              </div>

              <form onSubmit={(e) => void handleAddChannel(e)} className="p-4 space-y-3 text-xs">
                {!isAdmin && (
                  <div className="px-3 py-2 rounded-[2px] bg-[var(--state-warning-tint)] border border-[var(--state-warning-border)] text-[var(--state-warning)] text-[11px]">
                    {isTh
                      ? 'เฉพาะผู้ดูแลระบบ (Administrator) เท่านั้นที่เพิ่มหรือทดสอบช่องทางแจ้งเตือนได้'
                      : 'Administrator role required to add or test channels.'}
                  </div>
                )}

                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {isTh ? 'ชื่อช่องทาง (Channel Name)' : 'Channel Name'} *
                  </label>
                  <input
                    type="text"
                    required
                    value={chName}
                    onChange={(e) => setChName(e.target.value)}
                    placeholder="SOC-WarRoom-Discord"
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                      {isTh ? 'ประเภท' : 'Type'}
                    </label>
                    <select
                      value={chType}
                      onChange={(e) => setChType(e.target.value)}
                      className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                    >
                      <option value="discord">Discord Webhook</option>
                      <option value="slack">Slack Webhook</option>
                      <option value="webhook">Generic HTTPS Webhook</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                      {isTh ? 'ความรุนแรงขั้นต่ำ' : 'Min Severity'}
                    </label>
                    <select
                      value={chMinSeverity}
                      onChange={(e) => setChMinSeverity(e.target.value)}
                      className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)] focus:outline-none"
                    >
                      <option value="Critical">Critical</option>
                      <option value="High">High</option>
                      <option value="Medium">Medium</option>
                      <option value="Low">Low</option>
                    </select>
                  </div>
                </div>

                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {isTh ? 'Webhook Endpoint URL (HTTPS)' : 'Webhook Endpoint URL'} *
                  </label>
                  <input
                    type="url"
                    required
                    value={chUrl}
                    onChange={(e) => setChUrl(e.target.value)}
                    placeholder="https://discord.com/api/webhooks/..."
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none"
                  />
                </div>

                <label className="flex items-center gap-2 text-xs text-[var(--ink-secondary)] cursor-pointer select-none pt-1">
                  <input
                    type="checkbox"
                    checked={chEnabled}
                    onChange={(e) => setChEnabled(e.target.checked)}
                    className="accent-[var(--accent-dispatch)]"
                  />
                  <span>{isTh ? 'เปิดใช้งานทันทีหลังบันทึก' : 'Enable immediately upon creation'}</span>
                </label>

                <button
                  type="submit"
                  disabled={addingChannel || !isAdmin}
                  className="w-full px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs cursor-pointer transition-colors disabled:opacity-50"
                >
                  {addingChannel
                    ? isTh
                      ? 'กำลังบันทึก...'
                      : 'Adding Channel...'
                    : isTh
                    ? 'เพิ่มช่องทางแจ้งเตือน'
                    : 'Add Alert Channel'}
                </button>
              </form>
            </section>
          </div>
        </div>
      )}

      {/* ==================================================================== */}
      {/* TAB 3: SYSTEM SETTINGS                                               */}
      {/* ==================================================================== */}
      {activeTab === 'system' && (
        <div className="space-y-5">
          {settingsError && (
            <div className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2 break-words">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{settingsError}</span>
            </div>
          )}

          {settingsNotice && (
            <div
              className={`px-4 py-3 rounded-[3px] border text-xs font-tabular flex items-start gap-2 break-words ${
                settingsNotice.type === 'success'
                  ? 'bg-[var(--state-verified-tint)] border-[var(--state-verified-border)] text-[var(--state-verified)]'
                  : 'bg-[var(--state-critical-tint)] border-[var(--state-critical-border)] text-[var(--state-critical)]'
              }`}
            >
              {settingsNotice.type === 'success' ? (
                <CheckCircle className="w-4 h-4 shrink-0 mt-0.5" />
              ) : (
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              )}
              <span>{settingsNotice.text}</span>
            </div>
          )}

          <section className="dispatch-surface overflow-hidden">
            <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
                  {isTh ? 'ตั้งค่าระบบและเอนจินตรวจจับ (Runtime System Settings)' : 'Runtime Engine & Compliance Settings'}
                </h2>
                {settings?.updatedAtUtc && (
                  <p className="text-[11px] font-tabular text-[var(--ink-muted)] mt-0.5">
                    {isTh ? 'อัปเดตล่าสุด:' : 'Last updated:'} {settings.updatedAtUtc}
                  </p>
                )}
              </div>
              <button
                type="button"
                onClick={() => void loadSystemSettings()}
                disabled={settingsLoading}
                className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${settingsLoading ? 'animate-spin' : ''}`} />
                <span>{isTh ? 'โหลดค่าล่าสุด' : 'Reload'}</span>
              </button>
            </div>

            <form onSubmit={(e) => void handleSaveSystemSettings(e)} className="p-4 sm:p-5 space-y-5 text-xs">
              {!isAdmin && (
                <div className="px-3.5 py-2.5 rounded-[3px] bg-[var(--state-warning-tint)] border border-[var(--state-warning-border)] text-[var(--state-warning)] text-xs">
                  {isTh
                    ? 'โหมดอ่านอย่างเดียว: ต้องใช้สิทธิ์ Administrator เพื่อบันทึกการตั้งค่าระบบ'
                    : 'Read-only mode: Administrator role is required to update system settings.'}
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {isTh ? 'ชื่อแอปพลิเคชัน (Application Name)' : 'Application Name'}
                  </label>
                  <input
                    type="text"
                    value={appName}
                    onChange={(e) => setAppName(e.target.value)}
                    disabled={!isAdmin}
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none disabled:opacity-60"
                  />
                </div>

                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {isTh ? 'สภาพแวดล้อม (Environment)' : 'Environment'}
                  </label>
                  <input
                    type="text"
                    value={environment}
                    onChange={(e) => setEnvironment(e.target.value)}
                    disabled={!isAdmin}
                    placeholder="Production"
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none disabled:opacity-60"
                  />
                </div>

                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {isTh ? 'โหมดป้องกันอัตโนมัติ (Defense Mode)' : 'Defense Mode'}
                  </label>
                  <select
                    value={defenseMode}
                    onChange={(e) => setDefenseMode(e.target.value as DefenseMode)}
                    disabled={!isAdmin}
                    className="w-full px-2.5 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none disabled:opacity-60"
                  >
                    <option value="AuditOnly">AuditOnly (Log & Alert Only)</option>
                    <option value="ActiveBlock">ActiveBlock (Auto-Mitigate)</option>
                    <option value="Disabled">Disabled</option>
                  </select>
                </div>

                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {isTh ? 'เกณฑ์คะแนนความเสี่ยงแจ้งเตือน (10-100)' : 'Alert Risk Threshold (10-100)'}
                  </label>
                  <input
                    type="number"
                    min={10}
                    max={100}
                    value={alertRiskThreshold}
                    onChange={(e) => setAlertRiskThreshold(Number(e.target.value))}
                    disabled={!isAdmin}
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none disabled:opacity-60"
                  />
                </div>

                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {isTh ? 'ระยะเวลาจัดเก็บ WORM (วัน, ขั้นต่ำ 90 วัน)' : 'WORM Retention Days (Min 90)'}
                  </label>
                  <input
                    type="number"
                    min={90}
                    value={wormRetentionDays}
                    onChange={(e) => setWormRetentionDays(Number(e.target.value))}
                    disabled={!isAdmin}
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none disabled:opacity-60"
                  />
                  <span className="block text-[10px] text-[var(--ink-muted)] mt-1">
                    {isTh ? 'พ.ร.บ.คอมพิวเตอร์ฯ ม.26 กำหนดขั้นต่ำ 90 วัน' : 'Thai CCA Sec. 26 mandates >= 90 days'}
                  </span>
                </div>

                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {isTh ? 'เซิร์ฟเวอร์เทียบเวลา NTP (Stratum-1)' : 'NTP Server Host'}
                  </label>
                  <input
                    type="text"
                    value={ntpServerHost}
                    onChange={(e) => setNtpServerHost(e.target.value)}
                    disabled={!isAdmin}
                    placeholder="time.nist.gov"
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] font-tabular text-xs text-[var(--ink-primary)] focus:outline-none disabled:opacity-60"
                  />
                </div>
              </div>

              {/* Engine Feature Toggles */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-px bg-[var(--border-hairline)] border border-[var(--border-hairline)] rounded-[3px] overflow-hidden">
                <div className="bg-[var(--bg-well)] p-4 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-[var(--ink-primary)]">
                      {isTh ? 'เปิดใช้งานเอนจินตรวจจับภัยคุกคาม (Threat Detection)' : 'Enable Threat Detection Engine'}
                    </div>
                    <p className="text-[11px] text-[var(--ink-muted)] mt-0.5">
                      {isTh
                        ? 'สแกน Log ที่นำเข้าทั้งหมดด้วยกฎ Sigma และคำนวณคะแนนความเสี่ยงอัตโนมัติ'
                        : 'Evaluate ingested logs against compiled Sigma rules and dynamic risk scoring.'}
                    </p>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={enableThreatDetection}
                    disabled={!isAdmin}
                    onClick={() => setEnableThreatDetection((v) => !v)}
                    className={`stamp shrink-0 cursor-pointer disabled:opacity-50 ${
                      enableThreatDetection ? 'stamp-verified' : ''
                    }`}
                  >
                    {enableThreatDetection ? 'ON' : 'OFF'}
                  </button>
                </div>

                <div className="bg-[var(--bg-well)] p-4 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-[var(--ink-primary)]">
                      {isTh ? 'เปิดใช้งานสายโซ่ SHA-256 Merkle Chaining' : 'Enable SHA-256 Merkle Chaining'}
                    </div>
                    <p className="text-[11px] text-[var(--ink-muted)] mt-0.5">
                      {isTh
                        ? 'ผูกแฮชพยานหลักฐานทุกบรรทัดแบบป้องกันการแก้ไขย้อนหลัง (WORM Custody)'
                        : 'Cryptographically chain WORM audit entries to detect tampering.'}
                    </p>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={enableMerkleChaining}
                    disabled={!isAdmin}
                    onClick={() => setEnableMerkleChaining((v) => !v)}
                    className={`stamp shrink-0 cursor-pointer disabled:opacity-50 ${
                      enableMerkleChaining ? 'stamp-verified' : 'stamp-warning'
                    }`}
                  >
                    {enableMerkleChaining ? 'ON' : 'OFF'}
                  </button>
                </div>
              </div>

              <div className="flex justify-end pt-2 border-t border-[var(--border-hairline)]">
                <button
                  type="submit"
                  disabled={savingSettings || !isAdmin}
                  className="w-full sm:w-auto px-5 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs inline-flex items-center justify-center gap-1.5 cursor-pointer transition-colors disabled:opacity-50"
                >
                  <Save className="w-3.5 h-3.5" />
                  <span>
                    {savingSettings
                      ? isTh
                        ? 'กำลังบันทึก...'
                        : 'Saving...'
                      : isTh
                      ? 'บันทึกการตั้งค่าระบบ'
                      : 'Save System Settings'}
                  </span>
                </button>
              </div>
            </form>
          </section>
        </div>
      )}
    </div>
  );
};
