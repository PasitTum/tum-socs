// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

import React, { useState, useEffect } from 'react';
import { Shield, AlertCircle, ArrowRight, Eye, EyeOff } from 'lucide-react';
import { siemApi } from '../../api/siemApi';
import type { UserProfile } from '../../types/auth';
import { translations, type Language } from '../../i18n/translations';

interface LoginPageProps {
  onLoginSuccess: (user: UserProfile) => void;
  lang: Language;
  onLanguageChange: (lang: Language) => void;
}

export const LoginPage: React.FC<LoginPageProps> = ({
  onLoginSuccess,
  lang,
  onLanguageChange,
}) => {
  const [username, setUsername] = useState<string>('');
  const [password, setPassword] = useState<string>('');
  const [showPassword, setShowPassword] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [currentTime, setCurrentTime] = useState<string>('');

  const t = translations[lang];

  useEffect(() => {
    const updateClock = () => {
      setCurrentTime(new Date().toISOString().replace('T', ' ').substring(0, 19) + ' UTC');
    };
    updateClock();
    const interval = setInterval(updateClock, 1000);
    return () => clearInterval(interval);
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);

    try {
      const res = await siemApi.login(username, password);
      onLoginSuccess(res.user);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Authentication failed';
      if (msg.includes('502') || msg.includes('Failed to fetch')) {
        setError(
          lang === 'th'
            ? 'ไม่สามารถเชื่อมต่อ TUM-OpenSIEM Server ได้ กรุณาตรวจสอบว่าเซิร์ฟเวอร์ทำงานอยู่แล้วลองใหม่'
            : 'Unable to reach TUM-OpenSIEM Server. Verify the service is running and try again.'
        );
      } else {
        setError(msg);
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[var(--bg-ground)] text-[var(--ink-primary)] grid grid-cols-1 lg:grid-cols-12">
      {/* Left: Dispatch Identity & Custody Specification */}
      <section className="lg:col-span-5 bg-[var(--bg-rail)] border-b lg:border-b-0 lg:border-r border-[var(--border-hairline)] p-5 sm:p-8 lg:p-12 flex flex-col justify-between gap-6 lg:gap-10">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-7 h-7 rounded-[2px] bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] flex items-center justify-center">
              <Shield className="w-4 h-4 stroke-[2.25]" />
            </div>
            <span className="text-sm font-semibold tracking-tight">{t.brandName}</span>
          </div>

          <div className="flex items-center bg-[var(--bg-well)] border border-[var(--border-hairline)] rounded-[3px] p-0.5">
            <button
              type="button"
              onClick={() => onLanguageChange('th')}
              className={`px-2 py-1 rounded-[2px] text-[11px] font-tabular font-semibold cursor-pointer ${
                lang === 'th'
                  ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)]'
                  : 'text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
              }`}
            >
              TH
            </button>
            <button
              type="button"
              onClick={() => onLanguageChange('en')}
              className={`px-2 py-1 rounded-[2px] text-[11px] font-tabular font-semibold cursor-pointer ${
                lang === 'en'
                  ? 'bg-[var(--bg-elevated)] text-[var(--ink-primary)]'
                  : 'text-[var(--ink-muted)] hover:text-[var(--ink-primary)]'
              }`}
            >
              EN
            </button>
          </div>
        </div>

        <div className="space-y-4 max-w-md">
          <h1 className="text-2xl lg:text-3xl font-semibold tracking-tight leading-snug text-[var(--ink-primary)]">
            {t.loginPortalTitle}
          </h1>
          <p className="text-sm text-[var(--ink-secondary)] leading-relaxed">
            {t.loginPortalDesc}
          </p>
        </div>

        <dl className="hidden sm:block border-t border-[var(--border-hairline)] pt-5 space-y-2.5 text-xs">
          <div className="flex items-center justify-between">
            <dt className="text-[var(--ink-muted)]">
              {lang === 'th' ? 'เวลาเครื่อง (Local UTC)' : 'Local System UTC'}
            </dt>
            <dd className="font-tabular text-[var(--ink-primary)]">{currentTime}</dd>
          </div>
          <div className="flex items-center justify-between">
            <dt className="text-[var(--ink-muted)]">
              {lang === 'th' ? 'การบันทึกหลักฐาน' : 'Audit Storage'}
            </dt>
            <dd className="font-tabular text-[var(--ink-secondary)]">SHA-256 WORM JSONL</dd>
          </div>
          <div className="flex items-center justify-between">
            <dt className="text-[var(--ink-muted)]">
              {lang === 'th' ? 'กรอบการกำกับดูแล' : 'Compliance Scope'}
            </dt>
            <dd className="font-tabular text-[var(--ink-secondary)]">Thai CCA Sec. 26 / PDPA</dd>
          </div>
        </dl>
      </section>

      {/* Right: Operator Authentication Form */}
      <main className="lg:col-span-7 flex items-center justify-center p-6 sm:p-12">
        <div className="w-full max-w-md space-y-6">
          <div>
            <h2 className="text-lg font-semibold text-[var(--ink-primary)]">
              {lang === 'th' ? 'ลงชื่อเข้าใช้งานระบบ' : 'Operator Sign In'}
            </h2>
            <p className="text-xs text-[var(--ink-secondary)] mt-1">
              {t.complianceNote}
            </p>
          </div>

          {error && (
            <div
              role="alert"
              className="p-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs flex items-start gap-2.5"
            >
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span className="leading-relaxed">{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label
                htmlFor="login-username"
                className="block text-xs font-medium text-[var(--ink-secondary)] mb-1.5"
              >
                {t.lblUsername}
              </label>
              <input
                id="login-username"
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
                autoComplete="username"
                className="w-full px-3 py-2.5 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-[var(--ink-primary)] font-tabular text-sm focus:outline-none transition-colors placeholder:text-[var(--ink-muted)]"
                placeholder={lang === 'th' ? 'ระบุชื่อผู้ใช้งาน' : 'Enter username'}
              />
            </div>

            <div>
              <label
                htmlFor="login-password"
                className="block text-xs font-medium text-[var(--ink-secondary)] mb-1.5"
              >
                {t.lblPassword}
              </label>
              <div className="relative">
                <input
                  id="login-password"
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  autoComplete="current-password"
                  className="w-full pl-3 pr-10 py-2.5 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-[var(--ink-primary)] font-tabular text-sm focus:outline-none transition-colors placeholder:text-[var(--ink-muted)]"
                  placeholder={lang === 'th' ? 'ระบุรหัสผ่าน' : 'Enter password'}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] cursor-pointer p-1"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full py-2.5 px-4 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-sm flex items-center justify-center gap-2 cursor-pointer transition-colors duration-150 disabled:opacity-50"
            >
              <span>{loading ? t.btnLoginning : t.btnLogin}</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </form>

          <p className="text-[11px] text-[var(--ink-muted)] pt-4 border-t border-[var(--border-hairline)]">
            © 2026 TUM Trust Security Inc.
          </p>
        </div>
      </main>
    </div>
  );
};
