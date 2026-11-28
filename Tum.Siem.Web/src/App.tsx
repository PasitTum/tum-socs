// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback } from 'react';
import { Sidebar, type ActiveTab } from './components/layout/Sidebar';
import { Header } from './components/layout/Header';
import { MobileBottomNav } from './components/layout/MobileBottomNav';
import { MetricCards } from './components/dashboard/MetricCards';
import { RealtimeChart } from './components/dashboard/RealtimeChart';
import { LiveAttackFeed } from './components/dashboard/LiveAttackFeed';
import { AttackGraphView } from './components/dashboard/AttackGraphView';
import { LogExplorerView } from './components/explorer/LogExplorerView';
import { SigmaRulesView } from './components/rules/SigmaRulesView';
import { DecodersView } from './components/decoders/DecodersView';
import { PostureCveView } from './components/posture/PostureCveView';
import { AiThreatAnalyzerView } from './components/ai/AiThreatAnalyzerView';
import { ComplianceView } from './components/compliance/ComplianceView';
import { DeploymentView } from './components/deployment/DeploymentView';
import { IncidentsView } from './components/incidents/IncidentsView';
import { AgentsView } from './components/agents/AgentsView';
import { SettingsView } from './components/settings/SettingsView';
import { AttackSimulatorModal } from './components/simulation/AttackSimulatorModal';
import { DatasetManagerModal } from './components/datasets/DatasetManagerModal';
import { CyberRangeModal } from './components/range/CyberRangeModal';
import { ScanResultModal } from './components/common/ScanResultModal';
import { CyberNotificationModal, type NotificationState } from './components/common/CyberNotificationModal';
import { GuidedTour, TOUR_STORAGE_KEY } from './components/common/GuidedTour';
import { LoginPage } from './components/auth/LoginPage';
import { siemApi } from './api/siemApi';
import type {
  SystemStatus,
  ThreatDashboardSummary,
  AttackGraphData,
  ComplianceAuditSummary,
  TumLogEntry,
  IngestLogResponse,
} from './types/siem';
import type { UserProfile } from './types/auth';
import { translations, type Language } from './i18n/translations';
import { getInitialTab, navigateToTab, parseTabFromPath } from './utils/router';

export interface ScanResultData {
  status: SystemStatus | null;
  summary: ThreatDashboardSummary | null;
  compliance: ComplianceAuditSummary | null;
  errors: string[];
  scannedAtUtc: string;
}

function computeObservedRiskIndex(summary: ThreatDashboardSummary): number {
  const weightedAlerts =
    summary.criticalAlertsCount * 20 +
    summary.highAlertsCount * 10 +
    summary.mediumAlertsCount * 4 +
    summary.lowAlertsCount;
  const epsContribution = Math.min(20, Math.round(summary.currentEventsPerSecond));
  return Math.min(100, Math.max(0, weightedAlerts + epsContribution));
}

export const App: React.FC = () => {
  const [user, setUser] = useState<UserProfile | null>(() => {
    const saved = localStorage.getItem('tum_siem_user');
    return saved ? JSON.parse(saved) : null;
  });

  const [lang, setLang] = useState<Language>(() => {
    const saved = localStorage.getItem('tum_siem_lang');
    return saved === 'en' ? 'en' : 'th';
  });

  const handleLanguageChange = (newLang: Language) => {
    setLang(newLang);
    localStorage.setItem('tum_siem_lang', newLang);
  };

  const handleLogout = () => {
    siemApi.logout();
    setUser(null);
  };

  const [activeTab, setActiveTab] = useState<ActiveTab>(() => getInitialTab());
  const [selectedEventForAi, setSelectedEventForAi] = useState<TumLogEntry | null>(null);
  const [selectedEventForIncident, setSelectedEventForIncident] = useState<TumLogEntry | null>(null);

  const handleTabChange = useCallback((tab: ActiveTab) => {
    setActiveTab(tab);
    navigateToTab(tab);
  }, []);

  const handleAnalyzeEventWithAi = useCallback((event: TumLogEntry) => {
    setSelectedEventForAi(event);
    setActiveTab('ai');
    navigateToTab('ai');
  }, []);

  const handleCreateIncidentFromLog = useCallback((event: TumLogEntry) => {
    setSelectedEventForIncident(event);
    setActiveTab('incidents');
    navigateToTab('incidents');
  }, []);

  useEffect(() => {
    const handlePopState = () => {
      setActiveTab(parseTabFromPath(window.location.pathname));
    };
    window.addEventListener('popstate', handlePopState);
    return () => window.removeEventListener('popstate', handlePopState);
  }, []);

  useEffect(() => {
    if (!user) return;
    if (window.location.pathname === '/' || window.location.pathname === '') {
      navigateToTab(activeTab, { replace: true });
    }
  }, [user, activeTab]);

  useEffect(() => {
    const t = translations[lang];
    const titles: Record<ActiveTab, string> = {
      radar: t.navRadar,
      explorer: t.navExplorer,
      graph: t.navGraph,
      incidents: t.navIncidents,
      rules: t.navRules,
      decoders: t.navDecoders,
      posture: t.navPosture,
      agents: t.navAgents,
      ai: t.navAi,
      compliance: t.navCompliance,
      deployment: t.navDeployment,
      settings: t.navSettings,
    };
    document.title = user ? `${titles[activeTab]} — TUM-OpenSIEM` : 'TUM-OpenSIEM — Operations Console';
  }, [activeTab, lang, user]);
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [summary, setSummary] = useState<ThreatDashboardSummary | null>(null);
  const [attackGraph, setAttackGraph] = useState<AttackGraphData | null>(null);
  const [liveEvents, setLiveEvents] = useState<TumLogEntry[]>([]);
  const [chartData, setChartData] = useState<number[]>([]);
  const [telemetryError, setTelemetryError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<ScanResultData | null>(null);
  const [isSimulatorOpen, setIsSimulatorOpen] = useState<boolean>(false);
  const [isDatasetOpen, setIsDatasetOpen] = useState<boolean>(false);
  const [isCyberRangeOpen, setIsCyberRangeOpen] = useState<boolean>(false);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [isScanResultOpen, setIsScanResultOpen] = useState<boolean>(false);
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState<boolean>(false);
  const [isTourOpen, setIsTourOpen] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    const isDefaultLanding = window.location.pathname === '/' || window.location.pathname === '/radar';
    return isDefaultLanding && !localStorage.getItem(TOUR_STORAGE_KEY);
  });
  const [notification, setNotification] = useState<NotificationState>({
    isOpen: false,
    type: 'info',
    title: '',
    message: '',
  });

  const fetchTelemetry = useCallback(async () => {
    if (!user) return;
    const [statusRes, summaryRes, eventsRes, graphRes] = await Promise.allSettled([
      siemApi.getStatus(),
      siemApi.getDashboardSummary(),
      siemApi.getLiveEvents(25),
      siemApi.getAttackGraph(50),
    ]);

    const errors: string[] = [];

    if (statusRes.status === 'fulfilled') {
      setStatus(statusRes.value);
    } else {
      setStatus(null);
      errors.push(`status: ${statusRes.reason instanceof Error ? statusRes.reason.message : 'failed'}`);
    }

    if (summaryRes.status === 'fulfilled') {
      setSummary(summaryRes.value);
      const riskPoint = computeObservedRiskIndex(summaryRes.value);
      setChartData((prev) => [...prev.slice(-29), riskPoint]);
    } else {
      setSummary(null);
      errors.push(`summary: ${summaryRes.reason instanceof Error ? summaryRes.reason.message : 'failed'}`);
    }

    if (eventsRes.status === 'fulfilled') {
      setLiveEvents(eventsRes.value);
    } else {
      errors.push(`events: ${eventsRes.reason instanceof Error ? eventsRes.reason.message : 'failed'}`);
    }

    if (graphRes.status === 'fulfilled') {
      setAttackGraph(graphRes.value);
    } else {
      setAttackGraph(null);
      errors.push(`attack-graph: ${graphRes.reason instanceof Error ? graphRes.reason.message : 'failed'}`);
    }

    setTelemetryError(errors.length > 0 ? errors.join(' | ') : null);
  }, [user]);

  useEffect(() => {
    if (!user) return;
    const initTimer = setTimeout(() => {
      void fetchTelemetry();
    }, 0);
    const interval = setInterval(() => {
      void fetchTelemetry();
    }, 3000);
    return () => {
      clearTimeout(initTimer);
      clearInterval(interval);
    };
  }, [user, fetchTelemetry]);

  const handleAttackInjected = (response: IngestLogResponse) => {
    setChartData((prev) => [...prev.slice(-29), Math.min(100, Math.max(0, response.riskScore))]);
    void fetchTelemetry();
  };

  const handleDatasetChanged = () => {
    void fetchTelemetry();
  };

  const handleExportAudit = async () => {
    try {
      const data = await siemApi.getComplianceReport();
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `TUM-EXECUTIVE-AUDIT-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch {
      setNotification({
        isOpen: true,
        type: 'error',
        title: lang === 'th' ? 'เกิดข้อผิดพลาดในการส่งออก' : 'Export Error',
        message:
          lang === 'th'
            ? 'ไม่สามารถดึงข้อมูลพยานหลักฐานการตรวจสอบตามกฎหมายได้ กรุณาลองใหม่อีกครั้ง'
            : 'Unable to retrieve legal compliance audit evidence. Please try again.',
      });
    }
  };

  const handleTriggerScan = async () => {
    setIsScanning(true);
    try {
      const [statusRes, summaryRes, complianceRes] = await Promise.allSettled([
        siemApi.getStatus(),
        siemApi.getDashboardSummary(),
        siemApi.getComplianceReport(),
      ]);

      const errors: string[] = [];
      const nextStatus =
        statusRes.status === 'fulfilled'
          ? statusRes.value
          : (errors.push(`/api/status: ${statusRes.reason instanceof Error ? statusRes.reason.message : 'failed'}`), null);
      const nextSummary =
        summaryRes.status === 'fulfilled'
          ? summaryRes.value
          : (errors.push(`/api/dashboard/summary: ${summaryRes.reason instanceof Error ? summaryRes.reason.message : 'failed'}`), null);
      const nextCompliance =
        complianceRes.status === 'fulfilled'
          ? complianceRes.value
          : (errors.push(`/api/dashboard/compliance: ${complianceRes.reason instanceof Error ? complianceRes.reason.message : 'failed'}`), null);

      if (nextStatus) setStatus(nextStatus);
      if (nextSummary) setSummary(nextSummary);

      setScanResult({
        status: nextStatus,
        summary: nextSummary,
        compliance: nextCompliance,
        errors,
        scannedAtUtc: new Date().toISOString(),
      });
      setIsScanResultOpen(true);
    } finally {
      setIsScanning(false);
    }
  };

  if (!user) {
    return (
      <LoginPage
        onLoginSuccess={(loggedInUser) => setUser(loggedInUser)}
        lang={lang}
        onLanguageChange={handleLanguageChange}
      />
    );
  }

  return (
    <div className="flex min-h-screen bg-[var(--bg-ground)] text-[var(--ink-primary)] antialiased">
      <Sidebar
        activeTab={activeTab}
        onTabChange={handleTabChange}
        status={status}
        user={user}
        lang={lang}
        isMobileOpen={isMobileMenuOpen}
        onCloseMobile={() => setIsMobileMenuOpen(false)}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <Header
          activeTab={activeTab}
          status={status}
          telemetryError={telemetryError}
          onOpenSimulator={() => setIsSimulatorOpen(true)}
          onOpenDatasets={() => setIsDatasetOpen(true)}
          onOpenCyberRange={() => setIsCyberRangeOpen(true)}
          onExportAudit={handleExportAudit}
          onStartTour={() => setIsTourOpen(true)}
          onTriggerScan={handleTriggerScan}
          onLogout={handleLogout}
          isScanning={isScanning}
          lang={lang}
          onLanguageChange={handleLanguageChange}
          onToggleMobileMenu={() => setIsMobileMenuOpen(!isMobileMenuOpen)}
        />

        <main className="flex-1 min-w-0 px-3 sm:px-6 py-4 sm:py-5 pb-24 lg:pb-8 max-w-[1680px] w-full mx-auto">
          {telemetryError && (
            <div className="mb-5 px-3.5 py-2.5 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular">
              {lang === 'th' ? 'การเชื่อมต่อข้อมูลขัดข้อง: ' : 'Telemetry polling degraded: '}
              {telemetryError}
            </div>
          )}

          {activeTab === 'radar' && (
            <div className="space-y-5">
              <MetricCards summary={summary} status={status} lang={lang} />

              <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
                <div className="xl:col-span-7 min-w-0">
                  <LiveAttackFeed
                    events={liveEvents}
                    lang={lang}
                    onAnalyzeEvent={handleAnalyzeEventWithAi}
                    onCreateIncident={handleCreateIncidentFromLog}
                  />
                </div>
                <div className="xl:col-span-5 min-w-0 space-y-5">
                  <RealtimeChart dataPoints={chartData} lang={lang} />
                  <AttackGraphView data={attackGraph} lang={lang} compact />
                </div>
              </div>
            </div>
          )}

          {activeTab === 'explorer' && (
            <LogExplorerView
              lang={lang}
              onAnalyzeEvent={handleAnalyzeEventWithAi}
              onCreateIncident={handleCreateIncidentFromLog}
            />
          )}

          {activeTab === 'graph' && (
            <AttackGraphView
              data={attackGraph}
              onRefresh={() => siemApi.getAttackGraph(50).then((g) => setAttackGraph(g))}
              lang={lang}
            />
          )}

          {activeTab === 'incidents' && (
            <IncidentsView
              lang={lang}
              user={user}
              prefillEvent={selectedEventForIncident}
              onClearPrefillEvent={() => setSelectedEventForIncident(null)}
              onAnalyzeEvent={handleAnalyzeEventWithAi}
            />
          )}

          {activeTab === 'rules' && <SigmaRulesView />}

          {activeTab === 'decoders' && (
            <DecodersView lang={lang} onIngested={() => void fetchTelemetry()} />
          )}

          {activeTab === 'posture' && <PostureCveView lang={lang} status={status} />}

          {activeTab === 'agents' && <AgentsView lang={lang} user={user} />}

          {activeTab === 'ai' && (
            <AiThreatAnalyzerView
              lang={lang}
              user={user}
              preselectedEvent={selectedEventForAi}
              onClearPreselectedEvent={() => setSelectedEventForAi(null)}
              liveEvents={liveEvents}
              onRuleRegistered={() => void fetchTelemetry()}
            />
          )}

          {activeTab === 'compliance' && <ComplianceView />}

          {activeTab === 'deployment' && <DeploymentView lang={lang} />}

          {activeTab === 'settings' && (
            <SettingsView
              lang={lang}
              user={user}
              onSystemSettingsUpdated={() => void fetchTelemetry()}
            />
          )}
        </main>
      </div>

      <AttackSimulatorModal
        isOpen={isSimulatorOpen}
        onClose={() => setIsSimulatorOpen(false)}
        onAttackInjected={handleAttackInjected}
      />

      <DatasetManagerModal
        isOpen={isDatasetOpen}
        onClose={() => setIsDatasetOpen(false)}
        onDatasetChanged={handleDatasetChanged}
        lang={lang}
      />

      <CyberRangeModal
        isOpen={isCyberRangeOpen}
        onClose={() => setIsCyberRangeOpen(false)}
        lang={lang}
      />

      <ScanResultModal
        isOpen={isScanResultOpen}
        onClose={() => setIsScanResultOpen(false)}
        scanResult={scanResult}
        lang={lang}
      />

      <CyberNotificationModal
        notification={notification}
        onClose={() => setNotification((prev) => ({ ...prev, isOpen: false }))}
      />

      <GuidedTour
        isOpen={isTourOpen}
        onClose={() => setIsTourOpen(false)}
        activeTab={activeTab}
        onNavigateTab={handleTabChange}
        lang={lang}
      />

      <MobileBottomNav
        activeTab={activeTab}
        onTabChange={handleTabChange}
        onOpenSimulator={() => setIsSimulatorOpen(true)}
        lang={lang}
      />
    </div>
  );
};

export default App;
