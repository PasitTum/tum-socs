// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

import type { ActiveTab } from '../components/layout/Sidebar';
import type { UserProfile } from '../types/auth';

export const PERMISSIONS = {
  RADAR_READ: 'radar:read',
  LOGS_READ: 'logs:read',
  LOGS_INGEST: 'logs:ingest',
  INCIDENTS_READ: 'incidents:read',
  INCIDENTS_WRITE: 'incidents:write',
  INCIDENTS_DELETE: 'incidents:delete',
  RULES_READ: 'rules:read',
  RULES_WRITE: 'rules:write',
  DECODERS_READ: 'decoders:read',
  POSTURE_READ: 'posture:read',
  POSTURE_SCAN: 'posture:scan',
  AGENTS_READ: 'agents:read',
  AGENTS_MANAGE: 'agents:manage',
  AI_ANALYZE: 'ai:analyze',
  AI_CONFIGURE: 'ai:configure',
  COMPLIANCE_READ: 'compliance:read',
  COMPLIANCE_WRITE: 'compliance:write',
  AUDIT_READ: 'audit:read',
  DEPLOYMENT_READ: 'deployment:read',
  INFRA_OPERATE: 'infra:operate',
  USERS_MANAGE: 'users:manage',
  ALERTS_MANAGE: 'alerts:manage',
  SETTINGS_MANAGE: 'settings:manage',
} as const;

export type PermissionCode = (typeof PERMISSIONS)[keyof typeof PERMISSIONS];

export const ALL_PERMISSION_CODES: readonly PermissionCode[] = [
  PERMISSIONS.RADAR_READ,
  PERMISSIONS.LOGS_READ,
  PERMISSIONS.LOGS_INGEST,
  PERMISSIONS.INCIDENTS_READ,
  PERMISSIONS.INCIDENTS_WRITE,
  PERMISSIONS.INCIDENTS_DELETE,
  PERMISSIONS.RULES_READ,
  PERMISSIONS.RULES_WRITE,
  PERMISSIONS.DECODERS_READ,
  PERMISSIONS.POSTURE_READ,
  PERMISSIONS.POSTURE_SCAN,
  PERMISSIONS.AGENTS_READ,
  PERMISSIONS.AGENTS_MANAGE,
  PERMISSIONS.AI_ANALYZE,
  PERMISSIONS.AI_CONFIGURE,
  PERMISSIONS.COMPLIANCE_READ,
  PERMISSIONS.COMPLIANCE_WRITE,
  PERMISSIONS.AUDIT_READ,
  PERMISSIONS.DEPLOYMENT_READ,
  PERMISSIONS.INFRA_OPERATE,
  PERMISSIONS.USERS_MANAGE,
  PERMISSIONS.ALERTS_MANAGE,
  PERMISSIONS.SETTINGS_MANAGE,
];

export interface PermissionMeta {
  code: PermissionCode;
  moduleKey: string;
  moduleTh: string;
  moduleEn: string;
  nameTh: string;
  nameEn: string;
  descriptionTh: string;
  descriptionEn: string;
}

export const PERMISSION_CATALOG_META: readonly PermissionMeta[] = [
  {
    code: PERMISSIONS.RADAR_READ,
    moduleKey: 'monitoring',
    moduleTh: 'เฝ้าระวังและกระแสข้อมูล (Monitoring)',
    moduleEn: 'Monitoring & Telemetry',
    nameTh: 'ดูเรดาร์ภัยคุกคามและกราฟการโจมตี',
    nameEn: 'View Threat Radar & Attack Graph',
    descriptionTh: 'เข้าถึงแดชบอร์ดภาพรวม ดัชนีความเสี่ยง และกราฟเชื่อมโยงการโจมตี',
    descriptionEn: 'Access live threat radar dashboard, risk telemetry, and correlated attack graph.',
  },
  {
    code: PERMISSIONS.LOGS_READ,
    moduleKey: 'monitoring',
    moduleTh: 'เฝ้าระวังและกระแสข้อมูล (Monitoring)',
    moduleEn: 'Monitoring & Telemetry',
    nameTh: 'สืบค้นและอ่าน Log พยานหลักฐาน',
    nameEn: 'Query & Read Forensic Logs',
    descriptionTh: 'ค้นหา Log ย้อนหลังและตรวจสอบแฮชสายโซ่ SHA-256 WORM',
    descriptionEn: 'Search historical logs and inspect sanitized payloads and WORM hashes.',
  },
  {
    code: PERMISSIONS.LOGS_INGEST,
    moduleKey: 'monitoring',
    moduleTh: 'เฝ้าระวังและกระแสข้อมูล (Monitoring)',
    moduleEn: 'Monitoring & Telemetry',
    nameTh: 'นำเข้า Log และทดสอบจำลองเหตุการณ์',
    nameEn: 'Ingest Logs & Run Simulations',
    descriptionTh: 'ส่ง Raw Logs แบบชุด โหลดชุดข้อมูลทดสอบ หรือยิง Red-Team Simulator',
    descriptionEn: 'Batch-ingest raw logs, load threat datasets, and run Red-Team attack simulations.',
  },
  {
    code: PERMISSIONS.INCIDENTS_READ,
    moduleKey: 'incidents',
    moduleTh: 'จัดการเคสเหตุการณ์ (Incidents)',
    moduleEn: 'Incident Response',
    nameTh: 'ดูรายการเคสเหตุการณ์ความมั่นคง',
    nameEn: 'View Security Incidents',
    descriptionTh: 'อ่านรายละเอียดเคส ไทม์ไลน์ และบันทึกการสืบสวน',
    descriptionEn: 'Inspect security incident cases, timelines, and forensic notes.',
  },
  {
    code: PERMISSIONS.INCIDENTS_WRITE,
    moduleKey: 'incidents',
    moduleTh: 'จัดการเคสเหตุการณ์ (Incidents)',
    moduleEn: 'Incident Response',
    nameTh: 'สร้างและอัปเดตเคสเหตุการณ์',
    nameEn: 'Create & Triage Incidents',
    descriptionTh: 'เปิดเคสใหม่ เปลี่ยนสถานะ มอบหมายผู้รับผิดชอบ และเพิ่มบันทึกสืบสวน',
    descriptionEn: 'Open new cases, update triage status/assignee, and append investigation notes.',
  },
  {
    code: PERMISSIONS.INCIDENTS_DELETE,
    moduleKey: 'incidents',
    moduleTh: 'จัดการเคสเหตุการณ์ (Incidents)',
    moduleEn: 'Incident Response',
    nameTh: 'ลบเคสเหตุการณ์ถาวร',
    nameEn: 'Delete Incidents',
    descriptionTh: 'ลบรายการเคสเหตุการณ์ออกจากคิวการจัดการ',
    descriptionEn: 'Permanently delete incident records from the triage queue.',
  },
  {
    code: PERMISSIONS.RULES_READ,
    moduleKey: 'detection',
    moduleTh: 'กฎตรวจจับและตัวถอดรหัส (Detection)',
    moduleEn: 'Detection & Parsing',
    nameTh: 'ดูคลังกฎ Sigma และทดสอบ Sandbox',
    nameEn: 'View Detection Rules & Sandbox',
    descriptionTh: 'ตรวจสอบกฎตรวจจับที่ใช้งานอยู่ ส่งออกรายการ และทดสอบ Log Sandbox',
    descriptionEn: 'Browse active Sigma rules, export rule sets, and run dry-run rule sandbox tests.',
  },
  {
    code: PERMISSIONS.RULES_WRITE,
    moduleKey: 'detection',
    moduleTh: 'กฎตรวจจับและตัวถอดรหัส (Detection)',
    moduleEn: 'Detection & Parsing',
    nameTh: 'สร้าง แก้ไข เปิด/ปิด และลบกฎตรวจจับ',
    nameEn: 'Author, Toggle & Delete Rules',
    descriptionTh: 'คอมไพล์กฎ YAML นำเข้าชุดกฎ (.yml/.json/.zip) เปิด/ปิด และลบกฎ',
    descriptionEn: 'Compile YAML rules, batch-import rule packs, toggle rule states, and delete rules.',
  },
  {
    code: PERMISSIONS.DECODERS_READ,
    moduleKey: 'detection',
    moduleTh: 'กฎตรวจจับและตัวถอดรหัส (Detection)',
    moduleEn: 'Detection & Parsing',
    nameTh: 'ดูคลังตัวถอดรหัสและทดสอบ Parse',
    nameEn: 'View Log Decoders & Dry-Run Parse',
    descriptionTh: 'ตรวจสอบลำดับ Decoder และทดสอบถอดรหัส Raw Log แบบไม่บันทึกลงดิสก์',
    descriptionEn: 'Inspect registered decoder chains and test raw log parsing without persistence.',
  },
  {
    code: PERMISSIONS.POSTURE_READ,
    moduleKey: 'posture',
    moduleTh: 'ความแข็งแกร่งระบบ & Agents (Posture)',
    moduleEn: 'Posture & Endpoint Fleet',
    nameTh: 'ดูผลประเมิน SCA Baseline',
    nameEn: 'View SCA Baseline Posture',
    descriptionTh: 'ดูคะแนนความแข็งแกร่งของโฮสต์และผลการตรวจมาตรฐานความปลอดภัย',
    descriptionEn: 'Review host hardening baseline checks, compliance scores, and remediations.',
  },
  {
    code: PERMISSIONS.POSTURE_SCAN,
    moduleKey: 'posture',
    moduleTh: 'ความแข็งแกร่งระบบ & Agents (Posture)',
    moduleEn: 'Posture & Endpoint Fleet',
    nameTh: 'สั่งสแกนช่องโหว่ CVE (OSV.dev)',
    nameEn: 'Run Live CVE Scans (OSV.dev)',
    descriptionTh: 'ส่งรายการแพ็กเกจเพื่อตรวจสอบช่องโหว่ CVE แบบสดผ่าน OSV.dev API',
    descriptionEn: 'Submit package coordinates for live vulnerability correlation via OSV.dev.',
  },
  {
    code: PERMISSIONS.AGENTS_READ,
    moduleKey: 'posture',
    moduleTh: 'ความแข็งแกร่งระบบ & Agents (Posture)',
    moduleEn: 'Posture & Endpoint Fleet',
    nameTh: 'ดูรายการ Endpoint Agents',
    nameEn: 'View Endpoint Agent Fleet',
    descriptionTh: 'ตรวจสอบสถานะ Heartbeat และการใช้ทรัพยากรของเครื่องปลายทาง',
    descriptionEn: 'Monitor registered endpoint agents, heartbeat freshness, and host metrics.',
  },
  {
    code: PERMISSIONS.AGENTS_MANAGE,
    moduleKey: 'posture',
    moduleTh: 'ความแข็งแกร่งระบบ & Agents (Posture)',
    moduleEn: 'Posture & Endpoint Fleet',
    nameTh: 'ลงทะเบียนและเพิกถอน Endpoint Agents',
    nameEn: 'Enroll & Revoke Agents',
    descriptionTh: 'ออก Token ลงทะเบียนเครื่องใหม่และเพิกถอนสิทธิ์ Agent ที่เชื่อมต่อ',
    descriptionEn: 'Issue one-time enrollment tokens and revoke endpoint agent credentials.',
  },
  {
    code: PERMISSIONS.AI_ANALYZE,
    moduleKey: 'ai',
    moduleTh: 'วิเคราะห์ภัยคุกคามด้วย AI (AI Ops)',
    moduleEn: 'AI Threat Intelligence',
    nameTh: 'สั่งวิเคราะห์ภัยคุกคามด้วย AI',
    nameEn: 'Run AI Threat Analysis',
    descriptionTh: 'ส่งเหตุการณ์ที่ตัดกำบัง PII แล้วให้โมเดล AI วิเคราะห์และสรุปแนวทางรับมือ',
    descriptionEn: 'Execute batch or single-event threat analysis using the configured AI model.',
  },
  {
    code: PERMISSIONS.AI_CONFIGURE,
    moduleKey: 'ai',
    moduleTh: 'วิเคราะห์ภัยคุกคามด้วย AI (AI Ops)',
    moduleEn: 'AI Threat Intelligence',
    nameTh: 'ตั้งค่า AI Model Provider & API Key',
    nameEn: 'Configure AI Model Provider',
    descriptionTh: 'กำหนดปลายทาง Ollama / Cloud LLM จัดการ API Key และทดสอบการเชื่อมต่อ',
    descriptionEn: 'Manage Local/Cloud LLM endpoints, credentials, parameters, and connectivity tests.',
  },
  {
    code: PERMISSIONS.COMPLIANCE_READ,
    moduleKey: 'compliance',
    moduleTh: 'พยานหลักฐานกฎหมาย ม.26 & PDPA',
    moduleEn: 'Compliance & Legal Custody',
    nameTh: 'ดูรายงาน ม.26 ส่งออกหลักฐาน & ทดสอบ PDPA',
    nameEn: 'View Audit Reports & Verify WORM',
    descriptionTh: 'ตรวจสอบสายโซ่ WORM ส่งออกรายงานตรวจสอบ และทดสอบ PDPA Sandbox',
    descriptionEn: 'Audit Thai CCA Sec. 26 status, verify WORM hashes, export evidence, and test PDPA masking.',
  },
  {
    code: PERMISSIONS.COMPLIANCE_WRITE,
    moduleKey: 'compliance',
    moduleTh: 'พยานหลักฐานกฎหมาย ม.26 & PDPA',
    moduleEn: 'Compliance & Legal Custody',
    nameTh: 'แก้ไขนโยบาย PDPA และระยะเวลาจัดเก็บ WORM',
    nameEn: 'Modify PDPA & Retention Policy',
    descriptionTh: 'เปิด/ปิดกฎปิดบังข้อมูลส่วนบุคคล 7 ประเภท ปรับวันจัดเก็บ WORM และ NTP',
    descriptionEn: 'Update PII redaction rules, WORM retention thresholds, and NTP time source settings.',
  },
  {
    code: PERMISSIONS.AUDIT_READ,
    moduleKey: 'compliance',
    moduleTh: 'พยานหลักฐานกฎหมาย ม.26 & PDPA',
    moduleEn: 'Compliance & Legal Custody',
    nameTh: 'ตรวจสอบบันทึกการใช้งานระบบเว็บและ API (Web Audit Log)',
    nameEn: 'Inspect Web Usage & API Audit Trail',
    descriptionTh: 'สืบค้นและส่งออกบันทึกการใช้งานเว็บ การเข้าสู่ระบบ และการปฏิเสธสิทธิ์ของเจ้าหน้าที่ทั้งหมด',
    descriptionEn: 'Query and export hash-chained operator web actions, logins, and access denials.',
  },
  {
    code: PERMISSIONS.DEPLOYMENT_READ,
    moduleKey: 'infrastructure',
    moduleTh: 'ติดตั้งและปฏิบัติการโครงสร้างพื้นฐาน',
    moduleEn: 'Deployment & Infrastructure',
    nameTh: 'ดูตัวช่วยติดตั้งและสถานะโฮสต์',
    nameEn: 'View Deployment Blueprints & Hosts',
    descriptionTh: 'สร้างไฟล์ Docker/K8s ดาวน์โหลดชุดติดตั้ง และดูสถานะเครื่องเซิร์ฟเวอร์',
    descriptionEn: 'Generate Docker/Kubernetes manifests, download bundles, and observe host metrics.',
  },
  {
    code: PERMISSIONS.INFRA_OPERATE,
    moduleKey: 'infrastructure',
    moduleTh: 'ติดตั้งและปฏิบัติการโครงสร้างพื้นฐาน',
    moduleEn: 'Deployment & Infrastructure',
    nameTh: 'สั่งสเกลคลาวด์ Cyber Range และรันคำสั่งโฮสต์',
    nameEn: 'Operate Scaling, Cyber Range & Host Cmds',
    descriptionTh: 'ควบคุม Surge Mode สเกล K8s/AWS เปิด Cyber Range และรันคำสั่งตรวจสอบโฮสต์',
    descriptionEn: 'Toggle surge governor, scale Kubernetes/AWS, launch Cyber Range, and execute host diagnostics.',
  },
  {
    code: PERMISSIONS.USERS_MANAGE,
    moduleKey: 'admin',
    moduleTh: 'ผู้ดูแลระบบและความปลอดภัย (Admin)',
    moduleEn: 'Administration & Identity',
    nameTh: 'จัดการบัญชีผู้ใช้ บทบาท และ Permission Matrix',
    nameEn: 'Manage Users & RBAC Permissions',
    descriptionTh: 'สร้าง แก้ไข ระงับ ลบบัญชีผู้ใช้ และกำหนดสิทธิ์รายโมดูล',
    descriptionEn: 'Create, edit, disable, delete accounts, and customize granular user permissions.',
  },
  {
    code: PERMISSIONS.ALERTS_MANAGE,
    moduleKey: 'admin',
    moduleTh: 'ผู้ดูแลระบบและความปลอดภัย (Admin)',
    moduleEn: 'Administration & Identity',
    nameTh: 'จัดการช่องทางแจ้งเตือนภายนอก (Webhooks)',
    nameEn: 'Manage Alert Channels',
    descriptionTh: 'เพิ่ม แก้ไข ทดสอบ และลบช่องทางแจ้งเตือน Discord / Slack / Webhook',
    descriptionEn: 'Create, test, toggle, and delete outbound Discord, Slack, and webhook alert channels.',
  },
  {
    code: PERMISSIONS.SETTINGS_MANAGE,
    moduleKey: 'admin',
    moduleTh: 'ผู้ดูแลระบบและความปลอดภัย (Admin)',
    moduleEn: 'Administration & Identity',
    nameTh: 'ตั้งค่าระบบ เอนจิน และ OAuth 2.0 / OIDC SSO',
    nameEn: 'Manage System Config & OIDC SSO',
    descriptionTh: 'แก้ไขพารามิเตอร์รันไทม์ โหมดป้องกัน และตั้งค่า Enterprise OIDC IdP',
    descriptionEn: 'Configure runtime SIEM engine settings, defense mode, and External OIDC SSO providers.',
  },
];

export const PERMISSION_META_MAP: Record<string, PermissionMeta> = Object.fromEntries(
  PERMISSION_CATALOG_META.map((item) => [item.code, item])
);

export const DEFAULT_ROLE_PRESETS: Record<string, PermissionCode[]> = {
  Administrator: [...ALL_PERMISSION_CODES],
  SOCAnalyst: [
    PERMISSIONS.RADAR_READ,
    PERMISSIONS.LOGS_READ,
    PERMISSIONS.LOGS_INGEST,
    PERMISSIONS.INCIDENTS_READ,
    PERMISSIONS.INCIDENTS_WRITE,
    PERMISSIONS.RULES_READ,
    PERMISSIONS.RULES_WRITE,
    PERMISSIONS.DECODERS_READ,
    PERMISSIONS.POSTURE_READ,
    PERMISSIONS.POSTURE_SCAN,
    PERMISSIONS.AGENTS_READ,
    PERMISSIONS.AI_ANALYZE,
    PERMISSIONS.COMPLIANCE_READ,
    PERMISSIONS.DEPLOYMENT_READ,
  ],
  ComplianceAuditor: [
    PERMISSIONS.RADAR_READ,
    PERMISSIONS.LOGS_READ,
    PERMISSIONS.INCIDENTS_READ,
    PERMISSIONS.RULES_READ,
    PERMISSIONS.POSTURE_READ,
    PERMISSIONS.COMPLIANCE_READ,
    PERMISSIONS.AUDIT_READ,
  ],
};

export const TAB_ORDER: readonly ActiveTab[] = [
  'radar',
  'hunting',
  'explorer',
  'graph',
  'mitre',
  'incidents',
  'rules',
  'decoders',
  'posture',
  'agents',
  'fim',
  'ai',
  'compliance',
  'audit',
  'deployment',
  'integrations',
  'settings',
];

export const SETTINGS_REQUIRED_PERMISSIONS: readonly PermissionCode[] = [
  PERMISSIONS.USERS_MANAGE,
  PERMISSIONS.ALERTS_MANAGE,
  PERMISSIONS.SETTINGS_MANAGE,
];

export function getEffectivePermissions(user: UserProfile | null): string[] {
  if (!user) return [];
  if (Array.isArray(user.permissions)) {
    return user.permissions;
  }
  const preset = DEFAULT_ROLE_PRESETS[user.role];
  return preset ? [...preset] : [];
}

export function hasPermission(user: UserProfile | null, permission: PermissionCode | string): boolean {
  if (!user) return false;
  const perms = getEffectivePermissions(user);
  return perms.includes(permission);
}

export function hasAnyPermission(
  user: UserProfile | null,
  permissions: readonly (PermissionCode | string)[]
): boolean {
  if (!user || permissions.length === 0) return false;
  const perms = getEffectivePermissions(user);
  return permissions.some((p) => perms.includes(p));
}

export function getRequiredPermissionForTab(tab: ActiveTab): PermissionCode | readonly PermissionCode[] {
  switch (tab) {
    case 'radar':
    case 'hunting':
    case 'graph':
      return PERMISSIONS.RADAR_READ;
    case 'mitre':
      return PERMISSIONS.RULES_READ;
    case 'explorer':
      return PERMISSIONS.LOGS_READ;
    case 'incidents':
      return PERMISSIONS.INCIDENTS_READ;
    case 'rules':
      return PERMISSIONS.RULES_READ;
    case 'decoders':
      return PERMISSIONS.DECODERS_READ;
    case 'posture':
      return PERMISSIONS.POSTURE_READ;
    case 'agents':
    case 'fim':
      return PERMISSIONS.AGENTS_READ;
    case 'ai':
      return PERMISSIONS.AI_ANALYZE;
    case 'compliance':
      return PERMISSIONS.COMPLIANCE_READ;
    case 'audit':
      return PERMISSIONS.AUDIT_READ;
    case 'deployment':
    case 'integrations':
      return PERMISSIONS.DEPLOYMENT_READ;
    case 'settings':
      return SETTINGS_REQUIRED_PERMISSIONS;
  }
}

export function canAccessTab(user: UserProfile | null, tab: ActiveTab): boolean {
  const req = getRequiredPermissionForTab(tab);
  if (typeof req === 'string') {
    return hasPermission(user, req);
  }
  return hasAnyPermission(user, req);
}

export function getFirstAllowedTab(user: UserProfile | null): ActiveTab | null {
  for (const tab of TAB_ORDER) {
    if (canAccessTab(user, tab)) {
      return tab;
    }
  }
  return null;
}

export function formatRequiredPermissions(tab: ActiveTab): string[] {
  const req = getRequiredPermissionForTab(tab);
  return typeof req === 'string' ? [req] : [...req];
}
