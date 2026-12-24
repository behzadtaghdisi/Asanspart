export type Scope = 'none' | 'own' | 'subtree' | 'all';
export type Permissions = Record<string, Scope>;
export type UserStatus = 'active' | 'disabled' | 'limited' | 'expired' | 'on_hold';

export interface Limits {
  poolMode?: 'allocation' | 'usage';
  onExhaustion?: 'block_new' | 'suspend_users';
  refunds?: boolean;
  trafficMultiplier?: number;
  maxUsers?: number;
  maxActiveUsers?: number;
  maxOnlineUsers?: number;
  maxUsersPerHour?: number;
  maxUsersPerDay?: number;
  maxAllocPerDayBytes?: number;
  maxSubAccounts?: number;
  maxSubLevels?: number;
  minTrafficBytes?: number;
  maxTrafficBytes?: number;
  minDays?: number;
  maxDays?: number;
  maxDevices?: number;
  maxIps?: number;
  maxSpeedMbps?: number;
  maxResetsPerUser?: number;
  allowUnlimitedTraffic?: boolean;
  allowUnlimitedDays?: boolean;
  allowOnHold?: boolean;
  groups?: number[];
  requireGroup?: boolean;
  plans?: number[];
  plansOnly?: boolean;
  usernamePrefix?: string;
  usernamePattern?: string;
}

export interface Admin {
  id: number;
  username: string;
  isOwner: boolean;
  roleId?: number;
  roleName?: string;
  parentId?: number;
  enabled: boolean;
  expireAt?: string;
  pool?: { totalBytes: number; usedBytes: number };
  limits: Limits;
  state: 'active' | 'disabled' | 'expired' | 'exhausted';
  totpEnabled: boolean;
  note: string;
  lastLoginAt?: string;
  createdAt: string;
  userCount: number;
}

export interface Me {
  account: Admin;
  effective: Limits & { patterns?: string[] };
  permissions: Permissions;
  blockedBy?: string;
  activeUsers: number;
  subAccounts: number;
  via: string;
  subPath: string;
  subBase?: string;
  version: string;
  branding?: Branding;
}

export interface Branding {
  name?: string;
  logo?: string;
  from?: number;
  own: boolean;
  reseller?: boolean;
}

export interface User {
  id: number;
  username: string;
  ownerId: number;
  ownerName: string;
  enabled: boolean;
  status: UserStatus;
  subToken: string;
  vlessUuid: string;
  trojanPassword: string;
  ssPassword: string;
  trafficLimitBytes: number;
  trafficUsedBytes: number;
  lifetimeUsedBytes: number;
  resetStrategy: string;
  resetIntervalDays?: number;
  lastResetAt?: string;
  expireAt?: string;
  holdDays?: number;
  firstUsedAt?: string;
  deviceLimit: number;
  ipLimit: number;
  speedDownMbps: number;
  speedUpMbps: number;
  planId?: number;
  nextPlanId?: number;
  /** a next plan set by hand (traffic and days) instead of nextPlanId */
  nextPlan?: { trafficLimitBytes: number; durationDays: number; startOnFirstUse?: boolean };
  allocatedBytes: number;
  resetCount: number;
  note: string;
  tags: string[];
  telegramId?: number;
  email: string;
  nextResetAt?: string;
  subRevokedAt?: string;
  lastOnlineAt?: string;
  ipLimitHits: number;
  ipLimitHitAt?: string;
  createdAt: string;
  updatedAt: string;
  groupIds: number[];
}

export interface List<T> {
  items: T[];
  total: number;
}

export interface Group {
  id: number;
  name: string;
  note: string;
  allInbounds: boolean;
  enabled: boolean;
  userCount: number;
  createdAt: string;
  inboundIds: number[];
}

export interface Plan {
  id: number;
  name: string;
  trafficLimitBytes: number;
  durationDays: number;
  startOnFirstUse: boolean;
  deviceLimit: number;
  ipLimit: number;
  speedDownMbps: number;
  speedUpMbps: number;
  resetStrategy: string;
  resetIntervalDays?: number;
  groupIds: number[];
  sortOrder: number;
  available: boolean;
  note: string;
  userCount: number;
  createdAt: string;
}

export interface Role {
  id: number;
  name: string;
  builtin: boolean;
  permissions: Permissions;
  limits: Limits;
  accounts: number;
  createdAt: string;
}

export interface Inbound {
  id: number;
  profileId: number;
  profileName: string;
  tag: string;
  protocol: string;
  port: number;
  network: string;
  security: string;
  flow?: string;
}

export interface Profile {
  id: number;
  name: string;
  config: unknown;
  inbounds: Inbound[];
  nodeCount: number;
  createdAt: string;
}

export interface Node {
  id: number;
  name: string;
  address: string;
  apiPort: number;
  country: string;
  trafficMultiplier: number;
  enabled: boolean;
  profileId?: number;
  inboundIds: number[];
  note: string;
  sortOrder: number;
  connected: boolean;
  lastSeenAt?: string;
  lastError?: string;
  xrayVersion?: string;
  nodeVersion?: string;
  trafficUpBytes: number;
  trafficDownBytes: number;
  onlineUsers: number;
  createdAt: string;
  system?: SysInfo;
  managed: boolean;
  stopped: boolean;
  psiphon?: PsiphonStatus[];
  cores?: NodeCores;
}

export interface NodeCores {
  wireguard: { builtIn: boolean; running?: string[] };
  openvpn: { installed: boolean; installing?: boolean; removing?: boolean; version?: string; running?: string[]; error?: string };
  singbox?: { installed: boolean; installing?: boolean; removing?: boolean; version?: string; running?: boolean; inbounds?: string[]; error?: string };
}

/** CoreVersions is what nodes are compared with (GET /api/cores/versions). */
export interface CoreVersions {
  panel: string;
  xray: string;
  latest?: string;
  singbox?: string;
}

export interface Host {
  id: number;
  inboundId: number;
  remark: string;
  address: string;
  port: number;
  sni: string;
  hostHeader: string;
  path: string;
  alpn: string;
  fingerprint: string;
  allowInsecure: boolean;
  /** '' keeps the inbound's security; 'tls' or 'none' override it. */
  security: '' | 'tls' | 'none';
  enabled: boolean;
  sortOrder: number;
}

export interface AuditEntry {
  id: number;
  at: string;
  adminId?: number;
  adminName: string;
  action: string;
  targetType?: string;
  targetId?: string;
  targetName?: string;
  details?: unknown;
  ip?: string;
  via?: string;
}

export interface LedgerEntry {
  id: number;
  at: string;
  kind: string;
  bytes: number;
  userId?: number;
  username?: string;
  actorId?: number;
  note?: string;
}

export interface Session {
  id: number;
  ip: string;
  userAgent: string;
  createdAt: string;
  lastSeenAt: string;
  current: boolean;
}

export interface ApiToken {
  id: number;
  name: string;
  prefix: string;
  scopes?: Permissions;
  allowedIps: string[];
  expiresAt?: string;
  lastUsedAt?: string;
  createdAt: string;
}

export interface SysInfo {
  hostname: string;
  os?: string;
  kernel?: string;
  arch: string;
  cores: number;
  cpuPercent: number;
  /** Time the host gave to other virtual servers. */
  cpuStealPercent?: number;
  topProcesses?: { name: string; cpuPercent: number }[];
  memTotalBytes: number;
  memUsedBytes: number;
  swapTotalBytes: number;
  swapUsedBytes: number;
  diskTotalBytes: number;
  diskUsedBytes: number;
  load1: number;
  load5: number;
  load15: number;
  uptimeSeconds: number;
  netRxBytes: number;
  netTxBytes: number;
  netRxRate: number;
  netTxRate: number;
}

export interface Asset {
  name: string;
  sha256: string;
  sizeBytes: number;
  updatedAt: string;
}

export interface SubSettings {
  title: string;
  updateHours: number;
  announce: string;
  announceAsConfig: boolean;
  supportUrl: string;
  webPageUrl: string;
  page: boolean;
  pageNote: string;
  pageLang: 'fa' | 'en';
  remarkPrefix: string;
  remarkTemplate: string;
  requireHwid?: boolean;
  /** path of new subscription links; '' uses the config file's */
  linkPath?: string;
  /** more paths that also serve subscriptions */
  extraPaths?: string[] | null;
  /** what users see instead of their configs; empty ones use the defaults */
  messages?: SubMessages;
}

export interface SubMessages {
  disabled?: string;
  expired?: string;
  limited?: string;
  paused?: string;
  deviceLimit?: string;
  noDeviceId?: string;
}

export interface Dashboard {
  server?: SysInfo;
  users: {
    total: number;
    active: number;
    disabled: number;
    limited: number;
    expired: number;
    onHold: number;
    online: number;
    expiringSoon: number;
    lowTraffic: number;
  };
  trafficUsedBytes: number;
  lifetimeUsedBytes: number;
  daily: { day: string; upBytes: number; downBytes: number }[];
  nodes?: { total: number; connected: number; disabled: number; onlineUsers: number; upBytes: number; downBytes: number };
  onlineWindowSeconds: number;
  expiringSoonDays: number;
}

export interface NodeSetup {
  setupKey: string;
  command: string;
  panelIps: string[];
}

export interface TemplateVariable {
  name: string;
  fa: string;
  en: string;
  example: string;
  perLink?: boolean;
  emoji: string;
  group: string;
}

export interface PsiphonStatus {
  country: string;
  port: number;
  state: 'downloading' | 'connecting' | 'connected' | 'failed' | 'unsupported';
  since: string;
  error?: string;
}

export interface Certificate {
  id: number;
  name: string;
  domains: string[];
  method: 'http' | 'dns-cloudflare' | 'dns-arvan' | 'upload' | 'self-signed';
  nodeId?: number;
  email: string;
  hasToken: boolean;
  notAfter?: string;
  issuer: string;
  autoRenew: boolean;
  status: 'pending' | 'issuing' | 'valid' | 'failed';
  lastError?: string;
  log?: string;
  issuedAt?: string;
  createdAt: string;
  usedBy: string[];
  sha256?: string;
  selfSigned: boolean;
}

export interface TLSInfo {
  settings: { panelCertId?: number; subCertId?: number };
  panelTls: boolean;
  subTls: boolean;
  subListen: boolean;
}

export interface UserConnection {
  nodeId: number;
  nodeName?: string;
  ips: string[];
}

export interface LimitSettings {
  exact: boolean;
}

export interface Device {
  id: number;
  hwid: string;
  platform: string;
  osVersion: string;
  model: string;
  userAgent: string;
  ip: string;
  firstSeen: string;
  lastSeen: string;
}
