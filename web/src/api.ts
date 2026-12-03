// Thin client over the edged REST API.
//
// The CSRF token is threaded through automatically: the server hands it back on
// login and /api/me, and every mutating request echoes it in the X-CSRF-Token
// header. The session cookie is sent by the browser; nothing here touches it,
// which is the point of it being HttpOnly.

export type Role = "viewer" | "editor" | "admin";

export interface Me {
  username: string;
  role: Role;
  csrfToken: string;
  hasTOTP: boolean;
  mustChangePassword: boolean;
  clientIp?: string;
  setupPending?: boolean;
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

let csrfToken = "";
export function setCSRF(token: string) {
  csrfToken = token;
}

// A session can end server-side while the SPA still thinks it is signed in —
// most visibly when edged restarts and drops its in-memory sessions. Any
// authenticated request then 401s. This hook lets the auth layer react (clear
// the identity, which sends the router to the login screen) instead of leaving
// the user on a dead page.
let onUnauthorized: (() => void) | null = null;
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn;
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && method !== "HEAD" && csrfToken) {
    headers["X-CSRF-Token"] = csrfToken;
  }

  const res = await fetch(path, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    credentials: "same-origin",
    // No Cache-Control comes back from edged, so without this the browser may
    // serve a stale GET from its heuristic cache — most visibly the status strip
    // showing an old protection level after it was just changed. Always revalidate.
    cache: "no-store",
  });

  const text = await res.text();
  const data = text ? JSON.parse(text) : null;

  if (!res.ok) {
    // A 401 on anything but the login call itself means the session is gone.
    // Signal the auth layer so it can drop the identity and redirect.
    if (res.status === 401 && path !== "/api/login" && onUnauthorized) {
      onUnauthorized();
    }
    const msg = data && data.error ? data.error : `HTTP ${res.status}`;
    throw new ApiError(res.status, msg);
  }
  return data as T;
}

export const api = {
  get: <T>(p: string) => request<T>("GET", p),
  post: <T>(p: string, b?: unknown) => request<T>("POST", p, b ?? {}),
  put: <T>(p: string, b?: unknown) => request<T>("PUT", p, b ?? {}),
  patch: <T>(p: string, b?: unknown) => request<T>("PATCH", p, b ?? {}),
  del: <T>(p: string) => request<T>("DELETE", p),
};

// --- typed endpoints -------------------------------------------------------

export interface LoginResponse extends Partial<Me> {
  needTOTP?: boolean;
}

export const auth = {
  login: (username: string, password: string, totp?: string) =>
    api.post<LoginResponse>("/api/login", { username, password, totp }),
  logout: () => api.post("/api/logout"),
  me: () => api.get<Me>("/api/me"),
  changePassword: (current: string, next: string) =>
    api.post("/api/me/password", { current, new: next }),
  totpEnroll: () => api.post<{ secret: string; qrCode: string; uri: string }>("/api/me/totp/enroll"),
  totpConfirm: (secret: string, code: string, proof: { currentCode?: string; password?: string }) =>
    api.post("/api/me/totp/confirm", { secret, code, ...proof }),
};

export interface XDPStats {
  pktsTotal: number;
  pktsPassed: number;
  pktsDropped: number;
  wouldDrop: number;
  blocklistHit: number;
  synRate: number;
  udpRate: number;
  raknetInvalid: number;
  raknetValidated: number;
  ipv4: number;
  ipv6: number;
  nonIP: number;
}

export interface XDPConfig {
  enforce: boolean;
  dropUnlisted: boolean;
  samplePasses: boolean;
  synRate: number;
  synBurst: number;
  udpRate: number;
  udpBurst: number;
  sampleEvery: number;
}

export interface XDPStatus {
  config: XDPConfig;
  stats: XDPStats;
  dropRate: number;
  blocklistEntries: number;
}

export interface BlockEntry {
  Prefix: string;
  Expires: number;
  Reason: number;
  Expired: boolean;
}

export type PostureLevel = "dry-run" | "engaged" | "enforced" | "aggressive";

export interface PostureInfo {
  level: PostureLevel;
  label: string;
  description: string;
  tone: string; // info | ok | warn | bad — a colour hint for the UI
}

export interface PostureState {
  current: PostureLevel;
  levels: PostureInfo[];
}

// posture is the global protection level: one control that moves the whole edge
// from dry-run to dropping (XDP + sentry L7 + proposal autonomy at once).
export const posture = {
  get: () => api.get<PostureState>("/api/protection/level"),
  set: (level: PostureLevel) => api.put<PostureState>("/api/protection/level", { level }),
};

export const xdp = {
  status: () => api.get<XDPStatus>("/api/xdp/status"),
  setConfig: (c: Partial<XDPConfig>) => api.put<XDPConfig>("/api/xdp/config", c),
  blocklist: () => api.get<BlockEntry[]>("/api/xdp/blocklist"),
  block: (prefix: string, ttl?: string) => api.post("/api/xdp/blocklist", { prefix, ttl }),
  unblock: (prefix: string) => api.del(`/api/xdp/blocklist/${encodeURIComponent(prefix)}`),
};

export interface WGPeer {
  publicKey: string;
  endpoint?: string;
  allowedIPs: string[];
  lastHandshake?: string;
  rxBytes: number;
  txBytes: number;
  healthy: boolean;
  since?: number;
}
export interface WGDevice {
  name: string;
  publicKey: string;
  listenPort: number;
  peers: WGPeer[];
}
export const wg = {
  // Go serialises an empty peer list as null and a missing handshake as the
  // zero time; normalise both so callers see [] and undefined.
  devices: () =>
    api.get<WGDevice[] | null>("/api/wg/devices").then((ds) =>
      (ds ?? []).map((d) => ({
        ...d,
        peers: (d.peers ?? []).map((p) => ({
          ...p,
          lastHandshake: p.lastHandshake && !p.lastHandshake.startsWith("0001-") ? p.lastHandshake : undefined,
        })),
      })),
    ),
};

// WireGuard is managed by editing the real wg-quick .conf files as text. The
// .conf carries the interface private key, so every one of these is editor-only.
export const wgConfig = {
  list: () => api.get<string[]>("/api/wg/configs"),
  read: (name: string) => api.get<{ name: string; text: string }>(`/api/wg/configs/${encodeURIComponent(name)}`),
  write: (name: string, text: string) => api.put(`/api/wg/configs/${encodeURIComponent(name)}`, { text }),
  create: (name: string, text = "") =>
    api.post<{ status: string; publicKey: string }>("/api/wg/configs", { name, text }),
  remove: (name: string) => api.del(`/api/wg/configs/${encodeURIComponent(name)}`),
  // backend creates a tunnel for one backend and returns the backend's config, once.
  backend: (req: { name: string; address: string; address6?: string; port: number; endpoint: string; udpPorts?: number[] }) =>
    api.post<{ publicKey: string; backendAddress: string; backendAddress6?: string; backendConfig: string }>("/api/wg/backends", req),
};

export const setup = {
  done: () => api.post("/api/setup/done"),
};

export interface AuditEvent {
  time: string;
  user: string;
  action: string;
  outcome: string;
  detail?: string;
  target?: string;
  from?: string;
}
export const audit = {
  recent: (limit = 100) => api.get<AuditEvent[]>(`/api/audit?limit=${limit}`),
};

// Service-level fields are lower-cased (model.Service has json tags); the Node
// wrapper's fields are upper-cased (registry.Node has none). We edit only
// Services and pass the rest of the node through untouched.
export interface TLSConfig { mode: "" | "dns" | "certificate" | "internal"; dns?: string; certificate?: string }
export interface ServiceEndpoint {
  name: string;
  host: string;
  port: number;
  transport: string;
  tunnel?: string;
  proxyProtocol: boolean;
  https?: boolean;
  insecure?: boolean;
  weight?: number;
  health?: unknown;
}
export interface ServiceListen {
  address?: string;
  port: number;
}
export interface ServiceDef {
  name: string;
  enabled: boolean;
  protocol: string;
  listen: ServiceListen[];
  hostnames?: string[];
  endpoints: ServiceEndpoint[];
  policy?: string;
  offlineMessage?: string;
  tls?: TLSConfig;
}
export interface NodeTunnel { Interface: string; ListenPort: number; Address?: string; PublicKey?: string }
export interface NodeConfig {
  Services: ServiceDef[];
  Name?: string;
  WAN?: string;
  PublicAddrs?: string[] | null;
  Management?: { SSHPorts: number[] | null; AdminSources: string[] | null; OpenSSH: boolean };
  Tunnels?: NodeTunnel[] | null;
  WebPorts?: number[] | null;
  [k: string]: unknown; // Name, WAN, PublicAddrs, Management, Tunnels, GateProxy — passed through
}
export interface RenderedConfigs {
  sentry: string;
  gate: string;
  firewall: string;
  caddy?: string;
  errors?: Record<string, string>;
}

export const services = {
  node: () => api.get<NodeConfig>("/api/services"),
  update: (node: NodeConfig) => api.put<NodeConfig>("/api/services", node),
  updateNode: (node: NodeConfig) => api.put<NodeConfig>("/api/node", node),
  rendered: () => api.get<RenderedConfigs>("/api/services/rendered"),
  validate: () => api.post<{ ok: boolean; error?: string }>("/api/services/validate"),
  apply: () => api.post<{ restarted: string[]; reloaded?: string[]; at: string }>("/api/services/apply"),
  firewallApply: () => api.post<{ applied: boolean; unchanged: boolean; id?: string; deadline: string; window: string; remaining: number }>("/api/services/firewall/apply"),
  firewallConfirm: (id: string) => api.post<{ status: string }>("/api/services/firewall/confirm", { id }),
  firewallPending: () => api.get<{ pending: boolean; id?: string; deadline?: string; remaining?: number }>("/api/services/firewall/pending"),
  history: () => api.get<NodeVersion[]>("/api/services/history"),
  rollback: (id: string) => api.post<NodeConfig>("/api/services/rollback", { id }),
};

export interface NodeVersion {
  id: string;
  at: string;
  services: number;
}

export interface VersionInfo { version: string }
export const meta = {
  version: () => api.get<VersionInfo>("/api/version"),
};

export interface Sample { t: number; v: number }
export const metrics = {
  range: (series: string, minutes = 60) =>
    api.get<Sample[]>(`/api/metrics/range?series=${series}&minutes=${minutes}`),
};

export interface ServicePlayers { name: string; online: number; max: number; reachable: boolean }
export interface PlayerCount { online: number; max: number; services: ServicePlayers[] }
export const players = {
  count: () => api.get<PlayerCount>("/api/players"),
};

export interface Branding {
  name: string;
  accent: string;
  loginText: string;
  logo: string; // URL, empty without a logo
}

// Branding is public: the login page and favicon need it before sign-in.
export const branding = {
  get: () => api.get<Branding>("/api/branding"),
  set: (b: Pick<Branding, "name" | "accent" | "loginText">) => api.put<Branding>("/api/branding", b),
  async setLogo(file: Blob): Promise<Branding> {
    const res = await fetch("/api/branding/logo", {
      method: "PUT",
      headers: { "X-CSRF-Token": csrfToken, "Content-Type": "application/octet-stream" },
      body: file,
      credentials: "same-origin",
    });
    const data = await res.json().catch(() => null);
    if (!res.ok) throw new ApiError(res.status, data?.error ?? `HTTP ${res.status}`);
    return data as Branding;
  },
  clearLogo: () => api.del<Branding>("/api/branding/logo"),
};

export const alerts = {
  get: () => api.get<{ configured: boolean }>("/api/alerts"),
  set: (webhookUrl: string) => api.put("/api/alerts", { webhookUrl }),
};

// --- traffic analysis + proposals --------------------------------

export interface Talker {
  addr: string;
  packets: number;
  dropped: number;
  bytes: number;
  syns: number;
  dropRate: number;
}

export interface AnalysisSnapshot {
  time: string;
  window: number;
  windowPps: number;
  baselinePps: number;
  totalPackets: number;
  totalDropped: number;
  tracked: number;
  topTalkers: Talker[] | null;
  findings: Finding[] | null;
}

export interface Finding {
  id: string;
  kind: string;
  severity: "info" | "warning" | "critical";
  subject?: string;
  summary: string;
  evidence: Record<string, unknown>;
  observed: string;
  window: number;
  action?: { type: string; prefix: string; ttl: number; reason: string };
}

export const analysis = {
  snapshot: () => api.get<AnalysisSnapshot>("/api/analysis"),
};

export interface SamplingStatus {
  mode: string; // "baseline" | "deep" | "off"
  deep: boolean;
  sampleEvery: number;
  activeViewer: boolean;
  deepUntil?: string;
}

export const sampling = {
  status: () => api.get<SamplingStatus>("/api/sampling"),
  deep: () => api.post<SamplingStatus>("/api/sampling/deep-capture"),
};

export type ProposalState = "pending" | "applied" | "rejected" | "rolled_back" | "expired";

export interface Proposal {
  id: string;
  kind: string;
  severity: "info" | "warning" | "critical";
  prefix: string;
  ttl: string;
  reason: string;
  summary: string;
  evidence: Record<string, unknown>;
  state: ProposalState;
  created: string;
  updated: string;
  lastSeen: string;
  seen: number;
  decidedBy?: string;
  note?: string;
  appliedAt?: string;
}

export const proposals = {
  list: () => api.get<Proposal[]>("/api/proposals"),
  approve: (id: string) => api.post<Proposal>(`/api/proposals/${encodeURIComponent(id)}/approve`),
  reject: (id: string, note?: string) => api.post<Proposal>(`/api/proposals/${encodeURIComponent(id)}/reject`, note ? { note } : {}),
  rollback: (id: string) => api.post<Proposal>(`/api/proposals/${encodeURIComponent(id)}/rollback`),
};

// --- user management (admin) -----------------------------------------------

export interface UserAccount {
  username: string;
  role: Role;
  hasTOTP: boolean;
  disabled: boolean;
  mustChangePassword: boolean;
  service: boolean;
  oidc: boolean;
}

export const users = {
  list: () => api.get<UserAccount[]>("/api/users"),
  create: (body: { username: string; role: Role; password?: string; service?: boolean }) =>
    api.post<{ user: UserAccount; oneTimePassword?: string }>("/api/users", body),
  update: (username: string, body: { role?: Role; disabled?: boolean; password?: string; service?: boolean; oidcRelink?: boolean }) =>
    api.patch<UserAccount>(`/api/users/${encodeURIComponent(username)}`, body),
  remove: (username: string) => api.del(`/api/users/${encodeURIComponent(username)}`),
};

// --- OIDC (single sign-on, alongside local login) --------------------------

export interface RoleMapping { group: string; role: Role }

export interface OIDCConfig {
  enabled: boolean;
  issuer: string;
  clientID: string;
  clientSecret?: string; // write-only; never returned
  redirectURL: string;
  scopes?: string[];
  groupsClaim?: string;
  usernameClaim?: string;
  roleMappings?: RoleMapping[];
  defaultRole?: Role | "";
  autoProvision?: boolean;
  buttonLabel?: string;
}

export interface OIDCStatus { enabled: boolean; buttonLabel?: string; loginURL?: string }

export const oidc = {
  status: () => api.get<OIDCStatus>("/api/auth/oidc/status"),
  get: () => api.get<{ config: OIDCConfig; secretSet: boolean; providerError: string }>("/api/auth/oidc"),
  set: (cfg: OIDCConfig) => api.put<OIDCConfig>("/api/auth/oidc", cfg),
};

// --- protection features (threat feeds + whitelist) ------------------------

export interface ProviderConfig { enabled: boolean; apiKey?: string; url?: string; hasKey?: boolean }
export interface ProtectionConfig {
  enabled: boolean;
  refreshHours?: number;
  providers?: Record<string, ProviderConfig>;
  whitelistCIDR?: string[];
  whitelistUsernames?: string[];
  geoCountries?: string[];
}
export interface FeedResult {
  providerId: string;
  name: string;
  category: string;
  count?: number;
  at?: string;
  error?: string;
  needsKey?: boolean;
}
export interface ProtectionStatus {
  enabled: boolean;
  lastRun?: string;
  totalBlocked: number;
  providers: FeedResult[];
}

export interface CrowdSecStatus { enrolled: boolean; name?: string }

export const protection = {
  get: () => api.get<{ config: ProtectionConfig; available: FeedResult[]; status: ProtectionStatus }>("/api/protection"),
  set: (cfg: ProtectionConfig) => api.put<ProtectionConfig>("/api/protection", cfg),
  refresh: () => api.post<ProtectionStatus>("/api/protection/refresh"),
  crowdsecStatus: () => api.get<CrowdSecStatus>("/api/protection/crowdsec/status"),
  crowdsecEnroll: (key: string) => api.post<{ message: string; status: CrowdSecStatus }>("/api/protection/crowdsec/enroll", { key }),
};

export interface UnitStatus {
  name: string;
  group: "core" | "protection" | "monitoring";
  restartable: boolean;
  installed: boolean;
  active: string;
  sub: string;
  since?: number; // unix seconds
  enabled?: string;
}

export interface UpdateInfo { current: string; latest?: string; newer?: boolean; running: boolean; error?: string }

export const system = {
  units: () => api.get<UnitStatus[]>("/api/system/units"),
  logs: (unit: string, lines = 200) => api.get<{ text: string }>(`/api/system/units/${encodeURIComponent(unit)}/logs?lines=${lines}`),
  restart: (unit: string) => api.post<{ status: string }>(`/api/system/units/${encodeURIComponent(unit)}/restart`),
  updateState: (check = false) => api.get<UpdateInfo>(`/api/system/update${check ? "?check=1" : ""}`),
  update: (version: string) => api.post<{ status: string }>("/api/system/update", { version }),
};

export interface WebCertificate { name: string; chain: string; names?: string[]; notAfter: string }
export interface WebSettingsData {
  domain?: string;
  tls: TLSConfig;
  acme: { email?: string; ca?: string; directory?: string; eabKeyId?: string };
  dns?: { name: string; provider: string }[];
}
export interface WebState extends WebSettingsData {
  certificates?: WebCertificate[];
  eabMacKeySet: boolean;
  dnsValues: Record<string, Record<string, string>>;
  dnsSecretSet: Record<string, Record<string, boolean>>;
  providers: Record<string, { key: string; secret: boolean }[]>;
  cas: string[];
}
export interface WebSave {
  settings: WebSettingsData;
  eabMacKey: string | null;
  dnsValues: Record<string, Record<string, string | null>>;
}

export const web = {
  get: () => api.get<WebState>("/api/web"),
  save: (b: WebSave) => api.put<WebState>("/api/web", b),
  addCert: (b: { name: string; chain: string; key: string }) => api.post<WebState>("/api/web/certificates", b),
  delCert: (name: string) => api.del<WebState>("/api/web/certificates/" + encodeURIComponent(name)),
};
