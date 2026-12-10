import { formatExpireRu, inferGeo, plural, safeHostFromUrl } from './dom.js';

const GB = 1024 ** 3;
const HWID_STORAGE_KEY = 'hpw.hwidAllowed';

export const DEFAULT_SETTINGS = {
  mode: 'proxy',
  killSwitch: false,
  connectOnLaunch: false,
  autostart: false,
  trayOnClose: true,
  autoReconnect: true,
  subThemes: true,
  language: 'ru',
  autoUpdate: true,
  expert: false,
  socksPort: 10808,
  httpPort: 10809,
  allowLan: false,
  ipv6: false,
  dns: 'https://1.1.1.1/dns-query\nhttps://dns.google/dns-query',
  dnsMode: 'ipv4',
  mtu: 1500,
  routingPreset: 'ru-direct',
  rules: [],
  lanDirect: true,
  providerRouting: true,
  dpi: true,
  fragPackets: 'tlshello',
  fragLength: '100-200',
  fragInterval: '10-20',
  noise: false,
  balancer: 'leastPing',
  probeUrl: 'https://www.gstatic.com/generate_204',
  probeInterval: 60,
  rekey: 65536,
  mux: false,
  muxConcurrency: 8,
  logLevel: 'warning',
  userAgent: 'Happ/4.8.11',
  theme: 'system',
  accent: 'goldapple',
};

export const MODE_LABEL = {
  proxy: 'Системный прокси',
  tun: 'TUN',
};

export const PRESET_LABEL = {
  all: 'Всё через VPN',
  'ru-direct': 'RU напрямую',
  blocked: 'Только заблокированное',
};

export const BAL_LABEL = {
  leastPing: 'Наименьший пинг',
  leastLoad: 'Наименьшая нагрузка',
  roundRobin: 'По кругу',
  random: 'Случайно',
};

export const SORT_LABEL = {
  default: 'Как в подписке',
  ping: 'По пингу',
};

function loadHwidMap() {
  try {
    const raw = localStorage.getItem(HWID_STORAGE_KEY);
    const parsed = raw ? JSON.parse(raw) : {};
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function saveHwidMap(map) {
  try {
    localStorage.setItem(HWID_STORAGE_KEY, JSON.stringify(map));
  } catch {}
}

export const state = {
  status: 'disconnected', // 'disconnected' | 'connecting' | 'connected' | 'error'
  error: '',
  connectedSeconds: 0,
  timerId: null,
  drawerOpen: true,
  searchQuery: '',
  subsSearchQuery: '',
  sort: 'default', // 'default' | 'ping'
  activeSubId: null,
  selectedServerId: null,
  pendingRemoveSubId: null,
  pendingHwidSubId: null,
  pendingImport: null,
  daemonOnline: false,
  connected: false,
  tunMode: false,
  activeMode: null,
  systemProxy: null,
  killSwitchArmed: false,
  killSwitchDesired: false,
  killSwitchLockdown: false,
  killSwitchState: 'off', // 'off' | 'standby' | 'armed' | 'lockdown'
  cipherSuite: 'ML-KEM-1024+X25519+Dual-AEAD',
  stats: { bytes_tx: 0, bytes_rx: 0, active_connections: 0, uptime_secs: 0 },
  activeTheme: 'default',
  activeThemeUrl: '',
  themes: [],
  pqUpdate: {
    current_version: '0.2.0',
    latest_version: null,
    update_available: false,
    verified: false,
    ed25519_ok: false,
    pq_sig_ok: false,
    sha3_512_ok: false,
    blake3_ok: false,
    release_notes: '',
    status_message: '',
  },
  lastMessage: '',
  pings: {},
  pinging: false,
  pingCooldownUntil: 0,
  refreshingSubs: false,
  subRefreshCooldownUntil: 0,
  applyingUpdate: false,
  hwidAllowedMap: loadHwidMap(),
  settings: structuredClone(DEFAULT_SETTINGS),
  rules: [],
  subscriptions: [],
  _rawSubs: [],
  _hydrated: false,
};

const PROTO_MAP = {
  vless: 'VLESS',
  vmess: 'VMess',
  trojan: 'Trojan',
  ss: 'SS',
  shadowsocks: 'SS',
  hy2: 'Hysteria2',
  hysteria2: 'Hysteria2',
  hysteria: 'Hysteria',
  wg: 'WG',
  wireguard: 'WG',
  tuic: 'TUIC',
  hpw: 'HPW-PQ',
  'xray-json': 'Xray',
  xrayjson: 'Xray',
};

const NET_MAP = {
  tcp: 'TCP',
  raw: 'TCP',
  xhttp: 'XHTTP',
  splithttp: 'XHTTP',
  ws: 'WebSocket',
  grpc: 'gRPC',
  httpupgrade: 'HTTPUpgrade',
  hysteria: 'QUIC',
  quic: 'QUIC',
  kcp: 'mKCP',
  udp: 'UDP',
};

const SEC_MAP = {
  reality: 'Reality',
  tls: 'TLS',
  xtls: 'XTLS',
};

function formatProto(scheme, network = '', security = '') {
  const net = String(network || '').trim().toLowerCase();
  if (net === 'hysteria') return 'Hysteria2';
  const key = String(scheme || '').trim().toLowerCase();
  if (key === 'xray-json' || key === 'xrayjson') {
    const sec = String(security || '').trim().toLowerCase();
    if (sec === 'reality') return 'VLESS';
    return 'Xray';
  }
  return PROTO_MAP[key] || (key ? key.toUpperCase() : 'VPN');
}

function formatTechSubtitle(proto, network = '', security = '') {
  const parts = [];
  const push = (val) => {
    if (!val) return;
    const low = val.toLowerCase();
    if (!parts.some((p) => p.toLowerCase() === low)) parts.push(val);
  };
  push(proto);
  const netKey = String(network || '').trim().toLowerCase();
  const secKey = String(security || '').trim().toLowerCase();
  push(NET_MAP[netKey] || '');
  push(SEC_MAP[secKey] || '');
  return parts.join(' · ');
}

function mapProfile(p) {
  const host = String(p.host || '').trim();
  const port = Number(p.port) || 0;
  const name = String(p.name || p.id || '').trim();
  const balancersCount = Number(p.balancersCount ?? p.balancers_count ?? 0) || 0;
  const balancerTypes = String(p.balancerTypes ?? p.balancer_types ?? '').trim();
  const outboundsCount = Number(p.outboundsCount ?? p.outbounds_count ?? 0) || 0;
  const subTag = String(p.subTag ?? p.sub_tag ?? '').trim();

  const isMultiJson = host === 'multi-outbound' || host === 'xray-json';
  const stub = !isMultiJson && (host === '0.0.0.0' || port <= 1);
  const auto = !stub && (balancersCount > 0 || /(?:^|[\s|·_-])(?:авто|auto)/i.test(name));
  const geo = inferGeo(name, host);
  const ping = Object.prototype.hasOwnProperty.call(state.pings, p.id) ? state.pings[p.id] : null;
  const schemeStr = String(p.scheme || 'vless');
  const networkStr = String(p.network || 'tcp');
  const securityStr = String(p.security || '');
  const proto = formatProto(schemeStr, networkStr, securityStr);
  const techSub = formatTechSubtitle(proto, networkStr, securityStr);

  return {
    id: String(p.id),
    name,
    scheme: schemeStr,
    proto,
    techSub,
    host,
    port,
    ip: host,
    security: securityStr,
    network: networkStr,
    subTag,
    auto,
    stub,
    iso: auto || stub ? '' : geo.iso,
    country: auto ? 'Авто' : stub ? (name || 'Обновите приложение') : geo.country,
    city: auto ? '' : stub ? 'Приложение не поддерживается' : geo.city,
    balancersCount,
    balancerTypes,
    outboundsCount,
    ping,
  };
}

function normalizeRule(r) {
  return {
    matchExpr: String(r?.matchExpr ?? r?.match ?? '').trim(),
    kind: String(r?.kind ?? r?.type ?? 'domain'),
    action: String(r?.action ?? 'direct'),
  };
}

function buildSubscription(dto, servers) {
  const tag = String(dto.tag || '');
  const upload = Number(dto.upload) || 0;
  const download = Number(dto.download) || 0;
  const usedBytes = upload + download;
  const totalBytes = Number(dto.total) || 0;
  const expire = Number(dto.expire) || 0;
  const hwid = Boolean(dto.hwidRequired);
  const host =
    safeHostFromUrl(dto.webPageUrl || dto.renewUrl || dto.supportUrl || dto.fallbackUrl || '') ||
    dto.providerId ||
    tag;

  return {
    id: tag,
    tag,
    standalone: false,
    name: String(dto.profileTitle || dto.providerId || tag || 'Подписка'),
    icon: '',
    host,
    upload,
    download,
    usedBytes,
    totalBytes,
    usedGb: Number((usedBytes / GB).toFixed(2)),
    totalGb: Number((totalBytes / GB).toFixed(2)),
    expire,
    expires: formatExpireRu(expire),
    expired:
      (expire > 0 && expire * 1000 <= Date.now()) ||
      (totalBytes > 0 && usedBytes >= totalBytes),
    announce: String(dto.announce || ''),
    announceUrl: String(dto.announceUrl || ''),
    supportUrl: String(dto.supportUrl || ''),
    webUrl: String(dto.webPageUrl || ''),
    renewUrl: String(dto.renewUrl || ''),
    fallbackUrl: String(dto.fallbackUrl || ''),
    themeUrl: String(dto.themeUrl || ''),
    routingUrl: String(dto.routingUrl || ''),
    providerId: String(dto.providerId || ''),
    updateIntervalHours: dto.updateIntervalHours ?? null,
    hwid,
    hwidRequired: hwid,
    hwidAllowed: Boolean(state.hwidAllowedMap[tag]),
    hideSettings: Boolean(dto.hideSettings),
    updateAlways: Boolean(dto.updateAlways),
    updateOnLaunch: Boolean(dto.updateAlways),
    policyFlags: Number(dto.policyFlags ?? dto.policy_flags ?? 0) || 0,
    hwidActive:
      dto.hwidActive != null
        ? Number(dto.hwidActive)
        : dto.hwid_active != null
          ? Number(dto.hwid_active)
          : null,
    hwidLimit:
      dto.hwidLimit != null
        ? Number(dto.hwidLimit)
        : dto.hwid_limit != null
          ? Number(dto.hwid_limit)
          : null,
    hwidResetUrl: String(dto.hwidResetUrl ?? dto.hwid_reset_url ?? ''),
    mirrorsCount: Number(dto.mirrorsCount ?? dto.mirrors_count ?? 0) || 0,
    isCryptVerified: Boolean(dto.isCryptVerified ?? dto.is_crypt_verified),
    servers,
  };
}

export function syncFromBackend(dash, subs, settings, rules) {
  if (Array.isArray(rules)) {
    state.rules = rules.map(normalizeRule).filter((r) => r.matchExpr);
    state.settings.rules = state.rules;
  }

  if (settings && typeof settings === 'object') {
    state.settings = {
      ...DEFAULT_SETTINGS,
      ...settings,
      rules: state.rules,
    };
  }

  if (Array.isArray(subs)) {
    state._rawSubs = subs;
  }

  if (dash && typeof dash === 'object') {
    state.daemonOnline = Boolean(dash.daemon_online);
    if (dash.cipher_suite) state.cipherSuite = dash.cipher_suite;
    if (dash.stats) state.stats = { ...state.stats, ...dash.stats };
    if (typeof dash.active_theme === 'string') state.activeTheme = dash.active_theme;
    if (typeof dash.active_theme_url === 'string') state.activeThemeUrl = dash.active_theme_url;
    if (Array.isArray(dash.themes)) state.themes = dash.themes;
    if (dash.pq_update) state.pqUpdate = { ...state.pqUpdate, ...dash.pq_update };
    if (typeof dash.last_message === 'string') state.lastMessage = dash.last_message;
    if (dash.pending_import && !state.pendingImport) {
      state.pendingImport = dash.pending_import;
    }

    const ksArmed = Boolean(dash.kill_switch);
    const ksDesired = Boolean(dash.kill_switch_desired ?? state.settings.killSwitch);
    const ksLockdown = Boolean(dash.kill_switch_lockdown);
    const ksState =
      typeof dash.kill_switch_state === 'string' && dash.kill_switch_state
        ? dash.kill_switch_state
        : ksLockdown
          ? 'lockdown'
          : ksArmed
            ? 'armed'
            : ksDesired
              ? 'standby'
              : 'off';

    state.killSwitchArmed = ksArmed;
    state.killSwitchDesired = ksDesired;
    state.killSwitchLockdown = ksLockdown;
    state.killSwitchState = ksState;

    if (dash.connected) {
      state.status = 'connected';
      state.connected = true;
      state.tunMode = Boolean(dash.tun_mode);
      state.error = '';
      state.activeMode = dash.tun_mode ? 'tun' : 'proxy';
      state.systemProxy = typeof dash.system_proxy === 'string' ? dash.system_proxy : null;
      if (typeof dash.stats?.uptime_secs === 'number') {
        state.connectedSeconds = dash.stats.uptime_secs;
      }
    } else {
      state.connected = false;
      state.tunMode = false;
      state.activeMode = null;
      state.systemProxy = null;
      if (state.status === 'connected') {
        state.status = 'disconnected';
        state.connectedSeconds = 0;
      }
    }
  }

  const profiles = Array.isArray(dash?.profiles)
    ? dash.profiles.map(mapProfile)
    : state.subscriptions.flatMap((s) => s.servers);

  const grouped = new Map();
  const rawSubs = state._rawSubs || [];
  const knownTags = new Set(rawSubs.map((s) => String(s.tag || '')));
  const standaloneServers = [];

  for (const srv of profiles) {
    if (srv.subTag && knownTags.has(srv.subTag)) {
      if (!grouped.has(srv.subTag)) grouped.set(srv.subTag, []);
      grouped.get(srv.subTag).push(srv);
    } else {
      standaloneServers.push(srv);
    }
  }

  const built = rawSubs.map((dto) => buildSubscription(dto, grouped.get(String(dto.tag || '')) || []));

  if (standaloneServers.length > 0) {
    built.push({
      id: '__standalone__',
      tag: '',
      standalone: true,
      name: 'Отдельные серверы',
      icon: '',
      host: 'Локальные профили',
      upload: 0,
      download: 0,
      usedBytes: 0,
      totalBytes: 0,
      usedGb: 0,
      totalGb: 0,
      expire: 0,
      expires: 'Бессрочно',
      expired: false,
      announce: '',
      announceUrl: '',
      supportUrl: '',
      webUrl: '',
      renewUrl: '',
      fallbackUrl: '',
      themeUrl: '',
      routingUrl: '',
      providerId: '',
      updateIntervalHours: null,
      hwid: false,
      hwidRequired: false,
      hwidAllowed: false,
      hideSettings: false,
      updateAlways: false,
      updateOnLaunch: false,
      policyFlags: 0,
      hwidActive: null,
      hwidLimit: null,
      hwidResetUrl: '',
      mirrorsCount: 0,
      isCryptVerified: false,
      servers: standaloneServers,
    });
  }

  state.subscriptions = built;

  // Align active subscription & selected server with live daemon profile on first hydration
  if ((!state._hydrated || !state.activeSubId) && dash?.active_profile) {
    const owner = built.find((s) => s.servers.some((p) => p.id === dash.active_profile));
    if (owner) {
      state.activeSubId = owner.id;
      state.selectedServerId = dash.active_profile;
    }
  }
  state._hydrated = true;

  if (!built.some((s) => s.id === state.activeSubId)) {
    state.activeSubId = built[0]?.id ?? null;
  }
  const activeSub = getActiveSub();
  if (!activeSub || !activeSub.servers.some((s) => s.id === state.selectedServerId)) {
    state.selectedServerId = realServers(activeSub)[0]?.id ?? activeSub?.servers[0]?.id ?? null;
  }
}

export function getPing(srvId) {
  if (!srvId || !Object.prototype.hasOwnProperty.call(state.pings, srvId)) return null;
  const v = state.pings[srvId];
  return typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.round(v) : null;
}

export function setPings(results) {
  if (Array.isArray(results)) {
    for (const item of results) {
      if (!item || !item.id) continue;
      const ms = item.rttMs ?? item.pingMs ?? item.ping ?? null;
      state.pings[item.id] = typeof ms === 'number' && Number.isFinite(ms) ? Math.round(ms) : null;
    }
  } else if (results && typeof results === 'object') {
    for (const [id, ms] of Object.entries(results)) {
      state.pings[id] = typeof ms === 'number' && Number.isFinite(ms) ? Math.round(ms) : null;
    }
  }
  for (const sub of state.subscriptions) {
    for (const srv of sub.servers) {
      if (Object.prototype.hasOwnProperty.call(state.pings, srv.id)) {
        srv.ping = state.pings[srv.id];
      }
    }
  }
}

export function markHwidAllowed(tag, allowed = true) {
  if (!tag) return;
  state.hwidAllowedMap[tag] = Boolean(allowed);
  saveHwidMap(state.hwidAllowedMap);
  const sub = state.subscriptions.find((s) => s.id === tag || s.tag === tag);
  if (sub) sub.hwidAllowed = Boolean(allowed);
}

export function isExpired(sub) {
  if (!sub) return false;
  const timeExpired = sub.expire > 0 && sub.expire * 1000 <= Date.now();
  const trafficExpired = sub.totalBytes > 0 && sub.usedBytes >= sub.totalBytes;
  return Boolean(sub.expired || timeExpired || trafficExpired);
}

export function expiredReason(sub) {
  if (sub && sub.totalBytes > 0 && sub.usedBytes >= sub.totalBytes) {
    return 'Трафик закончился';
  }
  return 'Подписка истекла';
}

export function realServers(sub) {
  return sub ? sub.servers.filter((s) => !s.stub && !s.auto) : [];
}

export function getActiveSub() {
  return state.subscriptions.find((s) => s.id === state.activeSubId) || state.subscriptions[0] || null;
}

export function getSelectedServer() {
  const sub = getActiveSub();
  if (!sub || !sub.servers.length) return null;
  return sub.servers.find((srv) => srv.id === state.selectedServerId) || realServers(sub)[0] || sub.servers[0];
}

export function serverTitle(srv) {
  if (!srv) return '';
  return srv.auto ? 'Авто' : srv.country || srv.name;
}

export function serverSub(srv, sub) {
  if (!srv) return '';
  if (srv.auto) {
    const count = srv.outboundsCount || realServers(sub).length;
    const strategy = srv.balancerTypes || BAL_LABEL[state.settings.balancer] || 'Наименьший пинг';
    return `${strategy} · ${count} ${plural(count, 'сервер', 'сервера', 'серверов')}`;
  }
  return srv.city || srv.techSub || srv.proto || '';
}

export function isExportBlocked(sub) {
  return Boolean(sub && ((sub.policyFlags & ((1 << 20) | (1 << 21))) !== 0));
}

export function isEndpointsHidden(sub) {
  return Boolean(sub && ((sub.policyFlags & (1 << 20)) !== 0));
}

export function getKillSwitchMeta() {
  const ks = state.killSwitchLockdown
    ? 'lockdown'
    : state.killSwitchState ||
      (state.killSwitchArmed ? 'armed' : state.settings.killSwitch ? 'standby' : 'off');
  switch (ks) {
    case 'lockdown':
      return { state: 'lockdown', label: 'БЛОКИРОВКА (Lockdown)', shortLabel: 'БЛОКИРОВКА', tone: 'danger' };
    case 'armed':
      return { state: 'armed', label: 'Активен (WFP)', shortLabel: 'Активен (WFP)', tone: 'ok' };
    case 'standby':
      return { state: 'standby', label: 'Ожидание (нужен TUN)', shortLabel: 'Ожидание TUN', tone: 'warn' };
    default:
      return { state: 'off', label: 'Выключен', shortLabel: 'Выключен', tone: 'off' };
  }
}

export function connectError(srv, sub) {
  if (!srv) return 'Нет серверов';
  if (srv.stub) {
    return sub && sub.hwid && !sub.hwidAllowed
      ? 'Сначала нужно подтвердить это устройство для подписки'
      : 'Это информационная строка — выберите сервер из списка';
  }
  if (isExpired(sub)) return `${expiredReason(sub)}. Продлите подписку`;
  if (sub && sub.hwid && !sub.hwidAllowed) return 'Нужно подтвердить это устройство для подписки';
  return '';
}
