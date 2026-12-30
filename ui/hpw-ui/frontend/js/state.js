import { formatExpireRu, inferGeo, pluralCount, safeHostFromUrl, t } from './dom.js';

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
  showRuBypassToggle: true,
  autoUpdate: false,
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

export const MODE_LABEL = { proxy: 'Системный прокси', tun: 'TUN' };
export const PRESET_LABEL = { all: 'Всё через VPN', 'ru-direct': 'RU напрямую', blocked: 'Только заблокированное' };
export const BAL_LABEL = {
  leastPing: 'Наименьший пинг',
  leastLoad: 'Наименьшая нагрузка',
  roundRobin: 'По кругу',
  random: 'Случайно',
};
export const SORT_LABEL = { default: 'Как в подписке', ping: 'По пингу' };

export const modeLabel = (m) => (m === 'tun' ? t('mode.tun') : t('mode.proxy'));
export const presetLabel = (p) =>
  p === 'all' ? t('preset.all') : p === 'blocked' ? t('preset.blocked') : t('preset.ruDirect');
export const balLabel = (b) => {
  if (b === 'leastLoad') return t('bal.leastLoad');
  if (b === 'roundRobin') return t('bal.roundRobin');
  if (b === 'random') return t('bal.random');
  return t('bal.leastPing');
};
export const sortLabel = (s) => (s === 'ping' ? t('sort.ping') : t('sort.default'));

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

export function normalizeImportPreview(p) {
  if (!p || typeof p !== 'object') return null;
  const rawPreview = String(p.rawPreview ?? p.raw_preview ?? p.raw_uri ?? '').trim();
  if (!rawPreview) return null;
  return {
    pendingId: p.pendingId ?? p.pending_id ?? null,
    rawPreview,
    raw_uri: rawPreview,
    scheme: String(p.scheme || '').trim(),
    host: String(p.host || '').trim(),
    port: Number(p.port) || 443,
    security: String(p.security || '').trim(),
    name: String(p.name || '').trim(),
    isSubscription: Boolean(p.isSubscription ?? p.is_subscription),
  };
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
  pendingImportQueue: [],
  switchingServer: false,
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
  speedTx: 0,
  speedRx: 0,
  _prevStats: null,
  activeTheme: 'default',
  activeThemeUrl: '',
  themes: [],
  pqUpdate: {
    current_version: '0.3.1',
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
  vless: 'VLESS', vmess: 'VMess', trojan: 'Trojan', ss: 'SS', shadowsocks: 'SS',
  hy2: 'Hysteria2', hysteria2: 'Hysteria2', hysteria: 'Hysteria',
  wg: 'WG', wireguard: 'WG', tuic: 'TUIC', hpw: 'HPW-PQ',
  'xray-json': 'Xray', xrayjson: 'Xray',
};

const NET_MAP = {
  tcp: 'TCP', raw: 'TCP', xhttp: 'XHTTP', splithttp: 'XHTTP', ws: 'WebSocket',
  grpc: 'gRPC', httpupgrade: 'HTTPUpgrade', hysteria: 'QUIC', quic: 'QUIC',
  kcp: 'mKCP', udp: 'UDP',
};

const SEC_MAP = { reality: 'Reality', tls: 'TLS', xtls: 'XTLS' };

function formatProto(scheme, network = '', security = '') {
  const net = String(network || '').trim().toLowerCase();
  if (net === 'hysteria') return 'Hysteria2';
  const key = String(scheme || '').trim().toLowerCase();
  if (key === 'xray-json' || key === 'xrayjson') {
    const sec = String(security || '').trim().toLowerCase();
    return sec === 'reality' ? 'VLESS' : 'Xray';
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
  push(NET_MAP[String(network || '').trim().toLowerCase()] || '');
  push(SEC_MAP[String(security || '').trim().toLowerCase()] || '');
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
    country: auto ? t('common.auto') : stub ? (name || t('connect.stubOutdated')) : geo.country,
    city: auto || stub ? '' : geo.city,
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
    name: String(dto.profileTitle || dto.providerId || tag || t('common.subscription')),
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

export function relocalizeState() {
  for (const sub of state.subscriptions) {
    if (sub.standalone) {
      sub.name = t('connect.standaloneName');
      sub.host = t('connect.standaloneHost');
      sub.expires = t('units.forever');
    } else {
      sub.expires = formatExpireRu(sub.expire);
    }
    for (const srv of sub.servers) {
      if (srv.auto) {
        srv.country = t('common.auto');
      } else if (srv.stub) {
        srv.city = '';
      } else {
        const geo = inferGeo(srv.name, srv.host);
        srv.country = geo.country;
        srv.city = geo.city;
      }
    }
  }
}

export function resetTrafficSpeed() {
  state.speedTx = 0;
  state.speedRx = 0;
  state._prevStats = null;
}

export function enqueuePendingImport(rawPayload) {
  const norm = normalizeImportPreview(rawPayload);
  if (!norm) return false;
  const dup = (x) =>
    x && ((norm.pendingId && x.pendingId === norm.pendingId) || x.rawPreview === norm.rawPreview);
  if (dup(state.pendingImport) || state.pendingImportQueue.some(dup)) return false;
  if (!state.pendingImport) {
    state.pendingImport = norm;
  } else {
    state.pendingImportQueue.push(norm);
  }
  return true;
}

export function advancePendingImport() {
  state.pendingImport = state.pendingImportQueue.shift() || null;
  return state.pendingImport;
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
    if (dash.stats) {
      const nextTx = Math.max(0, Number(dash.stats.bytes_tx) || 0);
      const nextRx = Math.max(0, Number(dash.stats.bytes_rx) || 0);
      const now = Date.now();
      const prev = state._prevStats;
      if (prev && dash.connected && nextTx >= prev.tx && nextRx >= prev.rx) {
        const dt = Math.max(0.5, (now - prev.ts) / 1000);
        state.speedTx = Math.round((nextTx - prev.tx) / dt);
        state.speedRx = Math.round((nextRx - prev.rx) / dt);
      } else {
        state.speedTx = 0;
        state.speedRx = 0;
      }
      state._prevStats = { tx: nextTx, rx: nextRx, ts: now };
      state.stats = { ...state.stats, ...dash.stats, bytes_tx: nextTx, bytes_rx: nextRx };
    }
    if (typeof dash.active_theme === 'string') state.activeTheme = dash.active_theme;
    if (typeof dash.active_theme_url === 'string') state.activeThemeUrl = dash.active_theme_url;
    if (Array.isArray(dash.themes)) state.themes = dash.themes;
    if (dash.pq_update) state.pqUpdate = { ...state.pqUpdate, ...dash.pq_update };
    if (typeof dash.last_message === 'string') state.lastMessage = dash.last_message;
    if (dash.pending_import) {
      enqueuePendingImport(dash.pending_import);
    }

    const ksArmed = Boolean(dash.kill_switch);
    const ksDesired = Boolean(dash.kill_switch_desired ?? state.settings.killSwitch);
    const ksLockdown = Boolean(dash.kill_switch_lockdown);
    const ksState =
      typeof dash.kill_switch_state === 'string' && dash.kill_switch_state
        ? dash.kill_switch_state
        : ksLockdown ? 'lockdown' : ksArmed ? 'armed' : ksDesired ? 'standby' : 'off';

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
      resetTrafficSpeed();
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
      name: t('connect.standaloneName'),
      icon: '',
      host: t('connect.standaloneHost'),
      upload: 0,
      download: 0,
      usedBytes: 0,
      totalBytes: 0,
      usedGb: 0,
      totalGb: 0,
      expire: 0,
      expires: t('units.forever'),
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

export function clearHwidAllowed(tag) {
  if (!tag) return;
  if (Object.prototype.hasOwnProperty.call(state.hwidAllowedMap, tag)) {
    delete state.hwidAllowedMap[tag];
    saveHwidMap(state.hwidAllowedMap);
  }
}

export function clearAllHwidAllowed() {
  state.hwidAllowedMap = {};
  try {
    localStorage.removeItem(HWID_STORAGE_KEY);
  } catch {}
}

export function isExpired(sub) {
  if (!sub) return false;
  const timeExpired = sub.expire > 0 && sub.expire * 1000 <= Date.now();
  const trafficExpired = sub.totalBytes > 0 && sub.usedBytes >= sub.totalBytes;
  return Boolean(sub.expired || timeExpired || trafficExpired);
}

export function expiredReason(sub) {
  if (sub && sub.totalBytes > 0 && sub.usedBytes >= sub.totalBytes) {
    return t('subs.expiredTraffic');
  }
  return t('subs.expiredDate');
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
  return srv.auto ? t('common.auto') : srv.country || srv.name;
}

export function serverSub(srv, sub) {
  if (!srv) return '';
  if (srv.stub) {
    return sub && sub.hwid && !sub.hwidAllowed ? t('connect.deviceBindNeeded') : '';
  }
  if (srv.auto) {
    const count = srv.outboundsCount || realServers(sub).length;
    const strategy = srv.balancerTypes || balLabel(state.settings.balancer);
    return `${strategy} · ${pluralCount('plural.server', count)}`;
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
      return { state: 'lockdown', label: t('ks.lockdown'), shortLabel: t('ks.lockdownShort'), tone: 'danger' };
    case 'armed':
      return { state: 'armed', label: t('ks.armed'), shortLabel: t('ks.armed'), tone: 'ok' };
    case 'standby': {
      const tunSelected = !state.connected && state.settings.mode === 'tun';
      const lbl = tunSelected ? t('ks.standbyReady') : t('ks.standby');
      return { state: 'standby', label: lbl, shortLabel: tunSelected ? lbl : t('ks.standbyShort'), tone: 'warn' };
    }
    default:
      return { state: 'off', label: t('ks.off'), shortLabel: t('ks.off'), tone: 'off' };
  }
}

export function connectError(srv, sub) {
  if (!srv) return t('err.connectNoServers');
  if (srv.stub) {
    return sub && sub.hwid && !sub.hwidAllowed
      ? t('err.connectStubHwid')
      : t('err.connectStubInfo');
  }
  if (isExpired(sub)) return t('err.connectExpired', { reason: expiredReason(sub) });
  if (sub && sub.hwid && !sub.hwidAllowed) return t('err.connectHwid');
  return '';
}
