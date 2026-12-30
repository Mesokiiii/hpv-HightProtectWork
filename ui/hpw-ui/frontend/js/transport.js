const tauriGlobal = () => window.__TAURI__;
const rawInvoke = () =>
  tauriGlobal()?.core?.invoke ?? window.__TAURI_INTERNALS__?.invoke ?? null;

export const isTauri = () => typeof rawInvoke() === 'function';

const currentWin = () => tauriGlobal()?.window?.getCurrentWindow?.() ?? null;

export const minimizeWindow = async () => {
  try {
    await currentWin()?.minimize?.();
  } catch {}
};

export const toggleMaximizeWindow = async () => {
  try {
    const win = currentWin();
    if (!win) return;
    if (typeof win.toggleMaximize === 'function') {
      await win.toggleMaximize();
    } else if (typeof win.isMaximized === 'function') {
      if (await win.isMaximized()) await win.unmaximize?.();
      else await win.maximize?.();
    }
  } catch {}
};

export const closeWindow = async () => {
  if (isTauri()) {
    try {
      await invokeCmd('exit_ephemeral');
      return;
    } catch {}
  }
  try {
    await currentWin()?.close?.();
  } catch {}
};

export const listenEvent = (eventName, cb) => {
  const listen = tauriGlobal()?.event?.listen;
  if (typeof listen !== 'function') return Promise.resolve(() => {});
  return listen(eventName, (ev) => cb(ev?.payload));
};

export const themeAssetUrl = (id, file = 'theme.css') => {
  if (!id || id === 'default') return '';
  if (!isTauri()) {
    return id === 'obsidian-pq' ? `themes/obsidian-pq/${file}` : '';
  }
  const base = /Windows/i.test(navigator.userAgent || '')
    ? 'http://hpw-theme.localhost/'
    : 'hpw-theme://localhost/';
  return `${base}${id}/${file}`;
};

export const isSafeThemeHref = (url) => {
  if (!url) return true;
  if (url.startsWith('hpw-theme://') || url.startsWith('http://hpw-theme.localhost/')) {
    return !url.includes('..') && !url.includes('\\');
  }
  return !isTauri() && /^themes\/[a-z0-9_-]+\/theme\.css(\?v=\d+)?$/.test(url);
};

export function parseUriPreview(raw) {
  const s = String(raw || '').trim();
  const m = /^([a-z][a-z0-9+.-]*):\/\//i.exec(s);
  if (!m) throw new Error(window.HPW_I18N?.t?.('err.badUrl') || 'Invalid link');
  const scheme = m[1].toLowerCase();
  if (scheme === 'http' || scheme === 'https' || scheme === 'happ') {
    const clean = scheme === 'happ' ? s.replace(/^happ:\/\/add\//i, '') : s;
    let host = 'subscription';
    try {
      host = new URL(clean).hostname || host;
    } catch {}
    return {
      raw_uri: s,
      rawPreview: s,
      scheme: 'subscription',
      name: host.slice(0, 80),
      host: host.slice(0, 128),
      port: 443,
      security: 'tls',
      isSubscription: true,
    };
  }
  const u = new URL('http://' + s.slice(m[0].length));
  let name = scheme.toUpperCase();
  if (u.hash.length > 1) {
    try {
      name = decodeURIComponent(u.hash.slice(1));
    } catch {
      name = u.hash.slice(1);
    }
  }
  return {
    raw_uri: s,
    rawPreview: s,
    scheme,
    name: name.slice(0, 80),
    host: (u.hostname || '?').slice(0, 128),
    port: Number(u.port) || 443,
    security: u.searchParams.get('security') || 'pq-hybrid',
    isSubscription: false,
  };
}

// Browser preview mock (used when running outside Tauri)
const BAD_CSS =
  /@import|@namespace|@charset|expression\(|behavior:|javascript:|<script|data-hpw-locked|hpw-(?:security-modal|killswitch-confirm|import-confirm|update-verify|trust-banner)/i;
const GB = 1024 ** 3;
const FUTURE_30D = Math.floor(Date.now() / 1000) + 30 * 86400;

function createPreviewStore() {
  const settings = {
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
    mtu: 9000,
    routingPreset: 'ru-direct',
    lanDirect: true,
    providerRouting: true,
    dpi: false,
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

  const rules = [
    { matchExpr: 'sberbank.ru', kind: 'domain', action: 'direct' },
    { matchExpr: 'geoip:ru', kind: 'ip', action: 'direct' },
    { matchExpr: 'qbittorrent.exe', kind: 'app', action: 'block' },
  ];

  const subscriptions = [
    {
      tag: 'sub-euro',
      upload: Math.round(3.1 * GB),
      download: Math.round(11.1 * GB),
      total: Math.round(100 * GB),
      expire: FUTURE_30D,
      profileTitle: 'Europe Pro',
      updateIntervalHours: 12,
      supportUrl: 'https://t.me/europro_support',
      webPageUrl: 'https://europro.example/cabinet',
      announce: 'Добавлены узлы в Финляндии и Швейцарии.\nПоддержка ML-KEM-1024 + X25519 активна.',
      announceUrl: null,
      themeUrl: null,
      routingUrl: null,
      profileIconUrl: null,
      renewUrl: 'https://europro.example/renew',
      fallbackUrl: null,
      providerId: 'europro',
      hwidRequired: false,
      hideSettings: false,
      updateAlways: true,
    },
    {
      tag: 'sub-green',
      upload: Math.round(1.5 * GB),
      download: Math.round(6.0 * GB),
      total: 0,
      expire: FUTURE_30D + 15 * 86400,
      profileTitle: 'Green VPN',
      updateIntervalHours: 24,
      supportUrl: 'https://t.me/greenvpn_bot',
      webPageUrl: null,
      announce: null,
      announceUrl: null,
      themeUrl: null,
      routingUrl: null,
      profileIconUrl: null,
      renewUrl: null,
      fallbackUrl: 'https://mirror.green-vpn.example/sub/7f3a',
      providerId: 'greenvpn',
      hwidRequired: true,
      hideSettings: true,
      updateAlways: false,
    },
  ];

  const profiles = [
    { id: 'eu-auto', name: 'Автовыбор', scheme: 'vless', host: 'auto.europro.example', port: 443, security: 'reality', network: 'tcp', balancersCount: 2, balancerTypes: 'leastPing, leastLoad', outboundsCount: 5, subTag: 'sub-euro' },
    { id: 'de-fra', name: '🇩🇪 Германия | Франкфурт', scheme: 'vless', host: 'fra1.europro.example', port: 443, security: 'reality', network: 'tcp', balancersCount: 0, balancerTypes: '', outboundsCount: 1, subTag: 'sub-euro' },
    { id: 'fi-hel', name: '🇫🇮 Финляндия | Хельсинки', scheme: 'hpw', host: 'hel1.europro.example', port: 443, security: 'ml-kem-1024', network: 'quic', balancersCount: 0, balancerTypes: '', outboundsCount: 1, subTag: 'sub-euro' },
    { id: 'nl-ams', name: '🇳🇱 Нидерланды | Амстердам', scheme: 'vless', host: 'ams1.europro.example', port: 443, security: 'reality', network: 'grpc', balancersCount: 0, balancerTypes: '', outboundsCount: 1, subTag: 'sub-euro' },
    { id: 'ch-zur', name: '🇨🇭 Швейцария | Цюрих', scheme: 'vless', host: 'zrh1.europro.example', port: 443, security: 'reality', network: 'tcp', balancersCount: 0, balancerTypes: '', outboundsCount: 1, subTag: 'sub-euro' },
    { id: 'us-nyc', name: '🇺🇸 США | Нью-Йорк', scheme: 'hy2', host: 'nyc1.europro.example', port: 443, security: 'tls', network: 'udp', balancersCount: 0, balancerTypes: '', outboundsCount: 1, subTag: 'sub-euro' },
    { id: 'gr-nl', name: '🇳🇱 Нидерланды | Амстердам', scheme: 'vless', host: 'nl.green-vpn.example', port: 443, security: 'reality', network: 'tcp', balancersCount: 0, balancerTypes: '', outboundsCount: 1, subTag: 'sub-green' },
    { id: 'gr-stub', name: 'Обновите приложение', scheme: 'vless', host: '0.0.0.0', port: 1, security: 'none', network: 'tcp', balancersCount: 0, balancerTypes: '', outboundsCount: 1, subTag: 'sub-green' },
  ];

  const dash = {
    daemon_online: true,
    connected: false,
    active_profile: 'eu-auto',
    tun_mode: false,
    kill_switch: false,
    kill_switch_desired: false,
    kill_switch_lockdown: false,
    kill_switch_state: 'off',
    system_proxy: null,
    cipher_suite: 'ML-KEM-1024+X25519+Dual-AEAD',
    stats: { bytes_tx: 4812940, bytes_rx: 28491204, active_connections: 0, uptime_secs: 0 },
    profiles,
    active_theme: 'default',
    active_theme_url: '',
    themes: [
      { id: 'default', name: 'Стандартная', builtin: true, stylesheet_url: '' },
      { id: 'obsidian-pq', name: 'Obsidian PQ', builtin: true, stylesheet_url: 'themes/obsidian-pq/theme.css' },
    ],
    pq_update: {
      current_version: '0.3.1',
      latest_version: null,
      update_available: false,
      verified: false,
      ed25519_ok: false,
      pq_sig_ok: false,
      sha3_512_ok: false,
      blake3_ok: false,
      release_notes: '',
      status_message: 'Предпросмотр (без hpwd)',
    },
    pending_import: null,
    last_message: 'Режим предпросмотра',
  };

  return { settings, rules, subscriptions, dash };
}

let preview = null;
const mockPendingImports = new Map();
const P = () => (preview ??= createPreviewStore());

function syncPreviewKillSwitch(store) {
  const desired = Boolean(store.settings.killSwitch);
  const lockdown = Boolean(store.dash.kill_switch_lockdown);
  const armed = lockdown || (desired && Boolean(store.dash.connected) && Boolean(store.dash.tun_mode));
  store.dash.kill_switch = armed;
  store.dash.kill_switch_desired = desired;
  store.dash.kill_switch_lockdown = lockdown;
  store.dash.kill_switch_state = lockdown
    ? 'lockdown'
    : armed
      ? 'armed'
      : desired
        ? 'standby'
        : 'off';
}

const MOCK = {
  ui_ready: () => null,
  exit_ephemeral: () => null,
  get_dashboard_state: () => {
    const store = P();
    const { dash } = store;
    if (dash.connected) {
      dash.stats.uptime_secs += 2;
      dash.stats.bytes_tx += 14320;
      dash.stats.bytes_rx += 89600;
    }
    syncPreviewKillSwitch(store);
    return dash;
  },
  list_subscriptions: () => P().subscriptions,
  import_subscription: ({ url = '' }) => {
    const store = P();
    const host = parseUriPreview(url).host || 'provider';
    const tag = 'sub-' + Date.now().toString(36);
    store.subscriptions.push({
      tag,
      upload: 0,
      download: 0,
      total: Math.round(50 * GB),
      expire: FUTURE_30D,
      profileTitle: host,
      updateIntervalHours: 12,
      supportUrl: null,
      webPageUrl: null,
      announce: null,
      announceUrl: null,
      themeUrl: null,
      routingUrl: null,
      profileIconUrl: null,
      renewUrl: null,
      fallbackUrl: null,
      providerId: host,
      hwidRequired: false,
      hideSettings: false,
      updateAlways: false,
    });
    store.dash.profiles.push({
      id: `${tag}-de`,
      name: '🇩🇪 Германия | Франкфурт',
      scheme: 'vless',
      host,
      port: 443,
      security: 'reality',
      network: 'tcp',
      balancersCount: 0,
      balancerTypes: '',
      outboundsCount: 1,
      subTag: tag,
    });
    return { ok: true, message: `Подписка добавлена: ${host}` };
  },
  delete_subscription: ({ tag }) => {
    const store = P();
    store.subscriptions = store.subscriptions.filter((s) => s.tag !== tag);
    store.dash.profiles = store.dash.profiles.filter((p) => p.subTag !== tag);
    return { ok: true, message: 'Подписка удалена' };
  },
  refresh_subscription: ({ tag, allowHwid }) => {
    const sub = P().subscriptions.find((s) => s.tag === tag);
    return {
      ok: true,
      message: `Обновлено: ${sub?.profileTitle || tag}${allowHwid ? ' (HWID разрешён)' : ''}`,
    };
  },
  allow_subscription_hwid: ({ tag }) => MOCK.refresh_subscription({ tag, allowHwid: true }),
  connect_profile: ({ profileId, tunMode }) => {
    const store = P();
    const { dash } = store;
    const prof = dash.profiles.find((x) => x.id === profileId) || dash.profiles[0];
    if (!prof) throw new Error('Нет доступного профиля');
    dash.connected = true;
    dash.active_profile = prof.id;
    dash.tun_mode = Boolean(tunMode);
    dash.kill_switch_lockdown = false;
    dash.stats.active_connections = 6;
    dash.stats.uptime_secs = 0;
    syncPreviewKillSwitch(store);
    return { ok: true, message: `Подключено: ${prof.name}` };
  },
  disconnect_vpn: () => {
    const store = P();
    const { dash } = store;
    dash.connected = false;
    dash.kill_switch_lockdown = false;
    dash.stats.active_connections = 0;
    dash.stats.uptime_secs = 0;
    syncPreviewKillSwitch(store);
    return { ok: true, message: 'Отключено' };
  },
  set_kill_switch: ({ enabled }) => {
    const store = P();
    store.settings.killSwitch = Boolean(enabled);
    if (!enabled) store.dash.kill_switch_lockdown = false;
    syncPreviewKillSwitch(store);
    return { ok: true, message: enabled ? 'Kill Switch включён' : 'Kill Switch выключен' };
  },
  set_system_proxy: ({ hostPort }) => {
    P().dash.system_proxy = hostPort || null;
    return { ok: true, message: hostPort ? `Прокси: ${hostPort}` : 'Системный прокси выключен' };
  },
  run_net_heal: ({ dryRun }) => ({
    journal_found: false,
    orphan_pid: null,
    proxy_restored: !dryRun,
    firewall_cleaned: !dryRun,
    routes_cleaned: !dryRun,
    dns_flushed: !dryRun,
    journal_cleared: !dryRun,
    dry_run: Boolean(dryRun),
    actions: dryRun ? ['[dry-run] Сетевой стек в норме'] : ['Прокси проверен', 'Брандмауэр очищен', 'DNS сброшен'],
    summary: dryRun ? 'Аудит завершён: проблем не найдено' : 'Сетевые настройки восстановлены',
  }),
  run_resilience_check: () => ({ ok: true, message: 'Сетевая устойчивость: шлюз и DNS доступны' }),
  get_settings: () => P().settings,
  save_settings: ({ settings }) => {
    const store = P();
    Object.assign(store.settings, settings || {});
    if (!store.settings.killSwitch) store.dash.kill_switch_lockdown = false;
    if (!store.dash.connected) store.dash.tun_mode = store.settings.mode === 'tun';
    syncPreviewKillSwitch(store);
    return store.settings;
  },
  reset_settings: () => {
    const store = P();
    const fresh = createPreviewStore().settings;
    store.settings = fresh;
    store.dash.kill_switch_lockdown = false;
    if (!store.dash.connected) store.dash.tun_mode = fresh.mode === 'tun';
    syncPreviewKillSwitch(store);
    return fresh;
  },
  list_route_rules: () => P().rules,
  save_route_rules: ({ rules }) => {
    P().rules = Array.isArray(rules) ? rules : [];
    return { ok: true, message: `Сохранено правил: ${P().rules.length}` };
  },
  ping_servers: () =>
    P().dash.profiles.map((p, idx) => ({
      id: p.id,
      rttMs: p.host === '0.0.0.0' || p.port <= 1 ? null : 18 + ((idx * 17 + Math.floor(Math.random() * 9)) % 130),
    })),
  export_profile_config: ({ profileId, loglevel }) => {
    const prof = P().dash.profiles.find((p) => p.id === profileId) || P().dash.profiles[0];
    const cfg = {
      log: { loglevel: loglevel || P().settings.logLevel || 'warning' },
      outbounds: prof ? [{ tag: 'proxy', protocol: prof.scheme, settings: { address: prof.host, port: prof.port } }] : [],
    };
    return { profileName: prof?.name || 'profile', json: JSON.stringify(cfg, null, 2) };
  },
  set_active_theme: ({ themeId }) => {
    const { dash } = P();
    const item = dash.themes.find((t) => t.id === (themeId || 'default')) || dash.themes[0];
    dash.active_theme = item.id;
    dash.active_theme_url = item.stylesheet_url;
    return { ok: true, active_theme: item.id, stylesheet_url: item.stylesheet_url, themes: dash.themes, message: `Тема: ${item.name}` };
  },
  delete_theme: ({ themeId }) => {
    const { dash } = P();
    dash.themes = dash.themes.filter((t) => t.builtin || t.id !== themeId);
    if (dash.active_theme === themeId) {
      dash.active_theme = 'default';
      dash.active_theme_url = '';
    }
    return { ok: true, active_theme: dash.active_theme, stylesheet_url: dash.active_theme_url, themes: dash.themes, message: 'Тема удалена' };
  },
  install_theme_bundle: ({ themeId = '', css = '' }) => {
    const { dash } = P();
    const hit = BAD_CSS.exec(css);
    if (!/^[a-z0-9][a-z0-9_-]{0,47}$/.test(themeId) || themeId === 'default' || themeId === 'obsidian-pq') {
      throw new Error('Некорректный идентификатор темы');
    }
    if (css.length > 131072 || css.includes('\\') || hit) {
      throw new Error('Небезопасный CSS' + (hit ? `: ${hit[0]}` : ''));
    }
    for (const m of css.matchAll(/url\(\s*['"]?([^'")]+)/gi)) {
      if (/^(https?:|\/\/|file:|data:|blob:|javascript:)/i.test(m[1].trim()) || m[1].includes('..')) {
        throw new Error('Внешние URL в CSS запрещены');
      }
    }
    if (!dash.themes.some((t) => t.id === themeId)) {
      dash.themes.push({ id: themeId, name: themeId, builtin: false, stylesheet_url: '' });
    }
    dash.active_theme = themeId;
    dash.active_theme_url = '';
    return { ok: true, active_theme: themeId, stylesheet_url: '', themes: dash.themes, message: `Установлена тема: ${themeId}` };
  },
  check_pq_update: () => {
    const { dash } = P();
    dash.pq_update = {
      current_version: '0.3.1',
      latest_version: '0.2.0',
      update_available: true,
      verified: true,
      ed25519_ok: true,
      pq_sig_ok: true,
      sha3_512_ok: true,
      blake3_ok: true,
      release_notes: 'Ed25519 + WOTS+/Merkle + SHA3-512 + BLAKE3 проверены',
      status_message: 'Доступно обновление 0.2.0 (PQ-подпись подтверждена)',
    };
    return dash.pq_update;
  },
  open_external_url: ({ url }) => ({ ok: true, message: `Открытие: ${url}` }),
  open_logs_dir: () => ({ ok: true, message: 'Папка логов (недоступна в браузерном предпросмотре)' }),
  read_recent_logs: () => '[INFO] hpwd preview mode active\n[INFO] ML-KEM-1024 + X25519 + Dual-AEAD ready',
  clear_all_data: () => {
    preview = createPreviewStore();
    preview.subscriptions = [];
    preview.dash.profiles = [];
    return { ok: true, message: 'Данные очищены' };
  },
  take_pending_import: () => {
    const p = P().dash.pending_import;
    P().dash.pending_import = null;
    return p;
  },
  preview_import_uri: ({ raw }) => {
    const parsed = parseUriPreview(raw);
    const pendingId = 'mock-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 6);
    mockPendingImports.set(pendingId, String(raw || '').trim());
    return {
      pendingId,
      rawPreview: parsed.rawPreview,
      scheme: parsed.scheme,
      host: parsed.host,
      port: parsed.port,
      security: parsed.security,
      name: parsed.name,
      isSubscription: Boolean(parsed.isSubscription),
    };
  },
  confirm_import_uri: ({ pendingId, rawUri, uri }) => {
    const resolved = (pendingId && mockPendingImports.get(pendingId)) || rawUri || uri || '';
    if (pendingId) mockPendingImports.delete(pendingId);
    const parsed = parseUriPreview(resolved);
    if (parsed.isSubscription) {
      MOCK.import_subscription({ url: resolved });
      return { name: parsed.name, isSubscription: true };
    }
    const item = {
      id: 'p-' + Date.now().toString(36),
      name: parsed.name,
      scheme: parsed.scheme,
      host: parsed.host,
      port: parsed.port,
      security: parsed.security,
      network: 'tcp',
      balancersCount: 0,
      balancerTypes: '',
      outboundsCount: 1,
      subTag: '',
    };
    P().dash.profiles.push(item);
    return item;
  },
  delete_profile: ({ profileId }) => {
    P().dash.profiles = P().dash.profiles.filter((p) => p.id !== profileId);
    return { ok: true, message: 'Профиль удалён' };
  },
};

export async function invokeCmd(cmd, args = {}) {
  const fn = rawInvoke();
  if (typeof fn === 'function') {
    if (cmd === 'allow_subscription_hwid') {
      return fn('refresh_subscription', { tag: args.tag, allowHwid: true });
    }
    return fn(cmd, args);
  }
  const handler = MOCK[cmd];
  if (!handler) return null;
  const res = await handler(args);
  return res === undefined ? null : structuredClone(res);
}
