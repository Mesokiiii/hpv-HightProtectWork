import { $, $$, formatTimer, pluralCount, safeHostFromUrl, t } from './dom.js';
import {
  closeWindow,
  invokeCmd,
  isSafeThemeHref,
  listenEvent,
  minimizeWindow,
  themeAssetUrl,
  toggleMaximizeWindow,
} from './transport.js';
import {
  DEFAULT_SETTINGS,
  advancePendingImport,
  clearAllHwidAllowed,
  clearHwidAllowed,
  connectError,
  enqueuePendingImport,
  getActiveSub,
  getKillSwitchMeta,
  getSelectedServer,
  isExpired,
  isExportBlocked,
  markHwidAllowed,
  modeLabel,
  realServers,
  relocalizeState,
  resetTrafficSpeed,
  serverTitle,
  setPings,
  state,
  syncFromBackend,
} from './state.js';
import {
  closeSubMenu,
  openSubMenu,
  renderConnectCard,
  renderInfo,
  renderSubMenu,
  renderSubsCards,
  renderSubscriptionsUI,
  selectFocusedSubMenu,
  stepSubMenuFocus,
} from './views_connect.js';
import { renderSettings } from './views_settings.js';

const VALID_THEMES = new Set(['system', 'dark', 'light']);
const VALID_ACCENTS = new Set(['goldapple', 'lavender', 'sky', 'lime', 'coral', 'graphite']);
const DIRECT_URI_RE = /^(?:(?:vless|vmess|trojan|ss|shadowsocks|hy2|hysteria2|hysteria|tuic|hpw|pqnative|wg|wireguard):\/\/|newhpw:\/\/(?!(?:add|import|crypt1)\/))/i;

const SETTINGS_KEYS = [
  'mode', 'killSwitch', 'connectOnLaunch', 'autostart', 'trayOnClose', 'autoReconnect',
  'subThemes', 'language', 'showRuBypassToggle', 'autoUpdate', 'expert', 'socksPort', 'httpPort',
  'allowLan', 'ipv6', 'dns', 'dnsMode', 'mtu', 'routingPreset', 'lanDirect', 'providerRouting',
  'dpi', 'fragPackets', 'fragLength', 'fragInterval', 'noise', 'balancer', 'probeUrl',
  'probeInterval', 'rekey', 'mux', 'muxConcurrency', 'logLevel', 'userAgent', 'theme', 'accent',
];

function applyLocale(lang) {
  const api = window.HPW_I18N;
  if (!api) return;
  api.setLocale(lang || 'ru');
  api.applyI18n();
  relocalizeState();
}

function buildSettingsPayload(s) {
  const out = {};
  for (const k of SETTINGS_KEYS) {
    out[k] = s[k] !== undefined ? s[k] : DEFAULT_SETTINGS[k];
  }
  return out;
}

function errText(err, ctx = '') {
  const raw = !err ? '' : typeof err === 'string' ? err : err.message || String(err);
  const s = raw
    .replace(/^daemon error \d+:\s*/i, '')
    .replace(/^daemon rejected import:?\s*/i, '')
    .trim();
  if (!s) return t('err.generic');
  if (s.includes('TUN_NEEDS_ADMIN:')) {
    return s.replace(/^.*?TUN_NEEDS_ADMIN:\s*/i, '').trim() || t('err.tunAdmin');
  }
  if (s.includes('TUN_NO_WINTUN:')) {
    return s.replace(/^.*?TUN_NO_WINTUN:\s*/i, '').trim() || t('err.tunNoWintun');
  }
  const low = s.toLowerCase();
  if (low.includes('session key') || low.includes('hpwd') || low.includes('ipc ') || low.includes('os error 2')) {
    return t('err.daemonStarting');
  }
  if (low.includes('timed out') || low.includes('timeout')) return t('err.timeout');
  if (low.includes('winhttp') || low.includes('dns') || low.includes('connect') || low.includes('network')) {
    return t('err.network');
  }
  if (ctx === 'sub' && (low.includes('404') || low.includes('not found'))) return t('err.subNotFound');
  if (ctx === 'sub' && (low.includes('401') || low.includes('403') || low.includes('forbidden'))) {
    return t('err.subForbidden');
  }
  if (low.includes('no valid proxy') || low.includes('empty subscription')) return t('err.subEmpty');
  return s;
}

function serverCountLabel(sub) {
  return pluralCount('plural.server', realServers(sub).length);
}

const themeMq = window.matchMedia('(prefers-color-scheme: dark)');

function loadPref(key, validSet, fallback) {
  try {
    const v = localStorage.getItem(key);
    return v && validSet.has(v) ? v : fallback;
  } catch {
    return fallback;
  }
}

let themePref = loadPref('theme', VALID_THEMES, 'system');
let accentPref = loadPref('accentV2', VALID_ACCENTS, 'goldapple');

function applyTheme() {
  const dark = themePref === 'dark' || (themePref === 'system' && themeMq.matches);
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  $$('#themeGroup .seg-btn, #sidebarTheme button').forEach((btn) => {
    const on = btn.dataset.themeOpt === themePref;
    btn.classList.toggle('active', on);
    btn.setAttribute('aria-checked', String(on));
  });
}

function applyAccent(name) {
  const safe = VALID_ACCENTS.has(name) ? name : 'goldapple';
  accentPref = safe;
  document.documentElement.dataset.accent = safe;
  $$('#accentPicker .swatch').forEach((sw) => {
    const on = sw.dataset.accent === safe;
    sw.classList.toggle('active', on);
    sw.setAttribute('aria-checked', String(on));
  });
}

applyTheme();
applyAccent(accentPref);

let settingsSaveChain = Promise.resolve(true);

function persistSettings() {
  const payload = buildSettingsPayload(state.settings);
  const run = async () => {
    try {
      await invokeCmd('save_settings', { settings: payload });
      return true;
    } catch (e) {
      showToast(t('err.saveFailed', { err: errText(e) }));
      return false;
    }
  };
  const next = settingsSaveChain.then(run, run);
  settingsSaveChain = next.catch(() => false);
  return next;
}

function setTheme(pref, persist = true) {
  if (!VALID_THEMES.has(pref)) return;
  themePref = pref;
  try {
    localStorage.setItem('theme', pref);
  } catch {}
  state.settings.theme = pref;
  applyTheme();
  if (persist) void persistSettings();
}

function setAccent(name, persist = true) {
  if (!VALID_ACCENTS.has(name)) return;
  try {
    localStorage.setItem('accentV2', name);
  } catch {}
  state.settings.accent = name;
  applyAccent(name);
  if (persist) void persistSettings();
}

function applySandboxedThemeLink(forceReload = false) {
  const link = $('#hpw-theme-link');
  if (!link) return;
  if (!state.settings.subThemes || !state.activeTheme || state.activeTheme === 'default') {
    if (link.hasAttribute('href')) link.removeAttribute('href');
    return;
  }
  const baseHref = state.activeThemeUrl || themeAssetUrl(state.activeTheme);
  if (!baseHref || !isSafeThemeHref(baseHref)) {
    if (link.hasAttribute('href')) link.removeAttribute('href');
    return;
  }
  const nextHref =
    forceReload && !baseHref.includes('?') ? `${baseHref}?v=${Date.now()}` : baseHref;
  if (isSafeThemeHref(nextHref) && link.getAttribute('href') !== nextHref) {
    link.setAttribute('href', nextHref);
  }
}

let toastTimer = null;
function showToast(text, durationMs = 2600) {
  const toast = $('#toast');
  if (!toast || !text) return;
  toast.textContent = String(text);
  toast.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove('show'), durationMs);
}

function openModal(id) {
  const backdrop = $(`#${id}`);
  if (!backdrop) return;
  backdrop.classList.add('open');
  const input = backdrop.querySelector('input');
  if (input) setTimeout(() => input.focus(), 50);
}

function closeModal(id) {
  const backdrop = $(`#${id}`);
  if (backdrop) backdrop.classList.remove('open');
}

function openExportModal(title, content) {
  const titleEl = $('#exportModalTitle');
  const bodyEl = $('#exportModalBody');
  if (titleEl) titleEl.textContent = title || t('modal.exportTitle');
  if (bodyEl) bodyEl.textContent = String(content ?? '');
  openModal('exportModal');
}

let confirmAction = null;
function askConfirm(title, text, okLabel, action) {
  const tEl = $('#confirmTitle');
  const dEl = $('#confirmText');
  const okEl = $('#confirmOkBtn');
  if (tEl) tEl.textContent = title;
  if (dEl) dEl.textContent = text;
  if (okEl) okEl.textContent = okLabel;
  confirmAction = action;
  openModal('confirmModal');
}

function renderPendingImport() {
  const modal = $('#hpw-import-confirm');
  if (!modal) return;
  const imp = state.pendingImport;
  if (!imp || !(imp.rawPreview || imp.raw_uri)) {
    modal.hidden = true;
    return;
  }
  const setTxt = (sel, val) => {
    const node = $(sel);
    if (node) node.textContent = val || '—';
  };
  setTxt('#imp-name', imp.name);
  setTxt('#imp-scheme', imp.scheme);
  setTxt('#imp-endpoint', imp.host ? `${imp.host}:${imp.port || 443}` : '—');
  setTxt('#imp-security', imp.security);
  setTxt('#imp-raw', imp.rawPreview || imp.raw_uri);
  modal.hidden = false;
}

function closeMobileSidebar() {
  $('#sidebar')?.classList.remove('open');
  $('#sidebarOverlay')?.classList.remove('open');
}

function switchView(viewName) {
  const target = $(`#view-${viewName}`);
  if (!target) return;
  $$('.view').forEach((v) => v.classList.remove('active'));
  target.classList.add('active');
  $$('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.view === viewName));
  closeMobileSidebar();
}

function syncSidebar() {
  const S = state.settings;
  const ks = $('#sidebarKillSwitch');
  if (ks) {
    ks.classList.toggle('on', Boolean(S.killSwitch));
    ks.setAttribute('aria-checked', String(Boolean(S.killSwitch)));
  }
  const ksMeta = getKillSwitchMeta();
  const ksSub = $('#sidebarKillSwitchSub');
  if (ksSub) {
    ksSub.textContent = ksMeta.state === 'off' ? t('sidebar.ksProtection') : ksMeta.label;
    ksSub.classList.remove('ks-sub--ok', 'ks-sub--warn', 'ks-sub--danger');
    if (ksMeta.tone === 'ok') ksSub.classList.add('ks-sub--ok');
    else if (ksMeta.tone === 'warn') ksSub.classList.add('ks-sub--warn');
    else if (ksMeta.tone === 'danger') ksSub.classList.add('ks-sub--danger');
  }
  const settingsKs = $('#settingsKillSwitchStatus');
  if (settingsKs) {
    settingsKs.textContent = ksMeta.label;
    settingsKs.className = `ks-status ks-status--${ksMeta.tone}`;
  }
  const protoLbl = $('#sidebarProtocolLabel');
  if (protoLbl) protoLbl.textContent = modeLabel(S.mode);

  $$('.mode-switch [data-mode]').forEach((b) => {
    const on = b.dataset.mode === S.mode;
    b.classList.toggle('active', on);
    b.setAttribute('aria-checked', String(on));
  });

  const ub = $('#updateBanner');
  const ver = $('#updateBannerVer');
  const pq = state.pqUpdate || {};
  const hasUpd = Boolean(pq.update_available && pq.latest_version);
  if (ub) ub.hidden = !hasUpd;
  if (ver) ver.textContent = hasUpd ? pq.latest_version : '';
}

const connectHandlers = {
  onSelectSub: (subId) => activateSub(subId),
  onSelectServer: (srvId) => selectServer(srvId),
  onRefreshSub: (tag) => refreshSubscription(tag),
  onDeleteSub: (tag) => askRemoveSub(tag),
  onOpenHwid: (sub) => askHwid(sub),
  onOpenExternal: (url, label) => openExternal(url, label),
  onOpenAddSub: () => openAddSub(),
};

function renderAll() {
  window.HPW_I18N?.applyI18n?.();
  renderConnectCard();
  renderSubscriptionsUI(connectHandlers);
  renderSettings({ themePref, accentPref });
  syncSidebar();
  applyTheme();
  applyAccent(accentPref);
  renderPendingImport();
}

function stopSessionTimer() {
  if (state.timerId !== null) {
    clearInterval(state.timerId);
    state.timerId = null;
  }
}

function ensureSessionTimer() {
  if (state.status !== 'connected') {
    stopSessionTimer();
    const timerEl = $('#sessionTimer');
    if (timerEl) timerEl.textContent = '00:00:00';
    return;
  }
  if (state.timerId !== null) return;
  state.timerId = setInterval(() => {
    if (state.status !== 'connected') {
      stopSessionTimer();
      return;
    }
    state.connectedSeconds += 1;
    const timerEl = $('#sessionTimer');
    if (timerEl) timerEl.textContent = formatTimer(state.connectedSeconds);
  }, 1000);
}

let polling = false;
let connectGen = 0;
let pingQueued = false;

async function hydrateAll({ checkUpdate = false } = {}) {
  const [dashRes, subsRes, settingsRes, rulesRes] = await Promise.allSettled([
    invokeCmd('get_dashboard_state'),
    invokeCmd('list_subscriptions'),
    invokeCmd('get_settings'),
    invokeCmd('list_route_rules'),
  ]);

  const dash = dashRes.status === 'fulfilled' ? dashRes.value : null;
  const subs = subsRes.status === 'fulfilled' ? subsRes.value : null;
  const settings = settingsRes.status === 'fulfilled' ? settingsRes.value : null;
  const rules = rulesRes.status === 'fulfilled' ? rulesRes.value : null;

  syncFromBackend(dash, subs, settings, rules);
  applyLocale(state.settings.language);

  if (settings?.theme && VALID_THEMES.has(settings.theme)) {
    themePref = settings.theme;
    try {
      localStorage.setItem('theme', themePref);
    } catch {}
  }
  if (settings?.accent && VALID_ACCENTS.has(settings.accent)) {
    accentPref = settings.accent;
    try {
      localStorage.setItem('accentV2', accentPref);
    } catch {}
  }

  applySandboxedThemeLink();
  ensureSessionTimer();
  renderAll();

  if (checkUpdate && state.settings.autoUpdate) {
    try {
      const upd = await invokeCmd('check_pq_update', { manifestUrl: null });
      if (upd && typeof upd === 'object') {
        state.pqUpdate = { ...state.pqUpdate, ...upd };
        syncSidebar();
        if ($('#view-settings')?.classList.contains('active')) {
          renderSettings({ themePref, accentPref });
        }
      }
    } catch {}
  }
}

async function refreshSubAndDash() {
  const [dashRes, subsRes] = await Promise.allSettled([
    invokeCmd('get_dashboard_state'),
    invokeCmd('list_subscriptions'),
  ]);
  syncFromBackend(
    dashRes.status === 'fulfilled' ? dashRes.value : null,
    subsRes.status === 'fulfilled' ? subsRes.value : null,
    null,
    null
  );
  applySandboxedThemeLink();
  ensureSessionTimer();
  renderAll();
}

async function pollTelemetry() {
  if (polling || state.status === 'connecting' || state.switchingServer) return;
  polling = true;
  const gen = connectGen;
  try {
    const prevOnline = state.daemonOnline;
    const prevConnected = state.status === 'connected';
    const prevLockdown = state.killSwitchLockdown;
    const dash = await invokeCmd('get_dashboard_state');
    if (gen !== connectGen || state.status === 'connecting' || state.switchingServer) return;
    if (dash) {
      syncFromBackend(dash, null, null, null);
      ensureSessionTimer();
      renderConnectCard();
      syncSidebar();
      renderPendingImport();
      if (!prevLockdown && state.killSwitchLockdown) {
        showToast(t('toast.ksTriggered'), 5000);
      }
      if (prevOnline !== state.daemonOnline || prevConnected !== (state.status === 'connected')) {
        renderSubscriptionsUI(connectHandlers);
      }
    }
  } catch {
    if (gen !== connectGen) return;
    state.daemonOnline = false;
    renderConnectCard();
  } finally {
    polling = false;
  }
}

async function startConnect({ switching = false, prevServerId = null, retriedAdmin = false } = {}) {
  const gen = ++connectGen;
  const sub = getActiveSub();
  const srv = getSelectedServer();
  if (!srv) {
    openAddSub();
    return;
  }

  const err = connectError(srv, sub);
  if (err) {
    if (switching) {
      if (prevServerId) state.selectedServerId = prevServerId;
      state.status = 'connected';
      state.error = '';
      renderConnectCard();
      renderSubscriptionsUI(connectHandlers);
      showToast(err);
    } else {
      stopSessionTimer();
      const timerEl = $('#sessionTimer');
      if (timerEl) timerEl.textContent = '00:00:00';
      state.status = 'error';
      state.connected = false;
      state.tunMode = false;
      state.activeMode = null;
      state.error = err;
      resetTrafficSpeed();
      renderConnectCard();
    }
    if (sub && sub.hwid && !sub.hwidAllowed) askHwid(sub);
    return;
  }

  if (switching) {
    state.switchingServer = true;
    state.error = '';
    renderConnectCard();
    renderSubscriptionsUI(connectHandlers);
    showToast(t('toast.switching', { name: serverTitle(srv) }));
  } else {
    state.switchingServer = false;
    stopSessionTimer();
    const timerEl = $('#sessionTimer');
    if (timerEl) timerEl.textContent = '00:00:00';
    state.status = 'connecting';
    state.error = '';
    renderConnectCard();
  }

  try {
    const res = await invokeCmd('connect_profile', {
      profileId: srv.id,
      tunMode: state.settings.mode === 'tun',
    });
    if (gen !== connectGen) return;
    if (res && res.ok === false) {
      throw new Error(res.message || t('err.generic'));
    }
    state.status = 'connected';
    state.connected = true;
    state.tunMode = state.settings.mode === 'tun';
    state.activeMode = state.settings.mode;
    state.killSwitchLockdown = false;
    state.error = '';
    if (!switching) {
      state.connectedSeconds = 0;
      resetTrafficSpeed();
    }
    ensureSessionTimer();
    const dash = await invokeCmd('get_dashboard_state').catch(() => null);
    if (gen !== connectGen) return;
    if (dash) syncFromBackend(dash, null, null, null);
    const cur = getSelectedServer() || srv;
    showToast(
      switching || !cur.city
        ? t('toast.connected', { name: serverTitle(cur) })
        : t('toast.connectedCity', { name: serverTitle(cur), city: cur.city })
    );
  } catch (e) {
    if (gen !== connectGen) return;
    const rawMsg = !e ? '' : typeof e === 'string' ? e : e.message || String(e);
    if (state.settings.mode === 'tun' && rawMsg.includes('TUN_NEEDS_ADMIN')) {
      let elevCancelled = false;
      if (!retriedAdmin) {
        showToast(t('toast.elevPrompt'), 4200);
        try {
          await invokeCmd('elevate_daemon_for_tun');
          if (gen !== connectGen) return;
          return await startConnect({ switching, prevServerId, retriedAdmin: true });
        } catch {
          if (gen !== connectGen) return;
          elevCancelled = true;
        }
      }
      const dash = await invokeCmd('get_dashboard_state').catch(() => null);
      if (gen !== connectGen) return;
      if (dash && dash.connected) {
        syncFromBackend(dash, null, null, null);
        const liveMode = dash.tun_mode ? 'tun' : 'proxy';
        if (state.settings.mode !== liveMode) {
          state.settings.mode = liveMode;
          await persistSettings();
          if (gen !== connectGen) return;
        }
        state.selectedServerId = prevServerId || dash.active_profile || state.selectedServerId;
        state.status = 'connected';
        state.connected = true;
        state.tunMode = Boolean(dash.tun_mode);
        state.error = '';
        ensureSessionTimer();
        renderSettings({ themePref, accentPref });
        showToast(t(elevCancelled ? 'toast.elevKeptProxy' : 'toast.elevKeptProxyAdmin'), 4200);
        return;
      }
      if (dash) syncFromBackend(dash, null, null, null);
      state.status = 'error';
      state.connected = false;
      state.tunMode = false;
      state.activeMode = null;
      state.error = t('err.tunAdminFull');
      resetTrafficSpeed();
      stopSessionTimer();
      renderSettings({ themePref, accentPref });
      showToast(t(elevCancelled ? 'toast.elevCancelledAdmin' : 'toast.adminRequired'), 4200);
      return;
    }
    if (switching) {
      const dash = await invokeCmd('get_dashboard_state').catch(() => null);
      if (gen !== connectGen) return;
      if (dash && dash.connected) {
        syncFromBackend(dash, null, null, null);
        state.selectedServerId = prevServerId || dash.active_profile || state.selectedServerId;
        state.status = 'connected';
        state.connected = true;
        state.tunMode = Boolean(dash.tun_mode);
        state.error = '';
        ensureSessionTimer();
        showToast(t('toast.switchFailedKept', { name: serverTitle(getSelectedServer()) }));
        return;
      }
    }
    state.status = 'error';
    state.connected = false;
    state.tunMode = false;
    state.activeMode = null;
    state.error = errText(e);
    resetTrafficSpeed();
    stopSessionTimer();
    showToast(t('err.connectFailed', { err: state.error }));
  } finally {
    if (gen === connectGen) {
      state.switchingServer = false;
      renderConnectCard();
      renderSubscriptionsUI(connectHandlers);
      syncSidebar();
    }
  }
}

async function disconnect(silent = false) {
  const gen = ++connectGen;
  const wasLockdown = state.killSwitchLockdown;
  state.switchingServer = false;
  stopSessionTimer();
  try {
    await invokeCmd('disconnect_vpn');
  } catch (e) {
    if (gen !== connectGen) return;
    if (!silent) showToast(t('err.disconnect', { err: errText(e) }));
  }
  if (gen !== connectGen) return;
  state.status = 'disconnected';
  state.connected = false;
  state.tunMode = false;
  state.activeMode = null;
  state.killSwitchLockdown = false;
  state.error = '';
  state.connectedSeconds = 0;
  resetTrafficSpeed();
  const timerEl = $('#sessionTimer');
  if (timerEl) timerEl.textContent = '00:00:00';
  const dash = await invokeCmd('get_dashboard_state').catch(() => null);
  if (gen !== connectGen) return;
  if (dash) syncFromBackend(dash, null, null, null);
  renderConnectCard();
  renderSubscriptionsUI(connectHandlers);
  syncSidebar();
  if (!silent) {
    showToast(wasLockdown ? t('toast.ksCleared') : t('toast.disconnected'));
  }
}

function selectServer(srvId) {
  if (state.switchingServer || !srvId || srvId === state.selectedServerId) return;
  const prevServerId = state.selectedServerId;
  state.selectedServerId = srvId;
  if (state.status === 'connected') {
    void startConnect({ switching: true, prevServerId });
  } else if (state.status === 'connecting') {
    void startConnect();
  } else {
    if (state.status === 'error') {
      state.status = 'disconnected';
      state.error = '';
    }
    renderConnectCard();
  }
  renderSubscriptionsUI(connectHandlers);
}

function activateSub(id) {
  if (!id || id === state.activeSubId) return;
  const sub = state.subscriptions.find((s) => s.id === id);
  if (!sub) return;
  const wasConnected = state.status === 'connected';
  const wasConnecting = state.status === 'connecting';
  const prevServerId = state.selectedServerId;
  if (state.status === 'error') {
    state.status = 'disconnected';
    state.error = '';
  }
  state.activeSubId = sub.id;
  state.selectedServerId = realServers(sub)[0]?.id ?? sub.servers[0]?.id ?? null;
  state.searchQuery = '';
  const search = $('#serverSearch');
  if (search) search.value = '';
  renderAll();
  if (wasConnected) {
    if (sub.servers.length) void startConnect({ switching: true, prevServerId });
    else void disconnect(true);
  } else if (wasConnecting) {
    if (sub.servers.length) void startConnect();
    else void disconnect(true);
  } else if (sub.hwid && !sub.hwidAllowed) {
    askHwid(sub);
  }
  showToast(t('toast.subSelected', { name: sub.name }));
}

const ACTION_COOLDOWN_MS = 3000;

async function runPingServers({ silent = false, force = false } = {}) {
  if (state.pinging) {
    if (silent && force) pingQueued = true;
    else if (!silent) showToast(t('toast.busy'));
    return;
  }
  if (!force && Date.now() < state.pingCooldownUntil) {
    if (!silent) showToast(t('toast.cooldownPing'));
    return;
  }
  state.pinging = true;
  renderSubscriptionsUI(connectHandlers);
  if (!silent) showToast(t('toast.pingStart'));
  try {
    const results = await invokeCmd('ping_servers');
    if (results) setPings(results);
    if (!silent) showToast(t('toast.pingDone'));
  } catch (e) {
    if (!silent) showToast(t('err.ping', { err: errText(e) }));
  } finally {
    state.pinging = false;
    if (!force) state.pingCooldownUntil = Date.now() + ACTION_COOLDOWN_MS;
    renderConnectCard();
    renderSubscriptionsUI(connectHandlers);
    if (pingQueued) {
      pingQueued = false;
      void runPingServers({ silent: true, force: true });
    }
  }
}

async function refreshAllSubscriptions() {
  if (state.refreshingSubs) {
    showToast(t('toast.busy'));
    return;
  }
  if (Date.now() < state.subRefreshCooldownUntil) {
    showToast(t('toast.cooldownRefresh'));
    return;
  }
  const remoteSubs = state.subscriptions.filter((s) => !s.standalone && s.tag);
  if (!remoteSubs.length) {
    showToast(t('toast.noSubsToRefresh'));
    return;
  }
  state.refreshingSubs = true;
  renderSubscriptionsUI(connectHandlers);
  showToast(
    remoteSubs.length === 1 ? t('toast.refreshOne', { name: remoteSubs[0].name }) : t('toast.refreshAll')
  );
  let okCount = 0;
  let lastErr = '';
  try {
    for (const sub of remoteSubs) {
      try {
        await invokeCmd('refresh_subscription', { tag: sub.tag, allowHwid: Boolean(sub.hwidAllowed) });
        okCount += 1;
      } catch (e) {
        lastErr = errText(e, 'sub');
      }
    }
    await refreshSubAndDash();
    if (okCount === remoteSubs.length) {
      const updatedOne =
        remoteSubs.length === 1 ? state.subscriptions.find((s) => s.tag === remoteSubs[0].tag) : null;
      showToast(
        updatedOne
          ? t('toast.refreshDoneOne', { name: updatedOne.name, count: serverCountLabel(updatedOne) })
          : t('toast.refreshDoneMany', { count: okCount })
      );
    } else if (okCount > 0) {
      showToast(t('toast.refreshPartial', { ok: okCount, total: remoteSubs.length, err: lastErr }));
    } else {
      showToast(t('err.refresh', { err: lastErr || t('toast.checkInternet') }));
    }
  } finally {
    state.refreshingSubs = false;
    state.subRefreshCooldownUntil = Date.now() + ACTION_COOLDOWN_MS;
    renderConnectCard();
    renderSubscriptionsUI(connectHandlers);
  }
  if (okCount > 0) void runPingServers({ silent: true, force: true });
}

async function openExternal(url, label = null) {
  if (!url) return;
  const lbl = label || t('common.link');
  try {
    const res = await invokeCmd('open_external_url', { url });
    showToast(res?.message || t('toast.externalOpened', { label: lbl }));
  } catch (e) {
    showToast(t('err.openLink', { err: errText(e) }));
  }
}

function setAddSubError(msg) {
  const errEl = $('#addSubError');
  const inp = $('#subUrlInput');
  if (errEl) errEl.textContent = msg || '';
  if (inp) inp.classList.toggle('invalid', Boolean(msg));
}

function openAddSub() {
  const inp = $('#subUrlInput');
  if (inp) inp.value = '';
  setAddSubError('');
  openModal('addSubModal');
}

function parseAddInput(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return null;
  const cryptMatch = trimmed.match(/newhpw:\/\/crypt1\/[A-Za-z0-9_+/=-]+/i);
  if (cryptMatch) return { kind: 'sub', url: cryptMatch[0] };
  const deepWrap = trimmed.match(/(?:happ|newhpw|v2raytun|hiddify):\/\/(?:add|import)\/(\S+)/i);
  if (deepWrap) {
    let inner = deepWrap[1];
    try {
      inner = decodeURIComponent(inner);
    } catch {}
    if (/^newhpw:\/\/crypt1\/[A-Za-z0-9_+/=-]+/i.test(inner)) return { kind: 'sub', url: inner };
    if (/^https?:\/\/[^\s/]+/i.test(inner)) return { kind: 'sub', url: inner };
    if (DIRECT_URI_RE.test(inner)) return { kind: 'uri', raw: inner };
  }
  if (DIRECT_URI_RE.test(trimmed)) return { kind: 'uri', raw: trimmed };
  const httpMatch = trimmed.match(/https?:\/\/[^\s"'<>]+/i);
  if (httpMatch) return { kind: 'sub', url: httpMatch[0] };
  const uriInText = trimmed.match(
    /(?:(?:vless|vmess|trojan|ss|shadowsocks|hy2|hysteria2|hysteria|tuic|hpw|pqnative|wg|wireguard):\/\/\S+|newhpw:\/\/(?!(?:add|import|crypt1)\/)\S+)/i
  );
  if (uriInText) return { kind: 'uri', raw: uriInText[0] };
  return null;
}

let pendingHwidResetUrl = '';
function askHwid(sub) {
  if (!sub) return;
  state.pendingHwidSubId = sub.id;
  pendingHwidResetUrl = sub.hwidResetUrl || '';
  const descEl = $('#hwidDesc');
  if (descEl) descEl.textContent = t('modal.hwidDesc', { name: sub.name });
  const extra = $('#hwidExtra');
  const devInfo = $('#hwidDevicesInfo');
  const resetBtn = $('#hwidResetBtn');
  const hasDevices = sub.hwidLimit > 0;
  const hasReset = Boolean(pendingHwidResetUrl);
  if (devInfo) {
    devInfo.hidden = !hasDevices;
    if (hasDevices) {
      devInfo.textContent = t('modal.hwidDevices', { active: sub.hwidActive ?? 0, limit: sub.hwidLimit });
    }
  }
  if (resetBtn) {
    resetBtn.hidden = !hasReset;
    resetBtn.textContent = t('modal.hwidReset');
    if (hasReset) resetBtn.title = safeHostFromUrl(pendingHwidResetUrl) || pendingHwidResetUrl;
  }
  if (extra) extra.hidden = !hasDevices && !hasReset;
  openModal('hwidModal');
}

function askRemoveSub(subId) {
  const sub = state.subscriptions.find((s) => s.id === subId || s.tag === subId);
  if (!sub || sub.standalone) return;
  state.pendingRemoveSubId = sub.id;
  const live = sub.id === state.activeSubId && state.status !== 'disconnected' && state.status !== 'error';
  const desc = $('#removeSubDesc');
  if (desc) {
    desc.textContent = t('modal.removeSubDesc', {
      name: sub.name,
      live: live ? t('modal.removeSubLive') : '',
    });
  }
  openModal('removeSubModal');
}

async function refreshSubscription(tag) {
  if (state.refreshingSubs) {
    showToast(t('toast.busy'));
    return;
  }
  if (Date.now() < state.subRefreshCooldownUntil) {
    showToast(t('toast.cooldownRefresh'));
    return;
  }
  const sub = state.subscriptions.find((s) => s.tag === tag || s.id === tag);
  if (!sub || sub.standalone) return;
  state.refreshingSubs = true;
  renderSubscriptionsUI(connectHandlers);
  showToast(t('toast.refreshOne', { name: sub.name }));
  let ok = false;
  try {
    await invokeCmd('refresh_subscription', { tag: sub.tag, allowHwid: Boolean(sub.hwidAllowed) });
    await refreshSubAndDash();
    const updated = state.subscriptions.find((s) => s.tag === sub.tag) || sub;
    showToast(t('toast.refreshDoneOne', { name: updated.name, count: serverCountLabel(updated) }));
    ok = true;
  } catch (e) {
    showToast(t('err.refresh', { err: errText(e, 'sub') }));
  } finally {
    state.refreshingSubs = false;
    state.subRefreshCooldownUntil = Date.now() + ACTION_COOLDOWN_MS;
    renderSubscriptionsUI(connectHandlers);
  }
  if (ok) void runPingServers({ silent: true, force: true });
}

async function toggleQuickRuBypass() {
  const prev = state.settings.routingPreset;
  const next = prev === 'ru-direct' ? 'all' : 'ru-direct';
  state.settings.routingPreset = next;
  renderConnectCard();
  renderSettings({ themePref, accentPref });
  syncSidebar();
  const saved = await persistSettings();
  if (!saved) {
    state.settings.routingPreset = prev;
    renderConnectCard();
    renderSettings({ themePref, accentPref });
    syncSidebar();
    return;
  }
  if (state.status === 'connected') {
    void startConnect({ switching: true, prevServerId: state.selectedServerId });
  } else if (state.status === 'connecting') {
    void startConnect();
  } else {
    showToast(t(next === 'ru-direct' ? 'quickRu.enabledToast' : 'quickRu.disabledToast'), 2800);
  }
}

async function setSetting(key, val) {
  const prev = state.settings[key];
  state.settings[key] = val;

  if (key === 'killSwitch') {
    try {
      const res = await invokeCmd('set_kill_switch', { enabled: Boolean(val) });
      state.killSwitchDesired = Boolean(val);
      if (!val) {
        state.killSwitchLockdown = false;
        state.killSwitchArmed = false;
        state.killSwitchState = 'off';
      } else if (!state.killSwitchLockdown) {
        state.killSwitchState = state.killSwitchArmed ? 'armed' : 'standby';
      }
      showToast(res?.message || t(val ? 'toast.ksOn' : 'toast.ksOff'));
    } catch (e) {
      state.settings[key] = prev;
      renderSettings({ themePref, accentPref });
      renderConnectCard();
      syncSidebar();
      showToast(t('err.ks', { err: errText(e) }));
      return;
    }
  } else if (key === 'subThemes') {
    applySandboxedThemeLink(true);
  } else if (key === 'language') {
    applyLocale(val);
  }

  const saved = await persistSettings();
  if (!saved) {
    state.settings[key] = prev;
    if (key === 'subThemes') applySandboxedThemeLink(true);
    if (key === 'language') applyLocale(prev);
    renderAll();
    return;
  }

  if (key === 'killSwitch') {
    const dash = await invokeCmd('get_dashboard_state').catch(() => null);
    if (dash) syncFromBackend(dash, null, null, null);
  }

  if (key === 'mode' || key === 'routingPreset') {
    if (state.status === 'connected') {
      void startConnect({ switching: true, prevServerId: state.selectedServerId });
    } else if (state.status === 'connecting') {
      void startConnect();
    }
  }
  renderAll();
}

async function saveRouteRules(silent = false) {
  // Keep state.rules 1:1 with rendered DOM rule rows so empty drafts never shift indices
  const payload = state.rules
    .map((r) => ({
      matchExpr: String(r.matchExpr ?? r.match ?? '').trim(),
      kind: String(r.kind ?? r.type ?? 'domain'),
      action: String(r.action ?? 'direct'),
    }))
    .filter((r) => r.matchExpr.length > 0);
  try {
    const res = await invokeCmd('save_route_rules', { rules: payload });
    renderInfo();
    if (!silent) showToast(res?.message || t('toast.rulesSaved'));
  } catch (e) {
    showToast(t('err.rules', { err: errText(e) }));
  }
}

function formatPqReport(pq) {
  const mark = (ok) => (ok ? t('report.pqOk') : t('report.pqUnchecked'));
  return [
    `${t('report.pqCur')}  ${pq.current_version || '0.3.1'}`,
    `${t('report.pqNew')}    ${pq.latest_version || '—'}`,
    `${t('report.pqStatus')}          ${pq.status_message || '—'}`,
    '',
    t('report.pqHeader'),
    `  Ed25519:       ${mark(pq.ed25519_ok)}`,
    `  WOTS+/Merkle:  ${mark(pq.pq_sig_ok)}`,
    `  SHA3-512:      ${mark(pq.sha3_512_ok)}`,
    `  BLAKE3:        ${mark(pq.blake3_ok)}`,
    '',
    t('report.pqNotes'),
    pq.release_notes || t('report.pqNoNotes'),
  ].join('\n');
}

async function copyToClipboard(text, okMsg) {
  try {
    await navigator.clipboard.writeText(String(text ?? ''));
    showToast(okMsg || t('common.copied'));
    return true;
  } catch {
    showToast(t('err.noClipboard'));
    return false;
  }
}

async function runSettingsAction(act, id) {
  switch (act) {
    case 'checkUpdate': {
      showToast(t('toast.updChecking'));
      try {
        const upd = await invokeCmd('check_pq_update', { manifestUrl: null });
        if (upd && typeof upd === 'object') state.pqUpdate = { ...state.pqUpdate, ...upd };
        renderSettings({ themePref, accentPref });
        syncSidebar();
        showToast(
          state.pqUpdate.update_available && state.pqUpdate.latest_version
            ? t('toast.updAvail', { ver: state.pqUpdate.latest_version })
            : state.pqUpdate.status_message || t('toast.updLatest')
        );
      } catch (e) {
        showToast(t('err.updCheck', { err: errText(e) }));
      }
      break;
    }

    case 'inspectUpdate': {
      const pq = state.pqUpdate || {};
      openExportModal(
        pq.latest_version ? t('report.pqTitle', { ver: pq.latest_version }) : t('report.pqCheckTitle'),
        formatPqReport(pq)
      );
      break;
    }

    case 'applyUpdate': {
      if (state.applyingUpdate) {
        showToast(t('toast.updBusy'));
        return;
      }
      state.applyingUpdate = true;
      renderSettings({ themePref, accentPref });
      showToast(t('toast.updApplying'));
      try {
        const upd = await invokeCmd('apply_pq_update', { manifestUrl: null });
        if (upd && typeof upd === 'object') state.pqUpdate = { ...state.pqUpdate, ...upd };
        showToast(upd?.status_message || t('toast.updApplied'));
      } catch (e) {
        showToast(t('err.updApply', { err: errText(e) }));
      } finally {
        state.applyingUpdate = false;
        renderSettings({ themePref, accentPref });
        syncSidebar();
      }
      break;
    }

    case 'applyTheme': {
      if (!id) return;
      try {
        const res = await invokeCmd('set_active_theme', { themeId: id });
        if (res) {
          state.activeTheme = res.active_theme ?? id;
          state.activeThemeUrl = res.stylesheet_url ?? '';
          if (Array.isArray(res.themes)) state.themes = res.themes;
        }
        applySandboxedThemeLink(true);
        renderSettings({ themePref, accentPref });
        showToast(res?.message || t('toast.themeApplied', { id }));
      } catch (e) {
        showToast(t('err.theme', { err: errText(e) }));
      }
      break;
    }

    case 'removeTheme': {
      if (!id) return;
      try {
        const res = await invokeCmd('delete_theme', { themeId: id });
        if (res) {
          state.activeTheme = res.active_theme ?? 'default';
          state.activeThemeUrl = res.stylesheet_url ?? '';
          if (Array.isArray(res.themes)) state.themes = res.themes;
        }
        applySandboxedThemeLink(true);
        renderSettings({ themePref, accentPref });
        showToast(res?.message || t('toast.themeDeleted'));
      } catch (e) {
        showToast(t('err.themeDelete', { err: errText(e) }));
      }
      break;
    }

    case 'clearData': {
      askConfirm(t('confirm.clearTitle'), t('confirm.clearDesc'), t('confirm.clearOk'), async () => {
        if (state.status !== 'disconnected') await disconnect(true);
        try {
          const res = await invokeCmd('clear_all_data');
          try {
            localStorage.clear();
          } catch {}
          clearAllHwidAllowed();
          state.pings = {};
          state.activeSubId = null;
          state.selectedServerId = null;
          state.pendingImport = null;
          state.pendingImportQueue = [];
          await hydrateAll();
          showToast(res?.message || t('toast.cleared'));
        } catch (e) {
          showToast(t('err.clear', { err: errText(e) }));
        }
      });
      break;
    }

    case 'resetSettings': {
      askConfirm(t('confirm.resetTitle'), t('confirm.resetDesc'), t('confirm.resetOk'), async () => {
        try {
          const fresh = await invokeCmd('reset_settings');
          if (fresh && typeof fresh === 'object') {
            state.settings = { ...DEFAULT_SETTINGS, ...fresh, rules: state.rules };
            if (VALID_THEMES.has(state.settings.theme)) setTheme(state.settings.theme, false);
            if (VALID_ACCENTS.has(state.settings.accent)) setAccent(state.settings.accent, false);
          } else {
            state.settings = { ...DEFAULT_SETTINGS, rules: state.rules };
          }
          applyLocale(state.settings.language);
          applySandboxedThemeLink(true);
          const dash = await invokeCmd('get_dashboard_state').catch(() => null);
          if (dash) syncFromBackend(dash, null, null, null);
          renderAll();
          showToast(t('toast.resetDone'));
        } catch (e) {
          showToast(t('err.reset', { err: errText(e) }));
        }
      });
      break;
    }

    case 'addRule': {
      state.rules.push({ matchExpr: '', kind: 'domain', action: 'direct' });
      state.settings.rules = state.rules;
      renderSettings({ themePref, accentPref });
      const inputs = $$('#settingsRoot [data-field="matchExpr"]');
      inputs[inputs.length - 1]?.focus();
      break;
    }

    case 'removeRule': {
      const idx = Number(id);
      if (Number.isInteger(idx) && idx >= 0 && idx < state.rules.length) {
        state.rules.splice(idx, 1);
        state.settings.rules = state.rules;
        renderSettings({ themePref, accentPref });
        await saveRouteRules();
      }
      break;
    }

    case 'openLogs': {
      try {
        const res = await invokeCmd('open_logs_dir');
        showToast(res?.message || t('toast.logsOpened'));
      } catch (e) {
        showToast(t('err.logsOpen', { err: errText(e) }));
      }
      break;
    }

    case 'viewLogs': {
      try {
        const logs = await invokeCmd('read_recent_logs');
        openExportModal(t('report.logsTitle'), logs || t('toast.logsEmpty'));
      } catch (e) {
        showToast(t('err.logsRead', { err: errText(e) }));
      }
      break;
    }

    case 'copyLogs': {
      try {
        const logs = await invokeCmd('read_recent_logs');
        const text = logs || t('toast.logsEmpty');
        const ok = await copyToClipboard(text, t('toast.logsCopied'));
        if (!ok) openExportModal(t('report.logsTitle'), text);
      } catch (e) {
        showToast(t('err.logsRead', { err: errText(e) }));
      }
      break;
    }

    case 'copyDiagnostic': {
      try {
        const report = await invokeCmd('build_diagnostic_report');
        const text = report || '';
        const ok = await copyToClipboard(text, t('toast.diagCopied'));
        if (!ok && text) openExportModal(t('report.diagTitle'), text);
      } catch (e) {
        showToast(t('err.diag', { err: errText(e) }));
      }
      break;
    }

    case 'exportConfig': {
      if (isExportBlocked(getActiveSub())) {
        showToast(t('err.exportBlocked'));
        return;
      }
      const srv = getSelectedServer();
      if (!srv) {
        showToast(t('err.noServerSelected'));
        return;
      }
      try {
        const res = await invokeCmd('export_profile_config', {
          profileId: srv.id,
          loglevel: state.settings.logLevel || 'warning',
        });
        openExportModal(t('report.exportTitle', { name: res?.profileName || serverTitle(srv) }), res?.json || '{}');
      } catch (e) {
        showToast(t('err.export', { err: errText(e) }));
      }
      break;
    }

    case 'repairNet': {
      showToast(t('toast.repairStart'));
      try {
        const res = await invokeCmd('run_net_heal', { dryRun: false });
        const summary = res?.summary || t('toast.repairDone');
        showToast(summary);
        if (Array.isArray(res?.actions) && res.actions.length) {
          openExportModal(t('report.repairTitle'), `${summary}\n\n${res.actions.map((a) => `• ${a}`).join('\n')}`);
        }
        await pollTelemetry();
      } catch (e) {
        showToast(t('err.repair', { err: errText(e) }));
      }
      break;
    }

    case 'stressTest': {
      showToast(t('toast.stressStart'));
      try {
        const res = await invokeCmd('run_resilience_check');
        showToast(res?.message || t('toast.stressDone'));
      } catch (e) {
        showToast(t('err.stress', { err: errText(e) }));
      }
      break;
    }
  }
}

function bindEvents() {
  $('#winMinBtn')?.addEventListener('click', () => minimizeWindow());
  $('#winMaxBtn')?.addEventListener('click', () => toggleMaximizeWindow());
  $('#winCloseBtn')?.addEventListener('click', () => closeWindow());

  themeMq.addEventListener('change', applyTheme);
  $$('#sidebarTheme button').forEach((btn) => {
    btn.addEventListener('click', () => setTheme(btn.dataset.themeOpt));
  });

  $$('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });
  $$('[data-jump-view]').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.jumpView));
  });
  $('[data-jump-settings]')?.addEventListener('click', () => switchView('settings'));

  $('#menuBtn')?.addEventListener('click', () => {
    $('#sidebar')?.classList.add('open');
    $('#sidebarOverlay')?.classList.add('open');
  });
  $('#sidebarOverlay')?.addEventListener('click', closeMobileSidebar);

  $('#updateBanner')?.addEventListener('click', () => {
    switchView('settings');
    setTimeout(() => $('#sec-upd')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 30);
  });

  $('#sidebarKillSwitch')?.addEventListener('click', () => {
    void setSetting('killSwitch', !state.settings.killSwitch);
  });
  $('#quickRuBypassBtn')?.addEventListener('click', () => {
    void toggleQuickRuBypass();
  });
  $$('.mode-switch [data-mode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const next = btn.dataset.mode;
      if (!next || state.settings.mode === next) return;
      void setSetting('mode', next);
    });
  });

  (function bindModeHint() {
    const hint = $('#modeHint');
    const text = $('#modeHintText');
    if (!hint || !text) return;
    let hideT = null;
    let swapT = null;

    function show(btn) {
      clearTimeout(hideT);
      const desc = btn.dataset.desc || '';
      if (!desc) return;
      if (hint.classList.contains('show') && text.textContent !== desc) {
        text.classList.add('swap');
        clearTimeout(swapT);
        swapT = setTimeout(() => {
          text.textContent = desc;
          text.classList.remove('swap');
        }, 120);
      } else {
        text.textContent = desc;
      }
      hint.classList.add('show');
    }

    function hide() {
      hideT = setTimeout(() => hint.classList.remove('show'), 120);
    }

    $$('#cardModeSwitch [data-mode]').forEach((b) => {
      b.addEventListener('mouseenter', () => show(b));
      b.addEventListener('focus', () => show(b));
      b.addEventListener('mouseleave', hide);
      b.addEventListener('blur', hide);
    });
  })();

  $('#btn-ks-reconnect')?.addEventListener('click', () => {
    void startConnect();
  });
  $('#btn-ks-unlock')?.addEventListener('click', () => {
    void disconnect();
  });

  $('#connectBtn')?.addEventListener('click', () => {
    if (state.switchingServer) return;
    const sub = getActiveSub();
    const srv = getSelectedServer();
    if (!srv) {
      openAddSub();
      return;
    }
    if (state.status === 'error' && isExpired(sub) && sub.renewUrl) {
      void openExternal(sub.renewUrl, t('report.extRenew'));
      return;
    }
    if (
      (state.status === 'error' || state.status === 'disconnected') &&
      sub && sub.hwid && !sub.hwidAllowed && realServers(sub).length === 0
    ) {
      askHwid(sub);
      return;
    }
    if (state.status === 'error' && sub && sub.hwid && !sub.hwidAllowed) {
      askHwid(sub);
      return;
    }
    if (state.status === 'disconnected' || state.status === 'error') {
      void startConnect();
    } else {
      void disconnect();
    }
  });

  $('#fastestBtn')?.addEventListener('click', () => {
    if (state.switchingServer) return;
    const sub = getActiveSub();
    const reals = realServers(sub);
    if (!reals.length) return;
    const measured = reals.filter((s) => typeof s.ping === 'number');
    const best = measured.length
      ? measured.reduce((a, b) => (b.ping < a.ping ? b : a), measured[0])
      : reals[0];
    if (!best) return;
    const prevServerId = state.selectedServerId;
    state.selectedServerId = best.id;
    if (state.status === 'connected') {
      void startConnect({ switching: true, prevServerId });
    } else if (state.status === 'connecting') {
      void startConnect();
    } else {
      if (state.status === 'error') {
        state.status = 'disconnected';
        state.error = '';
      }
      renderConnectCard();
      showToast(
        typeof best.ping === 'number'
          ? t('toast.fastestPicked', { name: best.country, ping: best.ping })
          : t('toast.selected', { name: best.country })
      );
    }
    renderSubscriptionsUI(connectHandlers);
  });

  $('#subSelectBtn')?.addEventListener('click', () => {
    if ($('#subMenu')?.classList.contains('open')) closeSubMenu();
    else openSubMenu(connectHandlers);
  });
  $('#subMenuSearch')?.addEventListener('input', () => renderSubMenu(connectHandlers));
  $('#subMenuSearch')?.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      stepSubMenuFocus(1, connectHandlers);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      stepSubMenuFocus(-1, connectHandlers);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      selectFocusedSubMenu(connectHandlers);
    }
  });
  document.addEventListener('click', (e) => {
    if (!e.target.closest('#subSelect')) closeSubMenu();
  });
  $('#subMenuAdd')?.addEventListener('click', () => {
    closeSubMenu();
    openAddSub();
  });
  $('#subMenuManage')?.addEventListener('click', () => {
    closeSubMenu();
    switchView('subscriptions');
  });

  $('#drawerToggle')?.addEventListener('click', () => {
    state.drawerOpen = !state.drawerOpen;
    $('#drawerToggle')?.setAttribute('aria-expanded', String(state.drawerOpen));
    $('#serverDrawer')?.classList.toggle('open', state.drawerOpen);
  });
  $('#serverSearch')?.addEventListener('input', (e) => {
    state.searchQuery = e.target.value;
    renderSubscriptionsUI(connectHandlers);
  });
  $('#subsSearch')?.addEventListener('input', (e) => {
    state.subsSearchQuery = e.target.value;
    renderSubsCards(connectHandlers);
  });
  $('#sortBtn')?.addEventListener('click', () => {
    const order = ['default', 'ping'];
    state.sort = order[(order.indexOf(state.sort) + 1) % order.length];
    renderSubscriptionsUI(connectHandlers);
  });
  $('#pingRefreshBtn')?.addEventListener('click', () => void runPingServers());
  $('#subRefreshBtn')?.addEventListener('click', () => void refreshAllSubscriptions());

  [$('#addSubInlineBtn'), $('#addSubPageBtn'), $('#mobileAddSubBtn')].forEach((btn) => {
    btn?.addEventListener('click', openAddSub);
  });
  $('#subUrlInput')?.addEventListener('input', () => setAddSubError(''));
  $('#pasteSubBtn')?.addEventListener('click', async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text && text.trim()) {
        const inp = $('#subUrlInput');
        if (inp) inp.value = text.trim();
        setAddSubError('');
      } else {
        showToast(t('err.clipboardEmpty'));
      }
    } catch {
      showToast(t('err.clipboardManual'));
    }
    $('#subUrlInput')?.focus();
  });

  $('#addSubForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const raw = $('#subUrlInput')?.value || '';
    const parsed = parseAddInput(raw);
    if (!parsed) {
      setAddSubError(t('err.badSubLink'));
      $('#subUrlInput')?.focus();
      return;
    }

    if (parsed.kind === 'uri') {
      try {
        const preview = await invokeCmd('preview_import_uri', { raw: parsed.raw });
        if (!enqueuePendingImport(preview)) {
          setAddSubError(t('err.badUrl'));
          return;
        }
        closeModal('addSubModal');
        renderPendingImport();
      } catch (err) {
        setAddSubError(errText(err));
      }
      return;
    }

    const submitBtn = $('#confirmAddSubBtn');
    const prevTags = new Set(state.subscriptions.map((s) => s.tag));
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = t('common.adding');
    }
    try {
      const res = await invokeCmd('import_subscription', { url: parsed.url, hwid: null });
      if (res && res.ok === false) {
        setAddSubError(errText(res.message || t('err.generic'), 'sub'));
        return;
      }
      closeModal('addSubModal');
      await refreshSubAndDash();
      const added = state.subscriptions.find((s) => !s.standalone && !prevTags.has(s.tag));
      if (added) {
        state.activeSubId = added.id;
        state.selectedServerId = realServers(added)[0]?.id ?? added.servers[0]?.id ?? null;
        renderAll();
        if (added.hwid && !added.hwidAllowed) {
          showToast(t('toast.subAddedHwid', { name: added.name }));
          askHwid(added);
        } else {
          showToast(t('toast.subAddedCount', { name: added.name, count: serverCountLabel(added) }));
          if (realServers(added).length > 0) void runPingServers({ silent: true, force: true });
        }
      } else {
        showToast(t('toast.subAdded'));
        void runPingServers({ silent: true, force: true });
      }
    } catch (err) {
      setAddSubError(errText(err, 'sub'));
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = t('common.add');
      }
    }
  });

  $('#removeActiveSubBtn')?.addEventListener('click', () => {
    if (state.activeSubId) askRemoveSub(state.activeSubId);
  });
  $('#confirmRemoveSubBtn')?.addEventListener('click', async () => {
    const id = state.pendingRemoveSubId;
    const sub = state.subscriptions.find((s) => s.id === id);
    closeModal('removeSubModal');
    if (!sub || sub.standalone) return;
    if (state.activeSubId === sub.id && state.status !== 'disconnected') await disconnect(true);
    try {
      const res = await invokeCmd('delete_subscription', { tag: sub.tag });
      clearHwidAllowed(sub.tag);
      state.pendingRemoveSubId = null;
      await refreshSubAndDash();
      showToast(res?.message || t('toast.subDeleted', { name: sub.name }));
    } catch (e) {
      showToast(t('err.deleteSub', { err: errText(e) }));
    }
  });

  $('#hwidResetBtn')?.addEventListener('click', () => {
    if (pendingHwidResetUrl) void openExternal(pendingHwidResetUrl, t('report.extDevices'));
  });
  $('#hwidAllowBtn')?.addEventListener('click', async () => {
    const sub = state.subscriptions.find((s) => s.id === state.pendingHwidSubId);
    closeModal('hwidModal');
    state.pendingHwidSubId = null;
    pendingHwidResetUrl = '';
    if (!sub || sub.standalone) return;
    showToast(t('toast.hwidBinding'));
    try {
      await invokeCmd('allow_subscription_hwid', { tag: sub.tag });
      markHwidAllowed(sub.tag, true);
      await refreshSubAndDash();
      const updated = state.subscriptions.find((s) => s.tag === sub.tag) || sub;
      if (updated.id === state.activeSubId) {
        state.selectedServerId = realServers(updated)[0]?.id ?? updated.servers[0]?.id ?? null;
        renderAll();
      }
      const cnt = realServers(updated).length;
      showToast(
        cnt > 0
          ? t('toast.hwidBoundCount', { count: serverCountLabel(updated), name: updated.name })
          : t('toast.hwidBound', { name: updated.name })
      );
      if (cnt > 0) void runPingServers({ silent: true, force: true });
      if (state.status === 'error' && sub.id === state.activeSubId) void startConnect();
    } catch (e) {
      showToast(t('err.hwidBind', { err: errText(e, 'sub') }));
    }
  });
  $('#hwidLaterBtn')?.addEventListener('click', () => {
    state.pendingHwidSubId = null;
    pendingHwidResetUrl = '';
    closeModal('hwidModal');
  });

  $('#confirmOkBtn')?.addEventListener('click', () => {
    closeModal('confirmModal');
    const fn = confirmAction;
    confirmAction = null;
    if (fn) fn();
  });

  $('#exportCopyBtn')?.addEventListener('click', () => {
    const text = $('#exportModalBody')?.textContent || '';
    void copyToClipboard(text, t('common.copied'));
  });

  $('#btn-import-cancel')?.addEventListener('click', () => {
    advancePendingImport();
    renderPendingImport();
    showToast(t('toast.importRejected'));
  });
  $('#btn-import-confirm')?.addEventListener('click', async () => {
    const imp = state.pendingImport;
    advancePendingImport();
    renderPendingImport();
    if (!imp) return;
    const payload = imp.pendingId
      ? { pendingId: imp.pendingId }
      : { rawUri: imp.rawPreview || imp.raw_uri };
    try {
      const res = await invokeCmd('confirm_import_uri', payload);
      await refreshSubAndDash();
      showToast(t('toast.importAdded', { name: res?.name || imp.name || t('common.server') }));
      void runPingServers({ silent: true, force: true });
    } catch (e) {
      showToast(t('err.importAdd', { err: errText(e) }));
    }
  });

  $$('[data-close-modal]').forEach((btn) => {
    btn.addEventListener('click', () => closeModal(btn.dataset.closeModal));
  });
  $$('.modal-backdrop').forEach((backdrop) => {
    if (backdrop.id === 'hwidModal') return;
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) backdrop.classList.remove('open');
    });
  });

  const settingsRoot = $('#settingsRoot');
  settingsRoot?.addEventListener('click', (e) => {
    const target = e.target.closest('button, .is-toggle');
    if (!target || target.disabled || target.classList.contains('is-disabled')) return;
    if (target.dataset.themeOpt) {
      setTheme(target.dataset.themeOpt);
      return;
    }
    if (target.dataset.accent) {
      setAccent(target.dataset.accent);
      return;
    }
    if (target.dataset.jumpSec) {
      $(`#sec-${target.dataset.jumpSec}`)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      return;
    }
    if (target.classList.contains('switch') && target.dataset.key) {
      void setSetting(target.dataset.key, !state.settings[target.dataset.key]);
      return;
    }
    if (target.classList.contains('is-toggle')) {
      const sw = target.querySelector('.switch');
      if (sw && !sw.disabled && sw.dataset.key) {
        void setSetting(sw.dataset.key, !state.settings[sw.dataset.key]);
      }
      return;
    }
    if (target.classList.contains('seg-btn') && target.dataset.key) {
      void setSetting(target.dataset.key, target.dataset.val);
      return;
    }
    if (target.dataset.act) {
      void runSettingsAction(target.dataset.act, target.dataset.id);
    }
  });

  settingsRoot?.addEventListener('change', async (e) => {
    const node = e.target;
    if (!node) return;
    const S = state.settings;

    if (node.dataset.rule !== undefined) {
      const idx = Number(node.dataset.rule);
      const field = node.dataset.field;
      if (Number.isInteger(idx) && state.rules[idx] && field) {
        state.rules[idx][field] = node.value.trim();
        state.settings.rules = state.rules;
        await saveRouteRules();
      }
      return;
    }

    const key = node.dataset.key;
    if (!key) return;

    let val = node.value;
    if (node.type === 'number') {
      const n = Math.round(Number(val));
      const min = Number(node.min);
      const max = Number(node.max);
      let err = '';
      if (!Number.isFinite(n) || n < min || n > max) {
        err = t('err.range', { min, max });
      } else if (key === 'socksPort' && n === S.httpPort) {
        err = t('err.portUsedHttp');
      } else if (key === 'httpPort' && n === S.socksPort) {
        err = t('err.portUsedSocks');
      }
      node.classList.toggle('invalid', Boolean(err));
      if (err) {
        showToast(err);
        return;
      }
      val = n;
    }

    const prev = S[key];
    S[key] = val;
    const saved = await persistSettings();
    if (!saved) {
      S[key] = prev;
      renderAll();
      return;
    }
    showToast(t('common.saved'));
    if (key === 'balancer') {
      renderSubscriptionsUI(connectHandlers);
      renderConnectCard();
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.ctrlKey && e.shiftKey && (e.key === 'L' || e.key === 'l' || e.code === 'KeyL')) {
      e.preventDefault();
      setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
      return;
    }

    if (e.altKey && !e.ctrlKey && !e.metaKey) {
      const n = parseInt(e.key, 10);
      if (n >= 1 && n <= 9 && state.subscriptions[n - 1]) {
        e.preventDefault();
        activateSub(state.subscriptions[n - 1].id);
        return;
      }
    }

    if (e.key === 'Escape') {
      const impModal = $('#hpw-import-confirm');
      if (impModal && !impModal.hidden) {
        advancePendingImport();
        renderPendingImport();
        return;
      }
      const openBackdrop = document.querySelector('.modal-backdrop.open:not(#hwidModal)');
      if (openBackdrop) {
        openBackdrop.classList.remove('open');
      } else if ($('#subMenu')?.classList.contains('open')) {
        closeSubMenu();
        $('#subSelectBtn')?.focus();
      } else {
        closeMobileSidebar();
      }
    }
  });
}

async function boot() {
  applyLocale(state.settings.language);
  bindEvents();
  renderAll();

  const onDeepLink = (payload) => {
    if (enqueuePendingImport(payload)) {
      renderPendingImport();
    }
    invokeCmd('take_pending_import').catch(() => {});
  };
  await listenEvent('hpw:pending-import', onDeepLink);

  await hydrateAll({ checkUpdate: true });

  try {
    const pending = await invokeCmd('take_pending_import');
    if (enqueuePendingImport(pending)) {
      renderPendingImport();
    }
  } catch {}

  requestAnimationFrame(() => {
    invokeCmd('ui_ready').catch(() => {});
  });

  if (
    state.settings.connectOnLaunch &&
    state.daemonOnline &&
    state.status === 'disconnected' &&
    !connectError(getSelectedServer(), getActiveSub())
  ) {
    void startConnect();
  }

  const activeSub = getActiveSub();
  if (activeSub && realServers(activeSub).some((s) => typeof s.ping !== 'number')) {
    void runPingServers({ silent: true, force: true });
  }

  setInterval(pollTelemetry, 2000);
}

boot();
