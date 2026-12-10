import { $, $$, formatTimer, plural } from './dom.js';
import {
  closeWindow,
  invokeCmd,
  isSafeThemeHref,
  listenEvent,
  minimizeWindow,
  parseUriPreview,
  themeAssetUrl,
  toggleMaximizeWindow,
} from './transport.js';
import {
  DEFAULT_SETTINGS,
  MODE_LABEL,
  connectError,
  getActiveSub,
  getKillSwitchMeta,
  getSelectedServer,
  isExpired,
  isExportBlocked,
  markHwidAllowed,
  realServers,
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
  'subThemes', 'language', 'autoUpdate', 'expert', 'socksPort', 'httpPort', 'allowLan',
  'ipv6', 'dns', 'dnsMode', 'mtu', 'routingPreset', 'lanDirect', 'providerRouting',
  'dpi', 'fragPackets', 'fragLength', 'fragInterval', 'noise', 'balancer', 'probeUrl',
  'probeInterval', 'rekey', 'mux', 'muxConcurrency', 'logLevel', 'userAgent', 'theme', 'accent',
];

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
  if (!s) return 'Что-то пошло не так. Попробуйте ещё раз';
  if (s.includes('TUN_NEEDS_ADMIN:')) {
    return s.replace(/^.*?TUN_NEEDS_ADMIN:\s*/i, '').trim() || 'Для режима TUN нужны права администратора';
  }
  if (s.includes('TUN_NO_WINTUN:')) {
    return s.replace(/^.*?TUN_NO_WINTUN:\s*/i, '').trim() || 'Не найден драйвер wintun.dll для режима TUN';
  }
  const low = s.toLowerCase();
  if (low.includes('session key') || low.includes('hpwd') || low.includes('ipc ') || low.includes('os error 2')) {
    return 'Служба подключения запускается — попробуйте ещё раз через секунду';
  }
  if (low.includes('timed out') || low.includes('timeout')) {
    return 'Сервер не отвечает. Проверьте интернет и попробуйте снова';
  }
  if (low.includes('winhttp') || low.includes('dns') || low.includes('connect') || low.includes('network')) {
    return 'Не удалось связаться с сервером. Проверьте интернет';
  }
  if (ctx === 'sub' && (low.includes('404') || low.includes('not found'))) {
    return 'Подписка по этой ссылке не найдена. Проверьте ссылку';
  }
  if (ctx === 'sub' && (low.includes('401') || low.includes('403') || low.includes('forbidden'))) {
    return 'Доступ к подписке отклонён. Возможно, ссылка устарела';
  }
  if (low.includes('no valid proxy') || low.includes('empty subscription')) {
    return 'В этой ссылке не найдено серверов. Проверьте, актуальна ли подписка';
  }
  return s;
}

function serverCountLabel(sub) {
  const n = realServers(sub).length;
  return `${n} ${plural(n, 'сервер', 'сервера', 'серверов')}`;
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

// Apply immediately on script load to avoid light/accent flash
applyTheme();
applyAccent(accentPref);

async function persistSettings() {
  try {
    await invokeCmd('save_settings', { settings: buildSettingsPayload(state.settings) });
    return true;
  } catch (e) {
    showToast(`Ошибка сохранения: ${errText(e)}`);
    return false;
  }
}

function setTheme(pref, persist = true) {
  if (!VALID_THEMES.has(pref)) return;
  themePref = pref;
  try {
    localStorage.setItem('theme', pref);
  } catch {}
  state.settings.theme = pref;
  applyTheme();
  if (persist) persistSettings();
}

function setAccent(name, persist = true) {
  if (!VALID_ACCENTS.has(name)) return;
  try {
    localStorage.setItem('accentV2', name);
  } catch {}
  state.settings.accent = name;
  applyAccent(name);
  if (persist) persistSettings();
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
  if (titleEl) titleEl.textContent = title || 'Экспорт';
  if (bodyEl) bodyEl.textContent = String(content ?? '');
  openModal('exportModal');
}

let confirmAction = null;
function askConfirm(title, text, okLabel, action) {
  const t = $('#confirmTitle');
  const d = $('#confirmText');
  const ok = $('#confirmOkBtn');
  if (t) t.textContent = title;
  if (d) d.textContent = text;
  if (ok) ok.textContent = okLabel;
  confirmAction = action;
  openModal('confirmModal');
}

function renderPendingImport() {
  const modal = $('#hpw-import-confirm');
  if (!modal) return;
  const imp = state.pendingImport;
  if (!imp || !imp.raw_uri) {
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
  setTxt('#imp-raw', imp.raw_uri);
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
    ksSub.textContent = ksMeta.state === 'off' ? 'Защита при обрыве' : ksMeta.label;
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
  if (protoLbl) protoLbl.textContent = MODE_LABEL[S.mode] || 'Системный прокси';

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
let switchingServer = false;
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
  if (polling || state.status === 'connecting' || switchingServer) return;
  polling = true;
  const gen = connectGen;
  try {
    const prevOnline = state.daemonOnline;
    const prevConnected = state.status === 'connected';
    const prevLockdown = state.killSwitchLockdown;
    const dash = await invokeCmd('get_dashboard_state');
    if (gen !== connectGen || state.status === 'connecting' || switchingServer) return;
    if (dash) {
      syncFromBackend(dash, null, null, null);
      ensureSessionTimer();
      renderConnectCard();
      syncSidebar();
      renderPendingImport();
      if (!prevLockdown && state.killSwitchLockdown) {
        showToast('Kill Switch сработал — интернет заблокирован', 5000);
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
      renderConnectCard();
    }
    if (sub && sub.hwid && !sub.hwidAllowed) askHwid(sub);
    return;
  }

  if (switching) {
    switchingServer = true;
    state.error = '';
    renderConnectCard();
    showToast(`Переключаем на ${serverTitle(srv)}…`);
  } else {
    switchingServer = false;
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
      throw new Error(res.message || 'Не удалось подключиться');
    }
    state.status = 'connected';
    state.connected = true;
    state.tunMode = state.settings.mode === 'tun';
    state.activeMode = state.settings.mode;
    state.killSwitchLockdown = false;
    state.error = '';
    if (!switching) state.connectedSeconds = 0;
    ensureSessionTimer();
    const dash = await invokeCmd('get_dashboard_state').catch(() => null);
    if (gen !== connectGen) return;
    if (dash) syncFromBackend(dash, null, null, null);
    renderConnectCard();
    renderSubscriptionsUI(connectHandlers);
    syncSidebar();
    const cur = getSelectedServer() || srv;
    if (switching) {
      showToast(`Подключено: ${serverTitle(cur)}`);
    } else {
      showToast(`Подключено: ${serverTitle(cur)}${cur.city ? ` · ${cur.city}` : ''}`);
    }
  } catch (e) {
    if (gen !== connectGen) return;
    const rawMsg = !e ? '' : typeof e === 'string' ? e : e.message || String(e);
    if (state.settings.mode === 'tun' && rawMsg.includes('TUN_NEEDS_ADMIN')) {
      let elevCancelled = false;
      if (!retriedAdmin) {
        showToast('Нужны права администратора для режима TUN — подтвердите запрос Windows…', 4200);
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
        renderConnectCard();
        renderSubscriptionsUI(connectHandlers);
        renderSettings({ themePref, accentPref });
        syncSidebar();
        showToast(
          elevCancelled
            ? 'Запрос прав администратора отменён — остались в режиме «Системный прокси»'
            : 'Для режима TUN нужны права администратора — остались в режиме «Системный прокси»',
          4200
        );
        return;
      }
      if (dash) syncFromBackend(dash, null, null, null);
      const adminErr =
        'Для режима TUN (Telegram, Discord, игры) нужны права администратора. Подтвердите запрос UAC или переключитесь на «Прокси»';
      state.status = 'error';
      state.connected = false;
      state.tunMode = false;
      state.activeMode = null;
      state.error = adminErr;
      stopSessionTimer();
      renderConnectCard();
      renderSubscriptionsUI(connectHandlers);
      renderSettings({ themePref, accentPref });
      syncSidebar();
      showToast(
        elevCancelled
          ? 'Запрос UAC отменён — для режима TUN нужны права администратора'
          : 'Для режима TUN нужны права администратора',
        4200
      );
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
        renderConnectCard();
        renderSubscriptionsUI(connectHandlers);
        syncSidebar();
        showToast(`Не удалось переключиться — остались на ${serverTitle(getSelectedServer())}`);
        return;
      }
    }
    state.status = 'error';
    state.connected = false;
    state.tunMode = false;
    state.activeMode = null;
    state.error = errText(e);
    stopSessionTimer();
    renderConnectCard();
    renderSubscriptionsUI(connectHandlers);
    showToast(`Ошибка подключения: ${state.error}`);
  } finally {
    if (switching && gen === connectGen) switchingServer = false;
  }
}

async function disconnect(silent = false) {
  const gen = ++connectGen;
  const wasLockdown = state.killSwitchLockdown;
  switchingServer = false;
  stopSessionTimer();
  try {
    await invokeCmd('disconnect_vpn');
  } catch (e) {
    if (gen !== connectGen) return;
    if (!silent) showToast(`Ошибка отключения: ${errText(e)}`);
  }
  if (gen !== connectGen) return;
  state.status = 'disconnected';
  state.connected = false;
  state.tunMode = false;
  state.activeMode = null;
  state.killSwitchLockdown = false;
  state.error = '';
  state.connectedSeconds = 0;
  const timerEl = $('#sessionTimer');
  if (timerEl) timerEl.textContent = '00:00:00';
  const dash = await invokeCmd('get_dashboard_state').catch(() => null);
  if (gen !== connectGen) return;
  if (dash) syncFromBackend(dash, null, null, null);
  renderConnectCard();
  syncSidebar();
  if (!silent) {
    showToast(wasLockdown ? 'Kill Switch снят — интернет восстановлен' : 'Соединение завершено');
  }
}

function selectServer(srvId) {
  if (!srvId || srvId === state.selectedServerId) return;
  const prevServerId = state.selectedServerId;
  state.selectedServerId = srvId;
  if (state.status === 'connected') {
    startConnect({ switching: true, prevServerId });
  } else if (state.status === 'connecting') {
    startConnect();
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
    if (sub.servers.length) startConnect({ switching: true, prevServerId });
    else disconnect(true);
  } else if (wasConnecting) {
    if (sub.servers.length) startConnect();
    else disconnect(true);
  } else if (sub.hwid && !sub.hwidAllowed) {
    askHwid(sub);
  }
  showToast(`Подписка: ${sub.name}`);
}

const ACTION_COOLDOWN_MS = 3000;

async function runPingServers({ silent = false, force = false } = {}) {
  if (state.pinging) {
    if (silent && force) {
      pingQueued = true;
    } else if (!silent) {
      showToast('Ожидайте, ваш запрос в обработке…');
    }
    return;
  }
  if (!force && Date.now() < state.pingCooldownUntil) {
    if (!silent) showToast('Подождите пару секунд перед повторной проверкой');
    return;
  }
  state.pinging = true;
  renderSubscriptionsUI(connectHandlers);
  if (!silent) showToast('Проверяем задержку серверов…');
  try {
    const results = await invokeCmd('ping_servers');
    if (results) setPings(results);
    if (!silent) showToast('Задержка серверов обновлена');
  } catch (e) {
    if (!silent) showToast(`Не удалось проверить задержку: ${errText(e)}`);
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
    showToast('Ожидайте, ваш запрос в обработке…');
    return;
  }
  if (Date.now() < state.subRefreshCooldownUntil) {
    showToast('Подождите пару секунд перед повторным обновлением');
    return;
  }
  const remoteSubs = state.subscriptions.filter((s) => !s.standalone && s.tag);
  if (!remoteSubs.length) {
    showToast('Нет подписок для обновления');
    return;
  }
  state.refreshingSubs = true;
  renderSubscriptionsUI(connectHandlers);
  showToast(remoteSubs.length === 1 ? `Обновляем «${remoteSubs[0].name}»…` : 'Обновляем подписки…');
  let okCount = 0;
  let lastErr = '';
  try {
    for (const sub of remoteSubs) {
      try {
        await invokeCmd('refresh_subscription', {
          tag: sub.tag,
          allowHwid: Boolean(sub.hwidAllowed),
        });
        okCount += 1;
      } catch (e) {
        lastErr = errText(e, 'sub');
      }
    }
    await refreshSubAndDash();
    if (okCount === remoteSubs.length) {
      const updatedOne = remoteSubs.length === 1
        ? state.subscriptions.find((s) => s.tag === remoteSubs[0].tag)
        : null;
      showToast(
        updatedOne
          ? `Подписка «${updatedOne.name}» обновлена · ${serverCountLabel(updatedOne)}`
          : `Обновлено подписок: ${okCount}`
      );
    } else if (okCount > 0) {
      showToast(`Обновлено ${okCount} из ${remoteSubs.length}: ${lastErr}`);
    } else {
      showToast(`Не удалось обновить: ${lastErr || 'проверьте интернет'}`);
    }
  } finally {
    state.refreshingSubs = false;
    state.subRefreshCooldownUntil = Date.now() + ACTION_COOLDOWN_MS;
    renderConnectCard();
    renderSubscriptionsUI(connectHandlers);
  }
  if (okCount > 0) {
    void runPingServers({ silent: true, force: true });
  }
}

async function openExternal(url, label = 'Ссылка') {
  if (!url) return;
  try {
    const res = await invokeCmd('open_external_url', { url });
    showToast(res?.message || `${label}: открыто`);
  } catch (e) {
    showToast(`Не удалось открыть ссылку: ${errText(e)}`);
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
  if (cryptMatch) {
    return { kind: 'sub', url: cryptMatch[0] };
  }
  const deepWrap = trimmed.match(/(?:happ|newhpw|v2raytun|hiddify):\/\/(?:add|import)\/(\S+)/i);
  if (deepWrap) {
    let inner = deepWrap[1];
    try { inner = decodeURIComponent(inner); } catch {}
    if (/^newhpw:\/\/crypt1\/[A-Za-z0-9_+/=-]+/i.test(inner)) {
      return { kind: 'sub', url: inner };
    }
    if (/^https?:\/\/[^\s/]+/i.test(inner)) {
      return { kind: 'sub', url: inner };
    }
    if (DIRECT_URI_RE.test(inner)) {
      return { kind: 'uri', raw: inner };
    }
  }
  if (DIRECT_URI_RE.test(trimmed)) {
    return { kind: 'uri', raw: trimmed };
  }
  const httpMatch = trimmed.match(/https?:\/\/[^\s"'<>]+/i);
  if (httpMatch) {
    return { kind: 'sub', url: httpMatch[0] };
  }
  const uriInText = trimmed.match(
    /(?:(?:vless|vmess|trojan|ss|shadowsocks|hy2|hysteria2|hysteria|tuic|hpw|pqnative|wg|wireguard):\/\/\S+|newhpw:\/\/(?!(?:add|import|crypt1)\/)\S+)/i
  );
  if (uriInText) {
    return { kind: 'uri', raw: uriInText[0] };
  }
  return null;
}

function askHwid(sub) {
  if (!sub) return;
  state.pendingHwidSubId = sub.id;
  const nameEl = $('#hwidSubName');
  if (nameEl) nameEl.textContent = sub.name;
  openModal('hwidModal');
}

function askRemoveSub(subId) {
  const sub = state.subscriptions.find((s) => s.id === subId || s.tag === subId);
  if (!sub || sub.standalone) return;
  state.pendingRemoveSubId = sub.id;
  const live = sub.id === state.activeSubId && state.status !== 'disconnected' && state.status !== 'error';
  const desc = $('#removeSubDesc');
  if (desc) {
    desc.textContent = `«${sub.name}» исчезнет из списка вместе с серверами.${live ? ' Текущее соединение будет разорвано.' : ''} Добавить снова можно по ссылке`;
  }
  openModal('removeSubModal');
}

async function refreshSubscription(tag) {
  if (state.refreshingSubs) {
    showToast('Ожидайте, ваш запрос в обработке…');
    return;
  }
  if (Date.now() < state.subRefreshCooldownUntil) {
    showToast('Подождите пару секунд перед повторным обновлением');
    return;
  }
  const sub = state.subscriptions.find((s) => s.tag === tag || s.id === tag);
  if (!sub || sub.standalone) return;
  state.refreshingSubs = true;
  renderSubscriptionsUI(connectHandlers);
  showToast(`Обновляем «${sub.name}»…`);
  let ok = false;
  try {
    await invokeCmd('refresh_subscription', {
      tag: sub.tag,
      allowHwid: Boolean(sub.hwidAllowed),
    });
    await refreshSubAndDash();
    const updated = state.subscriptions.find((s) => s.tag === sub.tag) || sub;
    showToast(`Подписка «${updated.name}» обновлена · ${serverCountLabel(updated)}`);
    ok = true;
  } catch (e) {
    showToast(`Не удалось обновить: ${errText(e, 'sub')}`);
  } finally {
    state.refreshingSubs = false;
    state.subRefreshCooldownUntil = Date.now() + ACTION_COOLDOWN_MS;
    renderSubscriptionsUI(connectHandlers);
  }
  if (ok) {
    void runPingServers({ silent: true, force: true });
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
      showToast(res?.message || (val ? 'Kill Switch включён' : 'Kill Switch выключен'));
    } catch (e) {
      state.settings[key] = prev;
      renderSettings({ themePref, accentPref });
      renderConnectCard();
      syncSidebar();
      showToast(`Ошибка Kill Switch: ${errText(e)}`);
      return;
    }
  } else if (key === 'subThemes') {
    applySandboxedThemeLink(true);
  }

  const saved = await persistSettings();
  if (!saved) {
    state.settings[key] = prev;
    if (key === 'subThemes') applySandboxedThemeLink(true);
    renderSettings({ themePref, accentPref });
    renderConnectCard();
    syncSidebar();
    return;
  }

  if (key === 'killSwitch') {
    const dash = await invokeCmd('get_dashboard_state').catch(() => null);
    if (dash) syncFromBackend(dash, null, null, null);
  }

  if (key === 'mode' || key === 'routingPreset') {
    if (state.status === 'connected') {
      startConnect({ switching: true, prevServerId: state.selectedServerId });
    } else if (state.status === 'connecting') {
      startConnect();
    }
  }
  if (key === 'balancer') {
    renderSubscriptionsUI(connectHandlers);
  }
  renderSettings({ themePref, accentPref });
  renderConnectCard();
  syncSidebar();
}

async function saveRouteRules(silent = false) {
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
    if (!silent) showToast(res?.message || 'Правила маршрутизации сохранены');
  } catch (e) {
    showToast(`Ошибка правил: ${errText(e)}`);
  }
}

function formatPqReport(pq) {
  const mark = (ok) => (ok ? 'OK ✓' : 'не проверено');
  return [
    `Текущая версия:  ${pq.current_version || '0.2.1'}`,
    `Новая версия:    ${pq.latest_version || '—'}`,
    `Статус:          ${pq.status_message || '—'}`,
    '',
    'Криптографическая проверка манифеста:',
    `  Ed25519:       ${mark(pq.ed25519_ok)}`,
    `  WOTS+/Merkle:  ${mark(pq.pq_sig_ok)}`,
    `  SHA3-512:      ${mark(pq.sha3_512_ok)}`,
    `  BLAKE3:        ${mark(pq.blake3_ok)}`,
    '',
    'Примечания к релизу:',
    pq.release_notes || 'Нет описания',
  ].join('\n');
}

async function copyToClipboard(text, okMsg) {
  try {
    await navigator.clipboard.writeText(String(text ?? ''));
    showToast(okMsg || 'Скопировано в буфер обмена');
    return true;
  } catch {
    showToast('Нет доступа к буферу обмена');
    return false;
  }
}

async function runSettingsAction(act, id) {
  switch (act) {
    case 'checkUpdate': {
      showToast('Проверка обновлений…');
      try {
        const upd = await invokeCmd('check_pq_update', { manifestUrl: null });
        if (upd && typeof upd === 'object') {
          state.pqUpdate = { ...state.pqUpdate, ...upd };
        }
        renderSettings({ themePref, accentPref });
        syncSidebar();
        showToast(
          state.pqUpdate.update_available && state.pqUpdate.latest_version
            ? `Доступна версия ${state.pqUpdate.latest_version}`
            : state.pqUpdate.status_message || 'У вас последняя версия'
        );
      } catch (e) {
        showToast(`Ошибка проверки обновлений: ${errText(e)}`);
      }
      break;
    }

    case 'inspectUpdate': {
      const pq = state.pqUpdate || {};
      openExportModal(
        pq.latest_version ? `Обновление ${pq.latest_version}` : 'Проверка PQ-подписи',
        formatPqReport(pq)
      );
      break;
    }

    case 'applyUpdate': {
      if (state.applyingUpdate) {
        showToast('Загрузка и проверка обновления уже выполняется…');
        return;
      }
      state.applyingUpdate = true;
      renderSettings({ themePref, accentPref });
      showToast('Загрузка и проверка обновления…');
      try {
        const upd = await invokeCmd('apply_pq_update', { manifestUrl: null });
        if (upd && typeof upd === 'object') {
          state.pqUpdate = { ...state.pqUpdate, ...upd };
        }
        showToast(upd?.status_message || 'Обновление проверено, перезапуск…');
      } catch (e) {
        showToast(`Ошибка установки обновления: ${errText(e)}`);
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
        showToast(res?.message || `Тема применена: ${id}`);
      } catch (e) {
        showToast(`Ошибка темы: ${errText(e)}`);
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
        showToast(res?.message || 'Тема удалена');
      } catch (e) {
        showToast(`Ошибка удаления темы: ${errText(e)}`);
      }
      break;
    }

    case 'clearData': {
      askConfirm(
        'Очистить все данные?',
        'Будут удалены все подписки, серверы и кэш. Отменить это нельзя',
        'Очистить',
        async () => {
          if (state.status !== 'disconnected') await disconnect(true);
          try {
            const res = await invokeCmd('clear_all_data');
            state.pings = {};
            state.activeSubId = null;
            state.selectedServerId = null;
            await hydrateAll();
            showToast(res?.message || 'Данные очищены');
          } catch (e) {
            showToast(`Ошибка очистки: ${errText(e)}`);
          }
        }
      );
      break;
    }

    case 'resetSettings': {
      askConfirm(
        'Сбросить все настройки?',
        'Все параметры вернутся к значениям по умолчанию. Подписки останутся',
        'Сбросить',
        async () => {
          try {
            const fresh = await invokeCmd('reset_settings');
            if (fresh && typeof fresh === 'object') {
              state.settings = { ...DEFAULT_SETTINGS, ...fresh, rules: state.rules };
              if (VALID_THEMES.has(state.settings.theme)) {
                setTheme(state.settings.theme, false);
              }
              if (VALID_ACCENTS.has(state.settings.accent)) {
                setAccent(state.settings.accent, false);
              }
            } else {
              state.settings = { ...DEFAULT_SETTINGS, rules: state.rules };
            }
            applySandboxedThemeLink(true);
            const dash = await invokeCmd('get_dashboard_state').catch(() => null);
            if (dash) syncFromBackend(dash, null, null, null);
            renderAll();
            showToast('Настройки сброшены');
          } catch (e) {
            showToast(`Ошибка сброса: ${errText(e)}`);
          }
        }
      );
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
        showToast(res?.message || 'Открыта папка с логами');
      } catch (e) {
        showToast(`Не удалось открыть папку логов: ${errText(e)}`);
      }
      break;
    }

    case 'viewLogs': {
      try {
        const logs = await invokeCmd('read_recent_logs');
        openExportModal('Журнал работы', logs || 'Логи пока пусты');
      } catch (e) {
        showToast(`Не удалось прочитать логи: ${errText(e)}`);
      }
      break;
    }

    case 'copyLogs': {
      try {
        const logs = await invokeCmd('read_recent_logs');
        const text = logs || 'Логи пока пусты';
        const ok = await copyToClipboard(text, 'Логи скопированы');
        if (!ok) openExportModal('Журнал работы', text);
      } catch (e) {
        showToast(`Не удалось прочитать логи: ${errText(e)}`);
      }
      break;
    }

    case 'copyDiagnostic': {
      try {
        const report = await invokeCmd('build_diagnostic_report');
        const text = report || '';
        const ok = await copyToClipboard(text, 'Отчёт для поддержки скопирован (без секретов)');
        if (!ok && text) openExportModal('Отчёт для поддержки', text);
      } catch (e) {
        showToast(`Не удалось собрать отчёт: ${errText(e)}`);
      }
      break;
    }

    case 'exportConfig': {
      if (isExportBlocked(getActiveSub())) {
        showToast('Экспорт конфига запрещён политикой подписки');
        return;
      }
      const srv = getSelectedServer();
      if (!srv) {
        showToast('Сервер не выбран');
        return;
      }
      try {
        const res = await invokeCmd('export_profile_config', {
          profileId: srv.id,
          loglevel: state.settings.logLevel || 'warning',
        });
        openExportModal(
          `Конфиг: ${res?.profileName || serverTitle(srv)}`,
          res?.json || '{}'
        );
      } catch (e) {
        showToast(`Ошибка экспорта: ${errText(e)}`);
      }
      break;
    }

    case 'repairNet': {
      showToast('Восстановление сетевых настроек…');
      try {
        const res = await invokeCmd('run_net_heal', { dryRun: false });
        const summary = res?.summary || 'Прокси, DNS и маршруты сброшены';
        showToast(summary);
        if (Array.isArray(res?.actions) && res.actions.length) {
          openExportModal('Восстановление сети', `${summary}\n\n${res.actions.map((a) => `• ${a}`).join('\n')}`);
        }
        await pollTelemetry();
      } catch (e) {
        showToast(`Ошибка восстановления сети: ${errText(e)}`);
      }
      break;
    }

    case 'stressTest': {
      showToast('Запуск проверки устойчивости…');
      try {
        const res = await invokeCmd('run_resilience_check');
        showToast(res?.message || 'Проверка устойчивости завершена');
      } catch (e) {
        showToast(`Ошибка проверки: ${errText(e)}`);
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
    setSetting('killSwitch', !state.settings.killSwitch);
  });
  $$('.mode-switch [data-mode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const next = btn.dataset.mode;
      if (!next || state.settings.mode === next) return;
      setSetting('mode', next);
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
    startConnect();
  });
  $('#btn-ks-unlock')?.addEventListener('click', () => {
    disconnect();
  });

  $('#connectBtn')?.addEventListener('click', () => {
    const sub = getActiveSub();
    const srv = getSelectedServer();
    if (!srv) {
      openAddSub();
      return;
    }
    if (state.status === 'error' && isExpired(sub) && sub.renewUrl) {
      openExternal(sub.renewUrl, 'Продление');
      return;
    }
    if (
      (state.status === 'error' || state.status === 'disconnected') &&
      sub &&
      sub.hwid &&
      !sub.hwidAllowed &&
      realServers(sub).length === 0
    ) {
      askHwid(sub);
      return;
    }
    if (state.status === 'error' && sub && sub.hwid && !sub.hwidAllowed) {
      askHwid(sub);
      return;
    }
    if (state.status === 'disconnected' || state.status === 'error') {
      startConnect();
    } else {
      disconnect();
    }
  });

  $('#fastestBtn')?.addEventListener('click', () => {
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
      startConnect({ switching: true, prevServerId });
    } else if (state.status === 'connecting') {
      startConnect();
    } else {
      if (state.status === 'error') {
        state.status = 'disconnected';
        state.error = '';
      }
      renderConnectCard();
      showToast(
        typeof best.ping === 'number'
          ? `Быстрейший: ${best.country} · ${best.ping} мс`
          : `Выбран: ${best.country}`
      );
    }
    renderSubscriptionsUI(connectHandlers);
  });

  $('#subSelectBtn')?.addEventListener('click', () => {
    if ($('#subMenu')?.classList.contains('open')) closeSubMenu();
    else openSubMenu(connectHandlers);
  });
  $('#subMenuSearch')?.addEventListener('input', () => {
    renderSubMenu(connectHandlers);
  });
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
  $('#pingRefreshBtn')?.addEventListener('click', () => runPingServers());
  $('#subRefreshBtn')?.addEventListener('click', () => refreshAllSubscriptions());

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
        showToast('Буфер обмена пуст');
      }
    } catch {
      showToast('Нет доступа к буферу — вставьте вручную (Ctrl+V)');
    }
    $('#subUrlInput')?.focus();
  });

  $('#addSubForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const raw = $('#subUrlInput')?.value || '';
    const parsed = parseAddInput(raw);
    if (!parsed) {
      setAddSubError('Не похоже на ссылку подписки или профиля');
      $('#subUrlInput')?.focus();
      return;
    }

    if (parsed.kind === 'uri') {
      try {
        state.pendingImport = parseUriPreview(parsed.raw);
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
      submitBtn.textContent = 'Загружаем…';
    }
    try {
      const res = await invokeCmd('import_subscription', { url: parsed.url, hwid: null });
      if (res && res.ok === false) {
        setAddSubError(errText(res.message || 'Не удалось загрузить подписку', 'sub'));
        return;
      }
      closeModal('addSubModal');
      await refreshSubAndDash();
      const added = state.subscriptions.find((s) => !s.standalone && !prevTags.has(s.tag))
        || state.subscriptions.find((s) => !s.standalone && s.hwid && !s.hwidAllowed);
      if (added) {
        state.activeSubId = added.id;
        state.selectedServerId = realServers(added)[0]?.id ?? added.servers[0]?.id ?? null;
        renderAll();
        if (added.hwid && !added.hwidAllowed) {
          showToast(`Подписка «${added.name}» добавлена — подтвердите устройство`);
          askHwid(added);
        } else {
          showToast(`Подписка «${added.name}» добавлена · ${serverCountLabel(added)}`);
          if (realServers(added).length > 0) {
            void runPingServers({ silent: true, force: true });
          }
        }
      } else {
        showToast('Подписка добавлена');
        void runPingServers({ silent: true, force: true });
      }
    } catch (err) {
      setAddSubError(errText(err, 'sub'));
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = 'Добавить';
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
    if (state.activeSubId === sub.id && state.status !== 'disconnected') {
      await disconnect(true);
    }
    try {
      const res = await invokeCmd('delete_subscription', { tag: sub.tag });
      state.pendingRemoveSubId = null;
      await refreshSubAndDash();
      showToast(res?.message || `Подписка «${sub.name}» удалена`);
    } catch (e) {
      showToast(`Ошибка удаления: ${errText(e)}`);
    }
  });

  $('#hwidAllowBtn')?.addEventListener('click', async () => {
    const sub = state.subscriptions.find((s) => s.id === state.pendingHwidSubId);
    closeModal('hwidModal');
    state.pendingHwidSubId = null;
    if (!sub || sub.standalone) return;
    showToast('Привязываем устройство и загружаем серверы…');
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
          ? `Готово! Загружено ${serverCountLabel(updated)} для «${updated.name}»`
          : `Устройство привязано для «${updated.name}»`
      );
      if (cnt > 0) {
        void runPingServers({ silent: true, force: true });
      }
      if (state.status === 'error' && sub.id === state.activeSubId) {
        startConnect();
      }
    } catch (e) {
      showToast(`Не удалось привязать устройство: ${errText(e, 'sub')}`);
    }
  });
  $('#hwidLaterBtn')?.addEventListener('click', () => {
    state.pendingHwidSubId = null;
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
    copyToClipboard(text, 'Скопировано в буфер обмена');
  });

  $('#btn-import-cancel')?.addEventListener('click', () => {
    state.pendingImport = null;
    renderPendingImport();
    invokeCmd('take_pending_import').catch(() => {});
    showToast('Импорт отклонён');
  });
  $('#btn-import-confirm')?.addEventListener('click', async () => {
    const imp = state.pendingImport;
    state.pendingImport = null;
    renderPendingImport();
    if (!imp || !imp.raw_uri) return;
    try {
      const res = await invokeCmd('confirm_import_uri', { uri: imp.raw_uri });
      await refreshSubAndDash();
      showToast(`Добавлено: ${res?.name || imp.name || 'сервер'}`);
      void runPingServers({ silent: true, force: true });
    } catch (e) {
      invokeCmd('take_pending_import').catch(() => {});
      showToast(`Не удалось добавить: ${errText(e)}`);
    }
  });

  $$('[data-close-modal]').forEach((btn) => {
    btn.addEventListener('click', () => closeModal(btn.dataset.closeModal));
  });
  $$('.modal-backdrop').forEach((backdrop) => {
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
      setSetting(target.dataset.key, !state.settings[target.dataset.key]);
      return;
    }
    if (target.classList.contains('is-toggle')) {
      const sw = target.querySelector('.switch');
      if (sw && !sw.disabled && sw.dataset.key) {
        setSetting(sw.dataset.key, !state.settings[sw.dataset.key]);
      }
      return;
    }
    if (target.classList.contains('seg-btn') && target.dataset.key) {
      setSetting(target.dataset.key, target.dataset.val);
      return;
    }
    if (target.dataset.act) {
      runSettingsAction(target.dataset.act, target.dataset.id);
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
        err = `Допустимо от ${min} до ${max}`;
      } else if (key === 'socksPort' && n === S.httpPort) {
        err = 'Порт уже занят HTTP';
      } else if (key === 'httpPort' && n === S.socksPort) {
        err = 'Порт уже занят SOCKS5';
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
      renderSettings({ themePref, accentPref });
      renderConnectCard();
      syncSidebar();
      return;
    }
    showToast('Сохранено');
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
        state.pendingImport = null;
        renderPendingImport();
        invokeCmd('take_pending_import').catch(() => {});
        return;
      }
      const openBackdrop = document.querySelector('.modal-backdrop.open');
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
  bindEvents();
  renderAll();

  const onDeepLink = (payload) => {
    if (payload && payload.raw_uri) {
      state.pendingImport = payload;
      renderPendingImport();
      invokeCmd('take_pending_import').catch(() => {});
    }
  };
  await Promise.allSettled([
    listenEvent('hpw:pending-import', onDeepLink),
    listenEvent('hpw://pending-import', onDeepLink),
  ]);

  await hydrateAll({ checkUpdate: true });

  try {
    const pending = await invokeCmd('take_pending_import');
    if (pending && pending.raw_uri) {
      state.pendingImport = pending;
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
    startConnect();
  }

  const activeSub = getActiveSub();
  if (activeSub && realServers(activeSub).some((s) => typeof s.ping !== 'number')) {
    void runPingServers({ silent: true, force: true });
  }

  setInterval(pollTelemetry, 2000);
}

boot();
