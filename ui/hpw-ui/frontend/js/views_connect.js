import {
  $,
  clear,
  el,
  flagNode,
  formatBytesRu,
  formatSpeed,
  formatTimer,
  pluralCount,
  safeHostFromUrl,
  svgIcon,
  t,
} from './dom.js';
import {
  balLabel,
  expiredReason,
  getActiveSub,
  getKillSwitchMeta,
  getSelectedServer,
  isEndpointsHidden,
  isExpired,
  modeLabel,
  presetLabel,
  realServers,
  serverSub,
  serverTitle,
  sortLabel,
  state,
} from './state.js';

let menuFocus = 0;

function pickFastestServer(sub) {
  const reals = realServers(sub);
  if (!reals.length) return null;
  const measured = reals.filter((s) => typeof s.ping === 'number');
  if (measured.length) {
    return measured.reduce((best, cur) => (cur.ping < best.ping ? cur : best), measured[0]);
  }
  return reals[0];
}

function trafficPct(sub, expired) {
  if (expired) return 100;
  if (!sub || !(sub.totalBytes > 0)) return 0;
  return Math.min(100, Math.round((sub.usedBytes / sub.totalBytes) * 100));
}

function trafficText(sub) {
  if (!sub) return '';
  if (!(sub.totalBytes > 0)) {
    return t('connect.trafficUnlimited', {
      used: formatBytesRu(sub.usedBytes),
      unlimited: t('units.unlimited'),
    });
  }
  return t('connect.trafficOf', {
    used: formatBytesRu(sub.usedBytes),
    total: formatBytesRu(sub.totalBytes),
  });
}

function renderQuickRuToggle() {
  const btn = $('#quickRuBypassBtn');
  if (!btn) return;
  const show = state.settings.showRuBypassToggle !== false;
  btn.hidden = !show;
  const active = state.settings.routingPreset === 'ru-direct';
  btn.classList.toggle('active', active);
  btn.setAttribute('aria-pressed', String(active));
  btn.setAttribute('title', t('quickRu.title'));
  const st = $('#quickRuBypassState');
  if (st) st.textContent = active ? t('quickRu.on') : t('quickRu.off');
}

function renderLiveStats() {
  const box = $('#liveStats');
  const active = state.status === 'connected';
  if (box) box.hidden = !active;
  if (!active) return;
  const rxEl = $('#statRx');
  const txEl = $('#statTx');
  const connsEl = $('#statConns');
  const speedEl = $('#statSpeed');
  const stats = state.stats || {};
  if (rxEl) rxEl.textContent = formatBytesRu(stats.bytes_rx || 0);
  if (txEl) txEl.textContent = formatBytesRu(stats.bytes_tx || 0);
  if (connsEl) connsEl.textContent = String(Number(stats.active_connections) || 0);
  if (speedEl) {
    speedEl.textContent = `${t('stats.down')} ${formatSpeed(state.speedRx)} · ${t('stats.up')} ${formatSpeed(state.speedTx)}`;
  }
}

export function renderInfo() {
  const S = state.settings;
  const sub = getActiveSub();

  const protoEl = $('#infoProtocol');
  if (protoEl) {
    const effectiveMode = state.connected ? (state.tunMode ? 'tun' : 'proxy') : S.mode;
    protoEl.textContent = modeLabel(effectiveMode);
  }

  const dnsEl = $('#infoDns');
  if (dnsEl) dnsEl.textContent = presetLabel(S.routingPreset);

  const killEl = $('#infoKill');
  if (killEl) {
    const ks = getKillSwitchMeta();
    killEl.textContent = ks.label;
    killEl.classList.toggle('on', ks.state === 'armed');
    killEl.classList.toggle('warn', ks.state === 'standby');
    killEl.classList.toggle('danger', ks.state === 'lockdown');
  }

  const bypassEl = $('#infoBypass');
  if (bypassEl) {
    const n = Array.isArray(state.rules) ? state.rules.filter((r) => (r.matchExpr || '').trim()).length : 0;
    bypassEl.textContent = n > 0 ? pluralCount('plural.rule', n) : t('common.none');
  }

  renderQuickRuToggle();
  renderLiveStats();

  const subNameEl = $('#infoSubName');
  const trafficEl = $('#infoTraffic');
  const expiresEl = $('#infoExpires');
  const progEl = $('#infoTrafficProgress');
  const fastestBtn = $('#fastestBtn');
  const fastestHint = $('#fastestHint');

  if (!sub) {
    if (subNameEl) subNameEl.textContent = t('connect.noSubs');
    if (trafficEl) trafficEl.textContent = '';
    if (expiresEl) {
      expiresEl.textContent = '';
      expiresEl.classList.remove('expired-text');
    }
    if (progEl) {
      progEl.max = 100;
      progEl.value = 0;
      progEl.classList.remove('high', 'expired');
    }
    if (fastestBtn) fastestBtn.disabled = true;
    if (fastestHint) fastestHint.textContent = '';
    return;
  }

  const expired = isExpired(sub);
  const pct = trafficPct(sub, expired);

  if (subNameEl) subNameEl.textContent = sub.name;
  if (trafficEl) trafficEl.textContent = trafficText(sub);
  if (expiresEl) {
    expiresEl.textContent = expired ? expiredReason(sub) : sub.expires;
    expiresEl.classList.toggle('expired-text', expired);
  }
  if (progEl) {
    progEl.max = 100;
    progEl.value = pct;
    progEl.classList.toggle('expired', expired);
    progEl.classList.toggle('high', !expired && pct >= 85);
  }

  const best = pickFastestServer(sub);
  if (fastestBtn) fastestBtn.disabled = !best || Boolean(state.switchingServer);
  if (fastestHint) {
    if (!best) {
      fastestHint.textContent = '';
    } else {
      const label = best.iso || best.country;
      fastestHint.textContent =
        typeof best.ping === 'number' ? `${label} · ${best.ping} ${t('units.ms')}` : label;
    }
  }
}

export function renderConnectCard() {
  const card = $('#connectCard');
  const btn = $('#connectBtn');
  const statusText = $('#statusText');
  const isoSlot = $('#currentIso');
  const countryEl = $('#currentCountry');
  const cityEl = $('#currentCity');
  const pingEl = $('#currentPing');
  const ipEl = $('#currentIp');
  const badgesEl = $('#connectBadges');
  const timerEl = $('#sessionTimer');
  const ksBanner = $('#ksLockdownBanner');

  const sub = getActiveSub();
  const srv = getSelectedServer();
  renderInfo();

  if (ksBanner) {
    ksBanner.hidden = state.killSwitchLockdown !== true;
  }

  if (timerEl) {
    timerEl.textContent = formatTimer(state.status === 'connected' ? state.connectedSeconds : 0);
  }
  if (!card || !btn || !statusText) return;

  card.classList.remove('is-connecting', 'is-connected', 'is-error', 'is-lockdown', 'is-proxy-mode');
  if (ipEl) ipEl.classList.remove('is-proxy-note', 'is-tun-ok');
  if (badgesEl) {
    clear(badgesEl);
    badgesEl.hidden = true;
  }
  btn.disabled = Boolean(state.switchingServer);

  if (state.killSwitchLockdown) {
    card.classList.add('is-lockdown');
  }

  if (!srv) {
    clear(isoSlot);
    if (countryEl) {
      countryEl.textContent = state.subscriptions.length ? t('connect.noServers') : t('connect.noSubs');
    }
    if (cityEl) cityEl.textContent = t('connect.addSubHint');
    if (pingEl) pingEl.textContent = '';
    if (ipEl) ipEl.textContent = state.killSwitchLockdown ? t('connect.ipLockdown') : '';
    statusText.textContent = state.killSwitchLockdown ? t('connect.statusLockdown') : t('connect.statusOff');
    if (state.killSwitchLockdown) card.classList.add('is-error');
    btn.className = 'btn-primary';
    btn.textContent = t('connect.btnAddSub');
    return;
  }

  const needsDeviceBind = Boolean(sub && sub.hwid && !sub.hwidAllowed && realServers(sub).length === 0);

  if (isoSlot) {
    clear(isoSlot);
    isoSlot.appendChild(flagNode(srv, true));
  }
  const titleText = needsDeviceBind ? sub.name : serverTitle(srv);
  if (countryEl) countryEl.textContent = titleText;
  if (cityEl) {
    const rawSub = needsDeviceBind
      ? t('connect.deviceBindNeeded')
      : srv.auto
        ? srv.balancerTypes || balLabel(state.settings.balancer)
        : serverSub(srv, sub);
    cityEl.textContent = rawSub && rawSub !== titleText ? rawSub : '';
  }
  if (pingEl) {
    pingEl.textContent =
      needsDeviceBind || srv.stub
        ? ''
        : typeof srv.ping === 'number'
          ? `${srv.ping} ${t('units.ms')}`
          : '—';
  }

  if (state.switchingServer) {
    card.classList.add('is-connecting');
    statusText.textContent = t('connect.statusSwitching');
    if (ipEl) ipEl.textContent = t('connect.ipChecking');
    btn.className = 'btn-secondary';
    btn.textContent = t('connect.statusSwitching');
    btn.disabled = true;
    return;
  }

  if (state.status === 'error') {
    card.classList.add('is-error');
    statusText.textContent = state.killSwitchLockdown ? t('connect.statusLockdown') : t('connect.statusError');
    if (ipEl) ipEl.textContent = state.error || t('connect.ipErrFallback');
    btn.className = 'btn-primary';
    if (isExpired(sub) && sub.renewUrl) {
      btn.textContent = t('connect.btnRenew');
    } else if (sub && sub.hwid && !sub.hwidAllowed) {
      btn.textContent = t('connect.btnBindDevice');
    } else {
      btn.textContent = t('connect.btnRetry');
    }
  } else if (state.status === 'disconnected') {
    if (state.killSwitchLockdown) {
      card.classList.add('is-error');
      statusText.textContent = t('connect.statusLockdown');
      if (ipEl) ipEl.textContent = t('connect.ipLockdownDrop');
      btn.className = 'btn-primary';
      btn.textContent = t('connect.btnReconnect');
    } else {
      statusText.textContent = t('connect.statusOff');
      if (ipEl) ipEl.textContent = needsDeviceBind ? t('connect.deviceBindHint') : t('connect.ipExposed');
      btn.className = 'btn-primary';
      btn.textContent = needsDeviceBind ? t('connect.btnBindDevice') : t('connect.btnConnect');
    }
  } else if (state.status === 'connecting') {
    card.classList.add('is-connecting');
    statusText.textContent = t('connect.statusConnecting');
    if (ipEl) ipEl.textContent = t('connect.ipChecking');
    btn.className = 'btn-secondary';
    btn.textContent = t('connect.btnCancel');
  } else {
    card.classList.add('is-connected');
    const isTun = state.connected ? Boolean(state.tunMode) : (state.activeMode || state.settings.mode) === 'tun';
    const badges = [];
    if (!isTun) {
      card.classList.add('is-proxy-mode');
      statusText.textContent = t('connect.statusProxy', { proto: srv.proto });
      if (ipEl) {
        ipEl.textContent = t('connect.ipProxyNote');
        ipEl.classList.add('is-proxy-note');
      }
      badges.push(el('span', { class: 'connect-badge connect-badge--warn' }, t('connect.badgeProxyOnly')));
      if (state.killSwitchState === 'standby') {
        badges.push(el('span', { class: 'connect-badge connect-badge--warn' }, t('connect.badgeKsStandby')));
      }
    } else {
      statusText.textContent = t('connect.statusTun', { proto: srv.proto });
      if (ipEl) {
        ipEl.textContent = t('connect.ipTunOk');
        ipEl.classList.add('is-tun-ok');
      }
      if (state.killSwitchArmed) {
        badges.push(el('span', { class: 'connect-badge connect-badge--ok' }, t('connect.badgeKsArmed')));
      } else if (state.killSwitchState === 'standby') {
        badges.push(el('span', { class: 'connect-badge connect-badge--warn' }, t('connect.badgeKsStandby')));
      }
    }
    if (badgesEl && badges.length) {
      for (const b of badges) badgesEl.appendChild(b);
      badgesEl.hidden = false;
    }
    btn.className = 'btn-secondary';
    btn.textContent = t('connect.btnDisconnect');
  }
}

export function menuItems() {
  const input = $('#subMenuSearch');
  const q = (input ? input.value : '').trim().toLowerCase();
  return state.subscriptions
    .map((s, i) => ({ s, i }))
    .filter(
      ({ s }) =>
        !q ||
        s.name.toLowerCase().includes(q) ||
        (!isEndpointsHidden(s) && s.host.toLowerCase().includes(q))
    );
}

export function renderSubMenu(handlers = {}) {
  const box = $('#subSwitcher');
  if (!box) return;
  clear(box);

  const items = menuItems();
  if (menuFocus >= items.length) menuFocus = Math.max(0, items.length - 1);

  if (!items.length) {
    box.appendChild(
      el('div', { class: 'sub-menu-empty' }, state.subscriptions.length ? t('common.nothingFound') : t('connect.noSubsMenu'))
    );
    return;
  }

  for (let k = 0; k < items.length; k++) {
    const { s, i } = items[k];
    const expired = isExpired(s);
    const pct = trafficPct(s, expired);
    const active = s.id === state.activeSubId;
    const cls = `sub-opt${active ? ' active' : ''}${k === menuFocus ? ' focus' : ''}`;

    const checkSlot = el('span', { class: 'sub-opt-check-slot' }, active ? svgIcon('check', 14, 2.4) : null);
    const nameEl = el('span', { class: 'sub-opt-name' }, s.name);
    const warnEl =
      pct >= 80
        ? el('span', { class: 'sub-opt-warn', title: t('connect.trafficUsedTitle', { pct }) }, `${pct}%`)
        : null;

    box.appendChild(
      el(
        'button',
        {
          type: 'button',
          class: cls,
          role: 'option',
          'aria-selected': String(active),
          title: i < 9 ? `Alt+${i + 1}` : '',
          dataset: { sub: s.id },
          onclick: () => {
            closeSubMenu();
            handlers.onSelectSub?.(s.id);
          },
        },
        checkSlot,
        nameEl,
        warnEl
      )
    );
  }
}

export function openSubMenu(handlers = {}) {
  const menu = $('#subMenu');
  const trigger = $('#subSelectBtn');
  const search = $('#subMenuSearch');
  if (!menu) return;

  menu.classList.add('open');
  if (trigger) trigger.setAttribute('aria-expanded', 'true');
  if (search) search.value = '';
  menuFocus = Math.max(0, state.subscriptions.findIndex((s) => s.id === state.activeSubId));
  renderSubMenu(handlers);
  if (search) setTimeout(() => search.focus(), 0);
}

export function closeSubMenu() {
  const menu = $('#subMenu');
  const trigger = $('#subSelectBtn');
  if (menu) menu.classList.remove('open');
  if (trigger) trigger.setAttribute('aria-expanded', 'false');
}

export function stepSubMenuFocus(delta, handlers = {}) {
  const items = menuItems();
  if (!items.length) return;
  menuFocus = Math.max(0, Math.min(items.length - 1, menuFocus + delta));
  renderSubMenu(handlers);
  const focused = $('#subSwitcher .sub-opt.focus');
  if (focused) focused.scrollIntoView({ block: 'nearest' });
}

export function selectFocusedSubMenu(handlers = {}) {
  const items = menuItems();
  const entry = items[menuFocus];
  if (!entry) return false;
  closeSubMenu();
  handlers.onSelectSub?.(entry.s.id);
  return true;
}

function compareServers(a, b) {
  if (a.auto !== b.auto) return a.auto ? -1 : 1;
  if (a.stub !== b.stub) return a.stub ? 1 : -1;
  if (state.sort === 'ping') {
    const pa = typeof a.ping === 'number' ? a.ping : Number.POSITIVE_INFINITY;
    const pb = typeof b.ping === 'number' ? b.ping : Number.POSITIVE_INFINITY;
    if (pa !== pb) return pa - pb;
    const loc = window.HPW_I18N?.getLocale?.() || 'ru';
    return serverTitle(a).localeCompare(serverTitle(b), loc);
  }
  return 0;
}

function buildServerRow(srv, sub, handlers) {
  const selected = srv.id === state.selectedServerId;
  const cls = `server-row${selected ? ' selected' : ''}${srv.stub ? ' is-stub' : ''}${srv.auto ? ' is-auto' : ''}`;
  const disabled = Boolean(srv.stub || state.switchingServer);

  const titleText = serverTitle(srv);
  const subText = serverSub(srv, sub);
  const nameRow = el(
    'div',
    { class: 'server-name' },
    titleText,
    srv.auto ? el('span', { class: 'auto-badge' }, t('common.auto')) : null
  );
  const cityRow =
    subText && subText !== titleText ? el('div', { class: 'server-city' }, subText) : null;
  const left = el('div', { class: 'server-left' }, flagNode(srv, false), el('div', null, nameRow, cityRow));

  let right;
  if (srv.stub) {
    right = el('div', { class: 'server-right' }, el('span', { class: 'stub-hint' }, t('connect.stubUnavailable')));
  } else {
    const hasPing = typeof srv.ping === 'number';
    const dotCls = !hasPing ? 'mid' : srv.ping < 250 ? '' : srv.ping < 600 ? 'mid' : 'slow';
    const pingTag = el(
      'span',
      { class: 'ping-tag' },
      el('span', { class: dotCls ? `ping-dot ${dotCls}` : 'ping-dot' }),
      hasPing ? `${srv.ping} ${t('units.ms')}` : '—'
    );
    right = el('div', { class: 'server-right' }, el('span', { class: 'proto-chip' }, srv.proto), pingTag);
  }

  return el(
    'button',
    {
      type: 'button',
      class: cls,
      disabled,
      title: srv.stub
        ? (sub?.hwid && !sub?.hwidAllowed ? t('connect.stubHwidHint') : t('connect.stubInfoHint'))
        : `${srv.name}${srv.techSub ? ` · ${srv.techSub}` : ''}`,
      onclick: disabled ? null : () => handlers.onSelectServer?.(srv.id),
    },
    left,
    right
  );
}

export function renderSubscriptionsUI(handlers = {}) {
  const badge = $('#subCountBadge');
  if (badge) badge.textContent = String(state.subscriptions.length);

  const activeSub = getActiveSub();
  const selectName = $('#subSelectName');
  if (selectName) selectName.textContent = activeSub ? activeSub.name : t('connect.noSubs');

  const selectCount = $('#subSelectCount');
  if (selectCount) {
    const n = activeSub ? realServers(activeSub).length : 0;
    selectCount.hidden = !activeSub || n === 0;
    if (activeSub && n > 0) selectCount.textContent = String(n);
  }

  const removeBtn = $('#removeActiveSubBtn');
  if (removeBtn) removeBtn.disabled = !activeSub || Boolean(activeSub.standalone);

  renderSubMenu(handlers);

  const sortBtn = $('#sortBtn');
  if (sortBtn) {
    const lbl = sortBtn.querySelector('.add-label');
    if (lbl) lbl.textContent = sortLabel(state.sort);
    sortBtn.classList.toggle('on', state.sort !== 'default');
  }

  const pingBtn = $('#pingRefreshBtn');
  if (pingBtn) {
    const busy = Boolean(state.pinging);
    pingBtn.classList.toggle('spinning', busy);
    pingBtn.classList.toggle('is-busy', busy);
    pingBtn.setAttribute('aria-busy', String(busy));
    const lbl = pingBtn.querySelector('.add-label');
    if (lbl) lbl.textContent = busy ? t('connect.checkPingBusy') : t('connect.checkPing');
  }

  const subRefBtn = $('#subRefreshBtn');
  if (subRefBtn) {
    const busy = Boolean(state.refreshingSubs);
    subRefBtn.classList.toggle('spinning', busy);
    subRefBtn.classList.toggle('is-busy', busy);
    subRefBtn.setAttribute('aria-busy', String(busy));
    const lbl = subRefBtn.querySelector('.add-label');
    if (lbl) lbl.textContent = busy ? t('connect.refreshSubsBusy') : t('connect.refreshSubs');
  }

  const list = $('#serverList');
  const drawerTitle = $('#drawerTitle');
  if (list) list.classList.toggle('is-pinging', Boolean(state.pinging));
  if (!list) {
    renderSubsCards(handlers);
    return;
  }
  clear(list);

  if (!activeSub) {
    if (drawerTitle) drawerTitle.textContent = '';
    list.appendChild(
      el(
        'div',
        { class: 'empty-state empty-big' },
        el('b', null, t('connect.noSubs')),
        el('span', null, t('connect.emptyDesc')),
        el(
          'button',
          {
            type: 'button',
            class: 'btn-primary btn-h40',
            onclick: () => handlers.onOpenAddSub?.(),
          },
          t('connect.btnAddSub')
        )
      )
    );
    renderSubsCards(handlers);
    return;
  }

  const hideHost = isEndpointsHidden(activeSub);
  const q = state.searchQuery.trim().toLowerCase();
  let filtered = activeSub.servers.filter(
    (s) =>
      !q ||
      serverTitle(s).toLowerCase().includes(q) ||
      (s.city || '').toLowerCase().includes(q) ||
      (s.name || '').toLowerCase().includes(q) ||
      (s.iso || '').toLowerCase().includes(q) ||
      (!hideHost && (s.host || '').toLowerCase().includes(q)) ||
      (s.proto || '').toLowerCase().includes(q)
  );
  if (state.sort !== 'default') {
    filtered = [...filtered].sort(compareServers);
  }

  const count = realServers(activeSub).length;
  if (drawerTitle) {
    drawerTitle.textContent = q
      ? t('connect.foundCount', { count: filtered.length })
      : pluralCount('plural.location', count);
  }

  if (!filtered.length) {
    list.appendChild(
      el('div', { class: 'empty-state' }, t('connect.nothingFoundQuery', { query: state.searchQuery }))
    );
  } else {
    const frag = document.createDocumentFragment();
    for (const srv of filtered) {
      frag.appendChild(buildServerRow(srv, activeSub, handlers));
    }
    list.appendChild(frag);
  }

  renderSubsCards(handlers);
}

function buildLinkBtn(url, label, cls, handlers) {
  const host = safeHostFromUrl(url) || url;
  return el(
    'button',
    {
      type: 'button',
      class: cls,
      title: host,
      onclick: () => handlers.onOpenExternal?.(url, label),
    },
    label
  );
}

function buildSubCard(s, handlers) {
  const active = s.id === state.activeSubId;
  const expired = isExpired(s);
  const pct = trafficPct(s, expired);
  const n = realServers(s).length;
  const displayHost = isEndpointsHidden(s)
    ? t('subs.signedSub')
    : s.host || safeHostFromUrl(s.fallbackUrl || s.webUrl || s.renewUrl) || s.tag;
  const initial = (s.name || '?').trim().charAt(0).toUpperCase() || 'S';

  const mainBtn = el(
    'button',
    {
      type: 'button',
      class: 'sub-card2-main',
      title: active ? t('subs.isActive') : t('subs.makeActive'),
      onclick: () => handlers.onSelectSub?.(s.id),
    },
    el('span', { class: 'sub-icon', 'aria-hidden': 'true' }, initial),
    el(
      'span',
      { class: 'sub-card2-title' },
      el('span', { class: 'sub-card2-name' }, s.name),
      el('span', { class: 'sub-card2-host' }, `${displayHost} · ${pluralCount('plural.server', n)}`)
    ),
    active ? el('span', { class: 'sub-active-mark' }, t('common.active')) : null
  );

  const actions = s.standalone
    ? null
    : el(
        'div',
        { class: 'sub-row-actions' },
        el(
          'button',
          {
            type: 'button',
            class: `icon-btn sub-refresh-btn${state.refreshingSubs ? ' spinning is-busy' : ''}`,
            title: state.refreshingSubs ? t('subs.refreshing') : t('subs.refresh'),
            'aria-label': t('subs.refresh'),
            'aria-busy': String(Boolean(state.refreshingSubs)),
            onclick: () => handlers.onRefreshSub?.(s.tag),
          },
          svgIcon('refresh', 15)
        ),
        el(
          'button',
          {
            type: 'button',
            class: 'icon-btn danger',
            title: t('common.delete'),
            'aria-label': t('common.delete'),
            onclick: () => handlers.onDeleteSub?.(s.tag),
          },
          svgIcon('trash', 15)
        )
      );

  const head = el('div', { class: 'sub-card2-head' }, mainBtn, actions);

  const badgeNodes = [];
  if (s.isCryptVerified) badgeNodes.push(el('span', { class: 'badge' }, t('subs.signedSub')));
  if (s.hwidLimit > 0) {
    badgeNodes.push(
      el('span', { class: 'badge' }, t('subs.devicesCount', { active: s.hwidActive ?? 0, limit: s.hwidLimit }))
    );
  }
  if (s.hwid) {
    if (s.hwidAllowed) {
      badgeNodes.push(el('span', { class: 'badge' }, t('subs.deviceBound')));
    } else {
      badgeNodes.push(
        el(
          'button',
          {
            type: 'button',
            class: 'badge warn',
            title: t('subs.deviceBindClick'),
            onclick: () => handlers.onOpenHwid?.(s),
          },
          t('subs.deviceBindReq')
        )
      );
    }
  }
  if (s.mirrorsCount > 0) {
    badgeNodes.push(el('span', { class: 'badge' }, t('subs.mirrorsCount', { count: s.mirrorsCount })));
  }
  if (s.fallbackUrl) badgeNodes.push(el('span', { class: 'badge' }, t('subs.fallbackMirror')));
  if (s.updateAlways) badgeNodes.push(el('span', { class: 'badge' }, t('subs.updateOnLaunch')));
  if (s.hideSettings) badgeNodes.push(el('span', { class: 'badge' }, t('subs.hiddenSettings')));
  const badgesRow = badgeNodes.length ? el('div', { class: 'badges' }, badgeNodes) : null;

  const announceRow = s.announce ? el('div', { class: 'announce' }, s.announce) : null;

  const progCls = `traffic-progress${expired ? ' expired' : pct >= 85 ? ' high' : ''}`;
  const trafficBlock = s.standalone
    ? null
    : el(
        'div',
        { class: 'sub-traffic' },
        el('progress', { class: progCls, max: 100, value: pct }),
        el(
          'div',
          { class: 'sub-traffic-meta' },
          el('span', null, trafficText(s)),
          el('span', { class: expired ? 'expired-text' : '' }, expired ? expiredReason(s) : s.expires)
        )
      );

  const linkBtns = [];
  if (s.renewUrl) {
    linkBtns.push(buildLinkBtn(s.renewUrl, t('subs.renew'), `${expired ? 'btn-primary' : 'btn-outline'} sub-link`, handlers));
  }
  if (s.supportUrl) linkBtns.push(buildLinkBtn(s.supportUrl, t('subs.support'), 'btn-outline sub-link', handlers));
  if (s.webUrl) linkBtns.push(buildLinkBtn(s.webUrl, t('subs.cabinet'), 'btn-outline sub-link', handlers));
  if (s.hwidResetUrl) linkBtns.push(buildLinkBtn(s.hwidResetUrl, t('subs.resetDevices'), 'btn-outline sub-link', handlers));
  if (s.announceUrl) linkBtns.push(buildLinkBtn(s.announceUrl, t('subs.details'), 'btn-outline sub-link', handlers));
  const linksRow = linkBtns.length ? el('div', { class: 'sub-links' }, linkBtns) : null;

  return el(
    'article',
    { class: `sub-card2${active ? ' active' : ''}${expired ? ' expired' : ''}` },
    head,
    badgesRow,
    announceRow,
    trafficBlock,
    linksRow
  );
}

export function renderSubsCards(handlers = {}) {
  const wrap = $('#subscriptionsCards');
  if (!wrap) return;
  clear(wrap);

  if (!state.subscriptions.length) {
    wrap.appendChild(
      el(
        'div',
        { class: 'empty-state empty-big' },
        el('b', null, t('connect.noSubs')),
        el('span', null, t('subs.emptyDesc')),
        el(
          'button',
          {
            type: 'button',
            class: 'btn-primary btn-h40',
            onclick: () => handlers.onOpenAddSub?.(),
          },
          t('connect.btnAddSub')
        )
      )
    );
    return;
  }

  const searchInput = $('#subsSearch');
  const q = (searchInput ? searchInput.value : state.subsSearchQuery || '').trim().toLowerCase();
  const list = state.subscriptions.filter(
    (s) =>
      !q ||
      s.name.toLowerCase().includes(q) ||
      (!isEndpointsHidden(s) && (s.host || '').toLowerCase().includes(q)) ||
      (s.tag || '').toLowerCase().includes(q)
  );

  const grid = el('div', { class: 'sub-cards' });
  if (!list.length) {
    grid.appendChild(el('div', { class: 'empty-state' }, t('common.nothingFound')));
  } else {
    for (const s of list) {
      grid.appendChild(buildSubCard(s, handlers));
    }
  }
  wrap.appendChild(grid);
}
