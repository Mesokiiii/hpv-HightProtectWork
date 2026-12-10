import {
  $,
  clear,
  el,
  flagNode,
  formatBytesRu,
  formatTimer,
  plural,
  safeHostFromUrl,
  svgIcon,
} from './dom.js';
import {
  BAL_LABEL,
  MODE_LABEL,
  PRESET_LABEL,
  SORT_LABEL,
  expiredReason,
  getActiveSub,
  getKillSwitchMeta,
  getSelectedServer,
  isEndpointsHidden,
  isExpired,
  realServers,
  serverSub,
  serverTitle,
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
    return `${formatBytesRu(sub.usedBytes)} · без лимита`;
  }
  return `${formatBytesRu(sub.usedBytes)} из ${formatBytesRu(sub.totalBytes)}`;
}

export function renderInfo() {
  const S = state.settings;
  const sub = getActiveSub();

  const protoEl = $('#infoProtocol');
  if (protoEl) {
    const effectiveMode = state.connected ? (state.tunMode ? 'tun' : 'proxy') : S.mode;
    protoEl.textContent = MODE_LABEL[effectiveMode] || 'Системный прокси';
  }

  const dnsEl = $('#infoDns');
  if (dnsEl) dnsEl.textContent = PRESET_LABEL[S.routingPreset] || S.routingPreset || 'RU напрямую';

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
    const n = Array.isArray(state.rules) ? state.rules.length : 0;
    bypassEl.textContent = n > 0 ? `${n} ${plural(n, 'правило', 'правила', 'правил')}` : 'Нет';
  }

  const subNameEl = $('#infoSubName');
  const trafficEl = $('#infoTraffic');
  const expiresEl = $('#infoExpires');
  const progEl = $('#infoTrafficProgress');
  const fastestBtn = $('#fastestBtn');
  const fastestHint = $('#fastestHint');

  if (!sub) {
    if (subNameEl) subNameEl.textContent = 'Нет подписки';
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
  if (fastestBtn) fastestBtn.disabled = !best;
  if (fastestHint) {
    if (!best) {
      fastestHint.textContent = '';
    } else {
      const label = best.iso || best.country;
      fastestHint.textContent = typeof best.ping === 'number' ? `${label} · ${best.ping} мс` : label;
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
  btn.disabled = false;

  if (state.killSwitchLockdown) {
    card.classList.add('is-lockdown');
  }

  if (!srv) {
    clear(isoSlot);
    if (countryEl) {
      countryEl.textContent = state.subscriptions.length ? 'Нет серверов' : 'Нет подписок';
    }
    if (cityEl) cityEl.textContent = 'Добавьте ссылку на подписку';
    if (pingEl) pingEl.textContent = '';
    if (ipEl) ipEl.textContent = state.killSwitchLockdown ? 'Трафик заблокирован Kill Switch' : '';
    statusText.textContent = state.killSwitchLockdown ? 'Kill Switch · Блокировка' : 'Не подключено';
    if (state.killSwitchLockdown) card.classList.add('is-error');
    btn.className = 'btn-primary';
    btn.textContent = 'Добавить подписку';
    return;
  }

  const needsDeviceBind = Boolean(sub && sub.hwid && !sub.hwidAllowed && realServers(sub).length === 0);

  if (isoSlot) {
    clear(isoSlot);
    isoSlot.appendChild(flagNode(srv, true));
  }
  if (countryEl) countryEl.textContent = needsDeviceBind ? sub.name : serverTitle(srv);
  if (cityEl) {
    cityEl.textContent = needsDeviceBind
      ? 'Нужно подтвердить это устройство'
      : srv.auto
        ? srv.balancerTypes || BAL_LABEL[state.settings.balancer] || 'Наименьший пинг'
        : serverSub(srv, sub);
  }
  if (pingEl) {
    pingEl.textContent = needsDeviceBind || srv.stub ? '' : typeof srv.ping === 'number' ? `${srv.ping} мс` : '—';
  }

  if (state.status === 'error') {
    card.classList.add('is-error');
    statusText.textContent = state.killSwitchLockdown ? 'Kill Switch · Блокировка' : 'Ошибка подключения';
    if (ipEl) ipEl.textContent = state.error || 'Не удалось установить соединение';
    btn.className = 'btn-primary';
    if (isExpired(sub) && sub.renewUrl) {
      btn.textContent = 'Продлить подписку';
    } else if (sub && sub.hwid && !sub.hwidAllowed) {
      btn.textContent = 'Подтвердить устройство';
    } else {
      btn.textContent = 'Повторить';
    }
  } else if (state.status === 'disconnected') {
    if (state.killSwitchLockdown) {
      card.classList.add('is-error');
      statusText.textContent = 'Kill Switch · Блокировка';
      if (ipEl) ipEl.textContent = 'Трафик заблокирован после обрыва VPN';
      btn.className = 'btn-primary';
      btn.textContent = 'Переподключить';
    } else {
      statusText.textContent = 'Не подключено';
      if (ipEl) ipEl.textContent = needsDeviceBind ? 'Нажмите кнопку ниже, чтобы загрузить серверы' : 'IP не скрыт';
      btn.className = 'btn-primary';
      btn.textContent = needsDeviceBind ? 'Подтвердить устройство' : 'Подключиться';
    }
  } else if (state.status === 'connecting') {
    card.classList.add('is-connecting');
    statusText.textContent = 'Подключение…';
    if (ipEl) ipEl.textContent = 'Проверка маршрута…';
    btn.className = 'btn-secondary';
    btn.textContent = 'Отменить';
  } else {
    card.classList.add('is-connected');
    const isTun = state.connected ? Boolean(state.tunMode) : (state.activeMode || state.settings.mode) === 'tun';
    const badges = [];
    if (!isTun) {
      card.classList.add('is-proxy-mode');
      statusText.textContent = `Подключено · ${srv.proto} · Системный прокси`;
      if (ipEl) {
        ipEl.textContent = 'Системный прокси: только браузеры. Для Telegram Desktop и всех приложений выберите TUN';
        ipEl.classList.add('is-proxy-note');
      }
      badges.push(el('span', { class: 'connect-badge connect-badge--warn' }, 'Только браузеры (Прокси)'));
      if (state.killSwitchState === 'standby') {
        badges.push(el('span', { class: 'connect-badge connect-badge--warn' }, 'Kill Switch: ожидание TUN'));
      }
    } else {
      statusText.textContent = `Подключено · ${srv.proto} · TUN`;
      if (ipEl) {
        ipEl.textContent = 'Весь трафик защищён (TUN)';
        ipEl.classList.add('is-tun-ok');
      }
      if (state.killSwitchArmed) {
        badges.push(el('span', { class: 'connect-badge connect-badge--ok' }, 'Kill Switch активен'));
      } else if (state.killSwitchState === 'standby') {
        badges.push(el('span', { class: 'connect-badge connect-badge--warn' }, 'Kill Switch: ожидание TUN'));
      }
    }
    if (badgesEl && badges.length) {
      for (const b of badges) badgesEl.appendChild(b);
      badgesEl.hidden = false;
    }
    btn.className = 'btn-secondary';
    btn.textContent = 'Отключиться';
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
      el('div', { class: 'sub-menu-empty' }, state.subscriptions.length ? 'Ничего не найдено' : 'Подписок нет')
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
        ? el('span', { class: 'sub-opt-warn', title: `Израсходовано ${pct}% трафика` }, `${pct}%`)
        : null;

    const btn = el(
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
    );
    box.appendChild(btn);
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
    return serverTitle(a).localeCompare(serverTitle(b), 'ru');
  }
  return 0;
}

function buildServerRow(srv, sub, handlers) {
  const selected = srv.id === state.selectedServerId;
  const cls = `server-row${selected ? ' selected' : ''}${srv.stub ? ' is-stub' : ''}${srv.auto ? ' is-auto' : ''}`;

  const nameRow = el(
    'div',
    { class: 'server-name' },
    serverTitle(srv),
    srv.auto ? el('span', { class: 'auto-badge' }, 'Авто') : null
  );
  const cityRow = el('div', { class: 'server-city' }, serverSub(srv, sub));
  const left = el('div', { class: 'server-left' }, flagNode(srv, false), el('div', null, nameRow, cityRow));

  let right;
  if (srv.stub) {
    right = el('div', { class: 'server-right' }, el('span', { class: 'stub-hint' }, 'Недоступен'));
  } else {
    const hasPing = typeof srv.ping === 'number';
    const dotCls = !hasPing ? 'mid' : srv.ping < 250 ? '' : srv.ping < 600 ? 'mid' : 'slow';
    const pingTag = el(
      'span',
      { class: 'ping-tag' },
      el('span', { class: dotCls ? `ping-dot ${dotCls}` : 'ping-dot' }),
      hasPing ? `${srv.ping} мс` : '—'
    );
    right = el('div', { class: 'server-right' }, el('span', { class: 'proto-chip' }, srv.proto), pingTag);
  }

  return el(
    'button',
    {
      type: 'button',
      class: cls,
      disabled: Boolean(srv.stub),
      title: srv.stub
        ? (sub?.hwid && !sub?.hwidAllowed
            ? 'Сначала нужно подтвердить это устройство для подписки'
            : 'Информационная строка — выберите сервер из списка')
        : `${srv.name}${srv.techSub ? ` · ${srv.techSub}` : ''}`,
      onclick: srv.stub ? null : () => handlers.onSelectServer?.(srv.id),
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
  if (selectName) selectName.textContent = activeSub ? activeSub.name : 'Нет подписок';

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
    if (lbl) lbl.textContent = SORT_LABEL[state.sort] || SORT_LABEL.default;
    sortBtn.classList.toggle('on', state.sort !== 'default');
  }

  const pingBtn = $('#pingRefreshBtn');
  if (pingBtn) {
    const busy = Boolean(state.pinging);
    pingBtn.classList.toggle('spinning', busy);
    pingBtn.classList.toggle('is-busy', busy);
    pingBtn.setAttribute('aria-busy', String(busy));
    const lbl = pingBtn.querySelector('.add-label');
    if (lbl) lbl.textContent = busy ? 'Проверка…' : 'Проверить пинг';
  }

  const subRefBtn = $('#subRefreshBtn');
  if (subRefBtn) {
    const busy = Boolean(state.refreshingSubs);
    subRefBtn.classList.toggle('spinning', busy);
    subRefBtn.classList.toggle('is-busy', busy);
    subRefBtn.setAttribute('aria-busy', String(busy));
    const lbl = subRefBtn.querySelector('.add-label');
    if (lbl) lbl.textContent = busy ? 'Обновление…' : 'Обновить подписки';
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
        el('b', null, 'Нет подписок'),
        el('span', null, 'Добавьте ссылку от провайдера — серверы появятся здесь'),
        el(
          'button',
          {
            type: 'button',
            class: 'btn-primary btn-h40',
            onclick: () => handlers.onOpenAddSub?.(),
          },
          'Добавить подписку'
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
      ? `Найдено ${filtered.length}`
      : `${count} ${plural(count, 'локация', 'локации', 'локаций')}`;
  }

  if (!filtered.length) {
    list.appendChild(
      el('div', { class: 'empty-state' }, `Ничего не найдено по запросу «${state.searchQuery}»`)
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

function buildSubCard(s, handlers) {
  const active = s.id === state.activeSubId;
  const expired = isExpired(s);
  const pct = trafficPct(s, expired);
  const n = realServers(s).length;
  const displayHost = isEndpointsHidden(s)
    ? 'Подписанная подписка'
    : s.host || safeHostFromUrl(s.fallbackUrl || s.webUrl || s.renewUrl) || s.tag;
  const initial = (s.name || '?').trim().charAt(0).toUpperCase() || 'S';

  const mainBtn = el(
    'button',
    {
      type: 'button',
      class: 'sub-card2-main',
      title: active ? 'Активная подписка' : 'Сделать активной',
      onclick: () => handlers.onSelectSub?.(s.id),
    },
    el('span', { class: 'sub-icon', 'aria-hidden': 'true' }, initial),
    el(
      'span',
      { class: 'sub-card2-title' },
      el('span', { class: 'sub-card2-name' }, s.name),
      el(
        'span',
        { class: 'sub-card2-host' },
        `${displayHost} · ${n} ${plural(n, 'сервер', 'сервера', 'серверов')}`
      )
    ),
    active ? el('span', { class: 'sub-active-mark' }, 'Активна') : null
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
            title: state.refreshingSubs ? 'Обновление…' : 'Обновить',
            'aria-label': 'Обновить',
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
            title: 'Удалить',
            'aria-label': 'Удалить',
            onclick: () => handlers.onDeleteSub?.(s.tag),
          },
          svgIcon('trash', 15)
        )
      );

  const head = el('div', { class: 'sub-card2-head' }, mainBtn, actions);

  const badgeNodes = [];
  if (s.isCryptVerified) {
    badgeNodes.push(el('span', { class: 'badge' }, 'Подписанная подписка'));
  }
  if (s.hwidLimit > 0) {
    badgeNodes.push(el('span', { class: 'badge' }, `Устройства: ${s.hwidActive ?? 0} из ${s.hwidLimit}`));
  }
  if (s.hwid) {
    if (s.hwidAllowed) {
      badgeNodes.push(el('span', { class: 'badge' }, 'Устройство привязано'));
    } else {
      badgeNodes.push(
        el(
          'button',
          {
            type: 'button',
            class: 'badge warn',
            title: 'Нажмите, чтобы подтвердить устройство',
            onclick: () => handlers.onOpenHwid?.(s),
          },
          'Нужна привязка устройства'
        )
      );
    }
  }
  if (s.mirrorsCount > 0) {
    badgeNodes.push(el('span', { class: 'badge' }, `Зеркал: ${s.mirrorsCount}`));
  }
  if (s.fallbackUrl) {
    badgeNodes.push(el('span', { class: 'badge' }, 'Резервное зеркало'));
  }
  if (s.updateAlways) {
    badgeNodes.push(el('span', { class: 'badge' }, 'Обновляется при запуске'));
  }
  if (s.hideSettings) {
    badgeNodes.push(el('span', { class: 'badge' }, 'Настройки скрыты провайдером'));
  }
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
    linkBtns.push(
      el(
        'button',
        {
          type: 'button',
          class: `${expired ? 'btn-primary' : 'btn-outline'} sub-link`,
          onclick: () => handlers.onOpenExternal?.(s.renewUrl, 'Продление'),
        },
        'Продлить'
      )
    );
  }
  if (s.supportUrl) {
    linkBtns.push(
      el(
        'button',
        {
          type: 'button',
          class: 'btn-outline sub-link',
          onclick: () => handlers.onOpenExternal?.(s.supportUrl, 'Поддержка'),
        },
        'Поддержка'
      )
    );
  }
  if (s.webUrl) {
    linkBtns.push(
      el(
        'button',
        {
          type: 'button',
          class: 'btn-outline sub-link',
          onclick: () => handlers.onOpenExternal?.(s.webUrl, 'Личный кабинет'),
        },
        'Личный кабинет'
      )
    );
  }
  if (s.hwidResetUrl) {
    linkBtns.push(
      el(
        'button',
        {
          type: 'button',
          class: 'btn-outline sub-link',
          onclick: () => handlers.onOpenExternal?.(s.hwidResetUrl, 'Управление устройствами'),
        },
        'Сбросить устройства'
      )
    );
  }
  if (s.announceUrl) {
    linkBtns.push(
      el(
        'button',
        {
          type: 'button',
          class: 'btn-outline sub-link',
          onclick: () => handlers.onOpenExternal?.(s.announceUrl, 'Подробнее'),
        },
        'Подробнее'
      )
    );
  }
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
        el('b', null, 'Нет подписок'),
        el(
          'span',
          null,
          'Вставьте ссылку из Telegram-бота или личного кабинета'
        ),
        el(
          'button',
          {
            type: 'button',
            class: 'btn-primary btn-h40',
            onclick: () => handlers.onOpenAddSub?.(),
          },
          'Добавить подписку'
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
    grid.appendChild(el('div', { class: 'empty-state' }, 'Ничего не найдено'));
  } else {
    for (const s of list) {
      grid.appendChild(buildSubCard(s, handlers));
    }
  }
  wrap.appendChild(grid);
}
