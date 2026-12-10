import { $, clear, el, svgIcon } from './dom.js';
import { BAL_LABEL, getActiveSub, getKillSwitchMeta, isExportBlocked, state } from './state.js';

export const ACCENTS = [
  ['goldapple', 'Золотое Яблоко'],
  ['lavender', 'Лаванда'],
  ['sky', 'Небо'],
  ['lime', 'Лайм'],
  ['coral', 'Коралл'],
  ['graphite', 'Графит'],
];

const THEME_OPTIONS = [
  ['system', 'Системная'],
  ['dark', 'Тёмная'],
  ['light', 'Светлая'],
];

const RULE_KINDS = [
  ['domain', 'Домен'],
  ['ip', 'IP'],
  ['app', 'Приложение'],
];

const RULE_ACTIONS = [
  ['vpn', 'VPN'],
  ['direct', 'Напрямую'],
  ['block', 'Блок'],
];

const SETTINGS_BASIC = [
  {
    id: 'conn',
    title: 'Подключение',
    items: [
      {
        type: 'seg',
        key: 'mode',
        title: 'Режим',
        desc: 'TUN направляет через VPN весь трафик. Прокси — только программы, которые умеют с ним работать',
        options: [
          ['proxy', 'Системный прокси'],
          ['tun', 'TUN (весь трафик)'],
        ],
      },
      {
        type: 'toggle',
        key: 'killSwitch',
        title: 'Kill Switch',
        desc: 'Блокировать интернет, если VPN оборвался',
      },
      { type: 'toggle', key: 'connectOnLaunch', title: 'Подключаться при запуске приложения' },
      { type: 'toggle', key: 'autostart', title: 'Запускать вместе с системой' },
      { type: 'toggle', key: 'trayOnClose', title: 'Сворачивать в трей при закрытии окна' },
      { type: 'toggle', key: 'autoReconnect', title: 'Переподключаться после сна и смены сети' },
    ],
  },
  {
    id: 'look',
    title: 'Внешний вид',
    items: [
      { type: 'theme' },
      { type: 'accent' },
      {
        type: 'seg',
        key: 'language',
        title: 'Язык',
        options: [
          ['ru', 'Русский'],
          ['en', 'English'],
        ],
      },
      {
        type: 'toggle',
        key: 'subThemes',
        title: 'Темы от подписок',
        desc: 'Провайдер может прислать своё оформление. Оно работает в песочнице',
      },
      { type: 'themes' },
    ],
  },
  {
    id: 'upd',
    title: 'Обновления',
    items: [
      { type: 'update' },
      { type: 'toggle', key: 'autoUpdate', title: 'Проверять обновления автоматически' },
    ],
  },
  {
    id: 'privacy',
    title: 'Конфиденциальность',
    items: [
      {
        type: 'note',
        text: 'Телеметрии нет. Приложение не собирает и никуда не отправляет данные об использовании',
      },
      {
        type: 'action',
        title: 'Очистить все данные',
        desc: 'Подписки, серверы и кэш',
        label: 'Очистить…',
        danger: true,
        act: 'clearData',
      },
    ],
  },
];

const SETTINGS_EXPERT = [
  {
    id: 'net',
    title: 'Сеть',
    items: [
      { type: 'number', key: 'socksPort', title: 'Порт SOCKS5', min: 1, max: 65535 },
      { type: 'number', key: 'httpPort', title: 'Порт HTTP', min: 1, max: 65535 },
      {
        type: 'toggle',
        key: 'allowLan',
        title: 'Подключения из локальной сети',
        desc: 'Другие устройства в сети смогут пользоваться этим VPN',
        warnOn:
          'Любое устройство в вашей Wi-Fi сети сможет выходить в интернет через ваш VPN. Включайте только дома или в доверенной сети',
      },
      { type: 'toggle', key: 'ipv6', title: 'IPv6 через VPN' },
      { type: 'textarea', key: 'dns', title: 'DNS-серверы (DoH)', desc: 'По одному адресу на строку' },
      {
        type: 'seg',
        key: 'dnsMode',
        title: 'Тип DNS-запросов',
        options: [
          ['ipv4', 'IPv4'],
          ['ipv6', 'IPv6'],
          ['both', 'Оба'],
        ],
      },
      { type: 'number', key: 'mtu', title: 'MTU для TUN', min: 1280, max: 9000 },
    ],
  },
  {
    id: 'route',
    title: 'Маршрутизация',
    items: [
      {
        type: 'seg',
        key: 'routingPreset',
        title: 'Пресет',
        wide: true,
        options: [
          ['all', 'Всё через VPN'],
          ['ru-direct', 'Российские сайты напрямую'],
          ['blocked', 'Только заблокированное'],
        ],
      },
      { type: 'rules' },
      { type: 'toggle', key: 'lanDirect', title: 'Локальная сеть напрямую' },
      {
        type: 'toggle',
        key: 'providerRouting',
        title: 'Правила от провайдера',
        desc: 'Если подписка прислала свои правила маршрутизации',
      },
    ],
  },
  {
    id: 'dpi',
    title: 'Обход блокировок',
    items: [
      {
        type: 'toggle',
        key: 'dpi',
        title: 'Обход DPI',
        desc: 'Помогает, если провайдер интернета режет VPN-трафик',
      },
      {
        type: 'text',
        key: 'fragPackets',
        title: 'Фрагментация TLS: пакеты',
        dependsOn: 'dpi',
        placeholder: 'tlshello',
        mono: true,
      },
      {
        type: 'text',
        key: 'fragLength',
        title: 'Длина фрагмента',
        dependsOn: 'dpi',
        placeholder: '100-200',
        mono: true,
      },
      {
        type: 'text',
        key: 'fragInterval',
        title: 'Интервал, мс',
        dependsOn: 'dpi',
        placeholder: '10-20',
        mono: true,
      },
      { type: 'toggle', key: 'noise', title: 'Noise-пакеты', dependsOn: 'dpi' },
    ],
  },
  {
    id: 'bal',
    title: 'Балансировщик',
    desc: 'для серверов «Авто»',
    items: [
      { type: 'select', key: 'balancer', title: 'Стратегия', options: Object.entries(BAL_LABEL) },
      { type: 'text', key: 'probeUrl', title: 'URL проверки', mono: true },
      { type: 'number', key: 'probeInterval', title: 'Интервал проверки, с', min: 10, max: 3600 },
    ],
  },
  {
    id: 'crypto',
    title: 'Шифрование',
    items: [
      { type: 'pq' },
      { type: 'number', key: 'rekey', title: 'Смена ключа каждые N пакетов', min: 1024, max: 1048576 },
      { type: 'toggle', key: 'mux', title: 'Мультиплексирование (mux)' },
      { type: 'number', key: 'muxConcurrency', title: 'Соединений в mux', min: 1, max: 128, dependsOn: 'mux' },
    ],
  },
  {
    id: 'core',
    title: 'Ядро и диагностика',
    items: [
      {
        type: 'select',
        key: 'logLevel',
        title: 'Уровень логов',
        options: [
          ['none', 'Нет'],
          ['error', 'Ошибки'],
          ['warning', 'Предупреждения'],
          ['info', 'Инфо'],
          ['debug', 'Отладка'],
        ],
      },
      {
        type: 'buttons',
        title: 'Логи',
        desc: 'Журнал работы приложения',
        buttons: [
          ['openLogs', 'Открыть папку'],
          ['viewLogs', 'Просмотреть'],
          ['copyLogs', 'Скопировать'],
        ],
      },
      {
        type: 'action',
        title: 'Отчёт для поддержки',
        desc: 'Скопировать диагностику без секретов и ключей',
        label: 'Скопировать',
        act: 'copyDiagnostic',
      },
      {
        type: 'action',
        title: 'Экспорт конфига сервера',
        desc: 'JSON выбранного сервера',
        label: 'Экспорт',
        act: 'exportConfig',
      },
      {
        type: 'action',
        title: 'Починить сеть',
        desc: 'Сбросить зависший прокси, DNS и маршруты',
        label: 'Починить',
        act: 'repairNet',
      },
      {
        type: 'action',
        title: 'Проверка устойчивости',
        desc: 'Сон, смена сети, журнал',
        label: 'Запустить',
        act: 'stressTest',
      },
      { type: 'text', key: 'userAgent', title: 'User-Agent для подписок', mono: true },
      {
        type: 'action',
        title: 'Сбросить все настройки',
        desc: 'Подписки останутся',
        label: 'Сбросить…',
        danger: true,
        act: 'resetSettings',
      },
    ],
  },
];

function buildInfo(title, desc) {
  return el(
    'div',
    { class: 'setting-info' },
    el('span', { class: 'setting-title' }, title),
    desc ? el('span', { class: 'setting-desc' }, desc) : null
  );
}

function buildSwitch(key, on, disabled, label) {
  return el('button', {
    type: 'button',
    class: `switch${on ? ' on' : ''}`,
    dataset: { key },
    role: 'switch',
    'aria-checked': String(Boolean(on)),
    'aria-label': label || key,
    disabled: Boolean(disabled),
  });
}

function buildSelect(options, current, attrs) {
  const opts = options.map(([val, lbl]) =>
    el('option', { value: val, selected: current === val }, lbl)
  );
  const select = el('select', attrs, opts);
  if (current !== undefined && current !== null) select.value = String(current);
  return select;
}

function segCountClass(n) {
  if (n === 2) return 'seg-2';
  if (n === 4) return 'seg-4';
  return 'seg-3';
}

function buildThemeRow(themePref) {
  const btns = THEME_OPTIONS.map(([opt, label]) => {
    const active = opt === themePref;
    return el(
      'button',
      {
        type: 'button',
        class: `seg-btn${active ? ' active' : ''}`,
        role: 'radio',
        'aria-checked': String(active),
        dataset: { themeOpt: opt },
      },
      label
    );
  });
  return el(
    'div',
    { class: 'setting-row' },
    buildInfo('Тема'),
    el('div', { class: 'segmented seg-3', id: 'themeGroup', role: 'radiogroup', 'aria-label': 'Тема' }, btns)
  );
}

function buildAccentRow(accentPref) {
  const swatches = ACCENTS.map(([key, label]) => {
    const active = key === accentPref;
    return el('button', {
      type: 'button',
      class: `swatch${active ? ' active' : ''}`,
      role: 'radio',
      'aria-checked': String(active),
      title: label,
      'aria-label': label,
      dataset: { accent: key },
    });
  });
  return el(
    'div',
    { class: 'setting-row' },
    buildInfo('Цвет акцента'),
    el('div', { class: 'accent-picker', id: 'accentPicker', role: 'radiogroup', 'aria-label': 'Цвет акцента' }, swatches)
  );
}

function buildInstalledThemes() {
  const S = state.settings;
  const themes = Array.isArray(state.themes) ? state.themes : [];
  if (!themes.length) {
    return [el('div', { class: 'setting-row' }, el('span', { class: 'setting-desc' }, 'Установленных тем нет'))];
  }

  return themes.map((t) => {
    const isActive = t.id === state.activeTheme;
    const isDefault = t.id === 'default';
    const paused = !S.subThemes && !isDefault;
    const desc = isActive
      ? 'Активная тема оформления'
      : t.builtin
        ? 'Встроенная тема (песочница)'
        : 'Тема от подписки (песочница)';

    const btns = [];
    if (isActive) {
      btns.push(
        el('button', { type: 'button', class: 'btn-ghost set-btn', disabled: true }, 'Активна')
      );
    } else {
      btns.push(
        el(
          'button',
          {
            type: 'button',
            class: 'btn-outline set-btn',
            disabled: paused,
            dataset: { act: 'applyTheme', id: t.id },
          },
          'Применить'
        )
      );
    }
    if (!t.builtin) {
      btns.push(
        el(
          'button',
          {
            type: 'button',
            class: 'btn-ghost set-btn danger',
            dataset: { act: 'removeTheme', id: t.id },
          },
          'Удалить'
        )
      );
    }

    return el(
      'div',
      { class: `setting-row${paused ? ' is-disabled' : ''}` },
      buildInfo(t.name || t.id, desc),
      el('div', { class: 'set-btns' }, btns)
    );
  });
}

function pqVerificationSummary(pq) {
  if (!pq) return 'Двойная подпись Ed25519 + WOTS+/Merkle';
  if (pq.verified) {
    const parts = [];
    if (pq.ed25519_ok) parts.push('Ed25519 ✓');
    if (pq.pq_sig_ok) parts.push('WOTS+/Merkle ✓');
    if (pq.sha3_512_ok) parts.push('SHA3-512 ✓');
    if (pq.blake3_ok) parts.push('BLAKE3 ✓');
    return parts.length ? `Подпись PQ проверена: ${parts.join(' · ')}` : 'Подпись Ed25519 + WOTS+/Merkle проверена ✓';
  }
  return pq.status_message || 'Подпись Ed25519 + WOTS+/Merkle';
}

function buildUpdateItems() {
  const pq = state.pqUpdate || {};
  const nodes = [];

  if (pq.update_available && pq.latest_version) {
    const bannerDesc = pq.verified
      ? 'Подпись Ed25519 + WOTS+/Merkle проверена ✓'
      : pq.status_message || 'Доступен подписанный манифест';
    nodes.push(
      el(
        'div',
        { class: 'update-banner' },
        el(
          'div',
          { class: 'setting-info' },
          el('span', { class: 'setting-title' }, `Доступна версия ${pq.latest_version}`),
          el('span', { class: 'setting-desc ok-text' }, bannerDesc)
        ),
        el(
          'div',
          { class: 'set-btns' },
          el(
            'button',
            {
              type: 'button',
              class: 'btn-primary set-btn',
              disabled: Boolean(state.applyingUpdate),
              dataset: { act: 'applyUpdate' },
            },
            state.applyingUpdate ? 'Установка…' : 'Установить обновление'
          ),
          el(
            'button',
            { type: 'button', class: 'btn-outline set-btn', dataset: { act: 'inspectUpdate' } },
            'Подробнее'
          )
        )
      )
    );
  }

  nodes.push(
    el(
      'div',
      { class: 'setting-row' },
      buildInfo(`Версия ${pq.current_version || '0.2.0'}`, pqVerificationSummary(pq)),
      el(
        'button',
        { type: 'button', class: 'btn-outline set-btn', dataset: { act: 'checkUpdate' } },
        'Проверить сейчас'
      )
    )
  );
  return nodes;
}

function buildRulesItem(locked) {
  const rules = Array.isArray(state.rules) ? state.rules : [];
  const rows = rules.map((r, i) =>
    el(
      'div',
      { class: 'rule-row' },
      el('input', {
        class: 'set-input mono',
        type: 'text',
        value: r.matchExpr ?? r.match ?? '',
        placeholder: 'example.com',
        spellcheck: 'false',
        'aria-label': 'Домен, IP или приложение',
        disabled: locked,
        dataset: { rule: String(i), field: 'matchExpr' },
      }),
      buildSelect(RULE_KINDS, r.kind ?? r.type ?? 'domain', {
        class: 'set-input set-select',
        'aria-label': 'Тип',
        disabled: locked,
        dataset: { rule: String(i), field: 'kind' },
      }),
      buildSelect(RULE_ACTIONS, r.action ?? 'direct', {
        class: 'set-input set-select',
        'aria-label': 'Куда',
        disabled: locked,
        dataset: { rule: String(i), field: 'action' },
      }),
      el(
        'button',
        {
          type: 'button',
          class: 'icon-btn danger',
          title: 'Удалить правило',
          'aria-label': 'Удалить правило',
          disabled: locked,
          dataset: { act: 'removeRule', id: String(i) },
        },
        svgIcon('trash', 15)
      )
    )
  );

  return el(
    'div',
    { class: `setting-row setting-row--stack${locked ? ' is-disabled' : ''}` },
    buildInfo('Свои правила', 'Проверяются сверху вниз, срабатывает первое подходящее'),
    el(
      'div',
      { class: 'rules' },
      rows.length ? rows : el('span', { class: 'setting-desc' }, 'Правил пока нет')
    ),
    el(
      'div',
      { class: 'set-btns' },
      el(
        'button',
        {
          type: 'button',
          class: 'btn-outline set-btn',
          disabled: locked,
          dataset: { act: 'addRule' },
        },
        'Добавить правило'
      )
    )
  );
}

function buildItemNodes(it, locked, opts) {
  const S = state.settings;
  const dis = Boolean(locked || (it.dependsOn && !S[it.dependsOn]));
  const disCls = dis ? ' is-disabled' : '';

  switch (it.type) {
    case 'toggle': {
      let control = buildSwitch(it.key, S[it.key], dis, it.title);
      if (it.key === 'killSwitch') {
        const ks = getKillSwitchMeta();
        control = el(
          'div',
          { class: 'setting-control' },
          el(
            'span',
            {
              class: `ks-status ks-status--${ks.tone}`,
              id: 'settingsKillSwitchStatus',
              'aria-live': 'polite',
            },
            ks.label
          ),
          control
        );
      }
      const nodes = [
        el(
          'div',
          { class: `setting-row is-toggle${disCls}` },
          buildInfo(it.title, it.desc),
          control
        ),
      ];
      if (it.warnOn && S[it.key]) {
        nodes.push(el('div', { class: 'setting-warn' }, it.warnOn));
      }
      return nodes;
    }

    case 'seg': {
      const segCls = `segmented ${segCountClass(it.options.length)}${it.wide ? ' seg-wide' : ''}`;
      const btns = it.options.map(([v, label]) => {
        const active = S[it.key] === v;
        return el(
          'button',
          {
            type: 'button',
            class: `seg-btn${active ? ' active' : ''}`,
            role: 'radio',
            'aria-checked': String(active),
            disabled: dis,
            dataset: { key: it.key, val: v },
          },
          label
        );
      });
      return [
        el(
          'div',
          { class: `setting-row${it.wide ? ' setting-row--stack' : ''}${disCls}` },
          buildInfo(it.title, it.desc),
          el('div', { class: segCls, role: 'radiogroup', 'aria-label': it.title }, btns)
        ),
      ];
    }

    case 'number':
      return [
        el(
          'div',
          { class: `setting-row${disCls}` },
          buildInfo(it.title, it.desc),
          el('input', {
            class: 'set-input set-num',
            type: 'number',
            inputmode: 'numeric',
            value: S[it.key] ?? '',
            min: it.min,
            max: it.max,
            disabled: dis,
            'aria-label': it.title,
            dataset: { key: it.key },
          })
        ),
      ];

    case 'text':
      return [
        el(
          'div',
          { class: `setting-row${disCls}` },
          buildInfo(it.title, it.desc),
          el('input', {
            class: `set-input${it.mono ? ' mono' : ''}`,
            type: 'text',
            value: S[it.key] ?? '',
            placeholder: it.placeholder || '',
            spellcheck: 'false',
            disabled: dis,
            'aria-label': it.title,
            dataset: { key: it.key },
          })
        ),
      ];

    case 'textarea':
      return [
        el(
          'div',
          { class: `setting-row setting-row--stack${disCls}` },
          buildInfo(it.title, it.desc),
          el('textarea', {
            class: 'set-input mono',
            rows: '3',
            spellcheck: 'false',
            disabled: dis,
            'aria-label': it.title,
            dataset: { key: it.key },
            value: S[it.key] ?? '',
          })
        ),
      ];

    case 'select':
      return [
        el(
          'div',
          { class: `setting-row${disCls}` },
          buildInfo(it.title, it.desc),
          buildSelect(it.options, S[it.key], {
            class: 'set-input set-select',
            disabled: dis,
            'aria-label': it.title,
            dataset: { key: it.key },
          })
        ),
      ];

    case 'action':
      if (it.act === 'exportConfig' && isExportBlocked(getActiveSub())) {
        return [];
      }
      return [
        el(
          'div',
          { class: `setting-row${disCls}` },
          buildInfo(it.title, it.desc),
          el(
            'button',
            {
              type: 'button',
              class: `btn-outline set-btn${it.danger ? ' danger' : ''}`,
              disabled: dis,
              dataset: { act: it.act },
            },
            it.label
          )
        ),
      ];

    case 'buttons':
      return [
        el(
          'div',
          { class: `setting-row${disCls}` },
          buildInfo(it.title, it.desc),
          el(
            'div',
            { class: 'set-btns' },
            it.buttons.map(([act, label]) =>
              el(
                'button',
                {
                  type: 'button',
                  class: 'btn-outline set-btn',
                  disabled: dis,
                  dataset: { act },
                },
                label
              )
            )
          )
        ),
      ];

    case 'note':
      return [el('div', { class: 'setting-note' }, svgIcon('shield', 16), el('span', null, it.text))];

    case 'theme':
      return [buildThemeRow(opts.themePref)];

    case 'accent':
      return [buildAccentRow(opts.accentPref)];

    case 'themes':
      return buildInstalledThemes();

    case 'update':
      return buildUpdateItems();

    case 'pq':
      return [
        el(
          'div',
          { class: `setting-row${disCls}` },
          el(
            'div',
            { class: 'setting-info' },
            el('span', { class: 'setting-title' }, 'Постквантовая защита'),
            el('span', { class: 'setting-desc mono' }, state.cipherSuite || 'ML-KEM-1024 + X25519 + Dual-AEAD')
          ),
          el('span', { class: 'pq-on' }, el('i'), 'Включена')
        ),
      ];

    case 'rules':
      return [buildRulesItem(locked)];

    default:
      return [];
  }
}

function buildSection(sec, locked, opts) {
  const group = el('div', { class: 'settings-group' });
  for (const item of sec.items) {
    for (const node of buildItemNodes(item, locked, opts)) {
      group.appendChild(node);
    }
  }
  const heading = el(
    'h2',
    { class: 'set-sec-title' },
    sec.title,
    sec.desc ? ' ' : null,
    sec.desc ? el('span', null, sec.desc) : null
  );
  return el('section', { class: 'set-sec', id: `sec-${sec.id}` }, heading, group);
}

export function renderSettings(opts = {}) {
  const root = $('#settingsRoot');
  if (!root) return;

  const S = state.settings;
  const sub = getActiveSub();
  const locked = Boolean(sub && sub.hideSettings);
  const scroller = $('.content-wrap');
  const prevTop = scroller ? scroller.scrollTop : 0;
  const activeEl = document.activeElement;
  const focusKey = activeEl && root.contains(activeEl) ? activeEl.dataset?.key || null : null;

  const themePref = opts.themePref || S.theme || 'system';
  const accentPref = opts.accentPref || S.accent || 'goldapple';
  const renderOpts = { themePref, accentPref };

  const frag = document.createDocumentFragment();

  const nav = el('nav', { class: 'set-nav', 'aria-label': 'Разделы настроек' });
  for (const s of SETTINGS_BASIC) {
    nav.appendChild(el('button', { type: 'button', dataset: { jumpSec: s.id } }, s.title));
  }
  if (S.expert) {
    nav.appendChild(el('span', { class: 'set-nav-sep', 'aria-hidden': 'true' }));
    for (const s of SETTINGS_EXPERT) {
      nav.appendChild(el('button', { type: 'button', dataset: { jumpSec: s.id } }, s.title));
    }
  }
  frag.appendChild(nav);

  for (const sec of SETTINGS_BASIC) {
    frag.appendChild(buildSection(sec, false, renderOpts));
  }

  frag.appendChild(
    el(
      'div',
      { class: `expert-card is-toggle${S.expert ? ' on' : ''}` },
      buildInfo('Режим эксперта', 'Порты, DNS, маршрутизация, обход DPI и диагностика'),
      buildSwitch('expert', S.expert, false, 'Режим эксперта')
    )
  );

  if (S.expert) {
    if (locked) {
      frag.appendChild(
        el(
          'div',
          { class: 'locked-note' },
          svgIcon('lock', 16),
          el(
            'div',
            null,
            el('b', null, 'Провайдер скрыл настройки'),
            el(
              'span',
              null,
              `«${sub.name}» не разрешает менять эти параметры для своих серверов. Чтобы их изменить, выберите другую подписку`
            )
          )
        )
      );
    }
    const zone = el('div', { class: `expert-zone${locked ? ' is-locked' : ''}` });
    for (const sec of SETTINGS_EXPERT) {
      zone.appendChild(buildSection(sec, locked, renderOpts));
    }
    frag.appendChild(zone);
  }

  clear(root);
  root.appendChild(frag);

  if (scroller) scroller.scrollTop = prevTop;
  if (focusKey) {
    root.querySelector(`.switch[data-key="${focusKey}"]`)?.focus();
  }
}
