import { $, clear, el, svgIcon, t } from './dom.js';
import { balLabel, getActiveSub, getKillSwitchMeta, isExportBlocked, state } from './state.js';

export const ACCENTS = [
  ['goldapple', 'accent.goldapple'],
  ['lavender', 'accent.lavender'],
  ['sky', 'accent.sky'],
  ['lime', 'accent.lime'],
  ['coral', 'accent.coral'],
  ['graphite', 'accent.graphite'],
];

function getBasicSections() {
  return [
    {
      id: 'conn',
      title: t('set.sec.conn'),
      items: [
        {
          type: 'seg',
          key: 'mode',
          title: t('sidebar.mode'),
          desc: t('set.modeDesc'),
          options: [
            ['proxy', t('mode.proxyFull')],
            ['tun', t('mode.tunOpt')],
          ],
        },
        { type: 'toggle', key: 'killSwitch', title: t('sidebar.killSwitch'), desc: t('set.ksDesc') },
        {
          type: 'toggle',
          id: 'setShowRuBypass',
          key: 'showRuBypassToggle',
          title: t('set.showRuBypass'),
          desc: t('set.showRuBypassDesc'),
        },
        { type: 'toggle', key: 'connectOnLaunch', title: t('set.connectOnLaunch') },
        { type: 'toggle', key: 'autostart', title: t('set.autostart') },
        { type: 'toggle', key: 'trayOnClose', title: t('set.trayOnClose') },
        { type: 'toggle', key: 'autoReconnect', title: t('set.autoReconnect') },
      ],
    },
    {
      id: 'look',
      title: t('set.sec.look'),
      items: [
        { type: 'theme' },
        { type: 'accent' },
        {
          type: 'seg',
          key: 'language',
          title: t('set.language'),
          options: [
            ['ru', 'Русский'],
            ['en', 'English'],
            ['zh-CN', '简体中文'],
          ],
        },
        { type: 'toggle', key: 'subThemes', title: t('set.subThemes'), desc: t('set.subThemesDesc') },
        { type: 'themes' },
      ],
    },
    {
      id: 'upd',
      title: t('set.sec.upd'),
      items: [
        { type: 'update' },
        { type: 'toggle', key: 'autoUpdate', title: t('set.autoUpdate') },
      ],
    },
    {
      id: 'privacy',
      title: t('set.sec.privacy'),
      items: [
        { type: 'note', text: t('set.privacyNote') },
        {
          type: 'action',
          title: t('set.clearData'),
          desc: t('set.clearDataDesc'),
          label: t('set.clearDataBtn'),
          danger: true,
          act: 'clearData',
        },
      ],
    },
  ];
}

function getExpertSections() {
  return [
    {
      id: 'net',
      title: t('set.sec.net'),
      items: [
        { type: 'number', key: 'socksPort', title: t('set.socksPort'), min: 1, max: 65535 },
        { type: 'number', key: 'httpPort', title: t('set.httpPort'), min: 1, max: 65535 },
        {
          type: 'toggle',
          key: 'allowLan',
          title: t('set.allowLan'),
          desc: t('set.allowLanDesc'),
          warnOn: t('set.allowLanWarn'),
        },
        { type: 'toggle', key: 'ipv6', title: t('set.ipv6') },
        { type: 'textarea', key: 'dns', title: t('set.dns'), desc: t('set.dnsDesc') },
        {
          type: 'seg',
          key: 'dnsMode',
          title: t('set.dnsMode'),
          options: [
            ['ipv4', 'IPv4'],
            ['ipv6', 'IPv6'],
            ['both', t('set.dnsBoth')],
          ],
        },
        { type: 'number', key: 'mtu', title: t('set.mtu'), min: 1280, max: 9000 },
      ],
    },
    {
      id: 'route',
      title: t('set.sec.route'),
      items: [
        {
          type: 'seg',
          key: 'routingPreset',
          title: t('set.preset'),
          wide: true,
          options: [
            ['all', t('preset.all')],
            ['ru-direct', t('preset.ruDirectFull')],
            ['blocked', t('preset.blocked')],
          ],
        },
        { type: 'rules' },
        { type: 'toggle', key: 'lanDirect', title: t('set.lanDirect') },
        { type: 'toggle', key: 'providerRouting', title: t('set.providerRouting'), desc: t('set.providerRoutingDesc') },
      ],
    },
    {
      id: 'dpi',
      title: t('set.sec.dpi'),
      items: [
        { type: 'toggle', key: 'dpi', title: t('set.dpi'), desc: t('set.dpiDesc') },
        { type: 'text', key: 'fragPackets', title: t('set.fragPackets'), dependsOn: 'dpi', placeholder: 'tlshello', mono: true },
        { type: 'text', key: 'fragLength', title: t('set.fragLength'), dependsOn: 'dpi', placeholder: '100-200', mono: true },
        { type: 'text', key: 'fragInterval', title: t('set.fragInterval'), dependsOn: 'dpi', placeholder: '10-20', mono: true },
        { type: 'toggle', key: 'noise', title: t('set.noise'), dependsOn: 'dpi' },
      ],
    },
    {
      id: 'bal',
      title: t('set.sec.bal'),
      desc: t('set.sec.balDesc'),
      items: [
        {
          type: 'select',
          key: 'balancer',
          title: t('set.balancerStrategy'),
          options: ['leastPing', 'leastLoad', 'roundRobin', 'random'].map((k) => [k, balLabel(k)]),
        },
        { type: 'text', key: 'probeUrl', title: t('set.probeUrl'), mono: true },
        { type: 'number', key: 'probeInterval', title: t('set.probeInterval'), min: 10, max: 3600 },
      ],
    },
    {
      id: 'crypto',
      title: t('set.sec.crypto'),
      items: [
        { type: 'pq' },
        { type: 'number', key: 'rekey', title: t('set.rekey'), min: 1024, max: 1048576 },
        { type: 'toggle', key: 'mux', title: t('set.mux') },
        { type: 'number', key: 'muxConcurrency', title: t('set.muxConcurrency'), min: 1, max: 128, dependsOn: 'mux' },
      ],
    },
    {
      id: 'core',
      title: t('set.sec.core'),
      items: [
        {
          type: 'select',
          key: 'logLevel',
          title: t('set.logLevel'),
          options: [
            ['none', t('set.logNone')],
            ['error', t('set.logError')],
            ['warning', t('set.logWarn')],
            ['info', t('set.logInfo')],
            ['debug', t('set.logDebug')],
          ],
        },
        {
          type: 'buttons',
          title: t('set.logs'),
          desc: t('set.logsDesc'),
          buttons: [
            ['openLogs', t('set.logsOpen')],
            ['viewLogs', t('set.logsView')],
            ['copyLogs', t('set.logsCopy')],
          ],
        },
        { type: 'action', title: t('set.diag'), desc: t('set.diagDesc'), label: t('common.copy'), act: 'copyDiagnostic' },
        { type: 'action', title: t('set.exportCfg'), desc: t('set.exportCfgDesc'), label: t('set.exportCfgBtn'), act: 'exportConfig' },
        { type: 'action', title: t('set.repairNet'), desc: t('set.repairNetDesc'), label: t('set.repairNetBtn'), act: 'repairNet' },
        { type: 'action', title: t('set.stressTest'), desc: t('set.stressTestDesc'), label: t('set.stressTestBtn'), act: 'stressTest' },
        { type: 'text', key: 'userAgent', title: t('set.userAgent'), mono: true },
        {
          type: 'action',
          title: t('set.resetSettings'),
          desc: t('set.resetSettingsDesc'),
          label: t('set.resetSettingsBtn'),
          danger: true,
          act: 'resetSettings',
        },
      ],
    },
  ];
}

function buildInfo(title, desc) {
  return el(
    'div',
    { class: 'setting-info' },
    el('span', { class: 'setting-title' }, title),
    desc ? el('span', { class: 'setting-desc' }, desc) : null
  );
}

function buildSwitch(key, on, disabled, label, id = null) {
  return el('button', {
    type: 'button',
    id: id || null,
    class: `switch${on ? ' on' : ''}`,
    dataset: { key },
    role: 'switch',
    'aria-checked': String(Boolean(on)),
    'aria-label': label || key,
    disabled: Boolean(disabled),
  });
}

function buildSelect(options, current, attrs) {
  const opts = options.map(([val, lbl]) => el('option', { value: val, selected: current === val }, lbl));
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
  const opts = [
    ['system', t('theme.system')],
    ['dark', t('theme.dark')],
    ['light', t('theme.light')],
  ];
  const btns = opts.map(([opt, label]) => {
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
    buildInfo(t('set.theme')),
    el('div', { class: 'segmented seg-3', id: 'themeGroup', role: 'radiogroup', 'aria-label': t('set.theme') }, btns)
  );
}

function buildAccentRow(accentPref) {
  const swatches = ACCENTS.map(([key, labelKey]) => {
    const active = key === accentPref;
    const label = t(labelKey);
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
    buildInfo(t('set.accent')),
    el('div', { class: 'accent-picker', id: 'accentPicker', role: 'radiogroup', 'aria-label': t('set.accent') }, swatches)
  );
}

function buildInstalledThemes() {
  const S = state.settings;
  const themes = Array.isArray(state.themes) ? state.themes : [];
  if (!themes.length) {
    return [el('div', { class: 'setting-row' }, el('span', { class: 'setting-desc' }, t('set.noThemes')))];
  }

  return themes.map((item) => {
    const isActive = item.id === state.activeTheme;
    const isDefault = item.id === 'default';
    const paused = !S.subThemes && !isDefault;
    const desc = isActive
      ? t('set.themeActiveDesc')
      : item.builtin
        ? t('set.themeBuiltinDesc')
        : t('set.themeSubDesc');

    const btns = [];
    if (isActive) {
      btns.push(el('button', { type: 'button', class: 'btn-ghost set-btn', disabled: true }, t('common.active')));
    } else {
      btns.push(
        el(
          'button',
          {
            type: 'button',
            class: 'btn-outline set-btn',
            disabled: paused,
            dataset: { act: 'applyTheme', id: item.id },
          },
          t('common.apply')
        )
      );
    }
    if (!item.builtin) {
      btns.push(
        el(
          'button',
          {
            type: 'button',
            class: 'btn-ghost set-btn danger',
            dataset: { act: 'removeTheme', id: item.id },
          },
          t('common.delete')
        )
      );
    }

    return el(
      'div',
      { class: `setting-row${paused ? ' is-disabled' : ''}` },
      buildInfo(item.name || item.id, desc),
      el('div', { class: 'set-btns' }, btns)
    );
  });
}

function pqVerificationSummary(pq) {
  if (!pq) return t('set.updatePqDefault');
  if (pq.verified) {
    const parts = [];
    if (pq.ed25519_ok) parts.push('Ed25519 ✓');
    if (pq.pq_sig_ok) parts.push('WOTS+/Merkle ✓');
    if (pq.sha3_512_ok) parts.push('SHA3-512 ✓');
    if (pq.blake3_ok) parts.push('BLAKE3 ✓');
    return parts.length ? t('set.updatePqVerified', { parts: parts.join(' · ') }) : t('set.updateVerified');
  }
  return pq.status_message || t('set.updatePqDefault');
}

function buildUpdateItems() {
  const pq = state.pqUpdate || {};
  const nodes = [];

  if (pq.update_available && pq.latest_version) {
    const bannerDesc = pq.verified ? t('set.updateVerified') : pq.status_message || t('set.updateManifest');
    nodes.push(
      el(
        'div',
        { class: 'update-banner' },
        el(
          'div',
          { class: 'setting-info' },
          el('span', { class: 'setting-title' }, t('set.updateAvail', { ver: pq.latest_version })),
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
            state.applyingUpdate ? t('set.updateApplying') : t('set.updateApply')
          ),
          el('button', { type: 'button', class: 'btn-outline set-btn', dataset: { act: 'inspectUpdate' } }, t('set.updateDetails'))
        )
      )
    );
  }

  nodes.push(
    el(
      'div',
      { class: 'setting-row' },
      buildInfo(t('set.updateVersion', { ver: pq.current_version || '0.3.1' }), pqVerificationSummary(pq)),
      el('button', { type: 'button', class: 'btn-outline set-btn', dataset: { act: 'checkUpdate' } }, t('set.updateCheckNow'))
    )
  );
  return nodes;
}

function buildRulesItem(locked) {
  const rules = Array.isArray(state.rules) ? state.rules : [];
  const kinds = [
    ['domain', t('set.ruleKind.domain')],
    ['ip', t('set.ruleKind.ip')],
    ['app', t('set.ruleKind.app')],
  ];
  const actions = [
    ['vpn', t('set.ruleAct.vpn')],
    ['direct', t('set.ruleAct.direct')],
    ['block', t('set.ruleAct.block')],
  ];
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
        'aria-label': t('set.rulesMatchAria'),
        disabled: locked,
        dataset: { rule: String(i), field: 'matchExpr' },
      }),
      buildSelect(kinds, r.kind ?? r.type ?? 'domain', {
        class: 'set-input set-select',
        'aria-label': t('set.rulesTypeAria'),
        disabled: locked,
        dataset: { rule: String(i), field: 'kind' },
      }),
      buildSelect(actions, r.action ?? 'direct', {
        class: 'set-input set-select',
        'aria-label': t('set.rulesActionAria'),
        disabled: locked,
        dataset: { rule: String(i), field: 'action' },
      }),
      el(
        'button',
        {
          type: 'button',
          class: 'icon-btn danger',
          title: t('set.rulesDelete'),
          'aria-label': t('set.rulesDelete'),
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
    buildInfo(t('set.rulesTitle'), t('set.rulesDesc')),
    el('div', { class: 'rules' }, rows.length ? rows : el('span', { class: 'setting-desc' }, t('set.rulesEmpty'))),
    el(
      'div',
      { class: 'set-btns' },
      el('button', { type: 'button', class: 'btn-outline set-btn', disabled: locked, dataset: { act: 'addRule' } }, t('set.rulesAdd'))
    )
  );
}

function buildItemNodes(it, locked, opts) {
  const S = state.settings;
  const dis = Boolean(locked || (it.dependsOn && !S[it.dependsOn]));
  const disCls = dis ? ' is-disabled' : '';

  switch (it.type) {
    case 'toggle': {
      let control = buildSwitch(it.key, S[it.key], dis, it.title, it.id || null);
      if (it.key === 'killSwitch') {
        const ks = getKillSwitchMeta();
        control = el(
          'div',
          { class: 'setting-control' },
          el('span', { class: `ks-status ks-status--${ks.tone}`, id: 'settingsKillSwitchStatus', 'aria-live': 'polite' }, ks.label),
          control
        );
      }
      const nodes = [el('div', { class: `setting-row is-toggle${disCls}` }, buildInfo(it.title, it.desc), control)];
      if (it.warnOn && S[it.key]) nodes.push(el('div', { class: 'setting-warn' }, it.warnOn));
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
      if (it.act === 'exportConfig' && isExportBlocked(getActiveSub())) return [];
      return [
        el(
          'div',
          { class: `setting-row${disCls}` },
          buildInfo(it.title, it.desc),
          el('button', { type: 'button', class: `btn-outline set-btn${it.danger ? ' danger' : ''}`, disabled: dis, dataset: { act: it.act } }, it.label)
        ),
      ];

    case 'buttons':
      return [
        el(
          'div',
          { class: `setting-row${disCls}` },
          buildInfo(it.title, it.desc),
          el('div', { class: 'set-btns' }, it.buttons.map(([act, label]) => el('button', { type: 'button', class: 'btn-outline set-btn', disabled: dis, dataset: { act } }, label)))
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
            el('span', { class: 'setting-title' }, t('set.pqTitle')),
            el('span', { class: 'setting-desc mono' }, state.cipherSuite || 'ML-KEM-1024 + X25519 + Dual-AEAD')
          ),
          el('span', { class: 'pq-on' }, el('i'), t('set.pqEnabled'))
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
    for (const node of buildItemNodes(item, locked, opts)) group.appendChild(node);
  }
  const heading = el('h2', { class: 'set-sec-title' }, sec.title, sec.desc ? ' ' : null, sec.desc ? el('span', null, sec.desc) : null);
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

  const renderOpts = {
    themePref: opts.themePref || S.theme || 'system',
    accentPref: opts.accentPref || S.accent || 'goldapple',
  };
  const basicSections = getBasicSections();
  const expertSections = getExpertSections();

  const frag = document.createDocumentFragment();
  const nav = el('nav', { class: 'set-nav', 'aria-label': t('set.navAria') });
  for (const s of basicSections) nav.appendChild(el('button', { type: 'button', dataset: { jumpSec: s.id } }, s.title));
  if (S.expert) {
    nav.appendChild(el('span', { class: 'set-nav-sep', 'aria-hidden': 'true' }));
    for (const s of expertSections) nav.appendChild(el('button', { type: 'button', dataset: { jumpSec: s.id } }, s.title));
  }
  frag.appendChild(nav);

  for (const sec of basicSections) frag.appendChild(buildSection(sec, false, renderOpts));

  frag.appendChild(
    el(
      'div',
      { class: `expert-card is-toggle${S.expert ? ' on' : ''}` },
      buildInfo(t('set.expertTitle'), t('set.expertDesc')),
      buildSwitch('expert', S.expert, false, t('set.expertTitle'))
    )
  );

  if (S.expert) {
    if (locked) {
      frag.appendChild(
        el(
          'div',
          { class: 'locked-note' },
          svgIcon('lock', 16),
          el('div', null, el('b', null, t('set.lockedTitle')), el('span', null, t('set.lockedDesc', { name: sub.name })))
        )
      );
    }
    const zone = el('div', { class: `expert-zone${locked ? ' is-locked' : ''}` });
    for (const sec of expertSections) zone.appendChild(buildSection(sec, locked, renderOpts));
    frag.appendChild(zone);
  }

  clear(root);
  root.appendChild(frag);

  if (scroller) scroller.scrollTop = prevTop;
  if (focusKey) root.querySelector(`.switch[data-key="${focusKey}"]`)?.focus();
}
