const SVG_NS = 'http://www.w3.org/2000/svg';

export const $ = (sel, root = document) => (root ? root.querySelector(sel) : null);
export const $$ = (sel, root = document) => (root ? root.querySelectorAll(sel) : []);

export function clear(node) {
  if (node) node.replaceChildren();
  return node;
}

function appendChildSafe(parent, child) {
  if (child === null || child === undefined || child === false) return;
  if (Array.isArray(child)) {
    for (const c of child) appendChildSafe(parent, c);
  } else if (child instanceof Node) {
    parent.appendChild(child);
  } else {
    parent.appendChild(document.createTextNode(String(child)));
  }
}

const BOOL_PROPS = new Set(['disabled', 'hidden', 'checked', 'selected', 'open', 'readOnly', 'required']);
const FORBIDDEN_ATTRS = new Set(['innerhtml', 'outerhtml', 'style', 'srcdoc', 'formaction', 'xlink:href']);

export function isSafeHref(raw) {
  const s = String(raw ?? '').trim();
  if (!s) return false;
  if (/[\u0000-\u001F\u007F]/.test(s)) return false;
  if (s.startsWith('#')) return true;
  if (/^(?:https?|tg):\/\//i.test(s)) return true;
  if (s.startsWith('//')) return false;
  if (/^[a-z][a-z0-9+.-]*:/i.test(s)) return false;
  return true;
}

export function t(key, params) {
  const api = window.HPW_I18N;
  return api && typeof api.t === 'function' ? api.t(key, params) : String(key);
}

export function el(tag, attrs = null, ...children) {
  const node = document.createElement(tag);
  if (attrs && typeof attrs === 'object' && !(attrs instanceof Node) && !Array.isArray(attrs)) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null) continue;
      const lower = k.toLowerCase();
      if (FORBIDDEN_ATTRS.has(lower)) continue;
      if (k === 'class' || k === 'className') {
        if (v) node.className = String(v);
      } else if (k === 'text' || k === 'textContent') {
        node.textContent = String(v);
      } else if (k === 'dataset' && typeof v === 'object') {
        for (const [dk, dv] of Object.entries(v)) {
          if (dv !== undefined && dv !== null) node.dataset[dk] = String(dv);
        }
      } else if (lower.startsWith('on')) {
        if (typeof v === 'function') node.addEventListener(lower.slice(2), v);
      } else if (BOOL_PROPS.has(k)) {
        node[k] = Boolean(v);
      } else if (k === 'value' || k === 'max' || k === 'min') {
        node[k] = v;
      } else {
        if (lower === 'href' && !isSafeHref(v)) continue;
        node.setAttribute(k, String(v));
      }
    }
  } else if (attrs !== null && attrs !== undefined) {
    appendChildSafe(node, attrs);
  }
  for (const child of children) appendChildSafe(node, child);
  return node;
}

function svgEl(tag, attrs = {}, children = []) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v !== undefined && v !== null) node.setAttribute(k, String(v));
  }
  for (const c of children) node.appendChild(c);
  return node;
}

const ICONS = {
  bolt: [['path', { d: 'M13 2 4 14h7l-1 8 9-12h-7l1-8z' }]],
  check: [['path', { d: 'M20 6 9 17l-5-5' }]],
  refresh: [
    ['path', { d: 'M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8' }],
    ['path', { d: 'M3 3v5h5' }],
    ['path', { d: 'M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16' }],
    ['path', { d: 'M16 16h5v5' }],
  ],
  trash: [
    ['path', { d: 'M3 6h18' }],
    ['path', { d: 'M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6' }],
    ['path', { d: 'M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2' }],
  ],
  shield: [['path', { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' }]],
  lock: [
    ['rect', { x: 3, y: 11, width: 18, height: 11, rx: 2 }],
    ['path', { d: 'M7 11V7a5 5 0 0 1 10 0v4' }],
  ],
  search: [
    ['circle', { cx: 11, cy: 11, r: 7 }],
    ['path', { d: 'm20 20-3.5-3.5' }],
  ],
  plus: [['path', { d: 'M12 5v14M5 12h14' }]],
  alert: [
    ['circle', { cx: 12, cy: 12, r: 10 }],
    ['path', { d: 'M12 8v4' }],
    ['path', { d: 'M12 16h.01' }],
  ],
  chevronDown: [['path', { d: 'm6 9 6 6 6-6' }]],
  external: [
    ['path', { d: 'M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6' }],
    ['path', { d: 'M15 3h6v6' }],
    ['path', { d: 'M10 14 21 3' }],
  ],
  copy: [
    ['rect', { x: 9, y: 9, width: 13, height: 13, rx: 2 }],
    ['path', { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' }],
  ],
  download: [
    ['path', { d: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4' }],
    ['path', { d: 'm7 10 5 5 5-5' }],
    ['path', { d: 'M12 15V3' }],
  ],
  sort: [['path', { d: 'M3 6h13M3 12h9M3 18h5M17 10V20m0 0-3-3m3 3 3-3' }]],
  sun: [
    ['circle', { cx: 12, cy: 12, r: 4 }],
    ['path', { d: 'M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4' }],
  ],
  moon: [['path', { d: 'M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z' }]],
  monitor: [
    ['rect', { x: 3, y: 4, width: 18, height: 12, rx: 2 }],
    ['path', { d: 'M8 20h8M12 16v4' }],
  ],
};

export function svgIcon(name, size = 15, strokeWidth = 1.85) {
  const shapes = ICONS[name] || ICONS.alert;
  const kids = shapes.map(([tag, attrs]) => svgEl(tag, attrs));
  return svgEl('svg', {
    width: size,
    height: size,
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': strokeWidth,
    'stroke-linecap': 'round',
    'stroke-linejoin': 'round',
    'aria-hidden': 'true',
  }, kids);
}

const r = (x, y, width, height, fill) => ['rect', { x, y, width, height, fill }];
const h3 = (c1, c2, c3) => [r(0, 0, 24, 5.34, c1), r(0, 5.33, 24, 5.34, c2), r(0, 10.66, 24, 5.34, c3)];
const v3 = (c1, c2, c3) => [r(0, 0, 8, 16, c1), r(8, 0, 8, 16, c2), r(16, 0, 8, 16, c3)];
const h2 = (c1, c2) => [r(0, 0, 24, 8, c1), r(0, 8, 24, 8, c2)];
const nordic = (bg, cross, rim) => {
  const out = [r(0, 0, 24, 16, bg)];
  if (rim) out.push(r(6.5, 0, 4.5, 16, rim), r(0, 5.75, 24, 4.5, rim));
  out.push(r(7.5, 0, 2.5, 16, cross), r(0, 6.75, 24, 2.5, cross));
  return out;
};

const FLAG_SHAPES = {
  DE: h3('#1A1A1A', '#DD0000', '#FFCE00'),
  FR: v3('#0055A4', '#FFFFFF', '#EF4135'),
  NL: h3('#AE1C28', '#FFFFFF', '#21468B'),
  FI: nordic('#FFFFFF', '#003580'),
  CH: [r(0, 0, 24, 16, '#D52B1E'), r(10.2, 3.2, 3.6, 9.6, '#FFFFFF'), r(7.2, 6.2, 9.6, 3.6, '#FFFFFF')],
  GB: [
    r(0, 0, 24, 16, '#012169'),
    ['path', { d: 'M0 0L24 16M24 0L0 16', stroke: '#FFFFFF', 'stroke-width': 3.2 }],
    ['path', { d: 'M0 0L24 16M24 0L0 16', stroke: '#C8102E', 'stroke-width': 1.4 }],
    r(9.6, 0, 4.8, 16, '#FFFFFF'), r(0, 5.6, 24, 4.8, '#FFFFFF'),
    r(10.6, 0, 2.8, 16, '#C8102E'), r(0, 6.6, 24, 2.8, '#C8102E'),
  ],
  US: [
    r(0, 0, 24, 16, '#FFFFFF'),
    r(0, 0, 24, 2.28, '#B22234'), r(0, 4.57, 24, 2.28, '#B22234'),
    r(0, 9.14, 24, 2.28, '#B22234'), r(0, 13.71, 24, 2.29, '#B22234'),
    r(0, 0, 10.5, 8.6, '#3C3B6E'),
    ['circle', { cx: 2.5, cy: 2.2, r: 0.7, fill: '#FFFFFF' }],
    ['circle', { cx: 5.3, cy: 2.2, r: 0.7, fill: '#FFFFFF' }],
    ['circle', { cx: 8.1, cy: 2.2, r: 0.7, fill: '#FFFFFF' }],
    ['circle', { cx: 3.9, cy: 4.3, r: 0.7, fill: '#FFFFFF' }],
    ['circle', { cx: 6.7, cy: 4.3, r: 0.7, fill: '#FFFFFF' }],
    ['circle', { cx: 2.5, cy: 6.4, r: 0.7, fill: '#FFFFFF' }],
    ['circle', { cx: 5.3, cy: 6.4, r: 0.7, fill: '#FFFFFF' }],
    ['circle', { cx: 8.1, cy: 6.4, r: 0.7, fill: '#FFFFFF' }],
  ],
  JP: [r(0, 0, 24, 16, '#FFFFFF'), ['circle', { cx: 12, cy: 8, r: 4.4, fill: '#BC002D' }]],
  SE: nordic('#006AA7', '#FECC00'),
  NO: nordic('#BA0C2F', '#00205B', '#FFFFFF'),
  EE: h3('#0072CE', '#111111', '#FFFFFF'),
  LV: [r(0, 0, 24, 16, '#9E3039'), r(0, 6.4, 24, 3.2, '#FFFFFF')],
  LT: h3('#FDB913', '#006A44', '#C1272D'),
  SG: [
    ...h2('#EF3340', '#FFFFFF'),
    ['circle', { cx: 5.5, cy: 4, r: 2.6, fill: '#FFFFFF' }],
    ['circle', { cx: 6.6, cy: 4, r: 2.2, fill: '#EF3340' }],
    ['circle', { cx: 8.2, cy: 3.2, r: 0.55, fill: '#FFFFFF' }],
    ['circle', { cx: 9.2, cy: 4.4, r: 0.55, fill: '#FFFFFF' }],
    ['circle', { cx: 7.5, cy: 5.0, r: 0.55, fill: '#FFFFFF' }],
  ],
  MY: [
    r(0, 0, 24, 16, '#FFFFFF'),
    r(0, 0, 24, 2.3, '#CC0001'), r(0, 4.6, 24, 2.3, '#CC0001'),
    r(0, 9.2, 24, 2.3, '#CC0001'), r(0, 13.7, 24, 2.3, '#CC0001'),
    r(0, 0, 11.5, 9.2, '#010066'),
    ['circle', { cx: 4.8, cy: 4.6, r: 2.6, fill: '#FFCC00' }],
    ['circle', { cx: 5.9, cy: 4.6, r: 2.1, fill: '#010066' }],
    ['circle', { cx: 8.3, cy: 4.6, r: 1.15, fill: '#FFCC00' }],
  ],
  PL: h2('#FFFFFF', '#DC143C'),
  MD: [...v3('#0046AE', '#FFD200', '#CC092F'), r(10.6, 5.4, 2.8, 5.2, '#7B4B2A')],
  RU: h3('#FFFFFF', '#0039A6', '#D52B1E'),
  CA: [
    r(0, 0, 5.5, 16, '#D80621'), r(5.5, 0, 13, 16, '#FFFFFF'), r(18.5, 0, 5.5, 16, '#D80621'),
    ['polygon', { points: '12,3.4 13.1,6.2 15.2,5.6 14.3,8.1 15.8,9.1 13.2,9.7 13.5,11 12.4,10.8 12.4,12.8 11.6,12.8 11.6,10.8 10.5,11 10.8,9.7 8.2,9.1 9.7,8.1 8.8,5.6 10.9,6.2', fill: '#D80621' }],
  ],
  HK: [
    r(0, 0, 24, 16, '#DE2910'),
    ['circle', { cx: 12, cy: 5.4, r: 1.7, fill: '#FFFFFF' }],
    ['circle', { cx: 14.5, cy: 7.2, r: 1.7, fill: '#FFFFFF' }],
    ['circle', { cx: 13.5, cy: 10.1, r: 1.7, fill: '#FFFFFF' }],
    ['circle', { cx: 10.5, cy: 10.1, r: 1.7, fill: '#FFFFFF' }],
    ['circle', { cx: 9.5, cy: 7.2, r: 1.7, fill: '#FFFFFF' }],
    ['circle', { cx: 12, cy: 8, r: 1.1, fill: '#DE2910' }],
  ],
  KR: [
    r(0, 0, 24, 16, '#FFFFFF'),
    ['circle', { cx: 12, cy: 8, r: 3.6, fill: '#CD2E3A' }],
    ['path', { d: 'M8.4 8a3.6 3.6 0 0 0 7.2 0a1.8 1.8 0 0 1-3.6 0a1.8 1.8 0 0 0-3.6 0z', fill: '#0047A0' }],
    ['path', { d: 'M4 3.5l2.5 2M17.5 5.5l2.5-2M4 12.5l2.5-2M17.5 10.5l2.5 2', stroke: '#111111', 'stroke-width': 1.3 }],
  ],
  TR: [
    r(0, 0, 24, 16, '#E30A17'),
    ['circle', { cx: 9.8, cy: 8, r: 4.1, fill: '#FFFFFF' }],
    ['circle', { cx: 11.1, cy: 8, r: 3.3, fill: '#E30A17' }],
    ['polygon', { points: '15.2,6.2 15.8,7.6 17.3,7.6 16.1,8.5 16.5,9.9 15.2,9.1 13.9,9.9 14.3,8.5 13.1,7.6 14.6,7.6', fill: '#FFFFFF' }],
  ],
  UA: h2('#0057B7', '#FFD700'),
  KZ: [
    r(0, 0, 24, 16, '#00AFCA'),
    r(1.6, 1.5, 1.4, 13, '#FEC50C'),
    ['circle', { cx: 12.8, cy: 7.8, r: 3.1, fill: '#FEC50C' }],
    ['path', { d: 'M8.5 11.8Q12.8 10.2 17.1 11.8', stroke: '#FEC50C', 'stroke-width': 1.2, fill: 'none' }],
  ],
  AT: h3('#ED2939', '#FFFFFF', '#ED2939'),
  IE: v3('#169B62', '#FFFFFF', '#FF883E'),
  IT: v3('#009246', '#FFFFFF', '#CE2B37'),
  ES: [r(0, 0, 24, 4, '#AA151B'), r(0, 4, 24, 8, '#F1BF00'), r(0, 12, 24, 4, '#AA151B')],
  CZ: [...h2('#FFFFFF', '#D7141A'), ['polygon', { points: '0,0 11,8 0,16', fill: '#11457E' }]],
  BG: h3('#FFFFFF', '#00966E', '#D62612'),
  RO: v3('#002B7F', '#FCD116', '#CE1126'),
  DK: nordic('#C8102E', '#FFFFFF'),
  IS: nordic('#02529C', '#DC1E35', '#FFFFFF'),
  AE: [r(0, 0, 6.2, 16, '#FF0000'), r(6.2, 0, 17.8, 5.34, '#00732F'), r(6.2, 5.33, 17.8, 5.34, '#FFFFFF'), r(6.2, 10.66, 17.8, 5.34, '#111111')],
  IL: [
    r(0, 0, 24, 16, '#FFFFFF'), r(0, 1.8, 24, 2.2, '#0038B8'), r(0, 12, 24, 2.2, '#0038B8'),
    ['polygon', { points: '12,4.8 14.8,9.8 9.2,9.8', fill: 'none', stroke: '#0038B8', 'stroke-width': 0.9 }],
    ['polygon', { points: '12,11.2 14.8,6.2 9.2,6.2', fill: 'none', stroke: '#0038B8', 'stroke-width': 0.9 }],
  ],
  IN: [...h3('#FF9933', '#FFFFFF', '#138808'), ['circle', { cx: 12, cy: 8, r: 1.9, fill: 'none', stroke: '#000080', 'stroke-width': 0.8 }]],
  BR: [
    r(0, 0, 24, 16, '#009C3B'),
    ['polygon', { points: '12,2.2 21.2,8 12,13.8 2.8,8', fill: '#FFDF00' }],
    ['circle', { cx: 12, cy: 8, r: 3.1, fill: '#002776' }],
  ],
  AU: [
    r(0, 0, 24, 16, '#00008B'), r(0, 0, 12, 8, '#012169'),
    r(4.8, 0, 2.4, 8, '#FFFFFF'), r(0, 2.8, 12, 2.4, '#FFFFFF'),
    r(5.4, 0, 1.2, 8, '#C8102E'), r(0, 3.4, 12, 1.2, '#C8102E'),
    ['circle', { cx: 6, cy: 12.2, r: 1.3, fill: '#FFFFFF' }],
    ['circle', { cx: 18, cy: 4.5, r: 0.9, fill: '#FFFFFF' }],
    ['circle', { cx: 20, cy: 8, r: 0.9, fill: '#FFFFFF' }],
    ['circle', { cx: 17.2, cy: 11.5, r: 0.9, fill: '#FFFFFF' }],
  ],
};

function buildFlagSvg(iso) {
  const shapes = FLAG_SHAPES[iso];
  if (!shapes) return null;
  return svgEl('svg', {
    viewBox: '0 0 24 16',
    preserveAspectRatio: 'none',
    'aria-hidden': 'true',
  }, shapes.map(([tag, attrs]) => svgEl(tag, attrs)));
}

export function flagNode(srv, large = false) {
  const lg = large ? ' flag-lg' : '';
  if (srv?.auto) {
    return el('span', { class: `flag flag-auto${lg}`, 'aria-hidden': 'true' }, svgIcon('bolt', large ? 16 : 15, 2));
  }
  if (srv?.stub) {
    return el('span', { class: `flag flag-stub${lg}`, 'aria-hidden': 'true' }, '!');
  }
  const iso = String(srv?.iso || '').trim().toUpperCase().slice(0, 2);
  const svg = buildFlagSvg(iso);
  if (svg) {
    return el('span', { class: `flag${lg}`, title: iso }, svg);
  }
  return el('span', { class: `flag${lg}`, title: iso || 'VPN' }, el('b', null, iso || 'VN'));
}

const ISO_NAMES_RU = {
  DE: 'Германия', FR: 'Франция', NL: 'Нидерланды', FI: 'Финляндия', CH: 'Швейцария',
  GB: 'Великобритания', US: 'США', JP: 'Япония', SE: 'Швеция', NO: 'Норвегия',
  EE: 'Эстония', LV: 'Латвия', LT: 'Литва', SG: 'Сингапур', MY: 'Малайзия',
  PL: 'Польша', MD: 'Молдова', RU: 'Россия', CA: 'Канада', HK: 'Гонконг',
  KR: 'Корея', TR: 'Турция', UA: 'Украина', KZ: 'Казахстан', AT: 'Австрия',
  IE: 'Ирландия', IT: 'Италия', ES: 'Испания', CZ: 'Чехия', BG: 'Болгария',
  RO: 'Румыния', DK: 'Дания', IS: 'Исландия', AE: 'ОАЭ', IL: 'Израиль',
  IN: 'Индия', BR: 'Бразилия', AU: 'Австралия',
};

const GEO_PATTERNS = [
  ['DE', /германи|germany|deutsch|франкфурт|frankfurt|берлин|berlin|мюнхен|munich|нюрнберг|nuremberg|фалькенштайн|falkenstein/i],
  ['NL', /нидерланд|голланд|netherlands|holland|амстердам|amsterdam|роттердам|rotterdam/i],
  ['US', /сша|америк|united\s*states|\busa\b|нью-?йорк|new\s*york|лос-?анджелес|los\s*angeles|майами|miami|даллас|dallas|сиэтл|seattle|чикаго|chicago|ashburn/i],
  ['FI', /финлянди|finland|хельсинки|helsinki/i],
  ['SG', /сингапур|singapore/i],
  ['MY', /малайзи|malaysia|куала-?лумпур|kuala/i],
  ['FR', /франци|france|париж|paris|марсель|marseille|страсбург|strasbourg/i],
  ['GB', /великобритани|англи|британи|united\s*kingdom|britain|england|лондон|london|манчестер|manchester/i],
  ['PL', /польш|poland|варшав|warsaw|краков|krakow/i],
  ['MD', /молдов|молдави|moldova|кишин[её]в|chisinau/i],
  ['EE', /эстони|estonia|таллин|tallinn/i],
  ['LV', /латви|latvia|рига|riga/i],
  ['LT', /литв|lithuania|вильнюс|vilnius/i],
  ['SE', /швеци|sweden|стокгольм|stockholm/i],
  ['NO', /норвеги|norway|осло|oslo/i],
  ['CH', /швейцари|switzerland|цюрих|zurich|женев|geneva/i],
  ['JP', /япони|japan|токио|tokyo|осак|osaka/i],
  ['CA', /канад|canada|торонто|toronto|монреал|montreal|ванкувер|vancouver/i],
  ['HK', /гонконг|hong\s*kong/i],
  ['KR', /коре[яию]|korea|сеул|seoul/i],
  ['TR', /турци|turkey|türkiye|стамбул|istanbul|измир|izmir/i],
  ['UA', /украин|ukraine|киев|kyiv|kiev/i],
  ['KZ', /казахстан|kazakhstan|алматы|almaty|астана|astana/i],
  ['RU', /росси|russia|москв|moscow|петербург|питер|ютуб|youtube|обход|ркн/i],
  ['AT', /австри|austria|вена|vienna/i],
  ['CZ', /чехи|czech|праг|prague/i],
  ['IT', /итали|italy|милан|milan|рим|rome/i],
  ['ES', /испани|spain|мадрид|madrid|барселон|barcelona/i],
  ['IE', /ирланди|ireland|дублин|dublin/i],
  ['BG', /болгари|bulgaria|софи[яи]|sofia/i],
  ['RO', /румыни|romania|бухарест|bucharest/i],
  ['DK', /дани[яи]|denmark|копенгаген|copenhagen/i],
  ['IS', /исланди|iceland|рейкьявик|reykjavik/i],
  ['AE', /оаэ|дубай|dubai|\buae\b/i],
  ['IL', /израил|israel|тель-?авив|tel\s*aviv/i],
  ['IN', /инди[яи]|india|мумбаи|mumbai/i],
  ['BR', /бразили|brazil|сан-?паулу|sao\s*paulo/i],
  ['AU', /австрали|australia|сидней|sydney/i],
];

const HOST_HINT = [
  ['DE', /(^|[.-])(de\d*|fra\d*|ber\d*|muc\d*|nbg\d*)([.-]|$)/i],
  ['NL', /(^|[.-])(nl\d*|ams\d*)([.-]|$)/i],
  ['FI', /(^|[.-])(fi\d*|hel\d*)([.-]|$)/i],
  ['US', /(^|[.-])(us\d*|nyc\d*|lax\d*|mia\d*|sjc\d*|iad\d*)([.-]|$)/i],
  ['GB', /(^|[.-])(uk\d*|gb\d*|lon\d*)([.-]|$)/i],
  ['FR', /(^|[.-])(fr\d*|par\d*)([.-]|$)/i],
  ['SG', /(^|[.-])(sg\d*|sin\d*)([.-]|$)/i],
  ['JP', /(^|[.-])(jp\d*|tyo\d*|nrt\d*)([.-]|$)/i],
  ['SE', /(^|[.-])(se\d*|sto\d*)([.-]|$)/i],
  ['CH', /(^|[.-])(ch\d*|zrh\d*)([.-]|$)/i],
  ['PL', /(^|[.-])(pl\d*|waw\d*)([.-]|$)/i],
  ['EE', /(^|[.-])(ee\d*|tll\d*)([.-]|$)/i],
  ['TR', /(^|[.-])(tr\d*|ist\d*)([.-]|$)/i],
  ['RU', /(^|[.-])(ru\d*|msk\d*|spb\d*)([.-]|$)/i],
];

function extractFlagEmojiIso(text) {
  const chars = Array.from(text || '');
  for (let i = 0; i < chars.length - 1; i++) {
    const a = chars[i].codePointAt(0);
    const b = chars[i + 1].codePointAt(0);
    if (a >= 0x1F1E6 && a <= 0x1F1FF && b >= 0x1F1E6 && b <= 0x1F1FF) {
      return String.fromCharCode(65 + (a - 0x1F1E6), 65 + (b - 0x1F1E6));
    }
  }
  return '';
}

function stripLeadingFlags(text) {
  return String(text || '')
    .replace(/^[\u{1F1E6}-\u{1F1FF}\u{26A1}\u{1F680}\u{1F310}\u{1F525}\uFE0F\s]+/gu, '')
    .trim();
}

export function inferGeo(name = '', host = '') {
  const rawName = String(name || '').trim();
  const rawHost = String(host || '').trim();
  let iso = extractFlagEmojiIso(rawName);
  if (!iso) {
    for (const [code, re] of GEO_PATTERNS) {
      if (re.test(rawName)) { iso = code; break; }
    }
  }
  if (!iso && rawHost) {
    for (const [code, re] of HOST_HINT) {
      if (re.test(rawHost)) { iso = code; break; }
    }
  }
  if (!iso) {
    const tok = rawName.match(/(?:^|[\s[\](_-])([A-Z]{2})(?:$|[\s[\])_#-])/);
    if (tok && ISO_NAMES_RU[tok[1]]) iso = tok[1];
  }

  const locName = (code) => window.HPW_I18N?.countryName?.(code) || ISO_NAMES_RU[code] || '';
  const clean = stripLeadingFlags(rawName);
  const parts = clean.split(/\s*[|·•—–]\s*|\s+-\s+/).map((x) => x.trim()).filter(Boolean);
  let country = parts[0] || locName(iso) || rawHost || t('common.server');
  if (iso && locName(iso) && /^#?\d+$/.test(country)) {
    country = `${locName(iso)} ${country.replace(/^#/, '')}`;
  }
  const city = parts.length > 1 ? parts.slice(1).join(' · ') : '';
  return { iso, country, city };
}

export function plural(n, one, few, many) {
  const abs = Math.abs(Math.trunc(Number(n) || 0));
  const m10 = abs % 10;
  const m100 = abs % 100;
  if (m10 === 1 && m100 !== 11) return one;
  if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) return few;
  return many;
}

export function pluralCount(kindKey, n) {
  const api = window.HPW_I18N;
  const word = api && typeof api.pluralKey === 'function' ? api.pluralKey(kindKey, n) : kindKey;
  return api?.getLocale?.() === 'zh-CN' ? `${n} ${word}` : `${n} ${word}`;
}

export function formatTimer(sec) {
  const n = Math.max(0, Math.floor(Number(sec) || 0));
  const h = String(Math.floor(n / 3600)).padStart(2, '0');
  const m = String(Math.floor((n % 3600) / 60)).padStart(2, '0');
  const s = String(n % 60).padStart(2, '0');
  return `${h}:${m}:${s}`;
}

export function formatBytesRu(bytes) {
  const api = window.HPW_I18N;
  if (api && typeof api.formatBytes === 'function') return api.formatBytes(bytes);
  const n = Number(bytes) || 0;
  if (n <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let val = n;
  let u = 0;
  while (val >= 1024 && u < units.length - 1) {
    val /= 1024;
    u++;
  }
  if (u === 0) return `${Math.round(val)} ${units[0]}`;
  const str = val >= 100 ? String(Math.round(val)) : val.toFixed(1).replace(/\.0$/, '');
  return `${str} ${units[u]}`;
}

export function formatSpeed(bps) {
  const api = window.HPW_I18N;
  if (api && typeof api.formatSpeed === 'function') return api.formatSpeed(bps);
  return `${formatBytesRu(bps)}/s`;
}

export function formatExpireRu(epochSec) {
  const api = window.HPW_I18N;
  if (api && typeof api.formatExpire === 'function') return api.formatExpire(epochSec);
  const ts = Number(epochSec) || 0;
  if (ts <= 0) return t('units.forever');
  const d = new Date(ts * 1000);
  if (Number.isNaN(d.getTime())) return t('units.forever');
  return d.toLocaleDateString();
}

export function safeHostFromUrl(url) {
  const raw = String(url || '').trim();
  if (!raw) return '';
  try {
    const u = new URL(raw);
    return u.hostname || '';
  } catch {
    const m = raw.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0];
    return (m || '').replace(/^[^@]*@/, '').split(':')[0];
  }
}
