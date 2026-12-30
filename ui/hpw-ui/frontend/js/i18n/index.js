(function () {
  var ns = (window.HPW_I18N = window.HPW_I18N || { locales: {} });
  ns.locales = ns.locales || {};
  var SUPPORTED = { ru: 'ru', en: 'en', 'zh-CN': 'zh-CN', zh: 'zh-CN', 'zh-cn': 'zh-CN' };
  var current = 'ru';

  function normLocale(lang) {
    if (!lang) return 'ru';
    var key = String(lang).trim();
    return SUPPORTED[key] || SUPPORTED[key.toLowerCase()] || 'ru';
  }

  function rawGet(locale, key) {
    var d = ns.locales[locale];
    return d && Object.prototype.hasOwnProperty.call(d, key) ? d[key] : undefined;
  }

  function interpolate(str, params) {
    if (!params) return str;
    return String(str).replace(/\{(\w+)\}/g, function (_, k) {
      return params[k] !== undefined && params[k] !== null ? String(params[k]) : '';
    });
  }

  function t(key, params) {
    var val = rawGet(current, key);
    if (val === undefined) val = rawGet('en', key);
    if (val === undefined) val = rawGet('ru', key);
    if (val === undefined) return String(key);
    return interpolate(val, params);
  }

  function pluralKey(key, n) {
    var forms = String(t(key)).split('|');
    var abs = Math.abs(Math.trunc(Number(n) || 0));
    if (forms.length === 1) return forms[0];
    if (forms.length === 2) return abs === 1 ? forms[0] : forms[1];
    var m10 = abs % 10;
    var m100 = abs % 100;
    if (m10 === 1 && m100 !== 11) return forms[0];
    if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) return forms[1];
    return forms[2];
  }

  function formatBytes(bytes) {
    var n = Number(bytes) || 0;
    var units = String(t('units.bytes')).split(',');
    if (n <= 0) return '0 ' + (units[0] || 'B');
    var val = n;
    var u = 0;
    while (val >= 1024 && u < units.length - 1) {
      val /= 1024;
      u++;
    }
    if (u === 0) return Math.round(val) + ' ' + units[0];
    var str = val >= 100 ? String(Math.round(val)) : val.toFixed(1).replace(/\.0$/, '');
    if (current === 'ru') str = str.replace('.', ',');
    return str + ' ' + units[u];
  }

  function formatSpeed(bps) {
    return formatBytes(Math.max(0, Number(bps) || 0)) + t('units.perSec');
  }

  function formatExpire(epochSec) {
    var ts = Number(epochSec) || 0;
    if (ts <= 0) return t('units.forever');
    var d = new Date(ts * 1000);
    if (Number.isNaN(d.getTime())) return t('units.forever');
    var months = String(t('units.months')).split(',');
    return t('units.expiresOn', {
      day: d.getDate(),
      month: months[d.getMonth()] || String(d.getMonth() + 1),
    });
  }

  function countryName(iso) {
    var code = String(iso || '').trim().toUpperCase().slice(0, 2);
    if (!code) return '';
    var k = 'country.' + code;
    return rawGet(current, k) || rawGet('en', k) || rawGet('ru', k) || '';
  }

  function applyI18n(root) {
    var scope = root || document;
    if (typeof document !== 'undefined' && (!root || root === document)) {
      document.documentElement.lang = current;
      document.title = t('meta.title');
    }
    if (!scope || !scope.querySelectorAll) return;
    var nodes = scope.querySelectorAll('[data-i18n]');
    for (var i = 0; i < nodes.length; i++) {
      nodes[i].textContent = t(nodes[i].getAttribute('data-i18n'));
    }
    var titles = scope.querySelectorAll('[data-i18n-title]');
    for (var j = 0; j < titles.length; j++) {
      titles[j].setAttribute('title', t(titles[j].getAttribute('data-i18n-title')));
    }
    var arias = scope.querySelectorAll('[data-i18n-aria]');
    for (var a = 0; a < arias.length; a++) {
      arias[a].setAttribute('aria-label', t(arias[a].getAttribute('data-i18n-aria')));
    }
    var phs = scope.querySelectorAll('[data-i18n-placeholder]');
    for (var p = 0; p < phs.length; p++) {
      phs[p].setAttribute('placeholder', t(phs[p].getAttribute('data-i18n-placeholder')));
    }
    var descs = scope.querySelectorAll('[data-i18n-desc]');
    for (var d = 0; d < descs.length; d++) {
      descs[d].setAttribute('data-desc', t(descs[d].getAttribute('data-i18n-desc')));
    }
  }

  function setLocale(lang) {
    current = normLocale(lang);
    if (typeof document !== 'undefined') {
      document.documentElement.lang = current;
    }
    return current;
  }

  function getLocale() {
    return current;
  }

  ns.t = t;
  ns.setLocale = setLocale;
  ns.getLocale = getLocale;
  ns.applyI18n = applyI18n;
  ns.pluralKey = pluralKey;
  ns.formatBytes = formatBytes;
  ns.formatSpeed = formatSpeed;
  ns.formatExpire = formatExpire;
  ns.countryName = countryName;
})();
