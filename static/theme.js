// Kosh — apply the saved appearance before first paint. Loaded without
// `defer` from <head>; app.js owns the Settings control that changes it.
(function () {
  'use strict';
  try {
    var t = localStorage.getItem('kosh.theme');
    if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
  } catch (_) { /* storage off: follow the system */ }
})();
