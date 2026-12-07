// TLS-Check – Impressum/Datenschutz: Artikel in der gewählten Sprache zeigen
"use strict";
(function () {
  function show() {
    const arts = document.querySelectorAll("article.legal");
    const has = [...arts].some(a => a.lang === LANG);
    arts.forEach(a => { a.hidden = a.lang !== (has ? LANG : "de"); });
  }
  show();
  document.addEventListener("langchange", show);
})();
