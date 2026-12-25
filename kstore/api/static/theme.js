/* Thème clair / sombre de l'interface (1.7.2).
   Chargé en tête de <head>, avant les feuilles de style : l'attribut data-theme de <html> est posé avant le premier
   rendu (aucun flash). Préférence « auto » (défaut : thème du système), « light » ou « dark », gardée dans le
   navigateur (localStorage kstore.theme). En « auto », le changement de thème du système est suivi en direct ; un
   choix fait dans un autre onglet est repris aussi. */
(function () {
  'use strict';
  var CLE = 'kstore.theme';
  var mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  var abonnes = [];

  function pref() {
    try {
      var p = localStorage.getItem(CLE);
      if (p === 'light' || p === 'dark' || p === 'auto') return p;
    } catch (e) { /* stockage indisponible : automatique */ }
    return 'auto';
  }

  function effectif(p) {
    if (p === 'light' || p === 'dark') return p;
    return mq && mq.matches ? 'dark' : 'light';
  }

  function applique() {
    var t = effectif(pref());
    if (document.documentElement.getAttribute('data-theme') !== t) document.documentElement.setAttribute('data-theme', t);
    for (var i = 0; i < abonnes.length; i++) { try { abonnes[i](t); } catch (e) { /* abonné en erreur : ignoré */ } }
  }

  function choisir(p) {
    if (p !== 'light' && p !== 'dark') p = 'auto';
    try { localStorage.setItem(CLE, p); } catch (e) { /* préférence non gardée */ }
    applique();
  }

  if (mq) {
    var suivre = function () { if (pref() === 'auto') applique(); };
    if (mq.addEventListener) mq.addEventListener('change', suivre); else if (mq.addListener) mq.addListener(suivre);
  }
  window.addEventListener('storage', function (e) { if (e.key === CLE) applique(); });
  window.kstoreTheme = {
    pref: pref, effectif: function () { return effectif(pref()); }, choisir: choisir,
    abonner: function (f) { abonnes.push(f); }
  };
  applique();
})();
