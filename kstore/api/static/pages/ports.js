/* kstore — Administration : Ports et flux réseau (1.7.3).
   Données générées par tools/docs/schema-ports.py (pages/ports-data.js, K.portsData) : un schéma SVG par façon de
   déployer, le tableau des ports (source → destination, port, TCP / UDP, sens, besoin, chiffrement, réglage), les
   écoutes locales, les ports absents et l'annexe pare-feu. Même contenu que docs/ports.html.
   Textes en français traduits à l'affichage par K.t ; SVG insérés tels que générés (aucun script ni style en ligne :
   CSP « self »), textes traduits nœud par nœud. Thème : variables de pages/ports.css sous html[data-theme]. */
'use strict';
(function () {
  const { h } = K;

  function schemaSvg(s) {
    const box = h('div', { class: 'ports-schema' });
    box.innerHTML = s.svg;   // SVG produit par le générateur (fichier statique du paquet), sans donnée externe
    const tw = document.createTreeWalker(box, NodeFilter.SHOW_TEXT);
    for (let n = tw.nextNode(); n; n = tw.nextNode()) {
      const t = K.t(n.nodeValue);
      if (t !== n.nodeValue) n.nodeValue = t;
    }
    const svg = box.querySelector('svg');
    if (svg) svg.setAttribute('aria-label', K.t(svg.getAttribute('aria-label') || ''));
    return box;
  }

  const proto = (p) => h('span', { class: 'ports-proto' + (p === 'UDP' ? ' udp' : p === 'TCP et UDP' ? ' mixte' : '') }, p);

  function pre(lignes) {
    return h('pre', { class: 'ports-nft' }, h('code', {}, lignes.map(([t, c]) => [c ? h('span', { class: 'c' }, t) : h('span', {}, t), '\n'])));
  }

  function annexe(titre, note, lignes) {
    const bloc = pre(lignes);
    const copier = K.btn('Copier', async () => {
      try { await navigator.clipboard.writeText(bloc.textContent); K.toast('Copié.', 'ok'); } catch (_) {
        const r = document.createRange(); r.selectNodeContents(bloc);
        const sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(r);
        K.toast('Sélectionné : Ctrl+C pour copier.');
      }
    }, 'btn-ghost', {}, 'clipboard-list');
    return K.card(titre, h('div', {}, K.note(note, 'info'), bloc), [copier], 'shield');
  }

  K.pages.ports = {
    title: 'Ports',
    async render(el, q) {
      const D = K.portsData, T = D.txt;
      const ports = (p) => new Set(D.flux.filter((f) => f.proto === p || f.proto === 'TCP et UDP').map((f) => f.port)).size;
      el.append(K.pageHead(T.titre, T.chapo, null, { stats: [['', String(ports('TCP')), 'ports TCP'],
        ['', String(ports('UDP')), 'ports UDP'], ['', String(D.schemas.length), 'façons de déployer']] }));

      // ---- schémas : un à la fois, choix gardé dans l'adresse (?d=<clé>)
      let cle = (q && q.get('d')) || D.schemas[0].cle;
      if (!D.schemas.some((s) => s.cle === cle)) cle = D.schemas[0].cle;
      const zone = h('div', { class: 'ports-zone' });
      const dessine = () => {
        const s = D.schemas.find((x) => x.cle === cle);
        K.clear(zone).append(h('p', { class: 'ports-chapo' }, s.chapo), schemaSvg(s),
          s.notes.length ? h('ul', { class: 'ports-notes' }, s.notes.map((n) => h('li', {}, n))) : null);
      };
      const choix = K.choices(D.schemas.map((s, i) => ({ value: s.cle, title: (i + 1) + '. ' + K.t(s.titre) })), cle, (v) => {
        cle = v;
        history.replaceState(null, '', '#/ports?d=' + encodeURIComponent(v));
        dessine();
      });
      choix.classList.add('ports-choix');
      dessine();
      el.append(K.card(T.schemas, h('div', {}, choix, zone), null, 'network'));

      // ---- tableau des ports, filtrable
      const filtre = K.input({ type: 'search', 'aria-label': 'Filtrer le tableau' });
      const cols = [
        { key: 'cat', label: T.cols[0] }, { key: 'src', label: T.cols[1] }, { key: 'dst', label: T.cols[2] },
        { key: 'port', label: T.cols[3], cls: 'ports-port' }, { label: T.cols[4], render: (f) => proto(f.proto) },
        { key: 'sens', label: T.cols[5] }, { key: 'service', label: T.cols[6] }, { key: 'besoin', label: T.cols[7] },
        { key: 'chiffre', label: T.cols[8] }, { key: 'reglage', label: T.cols[9] }, { key: 'ref', label: T.col_ref, cls: 'ports-ref' }];
      const wrap = h('div', { class: 'tbl-wrap' });
      const tableau = () => {
        const m = filtre.value.trim().toLowerCase();
        const lignes = D.flux.filter((f) => !m || [f.port, f.proto, f.src, f.dst, f.service, f.cat, f.sens]
          .some((x) => String(x).toLowerCase().includes(m) || K.t(String(x)).toLowerCase().includes(m)));
        const t = K.table(cols, lignes, { compact: true, empty: 'Aucun port ne correspond au filtre.' });
        t.classList.add('ports-tbl');
        K.clear(wrap).append(t);
      };
      filtre.addEventListener('input', tableau);
      tableau();
      el.append(K.card(T.tableau, h('div', {}, h('div', { class: 'ports-filtre' }, K.field('Filtrer : port, service, source', filtre)), wrap), null, 'ethernet-port'));

      // ---- écoutes locales et ports absents
      const liste = (l) => h('ul', { class: 'ports-notes' }, l.map(([p, pr, t]) => h('li', {}, h('code', {}, p), ' ', proto(pr), ' ', t)));
      const grid = h('div', { class: 'grid' });
      grid.append(K.card(T.locaux, liste(D.locaux), null, 'lock'), K.card(T.absents, liste(D.absents), null, 'unplug'));
      el.append(grid);

      // ---- annexe : pare-feu
      el.append(h('h2', { class: 'ports-h2' }, T.annexe));
      el.append(annexe(T.annexe_k, T.annexe_k_note, D.nft), annexe(T.annexe_c, T.annexe_c_note, D.client));
    },
  };
})();
