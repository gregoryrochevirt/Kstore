/* kstore — Administration → Matériel : façade des QNAP TS-x59 Pro / Pro+ (écran, voyants, ventilateur,
   températures) et réglages. Service kstore-hw ; page affichée seulement sur un QNAP reconnu (K.me.materiel). */
(function () {
  const h = K.h;

  function degres(t) { return t === null || t === undefined ? '—' : Math.round(t) + ' °C'; }

  function ecranLcd(lignes, allume) {
    const l = lignes || ['', ''];
    return h('div', { class: 'lcd' + (allume ? ' lcd-on' : '') }, h('div', {}, (l[0] || '').padEnd(16).slice(0, 16)),
      h('div', {}, (l[1] || '').padEnd(16).slice(0, 16)));
  }

  K.pages.hardware = {
    title: 'Matériel',
    async render(el) {
      const r = await K.get('/api/materiel');
      const e = r.etat || null;
      const svc = r.service || {};
      const n = e ? (e.alertes || []) : [];
      el.append(K.pageHead('Matériel', (r.modele ? 'QNAP TS-x59 Pro (carte « ' + r.modele + ' »)' : 'Aucune façade prise en charge') +
        ' · écran, voyants, ventilateur et températures', null,
        { stats: [['thermometer', e ? degres(e.temperatures.cpu) : '—', 'processeur'],
          ['gauge', e && e.ventilateur.tours !== null ? e.ventilateur.tours + ' tr/min' : '—', 'ventilateur'],
          ['activity', svc.actif ? 'actif' : 'arrêté', 'service']] }));
      if (!r.modele) {
        el.append(K.note('Cette machine n\'est pas un QNAP TS-x59 Pro / Pro+ : rien n\'est piloté.'));
        return;
      }
      if (!svc.actif) el.append(K.note('Le service de la façade (kstore-hw) est arrêté : écran, voyants et ventilateur ne sont pas pilotés (ventilateur réglé par le BIOS).', 'warn'));
      else if (!e || e.perime) el.append(K.note('Pas d\'état récent publié par le service de la façade.', 'warn'));
      const err = e ? Object.entries(e.erreurs || {}) : [];
      if (err.length) el.append(K.note('Problèmes : ' + err.map(([k, v]) => k + ' (' + v + ')').join(' ; '), 'warn'));

      const grid = h('div', { class: 'grid' });
      if (e) {
        // ---- façade
        const coul = e.voyant.couleur;
        grid.append(K.card('Façade', K.form(
          ecranLcd(e.ecran.lignes, e.ecran.allume),
          K.kv([
            ['Écran', e.ecran.present ? (e.ecran.allume ? 'allumé' : 'éteint (appuyer sur un bouton)') + (e.ecran.repond ? '' : ' · pas encore de réponse des boutons') : 'absent'],
            ['Voyant d\'état', e.voyant.present ? h('span', {}, K.dot(coul === 'vert' ? 'ok' : coul === 'orange' ? 'warn' : 'ko'), ' ' + coul) : 'non piloté'],
            ['Voyants des baies', e.voyant.present ? (e.voyant.baies_en_erreur.length ? 'erreur : baie ' + e.voyant.baies_en_erreur.join(', ') : 'aucune erreur') : '—'],
            ['Bip', e.bip.present ? (e.reglages.bip ? 'seulement en cas d\'alerte grave' : 'coupé') : 'haut-parleur absent'],
          ]),
          n.length ? h('div', {}, n.map((a) => h('div', {}, K.pill(a.message, a.niveau === 'crit' ? 'danger' : 'warn'))))
            : K.pill('Tout va bien', 'ok')), null, 'monitor'));

        // ---- ventilation
        const t = e.temperatures || {};
        const dis = Object.entries(t.disques || {});
        const pct = e.ventilateur.pwm !== null && e.ventilateur.pwm !== undefined ? Math.round(100 * e.ventilateur.pwm / 255) + ' %' : '—';
        grid.append(K.card('Ventilation et températures', K.form(K.kv([
          ['Ventilateur', e.ventilateur.present ? (e.ventilateur.tours !== null ? e.ventilateur.tours + ' tr/min' : '—') + ' · vitesse ' + pct : 'non piloté'],
          ['Réglé d\'après', e.ventilateur.raison || '—'],
          ['Processeur', degres(t.cpu)],
          ['Carte (système)', degres(t.systeme)],
          ...dis.map(([d, v]) => ['Disque ' + d, degres(v)]),
        ])), null, 'thermometer'));
      }

      // ---- réglages
      const rg = r.reglages, b = r.bornes;
      const num = (k) => K.input({ type: 'number', min: b[k][0], max: b[k][1], value: rg[k], 'aria-label': k });
      const f = {};
      for (const k of Object.keys(b)) f[k] = num(k);
      const bip = K.check('Bip en cas d\'alerte grave (température critique, ventilateur arrêté, disque ou RAID en panne)', rg.bip);
      const btns = h('div', { class: 'btn-row' });
      if (K.can('admin')) {
        btns.append(K.btn('Enregistrer', async () => {
          const v = { bip: bip.input.checked };
          for (const k of Object.keys(f)) v[k] = parseInt(f[k].value, 10);
          await K.put('/api/materiel', { reglages: v });
          K.toast('Réglages de la façade enregistrés.', 'ok'); K.refresh();
        }, 'btn-primary', {}, 'check'));
        btns.append(K.btn('Valeurs par défaut', async () => {
          await K.put('/api/materiel', { reglages: r.defauts });
          K.toast('Valeurs par défaut remises.', 'ok'); K.refresh();
        }, '', {}, 'rotate-ccw'));
      }
      const ligne = (nom, p) => K.row(K.field(nom + ' : début d\'accélération (°C)', f[p + '_bas']),
        K.field('pleine vitesse (°C)', f[p + '_haut']), K.field('alerte grave (°C)', f[p + '_crit']));
      const reglages = K.card('Réglages', K.form(
        K.note('Le ventilateur tourne au minimum sous le premier seuil, accélère jusqu\'au deuxième et passe à pleine vitesse au-delà. Si une température ne peut pas être lue, il tourne à pleine vitesse.'),
        ligne('Processeur', 'cpu'), ligne('Carte (système)', 'sys'), ligne('Disques', 'dis'),
        K.row(K.field('Vitesse minimale (60 à 255)', f.pwm_min, 'Le QNAP d\'origine tourne à 70.'),
          K.field('Écran : extinction après (s)', f.lcd_delai, '0 : toujours allumé. Un appui sur un bouton le rallume.')),
        bip.el, btns), null, 'sliders-horizontal');
      el.append(grid, reglages);
      // état rafraîchi toutes les 10 s, sauf pendant la saisie d'un réglage
      let saisie = false;
      reglages.addEventListener('input', () => { saisie = true; });
      clearTimeout(K._hwT);
      const suivant = () => { K._hwT = setTimeout(() => { if (K.cur !== 'hardware') return; if (saisie) suivant(); else K.refresh(); }, 10000); };
      suivant();
    }
  };
})();
