/* kstore — snapshots : politiques planifiées avec rétention, instantanés manuels, restauration (confirmation + TOTP). */
'use strict';
(function () {
  const { h } = K;
  const JOURS = [['Mon', 'lundi'], ['Tue', 'mardi'], ['Wed', 'mercredi'], ['Thu', 'jeudi'], ['Fri', 'vendredi'], ['Sat', 'samedi'], ['Sun', 'dimanche']];
  const freq = (p) => ({ '15min': 'toutes les 15 min', hourly: 'toutes les heures', daily: 'chaque jour à ' + p.at,
    weekly: 'chaque ' + (JOURS.find((j) => j[0] === p.weekday) || [0, p.weekday])[1] + ' à ' + p.at })[p.schedule] || p.schedule;
  const snapCapable = (d) => (d.volumes || []).filter((v) => (v.vg && v.thin) || v.zpool);

  /* ------------------------------------------------------------------ assistant politique */
  function policyWizard(desired, cur) {
    const vols = snapCapable(desired);
    if (!vols.length) {
      K.modal('Nouvelle politique de snapshots', K.empty('history', 'Aucun volume compatible', 'Les snapshots demandent un volume LVM en provisionnement fin ou un volume ZFS.',
        h('a', { class: 'btn btn-primary', href: '#/volumes' }, K.icon('database'), 'Aller aux volumes')), [{ label: 'Fermer' }], { icon: 'history', tone: 'snapshots' });
      return;
    }
    const p = cur || { name: '', volume: vols[0].name, schedule: 'daily', at: '01:00', weekday: 'Sun', keep: 14 };
    K.wizard({
      title: cur ? 'Modifier la politique ' + p.name : 'Nouvelle politique de snapshots', icon: 'calendar-clock', tone: 'snapshots',
      ctx: Object.assign({}, p),
      steps: [
        { title: 'Volume', lead: 'Volume à protéger (LVM fin ou ZFS).', render: (c) => {
          const ch = K.choices(vols.map((v) => ({ value: v.name, icon: 'database', tone: 'volumes', title: v.name, text: v.vg ? 'LVM ' + v.vg + ' (fin)' : 'ZFS ' + v.zpool })), c.volume);
          const name = K.input({ value: c.name, disabled: !!cur, spellcheck: 'false' });
          c._ch = ch; c._name = name;
          return h('div', { class: 'form' }, K.field('Volume', ch), K.field('Nom de la politique', name, 'minuscules ; vide = <volume>-<fréquence>'));
        }, collect: (c, back) => {
          c.volume = c._ch.val(); c.name = c._name.value.trim();
          if (back) return;
          if (c.name && !/^[a-z][a-z0-9-]*$/.test(c.name)) return 'Nom invalide (minuscules, chiffres, tirets).';
          if (!cur && c.name && (desired.snapshot_policies || []).some((x) => x.name === c.name)) return 'Une politique porte déjà ce nom.';
        } },
        { title: 'Fréquence', lead: 'Quand prendre les snapshots (heure de Paris).', render: (c) => {
          const at = K.input({ type: 'time', value: c.at });
          const wd = K.select(JOURS, c.weekday);
          const atF = K.field('Heure', at), wdF = K.field('Jour', wd);
          const sync = (v) => { atF.hidden = !['daily', 'weekly'].includes(v); wdF.hidden = v !== 'weekly'; };
          const ch = K.choices([
            { value: '15min', icon: 'timer', tone: 'snapshots', title: 'Toutes les 15 min', text: 'Retour arrière fin, rétention courte.' },
            { value: 'hourly', icon: 'clock', tone: 'snapshots', title: 'Toutes les heures', text: 'Bon compromis pour les partages actifs.' },
            { value: 'daily', icon: 'calendar', tone: 'snapshots', title: 'Quotidienne', text: 'Une fois par jour à heure fixe.' },
            { value: 'weekly', icon: 'calendar-clock', tone: 'snapshots', title: 'Hebdomadaire', text: 'Un jour de la semaine.' }], c.schedule, sync);
          sync(c.schedule);
          const keep = K.input({ type: 'number', min: 1, max: 1000, value: c.keep });
          c._ch = ch; c._at = at; c._wd = wd; c._keep = keep;
          return h('div', { class: 'form' }, ch, K.row(atF, wdF), K.field('Rétention (snapshots conservés)', keep, 'Les plus anciens au-delà sont supprimés après chaque prise.'));
        }, collect: (c, back) => {
          c.schedule = c._ch.val(); c.at = c._at.value || '00:00'; c.weekday = c._wd.value; c.keep = +c._keep.value;
          if (!back && !(c.keep >= 1)) return 'Rétention : au moins 1.';
        } },
        { title: 'Récapitulatif', lead: 'Rien n\'est appliqué avant l\'aperçu du plan.', render: (c) => K.summary([
          ['Nom', h('b', {}, c.name || c.volume + '-' + c.schedule)], ['Volume', c.volume], ['Fréquence', freq(c)], ['Rétention', K.plural(c.keep, 'snapshot')],
          ['Accès', h('span', { class: 'mono' }, '/srv/kstore/.snap/' + c.volume + '/')]]) },
      ],
      finish: K.finishPending((c, now) => {
        const n = { name: c.name || (c.volume + '-' + c.schedule).toLowerCase(), volume: c.volume, schedule: c.schedule, at: c.at, weekday: c.weekday, keep: c.keep };
        return K.change((d) => {
          const i = d.snapshot_policies.findIndex((x) => x.name === n.name);
          if (i >= 0) d.snapshot_policies[i] = n; else d.snapshot_policies.push(n);
        }, { label: (cur ? 'politique modifiée ' : 'politique ') + n.name, icon: 'calendar-clock', now });
      }),
    });
  }

  function takeSnapshot(vols, volume) {
    if (!vols.length) { K.toast('Aucun volume compatible (LVM fin ou ZFS).', 'warn'); return; }
    const v = K.select(vols.map((x) => x.name), volume || vols[0].name);
    K.modal('Prendre un snapshot', K.form(K.field('Volume', v), K.note('Un snapshot manuel n\'est pas concerné par la rétention des politiques ; il se supprime à la main.')),
      [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Prendre le snapshot', kind: 'btn-primary', icon: 'camera', action: async () => {
        const r = await K.post('/api/snapshots', { volume: v.value }); K.toast('Snapshot créé : ' + r.id, 'ok'); K.refresh();
      } }], { icon: 'camera', tone: 'snapshots' });
  }

  K.pages.snapshots = {
    title: 'Snapshots',
    async render(el, q) {
      // ancienne adresse #/snapshots?volume=x → filtre par volume
      if (q.get('volume') && !q.get('f')) { history.replaceState(null, '', '#/snapshots?f=v:' + encodeURIComponent(q.get('volume'))); }
      const [desired, snaps] = await Promise.all([K.state(), K.get('/api/snapshots')]);
      const op = K.can('operator'), admin = K.can('admin');
      const vols = snapCapable(desired);
      const pid = (p) => p.name;
      const pols = (desired.snapshot_policies || []).map((p) => Object.assign({}, p, { _st: K.pendingOf('snapshot_policies', pid, p) }))
        .concat(K.deletedOf('snapshot_policies', pid).map((p) => Object.assign({}, p, { _st: 'deleted' })));
      const liste = snaps.slice().sort((a, b) => (b.gmt || '').localeCompare(a.gmt || ''));
      const last = liste[0];
      const volNames = [...new Set(liste.map((s) => s.volume).concat(pols.map((p) => p.volume)))].sort();

      el.append(K.pageHead(null, 'Politiques planifiées avec rétention, snapshots manuels et restauration · LVM fin et ZFS.',
        [op ? K.btn('Prendre un snapshot', () => takeSnapshot(vols), '', {}, 'camera') : null,
          op ? K.btn('Nouvelle politique', () => policyWizard(desired), 'btn-primary', {}, 'plus') : null],
        { stats: [['history', String(liste.length), ' snapshots'], ['calendar-clock', String(pols.length), ' politiques'], ['database', String(vols.length), ' volumes compatibles'],
          last ? ['clock', K.ago(K.gmtTs(last.gmt)), ' dernier'] : null] }));

      K.master(el, {
        filters: volNames.map((n) => ({ key: 'v:' + n, label: n, icon: 'database', test: (it) => it.volume === n })),
        groups: [
          { key: 'pol', title: 'Politiques', icon: 'calendar-clock', items: pols, id: pid, cols: 3,
            empty: K.empty('calendar-clock', 'Aucune politique', 'Une politique prend des snapshots à intervalle régulier et supprime les plus anciens.', op ? K.btn('Créer une politique', () => policyWizard(desired), 'btn-primary', {}, 'plus') : null, true),
            row: (p) => ({ icon: 'calendar-clock', tone: 'snapshots', name: p.name, sub: 'volume ' + p.volume, deleted: p._st === 'deleted',
              cols: [['Fréquence', freq(p)], ['Rétention', K.plural(p.keep, 'snapshot')], ['Existants', String(snaps.filter((s) => s.policy === p.name).length)]],
              end: [K.pendingPill(p._st)] }) },
          { key: 'snap', title: 'Snapshots', icon: 'history', items: liste, id: (s) => s.id, cols: 3,
            empty: K.empty('history', 'Aucun snapshot', vols.length ? 'Prendre un snapshot manuel ou créer une politique planifiée.' : 'Aucun volume compatible : créer un volume LVM fin ou ZFS.',
              op && vols.length ? K.btn('Prendre un snapshot', () => takeSnapshot(vols), 'btn-primary', {}, 'camera') : null, true),
            row: (s) => ({ icon: s.policy ? 'history' : 'camera', tone: 'snapshots', name: K.gmt(s.gmt), sub: 'volume ' + s.volume + ' · ' + K.ago(K.gmtTs(s.gmt)),
              cols: [['Origine', s.policy || 'manuel'], ['Type', s.kind === 'lvm' ? 'LVM fin' : s.kind === 'zfs' ? 'ZFS' : s.kind], ['Taille', K.bytes(s.size)]],
              end: [s.mounted ? K.pill('navigable', 'ok', 'folder-open') : null] }) },
        ],
        detail: (it, g) => {
          if (g.key === 'pol') {
            const p = it;
            const ps = liste.filter((s) => s.policy === p.name);
            return { icon: 'calendar-clock', tone: 'snapshots', title: p.name, sub: 'Politique · volume ' + p.volume, status: [K.pendingPill(p._st)].filter(Boolean),
              body: [K.dsection('Planification', 'clock', K.kv([['Volume', p.volume], ['Fréquence', freq(p)], ['Rétention', K.plural(p.keep, 'snapshot')],
                ['Existants', String(ps.length)], ['Minuterie', h('span', { class: 'mono' }, 'kstore-snap-' + p.name + '.timer')]])),
                K.dsection('Derniers snapshots', 'history', ps.length ? ps.slice(0, 5).map((s) => K.rel('history', K.gmt(s.gmt), K.ago(K.gmtTs(s.gmt)), '#/snapshots?sel=snap:' + encodeURIComponent(s.id)))
                  : h('div', { class: 'muted' }, 'Pas encore de snapshot pris par cette politique.')),
                K.note('Snapshots visibles en lecture seule sous /srv/kstore/.snap/<volume>/ ; « Versions précédentes » Windows si l\'option est activée sur le partage SMB.')],
              actions: op && p._st !== 'deleted' ? [K.btn('Modifier', () => policyWizard(desired, p), '', {}, 'pencil'),
                K.btn('Supprimer', () => K.change((d) => { d.snapshot_policies = d.snapshot_policies.filter((x) => x.name !== p.name); }, { label: 'suppression politique ' + p.name, icon: 'trash-2' }), 'btn-danger', {}, 'trash-2')] : null };
          }
          const s = it;
          return { icon: s.policy ? 'history' : 'camera', tone: 'snapshots', title: K.gmt(s.gmt), sub: 'Snapshot du volume ' + s.volume + ' (heure de Paris)',
            status: [s.policy ? K.pill('politique ' + s.policy, 'acc', 'calendar-clock') : K.pill('manuel', 'info', 'camera'), s.mounted ? K.pill('navigable', 'ok', 'folder-open') : null].filter(Boolean),
            body: [K.dsection('Snapshot', 'info', K.kv([['Volume', s.volume], ['Date (Paris)', K.gmt(s.gmt)], ['Âge', K.ago(K.gmtTs(s.gmt))], ['Type', s.kind], ['Taille', K.bytes(s.size)],
              ['Identifiant', h('span', { class: 'mono' }, s.id)], ['Chemin navigable', s.mounted ? h('span', { class: 'mono' }, '/srv/kstore/.snap/' + s.volume + '/@GMT-' + s.gmt) : 'non monté']])),
              K.dsection('Volume', 'database', K.rel('database', s.volume, null, '#/volumes?sel=vol:' + encodeURIComponent(s.volume))),
              admin ? K.note('Restaurer ramène tout le volume à cet instant : les modifications postérieures sont perdues.', 'warn') : null],
            actions: [
              op ? K.btn('Supprimer', async () => { await K.post('/api/snapshots/delete', { id: s.id }); K.toast('Snapshot supprimé.', 'ok'); K.refresh(); }, '', {}, 'trash-2') : null,
              admin ? K.btn('Restaurer…', () => K.confirmDanger('Restaurer le volume ' + s.volume,
                'Le volume ' + s.volume + ' revient à l\'état du ' + K.gmt(s.gmt) + '. Toutes les modifications postérieures sont perdues ; les partages du volume sont coupés pendant l\'opération.',
                s.id, async (c, totp) => { await K.post('/api/snapshots/rollback', { id: s.id, confirm: c, totp }); K.toast('Volume restauré.', 'ok'); K.refresh(); }), 'btn-danger', {}, 'rotate-ccw') : null] };
        },
      });
    }
  };
})();
