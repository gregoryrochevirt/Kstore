/* kstore — réplication asynchrone vers un kstore distant (sauvegarde hors site) : cibles appairées par jeton,
   réplications planifiées (ZFS send/recv incrémental, LVM fin : snapshot + rsync), versions et restauration ; et,
   côté cible, réception (SSH dédié), jeton d'appairage, sources et copies reçues. */
'use strict';
(function () {
  const { h } = K;
  const JOURS = [['Mon', 'lundi'], ['Tue', 'mardi'], ['Wed', 'mercredi'], ['Thu', 'jeudi'], ['Fri', 'vendredi'], ['Sat', 'samedi'], ['Sun', 'dimanche']];
  const freq = (r) => ({ '15min': K.t('toutes les 15 min'), hourly: K.t('toutes les heures'), daily: K.t('chaque jour à {h}', { h: r.at }),
    weekly: K.t('chaque {j} à {h}', { j: K.t((JOURS.find((j) => j[0] === r.weekday) || [0, r.weekday])[1]), h: r.at }) })[r.schedule] || r.schedule;
  const capables = (d) => (d.volumes || []).filter((v) => (v.zpool && v.fs === 'zfs') || (v.vg && v.thin && ['ext4', 'xfs'].includes(v.fs)));
  const quand = (t) => t ? K.date(t) + ' (' + K.ago(t) + ')' : '—';
  const totpChamp = () => K.me && K.me.source === 'local' ? K.input({ inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 6, 'aria-label': 'code TOTP à 6 chiffres' }) : null;
  const etatPill = (e) => !e || !e.state ? K.pill('jamais lancée', 'off') : e.running || e.state === 'running' ? K.pill('en cours', 'info', 'activity')
    : e.state === 'ok' ? K.pill('à jour', 'ok') : K.pill('échec', 'danger');

  /* ------------------------------------------------------------------ source : appairer une cible */
  function appairer() {
    const nom = K.input({ spellcheck: 'false' });
    const jeton = h('textarea', { class: 'input mono', rows: 4, spellcheck: 'false' });
    const adr = K.input({ spellcheck: 'false' });
    const totp = totpChamp();
    K.modal('Appairer une cible', h('div', { class: 'form' },
      K.note('Sur le kstore qui recevra les copies : Réplication > Recevoir > « Jeton d\'appairage ». Le jeton (usage unique, 1 h) contient son adresse, l\'empreinte de son certificat et un secret ; ce kstore lui remet sa clé SSH de réplication.'),
      K.field('Nom de la cible', nom, 'minuscules, chiffres, tirets (ex. hors-site)'), K.field('Jeton d\'appairage', jeton),
      K.field('Adresse de la cible', adr, 'facultatif : sinon les adresses contenues dans le jeton sont essayées'),
      totp ? K.field('Code TOTP (ré-authentification)', totp) : null),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Appairer', kind: 'btn-primary', icon: 'link', action: async () => {
      const r = await K.post('/api/repl/cibles', { nom: nom.value.trim(), jeton: jeton.value.trim(), adresse: adr.value.trim() || undefined, totp: totp ? totp.value.trim() : undefined });
      K.toast(K.t('Cible {n} appairée ({h}).', { n: nom.value.trim(), h: r.host }), 'ok'); K.refresh();
    } }], { icon: 'link', tone: 'snapshots' });
  }

  /* ------------------------------------------------------------------ source : réplication */
  function replWizard(desired, st, cur) {
    const vols = capables(desired), cibles = Object.keys(st.cibles || {});
    if (!vols.length || !cibles.length) {
      K.modal('Nouvelle réplication', K.empty('cloud-download', !cibles.length ? 'Aucune cible appairée' : 'Aucun volume compatible',
        !cibles.length ? 'Appairez d\'abord un kstore distant (bouton « Appairer une cible »).' : 'La réplication demande un volume ZFS ou LVM fin avec système de fichiers.'), [{ label: 'Fermer' }], { icon: 'cloud-download' });
      return;
    }
    const r = cur || { name: '', volume: vols[0].name, target: cibles[0], schedule: 'daily', at: '01:00', weekday: 'Sun', keep: 14, bwlimit_mib: 0, enabled: true };
    K.wizard({
      title: cur ? 'Modifier la réplication ' + r.name : 'Nouvelle réplication', icon: 'cloud-download', tone: 'snapshots', ctx: Object.assign({}, r),
      steps: [
        { title: 'Volume et cible', lead: 'Quel volume copier, vers quel kstore.', render: (c) => {
          c._vol = K.select(vols.map((v) => [v.name, v.name + ' · ' + (v.zpool ? 'ZFS (send/recv incrémental)' : 'LVM fin (snapshot + rsync)')]), c.volume);
          c._cib = K.select(cibles.map((n) => [n, n + ' · ' + st.cibles[n].remote + ' (' + st.cibles[n].host + ')']), c.target);
          c._name = K.input({ value: c.name, disabled: !!cur, spellcheck: 'false' });
          return h('div', { class: 'form' }, K.field('Volume', c._vol), K.field('Cible', c._cib), K.field('Nom', c._name, 'minuscules ; vide = <volume>-<cible>'));
        }, collect: (c, back) => {
          c.volume = c._vol.value; c.target = c._cib.value; c.name = c._name.value.trim() || (c.volume + '-' + c.target).slice(0, 31);
          if (back) return;
          if (!/^[a-z][a-z0-9-]{0,30}$/.test(c.name)) return 'Nom invalide (minuscules, chiffres, tirets).';
          if (!cur && (desired.replications || []).some((x) => x.name === c.name)) return 'Une réplication porte déjà ce nom.';
        } },
        { title: 'Planification', lead: 'Fréquence, versions gardées sur la cible, débit.', render: (c) => {
          c._sch = K.select([['15min', 'toutes les 15 min'], ['hourly', 'toutes les heures'], ['daily', 'quotidienne'], ['weekly', 'hebdomadaire']], c.schedule);
          c._at = K.input({ type: 'time', value: c.at }); c._wd = K.select(JOURS, c.weekday);
          c._keep = K.input({ type: 'number', min: 1, max: 1000, value: c.keep });
          c._bw = K.input({ type: 'number', min: 0, max: 100000, value: c.bwlimit_mib });
          c._on = K.check('Active', c.enabled !== false);
          const atF = K.field('Heure', c._at), wdF = K.field('Jour', c._wd);
          const sync = () => { atF.hidden = !['daily', 'weekly'].includes(c._sch.value); wdF.hidden = c._sch.value !== 'weekly'; };
          c._sch.addEventListener('change', sync); sync();
          return h('div', { class: 'form' }, K.field('Fréquence', c._sch), K.row(atF, wdF),
            K.row(K.field('Versions gardées sur la cible', c._keep), K.field('Débit maximal (Mo/s)', c._bw, '0 = sans limite')), c._on.el);
        }, collect: (c) => {
          c.schedule = c._sch.value; c.at = c._at.value || '01:00'; c.weekday = c._wd.value; c.keep = +c._keep.value || 1; c.bwlimit_mib = +c._bw.value || 0; c.enabled = c._on.input.checked;
        } },
        { title: 'Récapitulatif', lead: 'Rien n\'est appliqué avant l\'aperçu du plan.', render: (c) => K.summary([['Nom', h('b', {}, c.name)], ['Volume', c.volume], ['Cible', c.target],
          ['Fréquence', freq(c)], ['Versions gardées', String(c.keep)], ['Débit', c.bwlimit_mib ? c.bwlimit_mib + ' Mo/s' : K.t('sans limite')], ['État', c.enabled ? K.t('active') : K.t('suspendue')]]) },
      ],
      finish: K.finishPending((c, now) => {
        const n = { name: c.name, volume: c.volume, target: c.target, schedule: c.schedule, at: c.at, weekday: c.weekday, keep: c.keep, bwlimit_mib: c.bwlimit_mib, enabled: c.enabled };
        return K.change((d) => {
          d.replications = d.replications || [];
          const i = d.replications.findIndex((x) => x.name === n.name);
          if (i >= 0) d.replications[i] = n; else d.replications.push(n);
        }, { label: (cur ? 'réplication modifiée ' : 'réplication ') + n.name, icon: 'cloud-download', now });
      }),
    });
  }

  async function versions(r, desired) {
    const v = await K.get('/api/repl/jobs/' + encodeURIComponent(r.name) + '/versions');
    const lignes = (v.versions || []).slice().reverse();
    const admin = K.can('admin');
    const tableau = K.table([{ label: 'Version', render: (x) => h('code', {}, x.name) }, { label: 'Date', render: (x) => x.date ? K.date(x.date) : '—' },
      { label: '', render: (x) => admin ? K.btn('Restaurer…', () => restaurer(r, x.name), 'btn-sm', {}, 'rotate-ccw') : null }], lignes,
    { compact: true, empty: 'Aucune version sur la cible.' });
    K.modal(K.t('Versions de {v} sur {c}', { v: r.volume, c: r.target }), h('div', {},
      K.note(K.t('Copie de type {k} ; {n} version(s).', { k: v.kind === 'zfs' ? 'ZFS' : v.kind === 'files' ? K.t('dossiers') : '—', n: lignes.length })),
      v.token ? K.note('Transfert interrompu : il reprendra où il s\'était arrêté au prochain passage.', 'warn') : null, tableau), [{ label: 'Fermer' }], { icon: 'history', wide: true });
    void desired;
  }

  function restaurer(r, version) {
    const mode = K.select([['dossier', 'dans un nouveau dossier du volume'], ['ecraser', 'à la place du contenu du volume (destructif)']], 'dossier');
    const conf = K.input({ autocomplete: 'off', spellcheck: 'false' });
    const confF = K.field(h('span', {}, 'Saisir ', h('code', {}, r.volume), ' pour confirmer'), conf);
    const totp = totpChamp();
    const sync = () => { confF.hidden = mode.value !== 'ecraser'; };
    mode.addEventListener('change', sync); sync();
    K.modal(K.t('Restaurer {v}', { v: version }), h('div', { class: 'form' }, K.field('Où', mode),
      K.note(K.t('« Nouveau dossier » : /srv/kstore/{vol}/restauration-{v}/ (rien n\'est effacé). « À la place » : le volume reprend le contenu de la version ; les fichiers créés depuis sont supprimés.', { vol: r.volume, v: version })),
      confF, totp ? K.field('Code TOTP (ré-authentification)', totp) : null),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Restaurer', kind: 'btn-danger', icon: 'rotate-ccw', action: async () => {
      await K.post('/api/repl/jobs/' + encodeURIComponent(r.name) + '/restaurer', { version, mode: mode.value, confirm: conf.value, totp: totp ? totp.value.trim() : undefined });
      K.toast('Restauration lancée ; suivi dans cette page.', 'ok'); K.refresh();
    } }], { icon: 'rotate-ccw', tone: 'block' });
  }

  /* ------------------------------------------------------------------ cible : réception */
  function reception(desired) {
    const rv = desired.repl_recv || { port: 2222, zpool: null, volume: null };
    const on = K.check('Recevoir des réplications', !!desired.repl_recv);
    const port = K.input({ type: 'number', min: 1024, max: 65535, value: rv.port });
    const zp = K.select([['', '— aucun —']].concat((desired.zpools || []).map((z) => [z.name, z.name])), rv.zpool || '');
    const vol = K.select([['', '— aucun —']].concat((desired.volumes || []).filter((v) => ['ext4', 'xfs', 'zfs'].includes(v.fs)).map((v) => [v.name, v.name + ' · ' + v.fs])), rv.volume || '');
    K.modal('Recevoir des réplications', h('div', { class: 'form' }, on.el,
      K.field('Port SSH de réplication', port, 'Service SSH dédié (compte kstore-repl, clés des sources seulement) ; pare-feu actif : ouvrir « Réception des réplications » dans Réseau.'),
      K.row(K.field('Pool ZFS de réception', zp, 'copies des volumes ZFS (zfs receive), montées en lecture seule'), K.field('Volume de réception', vol, 'copies des volumes LVM (une version datée par passage)'))),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Ajouter aux changements', kind: 'btn-primary', icon: 'list-checks', action: () => {
      if (on.input.checked && !zp.value && !vol.value) { K.toast('Choisir un pool ZFS et/ou un volume.', 'error'); return true; }
      return K.change((d) => { d.repl_recv = on.input.checked ? { port: +port.value, zpool: zp.value || null, volume: vol.value || null } : null; },
        { label: on.input.checked ? 'réception des réplications' : 'arrêt de la réception des réplications', icon: 'cloud-download' });
    } }], { icon: 'cloud-download', tone: 'snapshots' });
  }

  async function jeton() {
    const totp = totpChamp();
    const go = async () => {
      const r = await K.post('/api/repl/jeton', { totp: totp ? totp.value.trim() : undefined });
      K.modal('Jeton d\'appairage', h('div', {}, K.note(K.t('À coller sur le kstore source (Réplication > « Appairer une cible ») avant {t}. Usage unique.', { t: K.date(r.expire) }), 'warn'),
        h('pre', { class: 'joblog mono' }, r.jeton)), [{ label: 'Fermer' }], { icon: 'key-round' });
    };
    if (!totp) return go();
    K.modal('Jeton d\'appairage', K.field('Code TOTP (ré-authentification)', totp), [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Générer', kind: 'btn-primary', icon: 'key-round', action: go }], { icon: 'key-round' });
  }

  K.pages.repl = {
    title: 'Réplication',
    async render(el) {
      const [desired, st] = await Promise.all([K.state(), K.get('/api/repl')]);
      const admin = K.can('admin'), op = K.can('operator');
      const jobs = (desired.replications || []).map((r) => Object.assign({}, r, { _e: (st.jobs || {})[r.name] || {}, _st: K.pendingOf('replications', (x) => x.name, r) }));
      const cibles = Object.entries(st.cibles || {}).map(([n, c]) => Object.assign({ nom: n }, c));
      const sources = Object.entries(st.sources || {}).map(([n, s]) => Object.assign({ nom: n }, s));
      const copies = (st.recv || {}).copies || [];
      const rest = st.restaurations || {};
      el.append(K.pageHead(null, 'Copie asynchrone des volumes vers un autre kstore (sauvegarde hors site) : ZFS send/recv incrémental, LVM fin par snapshot + rsync ; reprise après coupure, versions, restauration.',
        [admin ? K.btn('Appairer une cible', appairer, '', {}, 'link') : null, admin ? K.btn('Recevoir…', () => reception(desired), '', {}, 'cloud-download') : null,
          admin && desired.repl_recv ? K.btn('Jeton d\'appairage', () => jeton().catch(K.err), '', {}, 'key-round') : null,
          op ? K.btn('Nouvelle réplication', () => replWizard(desired, st), 'btn-primary', {}, 'plus') : null],
        { stats: [['cloud-download', String(jobs.length), 'réplications'], ['link', String(cibles.length), 'cibles'], ['inbox', String(sources.length), 'sources'],
          ['activity', (st.recv || {}).active ? K.t('active') : K.t('arrêtée'), 'réception']] }));
      for (const [n, x] of Object.entries(rest)) {
        if (x.state === 'running') el.append(K.note(K.t('Restauration {n} en cours : version {v} → {d}', { n, v: x.version, d: x.dest }), 'info'));
        else if (x.state === 'failed') el.append(K.note(K.t('Restauration {n} en échec : {e}', { n, e: x.error || '?' }), 'danger'));
      }
      K.master(el, {
        groups: [
          { key: 'j', title: 'Réplications', icon: 'cloud-download', items: jobs, id: (r) => r.name, cols: 4,
            empty: K.empty('cloud-download', 'Aucune réplication', 'Appairez un kstore distant, puis choisissez un volume à y copier régulièrement.', op ? K.btn('Nouvelle réplication', () => replWizard(desired, st), 'btn-primary', {}, 'plus') : null, true),
            row: (r) => ({ icon: 'cloud-download', tone: 'snapshots', name: r.name, sub: r.volume + ' → ' + r.target, deleted: r._st === 'deleted',
              cols: [['Fréquence', freq(r)], ['Dernière réussite', r._e.last_ok ? K.ago(r._e.last_ok) : '—'], ['Version', r._e.version || '—'], ['Prochaine', r._e.next ? K.date(r._e.next) : '—']],
              end: [K.pendingPill(r._st), r.enabled ? etatPill(r._e) : K.pill('suspendue', 'off')] }) },
          { key: 'c', title: 'Cibles appairées', icon: 'link', items: cibles, id: (c) => c.nom, cols: 3,
            empty: K.empty('link', 'Aucune cible', 'Une cible est un autre kstore qui reçoit les copies.', admin ? K.btn('Appairer une cible', appairer, 'btn-primary', {}, 'link') : null, true),
            row: (c) => ({ icon: 'server', tone: 'snapshots', name: c.nom, sub: c.remote, cols: [['Adresse', h('span', { class: 'mono' }, c.host + ':' + c.port)], ['Depuis', K.date(c.since)],
              ['Réplications', String(jobs.filter((j) => j.target === c.nom).length)]] }) },
          { key: 's', title: 'Sources (ce kstore reçoit)', icon: 'inbox', items: sources, id: (s) => s.nom, cols: 3, hideIfEmpty: !desired.repl_recv,
            empty: K.empty('inbox', 'Aucune source', 'Générez un jeton d\'appairage et collez-le sur le kstore source.', null, true),
            row: (s) => ({ icon: 'server', tone: 'snapshots', name: s.nom, sub: s.ip, cols: [['Depuis', K.date(s.since)], ['Clé', h('span', { class: 'mono' }, s.key)],
              ['Copies', String(copies.filter((x) => x.source === s.nom).length)]] }) },
          { key: 'r', title: 'Copies reçues', icon: 'database', items: copies, id: (x) => x.source + '/' + x.volume, cols: 3, hideIfEmpty: true,
            row: (x) => ({ icon: 'database', tone: 'snapshots', name: x.source + ' / ' + x.volume, sub: x.kind === 'zfs' ? 'ZFS' : K.t('dossiers'),
              cols: [['Versions', String(x.versions.length)], ['Dernière', x.versions.length ? x.versions[x.versions.length - 1] : '—'], ['Taille', x.used ? K.bytes(x.used) : '—']],
              end: [x.partiel ? K.pill('transfert interrompu', 'warn') : null] }) }],
        detail: (it, g) => {
          if (g.key === 'j') {
            const r = it, e = r._e;
            return { icon: 'cloud-download', tone: 'snapshots', title: r.name, sub: r.volume + ' → ' + r.target, status: [K.pendingPill(r._st), r.enabled ? etatPill(e) : K.pill('suspendue', 'off')].filter(Boolean),
              body: [K.dsection('Planification', 'clock', K.kv([['Fréquence', freq(r)], ['Versions gardées', String(r.keep)], ['Débit', r.bwlimit_mib ? r.bwlimit_mib + ' Mo/s' : K.t('sans limite')],
                ['Prochaine', e.next ? K.date(e.next) : '—'], ['Minuterie', h('span', { class: 'mono' }, 'kstore-replication-' + r.name + '.timer')]])),
                K.dsection('Dernier passage', 'activity', K.kv([['État', etatPill(e)], ['Début', quand(e.started)], ['Fin', quand(e.ended)], ['Durée', e.duration ? K.duree(e.duration) : '—'],
                  ['Version envoyée', e.version ? h('code', {}, e.version) : '—'], ['Données', e.octets ? K.bytes(e.octets) : '—'], ['Erreur', e.error ? h('span', { class: 'mono' }, e.error) : null]]))],
              actions: [op && r._st !== 'new' ? K.btn('Lancer maintenant', async () => { await K.post('/api/repl/jobs/' + encodeURIComponent(r.name) + '/lancer'); K.toast('Réplication lancée.', 'ok'); setTimeout(K.refresh, 1500); }, 'btn-primary', {}, 'play') : null,
                r._st !== 'new' ? K.btn('Versions…', () => versions(r, desired).catch(K.err), '', {}, 'history') : null,
                op && r._st !== 'deleted' ? K.btn('Modifier', () => replWizard(desired, st, r), '', {}, 'pencil') : null,
                op && r._st !== 'deleted' ? K.btn('Supprimer', () => K.change((d) => { d.replications = d.replications.filter((x) => x.name !== r.name); }, { label: 'suppression réplication ' + r.name, icon: 'trash-2' }), 'btn-danger', {}, 'trash-2') : null] };
          }
          if (g.key === 'c') {
            const c = it;
            return { icon: 'server', tone: 'snapshots', title: c.nom, sub: K.t('Cible appairée · {r}', { r: c.remote }),
              body: [K.dsection('Connexion', 'link', K.kv([['Machine', c.remote], ['Adresse', h('code', {}, c.host + ':' + c.port)], ['Depuis', K.date(c.since)],
                ['Clé de ce kstore', st.pubkey ? h('code', {}, st.pubkey.slice(0, 40) + '…') : '—']]))],
              actions: admin ? [K.btn('Tester', async () => { const r = await K.post('/api/repl/cibles/' + encodeURIComponent(c.nom) + '/test'); K.toast(K.t('{n} répond en {ms} ms (ZFS : {z}, dossiers : {f}).', { n: r.node, ms: r.latence_ms, z: r.zfs ? K.t('oui') : K.t('non'), f: r.files ? K.t('oui') : K.t('non') }), 'ok'); }, '', {}, 'activity'),
                K.btn('Retirer', async () => { await K.del('/api/repl/cibles/' + encodeURIComponent(c.nom)); K.toast('Cible retirée.', 'ok'); K.refresh(); }, 'btn-danger', {}, 'unlink')] : null };
          }
          if (g.key === 's') {
            const s = it;
            return { icon: 'server', tone: 'snapshots', title: s.nom, sub: K.t('Source appairée · {ip}', { ip: s.ip }),
              body: [K.dsection('Source', 'inbox', K.kv([['Adresse autorisée', h('code', {}, s.ip)], ['Depuis', K.date(s.since)], ['Clé', h('code', {}, s.key)]])),
                K.note('Révoquer coupe l\'accès de cette source ; ses copies reçues sont conservées.')],
              actions: admin ? [K.btn('Révoquer', () => K.confirmDanger(K.t('Révoquer la source {n}', { n: s.nom }), 'La source ne pourra plus envoyer de copies (les copies reçues restent).', s.nom,
                async (_n, totp) => { await K.post('/api/repl/sources/' + encodeURIComponent(s.nom) + '/retirer', { totp: totp || undefined }); K.refresh(); }), 'btn-danger', {}, 'unlink')] : null };
          }
          const x = it;
          return { icon: 'database', tone: 'snapshots', title: x.source + ' / ' + x.volume, sub: K.t('Copie reçue ({k})', { k: x.kind === 'zfs' ? 'ZFS' : K.t('dossiers') }),
            body: [K.dsection('Versions', 'history', x.versions.length ? h('div', { class: 'mono' }, x.versions.slice().reverse().map((v) => h('div', {}, v))) : K.note('Aucune version complète.')),
              K.note(x.kind === 'zfs' ? K.t('Lecture seule sous /srv/kstore/.repl/{s}/{v}/.zfs/snapshot/', { s: x.source, v: x.volume }) : K.t('Versions dans le dossier kstore-repl/{s}/{v}/ du volume de réception (fichiers identiques partagés par liens physiques).', { s: x.source, v: x.volume }))] };
        },
      });
    }
  };
})();
