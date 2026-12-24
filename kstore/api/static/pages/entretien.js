/* kstore — entretien des agrégats (1.7.0) : assistants « Remplacer un disque » et « Agrandir (disques plus gros) »,
   disques de secours / cache SSD, tâches planifiées (vérification RAID, scrub ZFS, SMART long),
   suivi des reconstructions. Utilisé par pages/disks.js (K.entretien). */
'use strict';
(function () {
  const { h } = K;
  const base = (p) => String(p || '').split('/').pop();
  const label = (d) => K.short(d.byid || d.path) + ' (' + d.name + ', ' + K.bytes(d.size) + ')';
  const KINDS = { 'md-check': 'Vérification RAID', 'zfs-scrub': 'Scrub ZFS', 'smart-long': 'Test SMART long' };
  const JOURS = [['Mon', 'lundi'], ['Tue', 'mardi'], ['Wed', 'mercredi'], ['Thu', 'jeudi'], ['Fri', 'vendredi'], ['Sat', 'samedi'], ['Sun', 'dimanche']];
  const ETATS = { ok: ['réussie', 'ok'], warning: ['avertissement', 'warn'], error: ['en erreur', 'danger'], running: ['en cours', 'info'], unsupported: ['sans objet', 'off'] };

  /* disques libres : vides, hors système, non réservés par l'état désiré (brouillon compris) */
  const libres = (disks, desired) => (K.freeDisks ? K.freeDisks(disks, desired) : []);

  /* membres de données d'un RAID / pool avec leur état réel */
  function membres(kind, d, o, disks) {
    const parId = Object.fromEntries(disks.filter((x) => x.byid).map((x) => [x.byid, x]));
    if (kind === 'md') {
      const ids = [...new Set([...(d.disks || []), ...((o && o.disks) || []), ...((o && o.faulty) || [])])];
      return ids.map((id) => ({ id, disk: parId[id], state: !o ? 'inconnu' : (o.faulty || []).includes(id) ? 'en panne' : (o.disks || []).includes(id) ? 'actif' : 'absent' }));
    }
    const leaves = ((o && o.leaves) || []).filter((f) => f.class === 'normal');
    const ids = [...new Set([...(d.disks || []), ...leaves.map((f) => f.id)])];
    return ids.map((id) => {
      const f = leaves.find((x) => x.id === id);
      return { id, disk: parId[id], state: f ? f.state : 'absent', errors: f ? (f.read || 0) + (f.write || 0) + (f.cksum || 0) : 0 };
    });
  }
  const etatKind = (s) => (s === 'actif' || s === 'ONLINE') ? 'ok' : (s === 'en panne' || s === 'absent' || s === 'FAULTED' || s === 'UNAVAIL' || s === 'REMOVED') ? 'danger' : 'warn';

  /* ------------------------------------------------------------------ assistant « Remplacer un disque » */
  function replaceWizard(kind, d, o, disks, desired) {
    const ms = membres(kind, d, o, disks);
    const free = libres(disks, desired);
    const nom = d.name;
    K.wizard({
      title: 'Remplacer un disque de ' + nom, icon: 'refresh-ccw', tone: 'disks',
      ctx: { old: (ms.find((m) => etatKind(m.state) !== 'ok') || ms[0] || {}).id, neu: null },
      steps: [
        { title: 'Disque à remplacer', lead: 'Disque en panne, ou disque sain à changer (usure, SMART).', render: (c) => {
          const ch = K.choices(ms.map((m) => ({ value: m.id, icon: 'hard-drive', tone: 'disks', title: K.short(m.id) + (m.disk ? ' · ' + m.disk.name : ''),
            text: [m.state, m.disk ? K.bytes(m.disk.size) : null, m.disk && m.disk.serial ? 'n° ' + m.disk.serial : null, m.errors ? m.errors + ' erreur(s)' : null].filter(Boolean).join(' · ') })), c.old);
          c._ch = ch;
          return h('div', { class: 'form' }, ch,
            K.note(kind === 'md' ? 'RAID sain : le nouveau disque reçoit une copie pendant que l\'ancien reste en service (mdadm --replace), la redondance est gardée. Disque en panne : il est retiré et le RAID se reconstruit sur le nouveau.'
              : 'ZFS recopie les données sur le nouveau disque (resilver, zpool replace) ; l\'ancien reste dans le pool jusqu\'à la fin.'));
        }, collect: (c) => { c.old = c._ch.val(); if (!c.old) return 'Choisir le disque à remplacer.'; } },
        { title: 'Nouveau disque', lead: 'Disque entier vide, au moins aussi gros que celui qu\'il remplace.', render: (c) => {
          const m = ms.find((x) => x.id === c.old) || {};
          const mini = kind === 'md' && o && o.component_size ? o.component_size : (m.disk ? m.disk.size : 0);
          if (!free.length) return K.empty('hard-drive', 'Aucun disque libre', 'Brancher le nouveau disque, puis « Relire les disques » (ou effacer un disque).', null, true);
          const ch = K.choices(free.map((x) => ({ value: x.byid, icon: 'hard-drive', tone: 'disks', title: label(x), disabled: x.size < mini,
            text: x.size < mini ? 'trop petit' : (x.serial ? 'n° ' + x.serial : (x.model || '')) })), c.neu);
          c._ch = ch;
          return ch;
        }, collect: (c) => { c.neu = c._ch ? c._ch.val() : null; if (!c.neu) return 'Choisir le nouveau disque.'; } },
        { title: 'Récapitulatif', lead: 'Le remplacement démarre tout de suite après confirmation.', render: (c) => K.summary([
          [kind === 'md' ? 'RAID' : 'Pool ZFS', h('b', {}, nom)], ['Retiré', h('span', { class: 'mono' }, K.short(c.old))], ['Ajouté', h('span', { class: 'mono' }, K.short(c.neu))],
          ['Suivi', 'avancement dans le panneau de ' + nom + ' ; l\'état désiré est mis à jour à la fin (nouvelle révision)']]) },
      ],
      finish: [{ label: 'Remplacer…', kind: 'btn-danger', icon: 'refresh-ccw', action: (c) => {
        K.confirmDanger('Remplacer un disque de ' + nom, 'Le disque ' + base(c.old) + ' sera sorti de ' + nom + ' et son étiquette RAID / ZFS effacée.', nom, async (conf, totp) => {
          await K.post('/api/storage/replace', { kind, name: nom, old: c.old, new: c.neu, confirm: conf, totp });
          K.toast('Remplacement lancé : suivi dans le panneau de ' + nom + '.', 'ok'); K.refresh();
        });
      } }],
    });
  }

  /* capacité utile après agrandissement (estimation) */
  function capacite(kind, level, tailles) {
    const n = tailles.length, mini = Math.min(...tailles);
    if (!n) return null;
    if (kind === 'md') return { '1': mini, '5': (n - 1) * mini, '6': (n - 2) * mini, '10': Math.floor(n / 2) * mini }[level] || null;
    return { mirror: mini, raidz1: (n - 1) * mini, raidz2: (n - 2) * mini, stripe: tailles.reduce((a, b) => a + b, 0) }[level] || null;
  }

  /* ------------------------------------------------------------------ assistant « Agrandir (disques plus gros) » */
  function expandWizard(kind, d, o, disks, desired) {
    const ms = membres(kind, d, o, disks).filter((m) => m.state !== 'absent');
    const free = libres(disks, desired);
    const nom = d.name;
    const level = kind === 'md' ? d.level : d.layout;
    const vg = kind === 'md' ? (desired.volume_groups || []).find((g) => g.pvs.includes('/dev/md/' + nom)) : null;
    const lvs = vg ? (desired.volumes || []).filter((v) => v.vg === vg.name && !v.thin && !v.vdo) : [];
    K.wizard({
      title: 'Agrandir ' + nom, icon: 'circle-arrow-up', tone: 'disks',
      ctx: { pairs: {}, vol: '' },
      steps: [
        { title: 'Nouveaux disques', lead: 'Un disque plus gros pour chaque disque actuel ; ils seront remplacés un par un.', render: (c) => {
          if (free.length < ms.length) return h('div', {}, K.empty('hard-drive', 'Pas assez de disques libres', ms.length + ' disques plus gros sont nécessaires (' + free.length + ' libre(s)).', null, true));
          const rows = ms.map((m) => {
            const s = K.select([['', '— choisir —']].concat(free.filter((x) => !m.disk || x.size > m.disk.size).map((x) => [x.byid, label(x)])), c.pairs[m.id] || '');
            s.dataset.old = m.id;
            return K.field(h('span', {}, 'Remplace ', h('span', { class: 'mono' }, K.short(m.id)), m.disk ? ' (' + K.bytes(m.disk.size) + ')' : ''), s);
          });
          c._rows = rows;
          return h('div', { class: 'form' }, rows, K.note('La place supplémentaire n\'apparaît qu\'après le dernier disque. Chaque remplacement attend la fin de la reconstruction du précédent : compter plusieurs heures avec de gros disques.', 'warn'));
        }, collect: (c, back) => {
          if (!c._rows) return back ? undefined : 'Pas assez de disques libres.';
          c.pairs = {};
          for (const r of c._rows) { const s = r.querySelector('select'); if (s.value) c.pairs[s.dataset.old] = s.value; }
          if (back) return;
          const v = Object.values(c.pairs);
          if (v.length !== ms.length) return 'Choisir un nouveau disque pour chaque disque actuel.';
          if (new Set(v).size !== v.length) return 'Un même disque est choisi deux fois.';
        } },
        { title: 'Extension', lead: 'Ce qui grandit à la fin.', skip: () => kind !== 'md', render: (c) => {
          const s = K.select([['', 'aucun : place libre dans le groupe']].concat(lvs.map((v) => [v.name, v.name + ' (' + v.size_gib + ' Gio)'])), c.vol);
          c._vol = s;
          return h('div', { class: 'form' }, K.note(vg ? 'Le RAID porte le groupe LVM ' + vg.name + ' : le PV est agrandi (pvresize). Un volume épais du groupe peut recevoir toute la place libre.'
            : 'Le volume posé directement sur le RAID est étendu automatiquement (système de fichiers agrandi à chaud).'), vg ? K.field('Volume à étendre', s) : null);
        }, collect: (c) => { c.vol = c._vol ? c._vol.value : ''; } },
        { title: 'Récapitulatif', lead: 'Démarre tout de suite après confirmation.', render: (c) => {
          const tailles = Object.values(c.pairs).map((b) => (disks.find((x) => x.byid === b) || {}).size || 0);
          const cap = capacite(kind, level, tailles);
          return K.summary([[kind === 'md' ? 'RAID' : 'Pool ZFS', h('b', {}, nom)],
            ['Ordre', h('div', {}, Object.entries(c.pairs).map(([a, b], i) => h('div', { class: 'mono' }, (i + 1) + '. ' + K.short(a) + ' → ' + K.short(b))))],
            ['Capacité utile après', cap ? '≈ ' + K.bytes(cap) : '—'],
            ['Fin', kind === 'zfs' ? 'autoexpand=on puis zpool online -e' : 'mdadm --grow --size=max' + (vg ? ', pvresize' + (c.vol ? ', volume ' + c.vol + ' étendu' : '') : ', système de fichiers étendu')]]);
        } },
      ],
      finish: [{ label: 'Agrandir…', kind: 'btn-danger', icon: 'circle-arrow-up', action: (c) => {
        K.confirmDanger('Agrandir ' + nom, 'Les ' + Object.keys(c.pairs).length + ' disques actuels de ' + nom + ' seront remplacés un par un puis sortis (étiquette RAID / ZFS effacée).', nom, async (conf, totp) => {
          await K.post('/api/storage/expand', { kind, name: nom, pairs: Object.entries(c.pairs), extend_volume: c.vol || null, confirm: conf, totp });
          K.toast('Agrandissement lancé : suivi dans le panneau de ' + nom + '.', 'ok'); K.refresh();
        });
      } }],
    });
  }

  /* ------------------------------------------------------------------ secours, cache SSD et journal */
  function auxDialog(kind, d, disks, desired) {
    const free = libres(disks, desired);
    const parId = Object.fromEntries(disks.filter((x) => x.byid).map((x) => [x.byid, x]));
    const roles = kind === 'md' ? [['spares', 'Disques de secours', 'Reconstruction automatique dès qu\'un disque tombe en panne.']]
      : [['spares', 'Disques de secours', 'Remplacent automatiquement un disque en panne (zpool spare).'],
        ['cache', 'Cache SSD en lecture (L2ARC)', 'Accélère les lectures répétées ; sa perte est sans danger.'],
        ['log', 'Journal SSD des écritures synchrones (SLOG)', 'NFS en sync, VM : 1 SSD, ou 2 en miroir (recommandé).']];
    const boxes = {};
    const blocs = roles.map(([k, titre, aide]) => {
      const cur = d[k] || [];
      const box = h('div', { class: 'checks' });
      for (const id of [...cur, ...free.map((x) => x.byid).filter((x) => !cur.includes(x))]) {
        const x = parId[id];
        box.append(h('label', { class: 'check' }, h('input', { type: 'checkbox', value: id, checked: cur.includes(id) }), K.icon('hard-drive', 'ico-sm'),
          h('span', {}, x ? label(x) + (x.rotational ? '' : ' · SSD') : K.short(id))));
      }
      boxes[k] = box;
      return h('div', {}, h('div', { class: 'label-upper' }, titre), h('div', { class: 'muted' }, aide), box);
    });
    K.modal((kind === 'md' ? 'Secours de ' : 'Secours et cache de ') + d.name, h('div', { class: 'form' }, blocs,
      free.length ? null : K.note('Aucun disque libre à ajouter.')),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Ajouter aux changements', kind: 'btn-primary', icon: 'list-checks', action: () => {
      const val = {};
      for (const [k] of roles) val[k] = [...boxes[k].querySelectorAll('input:checked')].map((i) => i.value);
      const vus = Object.values(val).flat();
      if (new Set(vus).size !== vus.length) { K.toast('Un disque ne peut avoir qu\'un rôle.', 'error'); return true; }
      if (val.log && val.log.length > 2) { K.toast('Journal : 2 disques au plus (miroir).', 'error'); return true; }
      return K.change((s) => { Object.assign((kind === 'md' ? s.raids : s.zpools).find((x) => x.name === d.name), val); },
        { label: (kind === 'md' ? 'secours de ' : 'secours / cache de ') + d.name, icon: 'hard-drive' });
    } }], { icon: 'hard-drive', tone: 'disks' });
  }

  /* ------------------------------------------------------------------ tâches planifiées */
  const quand = (j) => ({ daily: 'chaque jour', weekly: 'chaque ' + (JOURS.find((x) => x[0] === j.weekday) || [0, j.weekday])[1], monthly: 'le ' + j.day + ' du mois' })[j.schedule] + ' à ' + j.at;

  function jobDialog(desired, cur, preset) {
    const raids = (desired.raids || []).map((r) => ['md:' + r.name, 'RAID ' + r.name + ' (' + r.level + ')']);
    const pools = (desired.zpools || []).map((z) => ['zfs:' + z.name, 'pool ZFS ' + z.name]);
    if (!raids.length && !pools.length) { K.toast('Aucun RAID ni pool ZFS.', 'warn'); return; }
    const j = cur || { name: '', kind: preset && preset.kind === 'zfs' ? 'zfs-scrub' : 'md-check', target: preset ? preset.name : '', schedule: 'weekly', at: '02:00', weekday: 'Sun', day: 1, enabled: true };
    const tgtVal = j.target ? ((desired.raids || []).some((r) => r.name === j.target) ? 'md:' : 'zfs:') + j.target : (raids.concat(pools)[0] || [''])[0];
    const name = K.input({ value: j.name, spellcheck: 'false', disabled: !!cur });
    const tgt = K.select(raids.concat(pools), tgtVal);
    const kind = K.select([], j.kind);
    const sch = K.select([['daily', 'chaque jour'], ['weekly', 'chaque semaine'], ['monthly', 'chaque mois']], j.schedule);
    const at = K.input({ type: 'time', value: j.at });
    const wd = K.select(JOURS, j.weekday);
    const day = K.input({ type: 'number', min: 1, max: 28, value: j.day });
    const en = K.check('Active', j.enabled, {}, 'Désactivée : pas de minuterie, lancement à la main seulement.');
    const fWd = K.field('Jour de la semaine', wd), fDay = K.field('Jour du mois', day, '1 à 28');
    const syncKinds = () => {
      const t = tgt.value.split(':')[0];
      const opts = t === 'md' ? [['md-check', KINDS['md-check']], ['smart-long', KINDS['smart-long']]] : [['zfs-scrub', KINDS['zfs-scrub']], ['smart-long', KINDS['smart-long']]];
      const v = kind.value || j.kind;
      K.clear(kind); for (const [a, b] of opts) kind.append(h('option', { value: a, selected: a === v }, b));
      if (!opts.some((o) => o[0] === kind.value)) kind.value = opts[0][0];
      if (!name.value && !cur) name.value = (kind.value === 'md-check' ? 'verif-' : kind.value === 'zfs-scrub' ? 'scrub-' : 'smart-') + tgt.value.split(':')[1];
    };
    const syncSch = () => { fWd.hidden = sch.value !== 'weekly'; fDay.hidden = sch.value !== 'monthly'; };
    tgt.addEventListener('change', () => { if (!cur) name.value = ''; syncKinds(); });
    kind.addEventListener('change', () => { if (!cur) { name.value = ''; syncKinds(); } });
    sch.addEventListener('change', syncSch);
    syncKinds(); syncSch();
    K.modal(cur ? 'Modifier la tâche ' + cur.name : 'Nouvelle tâche planifiée', K.form(
      K.row(K.field('RAID ou pool', tgt), K.field('Type', kind)),
      K.note('Vérification RAID : relit toutes les copies et compte les différences (mismatch_cnt). Scrub ZFS : relit et répare grâce aux sommes de contrôle. SMART long : test de surface de chaque disque membre (sans objet sur disque virtuel).'),
      K.row(K.field('Fréquence', sch), K.field('Heure', at)), K.row(fWd, fDay),
      K.field('Nom', name, 'minuscules, chiffres, tirets'), en.el),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Ajouter aux changements', kind: 'btn-primary', icon: 'list-checks', action: () => {
      if (!/^[a-z][a-z0-9-]*$/.test(name.value)) { K.toast('Nom invalide (minuscules, chiffres, tirets ; commence par une lettre).', 'error'); return true; }
      const n = { name: name.value, kind: kind.value, target: tgt.value.split(':')[1], schedule: sch.value, at: at.value || '02:00', weekday: wd.value, day: +day.value || 1, enabled: en.input.checked };
      return K.change((s) => {
        s.storage_jobs = s.storage_jobs || [];
        const i = s.storage_jobs.findIndex((x) => x.name === n.name);
        if (!cur && i >= 0) { K.toast('Une tâche porte déjà ce nom.', 'error'); return false; }
        if (i >= 0) s.storage_jobs[i] = n; else s.storage_jobs.push(n);
      }, { label: (cur ? 'tâche modifiée ' : 'tâche ') + n.name, icon: 'calendar-clock' });
    } }], { icon: 'calendar-clock', tone: 'disks' });
  }

  async function runNow(j) {
    const r = await K.post('/api/storage/jobs/' + encodeURIComponent(j.name) + '/run');
    K.toast('Tâche ' + j.name + ' : ' + r.detail, r.state === 'error' ? 'error' : 'ok');
    K.refresh();
  }

  const runPill = (r) => {
    if (!r) return K.pill('jamais lancée', 'off');
    const [t, k] = ETATS[r.state] || [r.state, 'off'];
    return K.pill(t + (r.state === 'running' && r.percent !== undefined && r.percent !== null ? ' · ' + r.percent + ' %' : ''), k);
  };

  function jobsGroup(desired, jobs, admin) {
    const st = Object.fromEntries(((jobs && jobs.jobs) || []).map((j) => [j.name, j]));
    const id = (x) => x.name;
    const items = (desired.storage_jobs || []).map((x) => Object.assign({}, x, { _st: K.pendingOf('storage_jobs', id, x), _o: st[x.name] }))
      .concat(K.deletedOf('storage_jobs', id).map((x) => Object.assign({}, x, { _st: 'deleted' })));
    return { key: 'job', title: 'Tâches planifiées', icon: 'calendar-clock', items, id, cols: 3,
      empty: K.empty('calendar-clock', 'Aucune tâche planifiée', 'Vérification régulière d\'un RAID, scrub d\'un pool ZFS ou test SMART long des disques.',
        admin ? K.btn('Créer une tâche', () => jobDialog(desired), 'btn-primary', {}, 'plus') : null, true),
      row: (x) => ({ icon: 'calendar-clock', tone: 'disks', name: x.name, sub: KINDS[x.kind] + ' · ' + x.target, deleted: x._st === 'deleted',
        cols: [['Planning', x.enabled ? quand(x) : 'désactivée'], ['Prochaine', x._o && x._o.next ? K.date(x._o.next) : '—'], ['Dernière', x._o && x._o.last ? K.date(x._o.last.start) : '—']],
        end: [x._st ? K.pendingPill(x._st) : runPill(x._o && x._o.last)] }) };
  }

  function jobDetail(x, desired, jobs, admin) {
    const runs = ((jobs && jobs.runs) || []).filter((r) => r.job === x.name).slice(0, 12);
    return { icon: 'calendar-clock', tone: 'disks', title: x.name, sub: KINDS[x.kind] + ' · ' + x.target, status: [x._st ? K.pendingPill(x._st) : runPill(x._o && x._o.last)],
      body: [K.dsection('Planning', 'clock', K.kv([['Type', KINDS[x.kind]], ['Cible', x.target], ['Quand', x.enabled ? quand(x) : 'désactivée (lancement à la main)'],
        ['Prochaine exécution', x._o && x._o.next ? K.date(x._o.next) : '—'], ['Minuterie', h('span', { class: 'mono' }, 'kstore-job-' + x.name + '.timer')]])),
      K.dsection('Historique', 'history', runs.length ? K.table([{ label: 'Début', render: (r) => K.date(r.start) }, { label: 'Fin', render: (r) => (r.end ? K.date(r.end) : null) },
        { label: 'Résultat', render: runPill }, { label: 'Détail', key: 'detail' }], runs, { compact: true })
        : h('div', { class: 'muted' }, 'Pas encore lancée.')),
      x._o && x._o.last && ['error', 'warning'].includes(x._o.last.state) ? K.note('Dernière exécution : ' + x._o.last.detail, x._o.last.state === 'error' ? 'danger' : 'warn') : null],
      actions: admin && x._st !== 'deleted' ? [x._st !== 'new' ? K.btn('Lancer maintenant', () => runNow(x), '', {}, 'play') : null, K.btn('Modifier', () => jobDialog(desired, x), '', {}, 'pencil'),
        K.btn('Supprimer', () => K.change((s) => { s.storage_jobs = s.storage_jobs.filter((y) => y.name !== x.name); }, { label: 'suppression tâche ' + x.name, icon: 'trash-2' }), 'btn-danger', {}, 'trash-2')] : null };
  }

  /* ------------------------------------------------------------------ suivi : assistants et reconstructions */
  const OP_TYPE = { replace: 'Remplacement de disque', expand: 'Agrandissement' };
  const STEP = { pending: ['à faire', 'off'], running: ['en cours', 'info'], done: ['fait', 'ok'], failed: ['échec', 'danger'], cancelled: ['annulé', 'off'] };
  function opsSection(name, ops, admin) {
    const mine = (ops || []).filter((o) => o.target === name && (['running', 'pending', 'failed'].includes(o.state) || Date.now() / 1000 - o.updated < 86400));
    if (!mine.length) return null;
    return K.dsection('Assistants', 'refresh-ccw', mine.map((o) => h('div', { class: 'rel' }, K.icon(o.type === 'expand' ? 'circle-arrow-up' : 'refresh-ccw'),
      h('div', { class: 'r-main' }, OP_TYPE[o.type] + ' · ' + ({ running: 'en cours', done: 'terminé', failed: 'en échec', acknowledged: 'échec pris en compte' }[o.state] || o.state)
        + (o.phase === 'grow' || o.phase === 'grow-sync' ? ' · extension finale' : ''),
      h('div', { class: 'r-sub' }, o.steps.map((s) => h('div', {}, K.short(s.old) + ' → ' + K.short(s.new) + ' : ', K.pill(STEP[s.state][0], STEP[s.state][1]),
        s.state === 'running' && s.progress && s.progress.percent !== null && s.progress.percent !== undefined ? h('span', {}, ' ', K.bar(s.progress.percent), ' ' + s.progress.percent + ' %') : null))),
      o.error ? K.note(o.error, 'danger') : null,
      o.log && o.log.length ? h('div', { class: 'r-sub muted' }, o.log[o.log.length - 1].m) : null,
      admin && o.state === 'running' && o.steps.some((s) => s.state === 'pending') ? K.btn('Arrêter l\'enchaînement', async () => { await K.post('/api/storage/maintenance/' + o.id + '/cancel'); K.refresh(); }, 'btn-ghost', {}, 'circle-pause') : null,
      admin && o.state === 'failed' ? K.btn('Échec pris en compte', async () => { await K.post('/api/storage/maintenance/' + o.id + '/ack'); K.refresh(); }, 'btn-ghost', {}, 'check') : null))));
  }

  function syncSection(kind, o) {
    if (!o) return null;
    if (kind === 'md') {
      const p = o.progress || {};
      if (!p.action || p.action === 'idle') return null;
      return K.dsection('Synchronisation', 'activity', K.kv([['Action', { recover: 'reconstruction', resync: 'resynchronisation', check: 'vérification', repair: 'réparation', reshape: 'remodelage' }[p.action] || p.action],
        ['Avancement', p.percent !== null && p.percent !== undefined ? h('span', {}, K.bar(p.percent), ' ' + p.percent + ' %') : '—'], ['Vitesse', p.speed_kib ? K.bytes(p.speed_kib * 1024) + '/s' : '—']]));
    }
    const s = o.scan;
    if (!s || !s.function) return null;
    return K.dsection('Dernier ' + (s.function === 'RESILVER' ? 'resilver' : 'scrub'), 'activity', K.kv([['État', { SCANNING: 'en cours', FINISHED: 'terminé', CANCELED: 'annulé' }[s.state] || s.state],
      s.state === 'SCANNING' ? ['Avancement', h('span', {}, K.bar(s.percent || 0), ' ' + (s.percent || 0) + ' %')] : ['Fin', s.end ? K.date(s.end) : '—'], ['Erreurs', String(s.errors || 0)]]));
  }

  /* membres avec état (ZFS : erreurs de lecture / écriture / somme de contrôle) */
  function membersSection(kind, d, o, disks) {
    const ms = membres(kind, d, o, disks);
    const aux = kind === 'md' ? [['spares', 'secours']] : [['spares', 'secours'], ['cache', 'cache SSD'], ['log', 'journal SSD']];
    return K.dsection('Disques', 'hard-drive', ms.map((m) => K.rel('hard-drive', h('span', { class: 'mono' }, K.short(m.id)),
      h('span', {}, K.pill(m.state, etatKind(m.state)), m.disk ? ' ' + K.bytes(m.disk.size) : '', m.errors ? ' · ' + m.errors + ' erreur(s)' : ''))),
    aux.map(([k, t]) => (d[k] || []).map((id) => K.rel(k === 'spares' ? 'circle-dot' : 'zap', h('span', { class: 'mono' }, K.short(id)),
      h('span', {}, t, o && !((o[k] || []).includes(id)) && !(o.disks || []).includes(id) ? ' · à ajouter' : o && (o.disks || []).includes(id) && k === 'spares' ? ' · en service' : '')))));
  }

  K.entretien = { replaceWizard, expandWizard, auxDialog, jobDialog, jobsGroup, jobDetail, opsSection, syncSection, membersSection, KINDS };
})();
