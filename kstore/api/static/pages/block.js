/* kstore — partages bloc : cibles iSCSI (LIO, CHAP) et sous-systèmes NVMe/TCP. Liste + détail, assistant de création
   et de modification. Les secrets CHAP sont envoyés au moteur (POST /api/secrets/chap) avant l'ajout au brouillon :
   l'état désiré ne contient que leur référence. */
'use strict';
(function () {
  const { h } = K;
  const blockVolumes = (d) => (d.volumes || []).filter((v) => v.fs === 'none');
  const defaultIqn = () => 'iqn.2026-11.lan.kstore:' + ((K.setup && K.setup.hostname) || 'kstore') + '-';
  const defaultNqn = () => 'nqn.2026-11.lan.kstore:' + ((K.setup && K.setup.hostname) || 'kstore') + '-';
  const AUTH = { none: 'aucune', chap: 'CHAP', mutual: 'CHAP mutuel' };

  function secretRef(iqn, suffix) {
    const base = iqn.split(':').pop().toLowerCase().replace(/[^a-z0-9-]/g, '-').replace(/^[^a-z]+/, '');
    return ('chap-' + (base || 'cible')).slice(0, 50) + '-' + suffix;
  }

  function volChecks(vols, numOf, prefix) {
    const box = h('div', { class: 'checks' });
    if (!vols.length) box.append(h('span', { class: 'muted' }, 'Aucun volume bloc : créer un volume sans système de fichiers (page Volumes).'));
    for (const v of vols) box.append(h('label', { class: 'check' }, h('input', { type: 'checkbox', value: v.name, checked: v.name in numOf }),
      h('span', {}, K.icon('box', 'ico-sm'), ' ', v.name, ' · ', v.size_gib ? v.size_gib + ' Gio' : '', v.name in numOf ? ' (' + prefix + ' ' + numOf[v.name] + ')' : '')));
    box.val = () => [...box.querySelectorAll('input:checked')].map((i) => i.value);
    return box;
  }

  /* ------------------------------------------------------------------ iSCSI */
  function iscsiSteps(desired, cur) {
    const t = cur || { iqn: defaultIqn(), portals: ['0.0.0.0'], port: 3260, auth: 'chap', chap_user: '', luns: [], acls: [] };
    const iqn = K.input({ value: t.iqn, disabled: !!cur, spellcheck: 'false', class: 'input mono' });
    const portals = K.input({ value: (t.portals || []).join(', ') });
    const port = K.input({ type: 'number', value: t.port || 3260 });
    const lunOf = {};
    for (const l of t.luns || []) lunOf[l.volume] = l.lun;
    const luns = volChecks(blockVolumes(desired), lunOf, 'LUN');
    const aclArea = h('textarea', { class: 'input', rows: 4, spellcheck: 'false', 'aria-label': 'IQN des initiateurs, un par ligne' }, (t.acls || []).map((a) => a.initiator).join('\n'));
    let auth = t.auth;
    const cu = K.input({ value: t.chap_user || '', autocomplete: 'off' });
    const cs = K.input({ type: 'password', autocomplete: 'new-password' });
    const mu = K.input({ value: t.mutual_user || '', autocomplete: 'off' });
    const ms = K.input({ type: 'password', autocomplete: 'new-password' });
    const chapBox = K.row(K.field('Utilisateur CHAP (initiateur)', cu), K.field('Secret CHAP', cs, cur && t.chap_secret ? 'vide = conserver le secret actuel ; 12 à 16 caractères' : '12 à 16 caractères'));
    const mutCheck = K.check('CHAP mutuel (la cible s\'authentifie aussi auprès de l\'initiateur)', auth === 'mutual');
    const mutBox = K.row(K.field('Utilisateur CHAP de la cible', mu), K.field('Secret CHAP de la cible', ms, '12 à 16 caractères, différent du secret initiateur'));
    const authChoice = K.choices([
      { value: 'chap', icon: 'key-round', tone: 'block', title: 'CHAP', text: 'Recommandé : l\'initiateur présente un secret.' },
      { value: 'none', icon: 'lock', tone: 'block', title: 'Aucune', text: 'Accès par la seule liste d\'initiateurs.' }], auth === 'none' ? 'none' : 'chap', () => sync());
    const sync = () => { const a = authChoice.val(); chapBox.hidden = a === 'none'; mutAdv.hidden = a === 'none'; mutBox.hidden = !mutCheck.input.checked; };
    const mutAdv = K.advanced('CHAP mutuel', mutCheck.el, mutBox);
    mutCheck.input.addEventListener('change', sync);
    const nodeId = K.form(K.field('IQN', iqn, cur ? 'L\'IQN d\'une cible existante ne se modifie pas.' : 'Nom unique de la cible ; compléter le suffixe (ex. …-vmware).'),
      K.field('LUN (volumes bloc)', luns, 'Chaque volume coché devient une LUN ; les numéros existants sont conservés.'),
      K.advanced('Portails réseau', K.row(K.field('Portails (adresses IP)', portals, '0.0.0.0 = toutes les adresses'), K.field('Port', port))));
    const nodeAcc = K.form(K.field('Initiateurs autorisés (un IQN par ligne)', aclArea, 'Chaque initiateur voit toutes les LUN de la cible. Liste vide = aucun accès.'),
      K.field('Authentification', authChoice), chapBox, mutAdv);
    setTimeout(sync, 0);
    const value = () => {
      const a = authChoice.val() === 'none' ? 'none' : (mutCheck.input.checked ? 'mutual' : 'chap');
      return { name: iqn.value.trim(), a };
    };
    return {
      steps: [
        { title: 'Cible et LUN', lead: 'Nom de la cible et volumes bloc publiés.', render: () => nodeId,
          collect: (c, back) => { if (back) return; if (!/^iqn\.\d{4}-\d{2}\.[^:]+:.+[^-]$/.test(iqn.value.trim())) return 'IQN invalide ou suffixe manquant (ex. iqn.2026-11.lan.kstore:kstore-vmware).'; } },
        { title: 'Accès', lead: 'Initiateurs autorisés et authentification.', render: () => nodeAcc,
          collect: (c, back) => {
            if (back) return;
            const { a } = value();
            if (a !== 'none' && !cu.value.trim()) return 'Utilisateur CHAP requis.';
            if (a !== 'none' && !cs.value && !t.chap_secret) return 'Secret CHAP requis.';
            if (a !== 'none' && cs.value && (cs.value.length < 12 || cs.value.length > 16)) return 'Secret CHAP : 12 à 16 caractères.';
            if (a === 'mutual' && !ms.value && !t.mutual_secret) return 'Secret CHAP de la cible requis.';
          } },
        { title: 'Récapitulatif', lead: 'La cible est ajoutée aux changements en attente. Les secrets saisis sont transmis au moteur à cette étape, jamais stockés par l\'interface.', render: () => {
          const { name, a } = value();
          return K.summary([['Type', K.pill('Cible iSCSI', 'acc', 'target')], ['IQN', h('code', {}, name)],
            ['LUN', luns.val().length ? h('div', {}, luns.val().map((v) => h('div', {}, K.icon('box', 'ico-sm'), ' ', v, v in lunOf ? ' (LUN ' + lunOf[v] + ')' : ' (nouvelle LUN)'))) : K.pill('aucune LUN', 'warn')],
            ['Initiateurs', K.lines(aclArea.value).length ? h('div', {}, K.lines(aclArea.value).map((i) => h('div', { class: 'mono' }, i))) : K.pill('aucun : aucun accès', 'warn')],
            ['Authentification', AUTH[a] + (a !== 'none' ? ' · utilisateur ' + cu.value.trim() : '')],
            ['Portails', K.lines(portals.value).map((p) => p + ':' + port.value).join(', ')]]);
        } }],
      finish: K.finishPending(async (c, now) => {
        const { name, a } = value();
        const refC = t.chap_secret || secretRef(name, 'i'), refM = t.mutual_secret || secretRef(name, 'c');
        if (a !== 'none' && cs.value) await K.post('/api/secrets/chap', { ref: refC, value: cs.value });
        if (a === 'mutual' && ms.value) await K.post('/api/secrets/chap', { ref: refM, value: ms.value });
        const chosen = luns.val();
        const used = new Set(Object.values(lunOf));
        let next = 0;
        const ll = chosen.map((v) => {
          if (v in lunOf) return { lun: lunOf[v], volume: v };
          while (used.has(next)) next++;
          used.add(next); return { lun: next, volume: v };
        });
        const all = ll.map((l) => l.lun);
        const n = { iqn: name, portals: K.lines(portals.value), port: +port.value, auth: a, luns: ll,
          acls: K.lines(aclArea.value).map((i) => ({ initiator: i, luns: all })) };
        if (a !== 'none') { n.chap_user = cu.value.trim(); n.chap_secret = refC; }
        if (a === 'mutual') { n.mutual_user = mu.value.trim(); n.mutual_secret = refM; }
        K.change((d) => {
          const i = d.iscsi_targets.findIndex((x) => x.iqn === name);
          if (i >= 0) d.iscsi_targets[i] = n; else d.iscsi_targets.push(n);
        }, { label: (cur ? 'Cible iSCSI modifiée : ' : 'Nouvelle cible iSCSI : ') + name.split(':').pop(), icon: 'target', now }).catch(K.err);
      }),
    };
  }

  /* ------------------------------------------------------------------ NVMe/TCP */
  function nvmeSteps(desired, cur) {
    const s = cur || { nqn: defaultNqn(), address: '0.0.0.0', port: 4420, namespaces: [], hosts: [] };
    const nqn = K.input({ value: s.nqn, disabled: !!cur, spellcheck: 'false', class: 'input mono' });
    const addr = K.input({ value: s.address });
    const port = K.input({ type: 'number', value: s.port });
    const nsOf = {};
    for (const n of s.namespaces) nsOf[n.volume] = n.nsid;
    const box = volChecks(blockVolumes(desired), nsOf, 'ns');
    const hosts = h('textarea', { class: 'input', rows: 3, spellcheck: 'false', 'aria-label': 'NQN des hôtes, un par ligne' }, s.hosts.join('\n'));
    const node = K.form(K.note('NVMe/TCP : option sans authentification DH-HMAC-CHAP ; restreindre par NQN d\'hôte et réseau de stockage dédié.', 'warn'),
      K.field('NQN', nqn, cur ? 'Le NQN d\'un sous-système existant ne se modifie pas.' : 'Compléter le suffixe.'),
      K.field('Namespaces (volumes bloc)', box), K.field('Hôtes autorisés (un NQN par ligne)', hosts),
      K.advanced('Écoute réseau', K.row(K.field('Adresse d\'écoute', addr, '0.0.0.0 = toutes'), K.field('Port', port))));
    const build = () => {
      const chosen = box.val();
      const used = new Set(Object.values(nsOf)); let next = 1;
      const namespaces = chosen.map((v) => { if (v in nsOf) return { nsid: nsOf[v], volume: v }; while (used.has(next)) next++; used.add(next); return { nsid: next, volume: v }; });
      return { nqn: nqn.value.trim(), address: addr.value.trim(), port: +port.value, namespaces, hosts: K.lines(hosts.value) };
    };
    return {
      steps: [
        { title: 'Sous-système', lead: 'Nom, namespaces et hôtes autorisés.', render: () => node,
          collect: (c, back) => { if (back) return; if (!/^nqn\.\d{4}-\d{2}\.[^:]+:.+[^-]$/.test(nqn.value.trim())) return 'NQN invalide ou suffixe manquant.'; } },
        { title: 'Récapitulatif', lead: 'Le sous-système est ajouté aux changements en attente.', render: (c) => {
          const n = c.result = build();
          return K.summary([['Type', K.pill('Sous-système NVMe/TCP', 'acc', 'zap')], ['NQN', h('code', {}, n.nqn)],
            ['Namespaces', n.namespaces.length ? h('div', {}, n.namespaces.map((x) => h('div', {}, K.icon('box', 'ico-sm'), ' ns ' + x.nsid + ' → ' + x.volume))) : K.pill('aucun', 'warn')],
            ['Hôtes', n.hosts.length ? h('div', {}, n.hosts.map((x) => h('div', { class: 'mono' }, x))) : K.pill('aucun', 'warn')], ['Écoute', n.address + ':' + n.port]]);
        } }],
      finish: K.finishPending((c, now) => {
        const n = c.result;
        K.change((d) => {
          const i = d.nvme_subsystems.findIndex((x) => x.nqn === n.nqn);
          if (i >= 0) d.nvme_subsystems[i] = n; else d.nvme_subsystems.push(n);
        }, { label: (cur ? 'NVMe/TCP modifié : ' : 'Nouveau sous-système NVMe/TCP : ') + n.nqn.split(':').pop(), icon: 'zap', now }).catch(K.err);
      }),
    };
  }

  function newTarget(desired, type) {
    if (!blockVolumes(desired).length) { K.toast('Créer d\'abord un volume sans système de fichiers (« aucun (LUN bloc) ») dans la page Volumes.', 'warn'); return; }
    const ctx = { type: type || 'iscsi' };
    const si = iscsiSteps(desired, null), sn = nvmeSteps(desired, null);
    const steps = [];
    const choix = K.choices([
      { value: 'iscsi', icon: 'target', tone: 'block', title: 'Cible iSCSI', text: 'VMware, Hyper-V, Linux : LUN par cible, CHAP.' },
      { value: 'nvme', icon: 'zap', tone: 'block', title: 'NVMe/TCP', text: 'Faible latence sur réseau de stockage dédié ; sans authentification.' }], ctx.type, (v) => { ctx.type = v; });
    steps.push({ title: 'Type', lead: 'Quel protocole bloc publier ?', render: () => choix,
      collect: (c, back) => { if (!back) steps.splice(1, steps.length - 1, ...(c.type === 'iscsi' ? si : sn).steps); } }, ...si.steps);
    K.wizard({ title: 'Nouvelle cible', icon: 'target', tone: 'block', ctx, steps,
      finish: [0, 1].map((k) => ({ label: si.finish[k].label, kind: si.finish[k].kind, icon: si.finish[k].icon,
        action: (c) => (c.type === 'iscsi' ? si : sn).finish[k].action(c) })) });
  }

  /* ------------------------------------------------------------------ page */
  K.pages.block = {
    title: 'iSCSI / NVMe',
    async render(el) {
      const [desired, obs] = await Promise.all([K.state(), K.get('/api/observe')]);
      const admin = K.can('admin');
      const real = (obs.iscsi && obs.iscsi.targets) || {};
      const realNv = {};
      for (const s of (obs.nvme && obs.nvme.subsystems) || []) realNv[s.nqn] = s;
      const tId = (t) => t.iqn, nId = (s) => s.nqn;
      const targets = (desired.iscsi_targets || []).slice(), subs = (desired.nvme_subsystems || []).slice();
      for (const x of K.deletedOf('iscsi_targets', tId)) targets.push(Object.assign({ _deleted: true }, x));
      for (const x of K.deletedOf('nvme_subsystems', nId)) subs.push(Object.assign({ _deleted: true }, x));
      const hasVol = blockVolumes(desired).length > 0;
      const sessions = Object.values(real).reduce((a, t) => a + (t.sessions || 0), 0);
      const vsize = (name) => { const v = (desired.volumes || []).find((x) => x.name === name); return v && v.size_gib ? v.size_gib + ' Gio' : ''; };

      el.append(K.pageHead('iSCSI / NVMe', 'Volumes bloc publiés aux hyperviseurs et serveurs : LIO (iSCSI) et NVMe/TCP.',
        admin ? [K.btn('Nouvelle cible', () => newTarget(desired), 'btn-primary', {}, 'plus')] : null, {
          stats: [['target', String((desired.iscsi_targets || []).length), (desired.iscsi_targets || []).length > 1 ? 'cibles iSCSI' : 'cible iSCSI'], ['zap', String((desired.nvme_subsystems || []).length), (desired.nvme_subsystems || []).length > 1 ? 'sous-systèmes NVMe/TCP' : 'sous-système NVMe/TCP'],
            ['box', String(blockVolumes(desired).length), blockVolumes(desired).length > 1 ? 'volumes bloc' : 'volume bloc'], ['activity', String(sessions), sessions > 1 ? 'sessions iSCSI' : 'session iSCSI']] }));
      if (obs.iscsi && !obs.iscsi.available) el.append(K.note('rtslib indisponible : iSCSI non opérationnel sur cette machine.', 'danger'));

      if (!hasVol && !targets.length && !subs.length) {
        el.append(h('section', { class: 'card' }, K.empty('box', 'Aucun volume bloc', 'Une cible publie des volumes sans système de fichiers (LUN). Créez d\'abord un volume de type « bloc ».',
          h('a', { class: 'btn btn-primary', href: '#/volumes' }, K.icon('database'), 'Aller aux volumes'))));
        return;
      }
      const tSt = (t) => t._deleted ? 'deleted' : K.pendingOf('iscsi_targets', tId, t);
      const nSt = (s) => s._deleted ? 'deleted' : K.pendingOf('nvme_subsystems', nId, s);

      K.master(el, {
        filters: [
          { key: 'iscsi', label: 'iSCSI', icon: 'target', test: (it, g) => g.key === 'iscsi' },
          { key: 'nvme', label: 'NVMe/TCP', icon: 'zap', test: (it, g) => g.key === 'nvme' },
          { key: 'noauth', label: 'Sans authentification', icon: 'lock', test: (it, g) => g.key === 'nvme' || it.auth === 'none' }],
        groups: [
          { key: 'iscsi', title: 'Cibles iSCSI', icon: 'target', items: targets, id: tId, cols: 3,
            actions: null,   // création par le bouton du haut de la page (2026-12-20)
            empty: K.empty('target', 'Aucune cible iSCSI', 'Publiez des volumes bloc vers VMware, Hyper-V ou Linux, protégés par CHAP.',
              admin && hasVol ? K.btn('Créer une cible iSCSI', () => newTarget(desired, 'iscsi'), 'btn-primary', {}, 'plus') : null, true),
            row: (t) => {
              const r = real[t.iqn], st = tSt(t);
              return { icon: 'target', tone: 'block', name: t.iqn.split(':').pop(), sub: t.iqn, deleted: t._deleted,
                cols: [['LUN', t.luns.map((l) => l.lun + '→' + l.volume).join(', ')], ['Initiateurs', String(t.acls.length)], ['Auth.', AUTH[t.auth]]],
                end: [K.pendingPill(st), !st ? (r ? K.pill(K.plural(r.sessions, 'session'), r.enabled ? (r.sessions ? 'ok' : 'off') : 'danger', r.enabled ? 'circle-dot' : 'circle-x') : K.pill('absente', 'danger')) : null,
                  t.auth === 'none' ? K.pill('sans CHAP', 'warn') : null] };
            } },
          { key: 'nvme', title: 'Sous-systèmes NVMe/TCP', icon: 'zap', items: subs, id: nId, cols: 3,
            actions: null,   // création par le bouton du haut de la page (2026-12-20)
            empty: K.empty('zap', 'Aucun sous-système NVMe/TCP', 'Option à faible latence, sur un réseau de stockage dédié.',
              admin && hasVol ? K.btn('Créer un sous-système', () => newTarget(desired, 'nvme'), '', {}, 'plus') : null, true),
            row: (s) => {
              const st = nSt(s);
              return { icon: 'zap', tone: 'block', name: s.nqn.split(':').pop(), sub: s.nqn, deleted: s._deleted,
                cols: [['Namespaces', s.namespaces.map((n) => n.nsid + '→' + n.volume).join(', ')], ['Hôtes', String(s.hosts.length)], ['Écoute', s.address + ':' + s.port]],
                end: [K.pendingPill(st), !st ? (realNv[s.nqn] ? K.pill('actif', 'ok') : K.pill('absent', 'danger')) : null] };
            } }],
        detail: (it, g) => {
          if (g.key === 'iscsi') {
            const t = it, r = real[t.iqn], st = tSt(t);
            return { icon: 'target', tone: 'block', title: t.iqn.split(':').pop(), sub: 'Cible iSCSI · ' + t.iqn,
              status: [K.pendingPill(st), !st ? (r ? K.pill(r.enabled ? 'active' : 'désactivée', r.enabled ? 'ok' : 'danger') : K.pill('absente', 'danger')) : null,
                K.pill(AUTH[t.auth], t.auth === 'none' ? 'warn' : 'ok', 'key-round')],
              body: [
                K.dsection('LUN', 'box', t.luns.length ? t.luns.map((l) => K.rel('box', 'LUN ' + l.lun + ' → ' + l.volume, vsize(l.volume), '#/volumes')) : K.note('Aucune LUN.', 'warn')),
                K.dsection('Initiateurs autorisés', 'monitor', t.acls.length ? t.acls.map((a) => {
                  const ra = r && r.acls && r.acls[a.initiator];
                  return K.rel('monitor', h('span', { class: 'mono' }, a.initiator), h('span', { class: 'btn-row' },
                    K.pill(ra && ra.session ? 'connecté' : 'non connecté', ra && ra.session ? 'ok' : 'off'), K.pill('LUN ' + (a.luns || []).join(', '), 'off', false)));
                }) : K.note('Aucun initiateur : aucun accès.', 'warn')),
                K.dsection('Réseau et authentification', 'network', K.kv([['Portails', h('span', { class: 'mono' }, t.portals.map((p) => p + ':' + t.port).join(', '))],
                  ['Portails actifs', r ? h('span', { class: 'mono' }, (r.portals || []).join(', ')) : null], ['Authentification', AUTH[t.auth]],
                  ['Utilisateur CHAP', t.chap_user], t.auth === 'mutual' ? ['CHAP de la cible', t.mutual_user] : null, ['Sessions', r ? String(r.sessions) : null]]))],
              actions: admin && !t._deleted ? [K.btn('Modifier', () => { const s = iscsiSteps(desired, t); K.wizard({ title: 'Modifier la cible', icon: 'target', tone: 'block', steps: s.steps, finish: s.finish }); }, '', {}, 'pencil'),
                K.btn('Supprimer', () => K.change((d) => { d.iscsi_targets = d.iscsi_targets.filter((x) => x.iqn !== t.iqn); }, { label: 'Supprimer la cible ' + t.iqn.split(':').pop(), icon: 'trash-2' }), 'btn-danger', {}, 'trash-2')] : null };
          }
          const s = it, st = nSt(s);
          return { icon: 'zap', tone: 'block', title: s.nqn.split(':').pop(), sub: 'NVMe/TCP · ' + s.nqn,
            status: [K.pendingPill(st), !st ? (realNv[s.nqn] ? K.pill('actif', 'ok') : K.pill('absent', 'danger')) : null, K.pill('sans authentification', 'warn')],
            body: [
              K.dsection('Namespaces', 'box', s.namespaces.length ? s.namespaces.map((n) => K.rel('box', 'ns ' + n.nsid + ' → ' + n.volume, vsize(n.volume), '#/volumes')) : K.note('Aucun namespace.', 'warn')),
              K.dsection('Hôtes autorisés', 'monitor', s.hosts.length ? s.hosts.map((x) => K.rel('monitor', h('span', { class: 'mono' }, x))) : K.note('Aucun hôte.', 'warn')),
              K.dsection('Écoute', 'network', K.kv([['Adresse', h('span', { class: 'mono' }, s.address + ':' + s.port)]]))],
            actions: admin && !s._deleted ? [K.btn('Modifier', () => { const x = nvmeSteps(desired, s); K.wizard({ title: 'Modifier le sous-système', icon: 'zap', tone: 'block', steps: x.steps, finish: x.finish }); }, '', {}, 'pencil'),
              K.btn('Supprimer', () => K.change((d) => { d.nvme_subsystems = d.nvme_subsystems.filter((x) => x.nqn !== s.nqn); }, { label: 'Supprimer NVMe/TCP ' + s.nqn.split(':').pop(), icon: 'trash-2' }), 'btn-danger', {}, 'trash-2')] : null };
        },
      });
    }
  };
})();
