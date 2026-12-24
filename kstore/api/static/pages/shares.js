/* kstore — partages NFS et SMB : liste d'objets + détail, assistant de création/modification (SMB : ACL, options ;
   NFS : clients), réglages des services (globaux SMB/NFS), sessions actives. Les quotas sont dans la page Volumes. */
'use strict';
(function () {
  const { h } = K;
  const fsVolumes = (d) => (d.volumes || []).filter((v) => v.fs !== 'none');
  const PERM = { full: 'Contrôle total', change: 'Modification', read: 'Lecture' };
  const smbId = (s) => s.name;
  const nfsId = (e) => e.volume + ':' + (e.subpath || '');
  const pathOf = (x) => '/srv/kstore/' + x.volume + (x.subpath ? '/' + x.subpath : '');
  const host = () => (K.setup && K.setup.hostname) || 'kstore';

  /* éditeur de liste de lignes (clients NFS, ACL SMB) */
  function rowsEditor(rows, makeRow, emptyRow, addLabel) {
    const box = h('div', { class: 'liste-edit' });
    const lignes = [];
    const list = h('div', { class: 'liste-edit' });
    const add = (r) => {
      const ctl = makeRow(r);
      const ligne = h('div', { class: 'ligne' }, ctl.els, h('button', { class: 'btn btn-sm btn-icon btn-danger', type: 'button', title: 'Retirer cette ligne', 'aria-label': 'Retirer cette ligne', onclick: () => {
        ligne.remove(); lignes.splice(lignes.indexOf(ctl), 1);
      } }, K.icon('x')));
      lignes.push(ctl); list.append(ligne);
    };
    box.append(list, h('div', {}, h('button', { class: 'btn btn-sm', type: 'button', onclick: () => add(emptyRow()) }, K.icon('plus'), addLabel)));
    rows.forEach(add);
    box.val = () => lignes.map((c) => c.val()).filter(Boolean);
    return box;
  }

  /* principaux pour l'autocomplétion des ACL */
  let dlSeq = 0;
  function principalInput(value) {
    const id = 'dl-princ-' + (++dlSeq);
    const dl = h('datalist', { id });
    const inp = K.input({ value: value || '', list: id, autocomplete: 'off', spellcheck: 'false', 'aria-label': 'utilisateur ou groupe (ex. EXEMPLE\\dl-stockage-rw)' });
    let t = null;
    inp.addEventListener('input', () => {
      clearTimeout(t);
      t = setTimeout(async () => {
        try {
          const r = await K.get('/api/principals?q=' + encodeURIComponent(inp.value.split('\\').pop()));
          K.clear(dl).append(...r.map((p) => h('option', { value: p.principal }, p.source === 'ad' ? 'AD' : 'local')));
        } catch (_) { /* complétion seulement */ }
      }, 250);
    });
    return { inp, dl };
  }

  /* ------------------------------------------------------------------ assistant SMB */
  function smbSteps(desired, cur, ctx) {
    const vols = fsVolumes(desired);
    const s = cur || { name: '', volume: vols[0].name, subpath: '', comment: '', browseable: true, read_only: false, abe: true, shadow_copy: false,
      recycle: false, audit: false, guest_ok: false, acl: [{ principal: '', kind: 'group', perm: 'change' }] };
    const name = K.input({ value: s.name, disabled: !!cur, spellcheck: 'false' });
    const vol = K.select(vols.map((v) => [v.name, v.name + ' · ' + v.fs + (v.acl_master === 'smb' ? ' · ACL SMB' : ' · ACL POSIX')]), s.volume);
    const sub = K.input({ value: s.subpath || '', spellcheck: 'false' });
    const comment = K.input({ value: s.comment || '' });
    const acl = rowsEditor(s.acl || [], (a) => {
      const p = principalInput(a.principal);
      const kind = K.select([['group', 'groupe'], ['user', 'utilisateur']], a.kind || 'group', { 'aria-label': 'type' });
      const perm = K.select([['full', 'Contrôle total'], ['change', 'Modification'], ['read', 'Lecture']], a.perm || 'change', { 'aria-label': 'droit' });
      return { els: [p.inp, p.dl, kind, perm], val: () => p.inp.value.trim() ? { principal: p.inp.value.trim(), kind: kind.value, perm: perm.value } : null };
    }, () => ({ principal: '', kind: 'group', perm: 'change' }), 'Ajouter une entrée');
    const aclNote = h('div');
    const volObj = () => vols.find((v) => v.name === vol.value) || {};
    const syncNote = () => K.clear(aclNote).append(K.note(volObj().acl_master === 'smb'
      ? 'Volume au maître SMB : les droits sont posés en ACL NT (gérables aussi depuis l\'explorateur Windows).'
      : 'Volume au maître POSIX : les droits sont posés en ACL POSIX (setfacl) ; Windows les voit en lecture.'));
    vol.addEventListener('change', syncNote); syncNote();
    const opts = [['browseable', 'Visible dans le voisinage réseau', ''], ['read_only', 'Lecture seule', 'Personne ne peut écrire, quels que soient les droits.'],
      ['abe', 'Énumération selon les droits (ABE)', 'Chacun ne voit que les dossiers auxquels il a accès.'],
      ['shadow_copy', 'Versions précédentes', 'Expose les snapshots du volume dans l\'onglet « Versions précédentes » de Windows.'],
      ['recycle', 'Corbeille (.corbeille)', 'Les fichiers supprimés par le réseau vont dans .corbeille/<utilisateur> à la racine du partage, au lieu d\'être effacés.'], ['audit', 'Audit des accès (full_audit)', 'Journalise ouvertures, écritures et suppressions.'],
      ['guest_ok', 'Accès invité', 'Accès sans mot de passe : à éviter.']];
    const opt = {};
    const optEls = opts.map(([k, l, hint]) => { const c = K.check(l, !!s[k], {}, hint || null); opt[k] = c.input; return c.el; });
    // corbeille : rétention (purge quotidienne), exclusions, taille maximale
    const recDays = K.input({ type: 'number', min: 0, max: 3650, value: s.recycle_days ?? 30, 'aria-label': 'rétention en jours' });
    const recExcl = K.input({ value: (s.recycle_exclude ?? ['*.tmp', '~$*', '.~lock.*', '*.swp']).join(', '), spellcheck: 'false' });
    const recExclDir = K.input({ value: (s.recycle_exclude_dir || []).join(', '), spellcheck: 'false' });
    const recMax = K.input({ type: 'number', min: 0, max: 1048576, value: s.recycle_maxsize_mib || 0, 'aria-label': 'taille maximale en Mio' });
    const recBox = h('div', { class: 'form' }, K.row(K.field('Rétention (jours)', recDays, '0 = jamais purgée ; purge chaque nuit des fichiers supprimés depuis plus longtemps.'),
      K.field('Taille maximale (Mio)', recMax, 'Fichiers plus gros supprimés directement ; 0 = sans limite.')),
    K.row(K.field('Fichiers exclus', recExcl, 'Motifs séparés par des virgules (* et ?), supprimés directement.'),
      K.field('Dossiers exclus', recExclDir, 'Motifs de dossiers dont les fichiers ne passent pas par la corbeille.')));
    const syncRec = () => { recBox.hidden = !opt.recycle.checked; };
    opt.recycle.addEventListener('change', syncRec); syncRec();
    const snapWarn = h('div');
    const syncSnap = () => K.clear(snapWarn).append(opt.shadow_copy.checked && !(desired.snapshot_policies || []).some((p) => p.volume === vol.value)
      ? K.note('Aucune politique de snapshots sur ce volume : « Versions précédentes » restera vide.', 'warn') : '');
    opt.shadow_copy.addEventListener('change', syncSnap); vol.addEventListener('change', syncSnap); syncSnap();
    const nodeLoc = K.form(K.row(K.field('Nom du partage', name, cur ? 'Le nom d\'un partage existant ne se modifie pas.' : 'Nom visible des clients : \\\\' + host() + '\\<nom>'),
      K.field('Commentaire', comment, 'facultatif')),
    K.row(K.field('Volume', vol), K.field('Sous-dossier', sub, 'vide = racine du volume ; créé s\'il n\'existe pas')));
    const nodeAcl = K.form(K.field('Droits (ACL)', acl, 'Groupes AD (ex. EXEMPLE\\dl-stockage-rw) ou comptes locaux. Les droits sont posés sur le dossier, pas seulement sur le partage.'), aclNote);
    const nodeOpt = K.form(h('div', { class: 'checks-col' }, optEls.slice(0, 3)), snapWarn, K.advanced('Options avancées', optEls.slice(3, 5), recBox, optEls.slice(5)));
    const motifs = (inp) => K.lines(inp.value);
    const build = () => {
      const n = { name: name.value.trim(), volume: vol.value, subpath: sub.value.trim(), comment: comment.value, acl: acl.val() };
      for (const [k] of opts) n[k] = opt[k].checked;
      n.recycle_days = parseInt(recDays.value, 10) || 0;
      n.recycle_exclude = motifs(recExcl);
      n.recycle_exclude_dir = motifs(recExclDir);
      n.recycle_maxsize_mib = parseInt(recMax.value, 10) || 0;
      return n;
    };
    return [
      { title: 'Emplacement', lead: 'Nom du partage et dossier publié.', render: () => nodeLoc,
        collect: (c, back) => { if (back) return; if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/.test(name.value.trim())) return 'Nom du partage : lettres, chiffres, point, tiret, souligné.'; } },
      { title: 'Droits', lead: 'Qui peut accéder au partage et avec quel droit.', render: () => nodeAcl },
      { title: 'Options', lead: 'Les réglages courants sont proposés ; le reste est replié.', render: () => nodeOpt,
        collect: (c, back) => {
          if (back || !opt.recycle.checked) return;
          const bad = [...motifs(recExcl), ...motifs(recExclDir)].find((m) => !/^[A-Za-z0-9*?._~$#@+-]{1,64}$/.test(m));
          if (bad) return K.t('Motif « {m} » : lettres, chiffres et * ? . _ ~ $ # @ + - seulement.', { m: bad });
        } },
      { title: 'Récapitulatif', lead: 'Le partage est ajouté aux changements en attente ; rien n\'est appliqué avant l\'aperçu du plan.', render: (c) => {
        const n = c.result = build();
        return K.summary([['Type', K.pill('Partage SMB', 'acc', 'share-2')], ['Nom', h('code', {}, '\\\\' + host() + '\\' + n.name)], ['Dossier', h('code', {}, pathOf(n))],
          ['Commentaire', n.comment], ['Droits', n.acl.length ? h('div', {}, n.acl.map((a) => h('div', {}, K.icon(a.kind === 'user' ? 'user' : 'users', 'ico-sm'), ' ', a.principal, ' : ', PERM[a.perm]))) : K.pill('aucune entrée : personne n\'a accès', 'warn')],
          ['Options', h('div', { class: 'btn-row' }, opts.filter(([k]) => n[k]).map(([, l]) => K.pill(l, 'off', false)))]]);
      } },
    ];
  }

  function smbFinish(cur) {
    return K.finishPending((c, now) => {
      const n = c.result;
      const p = K.change((d) => {
        const i = cur ? d.smb_shares.findIndex((x) => x.name === cur.name) : -1;
        if (i >= 0) d.smb_shares[i] = n; else d.smb_shares.push(n);
      }, { label: (cur ? 'Partage SMB modifié : ' : 'Nouveau partage SMB : ') + n.name, icon: 'share-2', now });
      p.catch(K.err);
    });
  }

  /* ------------------------------------------------------------------ assistant NFS */
  function nfsSteps(desired, cur) {
    const vols = fsVolumes(desired);
    const vol = K.select(vols.map((v) => [v.name, v.name + ' · ' + v.fs]), cur ? cur.volume : vols[0].name);
    const sub = K.input({ value: cur ? cur.subpath : '', spellcheck: 'false' });
    const clients = rowsEditor(cur ? cur.clients : [{ host: '', access: 'rw', squash: 'root_squash', sec: 'sys' }], (c) => {
      const hostI = K.input({ value: c.host || '', 'aria-label': 'client : IP, réseau CIDR ou nom', spellcheck: 'false' });
      const access = K.select([['rw', 'lecture-écriture'], ['ro', 'lecture seule']], c.access || 'rw', { 'aria-label': 'accès' });
      const squash = K.select([['root_squash', 'root_squash'], ['all_squash', 'all_squash'], ['no_root_squash', 'no_root_squash']], c.squash || 'root_squash', { 'aria-label': 'squash' });
      return { els: [hostI, access, squash], val: () => hostI.value.trim() ? { host: hostI.value.trim(), access: access.value, squash: squash.value, sec: c.sec || 'sys' } : null };
    }, () => ({ host: '', access: 'rw', squash: 'root_squash', sec: 'sys' }), 'Ajouter un client');
    const nodeLoc = K.form(K.row(K.field('Volume', vol), K.field('Sous-dossier', sub, 'vide = racine du volume ; créé s\'il n\'existe pas')));
    const nodeCli = K.form(K.field('Clients autorisés', clients, 'Adresse IP, réseau CIDR (10.0.0.0/24) ou nom. Sécurité : sec=sys.'),
      K.note('root_squash (par défaut) : root du client devient anonyme. no_root_squash : à réserver aux hyperviseurs (ESXi, Proxmox).'));
    return [
      { title: 'Emplacement', lead: 'Dossier exporté.', render: () => nodeLoc },
      { title: 'Clients', lead: 'Machines autorisées à monter l\'export.', render: () => nodeCli,
        collect: (c, back) => { if (back) return; if (!clients.val().length) return 'Au moins un client.'; } },
      { title: 'Récapitulatif', lead: 'L\'export est ajouté aux changements en attente.', render: (c) => {
        const e = c.result = { volume: vol.value, subpath: sub.value.trim(), clients: clients.val() };
        return K.summary([['Type', K.pill('Export NFS', 'acc', 'folder-tree')], ['Dossier', h('code', {}, pathOf(e))],
          ['Clients', h('div', {}, e.clients.map((x) => h('div', {}, K.icon('monitor', 'ico-sm'), ' ', h('code', {}, x.host), ' ', x.access === 'rw' ? 'lecture-écriture' : 'lecture seule', ' · ', x.squash)))],
          ['Montage', h('code', {}, 'mount -t nfs ' + host() + ':' + pathOf(e) + ' /mnt')]]);
      } },
    ];
  }

  function nfsFinish(cur) {
    return K.finishPending((c, now) => {
      const e = c.result;
      K.change((d) => {
        const i = cur ? d.nfs_exports.findIndex((x) => x.volume === cur.volume && x.subpath === cur.subpath) : -1;
        if (i >= 0) d.nfs_exports[i] = e; else d.nfs_exports.push(e);
      }, { label: (cur ? 'Export NFS modifié : ' : 'Nouvel export NFS : ') + pathOf(e), icon: 'folder-tree', now }).catch(K.err);
    });
  }

  function newShare(desired, type) {
    if (!fsVolumes(desired).length) { K.toast('Créer d\'abord un volume avec un système de fichiers (page Volumes).', 'warn'); return; }
    const ctx = { type: type || 'smb' };
    const sSmb = smbSteps(desired, null, ctx), sNfs = nfsSteps(desired, null);
    const finSmb = smbFinish(null), finNfs = nfsFinish(null);
    const steps = [];
    const o = { title: 'Nouveau partage', icon: 'folder-plus', tone: 'shares', ctx, steps, finish: [] };
    const apply = () => {
      steps.splice(1, steps.length - 1, ...(ctx.type === 'smb' ? sSmb : sNfs));
      // les boutons de fin sont créés une fois : leurs actions délèguent au type choisi
    };
    const choix = K.choices([
      { value: 'smb', icon: 'share-2', tone: 'shares', title: 'Partage SMB', text: 'Postes Windows, macOS, Linux ; droits par ACL, versions précédentes.' },
      { value: 'nfs', icon: 'folder-tree', tone: 'shares', title: 'Export NFS', text: 'Linux, hyperviseurs (ESXi, Proxmox), sauvegarde : NFS v3 / v4.2.' }], ctx.type, (v) => { ctx.type = v; });
    steps.push({ title: 'Type', lead: 'Quel protocole publier ?', render: () => choix, collect: (c, back) => { if (!back) apply(); } }, ...sSmb);
    o.finish = [0, 1].map((k) => ({ label: finSmb[k].label, kind: finSmb[k].kind, icon: finSmb[k].icon,
      action: (c) => (c.type === 'smb' ? finSmb : finNfs)[k].action(c) }));
    K.wizard(o);
  }

  function editSmb(desired, s) {
    if (!fsVolumes(desired).length) return;
    const ctx = {};
    K.wizard({ title: 'Modifier le partage ' + s.name, icon: 'share-2', tone: 'shares', ctx, steps: smbSteps(desired, s, ctx), finish: smbFinish(s) });
  }
  function editNfs(desired, e) {
    if (!fsVolumes(desired).length) return;
    K.wizard({ title: 'Modifier l\'export ' + pathOf(e), icon: 'folder-tree', tone: 'shares', steps: nfsSteps(desired, e), finish: nfsFinish(e) });
  }

  /* ------------------------------------------------------------------ réglages des services (globaux) */
  function globalsDialog(desired) {
    const g = desired.smb_globals || {}, n = desired.nfs_globals || {};
    const wg = K.input({ value: g.workgroup || 'WORKGROUP' });
    const ss = K.input({ value: g.server_string || '' });
    const minp = K.select([['SMB2', 'SMB2'], ['SMB3', 'SMB3']], g.min_protocol || 'SMB2');
    const enc = K.select([['off', 'désactivé'], ['if_required', 'si le client l\'exige'], ['desired', 'souhaité'], ['required', 'obligatoire']], g.smb_encrypt || 'if_required');
    const ifs = K.input({ value: (g.interfaces || []).join(', ') });
    const vers = {};
    const versBox = h('div', { class: 'radios' }, ['3', '4.1', '4.2'].map((v) => { const c = K.check('NFS v' + v, (n.versions || []).includes(v)); vers[v] = c.input; return c.el; }));
    const thr = K.input({ type: 'number', min: 4, max: 256, value: n.threads || 16 });
    const nl = K.input({ value: n.listen || '' });
    K.modal('Réglages des services de partage', K.form(
      h('div', { class: 'label-upper' }, K.icon('share-2', 'ico-sm'), ' SMB'),
      K.row(K.field('Groupe de travail', wg, 'remplacé par le nom NetBIOS du domaine après jonction AD'), K.field('Description du serveur', ss)),
      K.advanced('Options SMB avancées', K.row(K.field('Protocole minimal', minp), K.field('Chiffrement SMB', enc)),
        K.field('Interfaces d\'écoute', ifs, 'noms ou adresses séparés par des virgules ; vide = toutes')),
      h('div', { class: 'label-upper' }, K.icon('folder-tree', 'ico-sm'), ' NFS'),
      K.field('Versions', versBox, 'NFS v4.2 recommandé ; v3 pour ESXi et les clients anciens'),
      K.advanced('Options NFS avancées', K.row(K.field('Threads nfsd', thr), K.field('Adresse d\'écoute nfsd', nl, 'vide = toutes')))),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Ajouter aux changements', kind: 'btn-primary', icon: 'list-checks', action: () => K.change((d) => {
      Object.assign(d.smb_globals, { workgroup: wg.value.trim(), server_string: ss.value, min_protocol: minp.value, smb_encrypt: enc.value, interfaces: K.lines(ifs.value) });
      Object.assign(d.nfs_globals, { versions: Object.keys(vers).filter((v) => vers[v].checked), threads: +thr.value, listen: nl.value.trim() || null });
    }, { label: 'Réglages des services SMB/NFS', icon: 'sliders-horizontal' }) }], { icon: 'sliders-horizontal', tone: 'shares' });
  }

  /* ------------------------------------------------------------------ sessions actives */
  function sessionsDialog(s) {
    const smb = Object.values((s.smb && s.smb.sessions) || {});
    const tcons = Object.values((s.smb && s.smb.tcons) || {});
    const opens = Object.values((s.smb && s.smb.open_files) || {});
    const iscsi = Object.values((s.iscsi && s.iscsi.targets) || {});
    K.modal('Sessions actives', h('div', {},
      K.card('Sessions SMB', K.table([
        { label: 'Utilisateur', render: (x) => h('span', {}, K.icon('user', 'ico-sm'), ' ', x.username) }, { label: 'Groupe', render: (x) => x.groupname },
        { label: 'Machine', render: (x) => x.remote_machine || x.hostname }, { label: 'Protocole', render: (x) => x.session_dialect },
        { label: 'Chiffrement', render: (x) => (x.encryption && x.encryption.cipher) || '—' }, { label: 'Signature', render: (x) => (x.signing && x.signing.cipher) || '—' }],
      smb, { empty: 'Aucune session SMB.' }), null, 'share-2'),
      K.card('Partages SMB ouverts', K.table([{ label: 'Partage', render: (x) => x.service }, { label: 'Machine', render: (x) => x.machine },
        { label: 'Depuis', render: (x) => K.date(x.connected_at) }], tcons, { empty: 'Aucune connexion.' }), null, 'folder-open'),
      K.card('Fichiers ouverts', K.table([{ label: 'Partage', render: (x) => x.service_path }, { label: 'Fichier', render: (x) => x.filename, cls: 'mono' },
        { label: 'Ouvertures', render: (x) => String(Object.keys(x.opens || {}).length) }], opens, { empty: 'Aucun fichier ouvert.' }), null, 'file-text'),
      K.card('Clients NFS', K.table([{ label: 'Adresse', render: (x) => h('span', { class: 'mono' }, x) }], s.nfs || [], { empty: 'Aucun client NFSv4 connecté.' }), null, 'folder-tree'),
      K.card('Sessions iSCSI', K.table([{ label: 'Cible', render: (x) => x.iqn, cls: 'mono' }, { label: 'Sessions', render: (x) => String(x.sessions) }],
        iscsi, { empty: 'Aucune cible.' }), null, 'target')),
    [{ label: 'Fermer' }], { wide: true, icon: 'activity', tone: 'shares' });
  }

  /* ------------------------------------------------------------------ page */
  K.pages.shares = {
    title: 'Partages NFS / SMB',
    async render(el) {
      const [desired, obs, sess] = await Promise.all([K.state(), K.get('/api/observe'), K.get('/api/sessions').catch(() => null)]);
      const op = K.can('operator'), admin = K.can('admin');
      const actifs = obs.exports || {};
      const smbList = (desired.smb_shares || []).slice();
      const nfsList = (desired.nfs_exports || []).slice();
      for (const x of K.deletedOf('smb_shares', smbId)) smbList.push(Object.assign({ _deleted: true }, x));
      for (const x of K.deletedOf('nfs_exports', nfsId)) nfsList.push(Object.assign({ _deleted: true }, x));
      const nSess = sess ? Object.keys((sess.smb && sess.smb.sessions) || {}).length + (sess.nfs || []).length : 0;
      const hasVol = fsVolumes(desired).length > 0;

      el.append(K.pageHead('Partages NFS / SMB', 'Dossiers des volumes publiés sur le réseau.', [
        sess ? K.btn('Sessions actives', () => sessionsDialog(sess), '', {}, 'activity') : null,
        admin ? K.btn('Réglages des services', () => globalsDialog(desired), '', {}, 'sliders-horizontal') : null,
        op ? K.btn('Nouveau partage', () => newShare(desired), 'btn-primary', {}, 'plus') : null], {
        stats: [['share-2', String((desired.smb_shares || []).length), (desired.smb_shares || []).length > 1 ? 'partages SMB' : 'partage SMB'], ['folder-tree', String((desired.nfs_exports || []).length), (desired.nfs_exports || []).length > 1 ? 'exports NFS' : 'export NFS'],
          ['activity', String(nSess), nSess > 1 ? 'sessions actives' : 'session active'],
          ['shield-check', (desired.smb_globals || {}).workgroup || 'WORKGROUP', 'groupe de travail']] }));

      if (!hasVol && !smbList.length && !nfsList.length) {
        el.append(h('section', { class: 'card' }, K.empty('folder-tree', 'Aucun volume à partager',
          'Un partage publie un dossier d\'un volume. Créez d\'abord un volume avec un système de fichiers (ext4, XFS ou ZFS).',
          h('a', { class: 'btn btn-primary', href: '#/volumes' }, K.icon('database'), 'Aller aux volumes'))));
        return;
      }

      const smbStatus = (s) => s._deleted ? 'deleted' : K.pendingOf('smb_shares', smbId, s);
      const nfsStatus = (e) => e._deleted ? 'deleted' : K.pendingOf('nfs_exports', nfsId, e);
      const del = (kind, x) => kind === 'smb'
        ? K.change((d) => { d.smb_shares = d.smb_shares.filter((y) => y.name !== x.name); }, { label: 'Supprimer le partage SMB ' + x.name, icon: 'trash-2' })
        : K.change((d) => { d.nfs_exports = d.nfs_exports.filter((y) => !(y.volume === x.volume && y.subpath === x.subpath)); }, { label: 'Supprimer l\'export NFS ' + pathOf(x), icon: 'trash-2' });

      K.master(el, {
        filters: [
          { key: 'smb', label: 'SMB', icon: 'share-2', test: (it, g) => g.key === 'smb' },
          { key: 'nfs', label: 'NFS', icon: 'folder-tree', test: (it, g) => g.key === 'nfs' },
          { key: 'ro', label: 'Lecture seule', icon: 'lock', test: (it, g) => g.key === 'smb' ? !!it.read_only : it.clients.every((c) => c.access === 'ro') },
          { key: 'shadow', label: 'Versions précédentes', icon: 'history', test: (it, g) => g.key === 'smb' && !!it.shadow_copy },
          { key: 'pending', label: 'En attente', icon: 'clock', test: (it, g) => !!(g.key === 'smb' ? smbStatus(it) : nfsStatus(it)) }],
        groups: [
          { key: 'smb', title: 'Partages SMB', icon: 'share-2', items: smbList, id: smbId, cols: 3,
            actions: null,   // création par le bouton du haut de la page (2026-12-20)
            empty: K.empty('share-2', 'Aucun partage SMB', 'Publiez un dossier pour les postes Windows, macOS ou Linux, avec des droits par groupe AD ou local.',
              op && hasVol ? K.btn('Créer un partage SMB', () => newShare(desired, 'smb'), 'btn-primary', {}, 'plus') : null, true),
            row: (s) => ({ icon: 'share-2', tone: 'shares', name: s.name, sub: '\\\\' + host() + '\\' + s.name, deleted: s._deleted,
              cols: [['Dossier', h('span', { class: 'mono' }, pathOf(s))], ['Droits', K.plural((s.acl || []).length, 'entrée')],
                ['Options', [s.read_only ? K.t('lecture seule') : null, s.shadow_copy ? K.t('versions préc.') : null, s.guest_ok ? K.t('invité') : null].filter(Boolean).join(' · ') || 'standard']],
              end: [K.pendingPill(smbStatus(s)), s.guest_ok ? K.pill('invité', 'warn') : null] }) },
          { key: 'nfs', title: 'Exports NFS', icon: 'folder-tree', items: nfsList, id: nfsId, cols: 3,
            actions: null,   // création par le bouton du haut de la page (2026-12-20)
            empty: K.empty('folder-tree', 'Aucun export NFS', 'Exportez un dossier vers des serveurs Linux, des hyperviseurs ou un logiciel de sauvegarde.',
              op && hasVol ? K.btn('Créer un export NFS', () => newShare(desired, 'nfs'), 'btn-primary', {}, 'plus') : null, true),
            row: (e) => {
              const st = nfsStatus(e);
              return { icon: 'folder-tree', tone: 'shares', name: pathOf(e), sub: 'volume ' + e.volume, deleted: e._deleted,
                cols: [['Clients', e.clients.map((c) => c.host).join(', ')], ['Accès', e.clients.some((c) => c.access === 'rw') ? 'lecture-écriture' : 'lecture seule'],
                  ['Squash', [...new Set(e.clients.map((c) => c.squash))].join(', ')]],
                end: [K.pendingPill(st), !st ? (actifs[pathOf(e)] ? K.pill('exporté', 'ok') : K.pill('non exporté', 'danger')) : null] };
            } }],
        detail: (it, g) => {
          if (g.key === 'smb') {
            const s = it, st = smbStatus(s);
            const noPol = s.shadow_copy && !(desired.snapshot_policies || []).some((p) => p.volume === s.volume);
            const opts = [['browseable', 'visible'], ['read_only', 'lecture seule'], ['abe', 'ABE'], ['shadow_copy', 'versions précédentes'], ['recycle', 'corbeille'], ['audit', 'audit'], ['guest_ok', 'invité']];
            return { icon: 'share-2', tone: 'shares', title: s.name, sub: 'Partage SMB · \\\\' + host() + '\\' + s.name, status: [K.pendingPill(st)],
              body: [
                K.dsection('Emplacement', 'folder-open', K.kv([['Chemin réseau', h('code', {}, '\\\\' + host() + '\\' + s.name)], ['Dossier', h('code', {}, pathOf(s))],
                  ['Volume', h('a', { href: '#/volumes' }, s.volume)], ['Commentaire', s.comment]])),
                K.dsection('Droits (ACL)', 'shield-check', (s.acl || []).length ? (s.acl || []).map((a) => K.rel(a.kind === 'user' ? 'user' : 'users', a.principal,
                  (a.kind === 'user' ? 'utilisateur' : 'groupe') + ' · ' + PERM[a.perm])) : K.note('Aucune entrée : personne n\'a accès.', 'warn')),
                K.dsection('Options', 'sliders-horizontal', h('div', { class: 'btn-row' }, opts.map(([k, l]) => K.pill(l, s[k] ? (k === 'guest_ok' ? 'warn' : 'ok') : 'off', s[k] ? 'check' : 'minus'))),
                  noPol ? K.note('Aucune politique de snapshots sur ce volume : « Versions précédentes » restera vide.', 'warn') : null),
                s.recycle ? K.dsection('Corbeille', 'archive', K.kv([['Dossier', h('code', {}, pathOf(s) + '/.corbeille/<utilisateur>')],
                  ['Rétention', s.recycle_days ? K.plural(s.recycle_days, 'jour') : K.t('jamais purgée')],
                  ['Fichiers exclus', (s.recycle_exclude || []).join(', ') || '—'], ['Dossiers exclus', (s.recycle_exclude_dir || []).join(', ') || '—'],
                  ['Taille maximale', s.recycle_maxsize_mib ? K.bytes(s.recycle_maxsize_mib * 1048576) : K.t('sans limite')]])) : null],
              actions: op && !s._deleted ? [K.btn('Modifier', () => editSmb(desired, s), '', {}, 'pencil'), K.btn('Supprimer', () => del('smb', s), 'btn-danger', {}, 'trash-2')] : null };
          }
          const e = it, st = nfsStatus(e), on = !!actifs[pathOf(e)];
          return { icon: 'folder-tree', tone: 'shares', title: pathOf(e), sub: 'Export NFS · volume ' + e.volume,
            status: [K.pendingPill(st), !st ? (on ? K.pill('exporté', 'ok') : K.pill('non exporté', 'danger')) : null],
            body: [
              K.dsection('Clients', 'monitor', e.clients.map((c) => K.rel('monitor', h('span', { class: 'mono' }, c.host),
                h('span', { class: 'btn-row' }, K.pill(c.access === 'rw' ? 'lecture-écriture' : 'lecture seule', c.access === 'rw' ? 'ok' : 'off', false),
                  K.pill(c.squash, c.squash === 'no_root_squash' ? 'warn' : 'off', false), K.pill('sec=' + (c.sec || 'sys'), 'off', false))))),
              K.dsection('Montage depuis un client', 'terminal', h('pre', { class: 'pre' }, 'mount -t nfs ' + host() + ':' + pathOf(e) + ' /mnt')),
              K.dsection('Emplacement', 'folder-open', K.kv([['Volume', h('a', { href: '#/volumes' }, e.volume)], ['Sous-dossier', e.subpath || '(racine)']]))],
            actions: op && !e._deleted ? [K.btn('Modifier', () => editNfs(desired, e), '', {}, 'pencil'), K.btn('Supprimer', () => del('nfs', e), 'btn-danger', {}, 'trash-2')] : null };
        },
      });
    }
  };
})();
