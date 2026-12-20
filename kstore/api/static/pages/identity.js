/* kstore — identités : utilisateurs et groupes locaux (page « Utilisateurs & groupes ») et jonction Active Directory
   (page « Active Directory » : winbind, idmap rid). */
'use strict';
(function () {
  const { h } = K;
  const nextId = (list, key) => Math.max(10000, ...list.map((x) => x[key] + 1));
  const uId = (u) => u.name, gId = (g) => g.name;

  /* ------------------------------------------------------------------ groupe */
  function groupDialog(desired) {
    const name = K.input({ spellcheck: 'false' });
    const gid = K.input({ type: 'number', min: 10000, max: 59999, value: nextId(desired.groups || [], 'gid') });
    K.modal('Nouveau groupe local', K.form(K.field('Nom', name, 'minuscules, chiffres, tirets'),
      K.advanced('Identifiant numérique', K.field('GID', gid, '10000 à 59999 ; proposé automatiquement'))),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Ajouter aux changements', kind: 'btn-primary', icon: 'list-checks', action: async () => {
      if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(name.value.trim())) { K.toast('Nom : minuscules, chiffres, tirets (32 caractères max).', 'error'); return true; }
      await K.change((d) => { d.groups.push({ name: name.value.trim(), gid: +gid.value }); }, { label: 'Nouveau groupe : ' + name.value.trim(), icon: 'users' });
    } }], { icon: 'users', tone: 'identity' });
  }

  /* ------------------------------------------------------------------ utilisateur (création / modification) */
  function userWizard(desired, cur) {
    const u = cur || { name: '', uid: nextId(desired.users || [], 'uid'), primary_group: null, groups: [], comment: '', smb: true, disabled: false };
    const name = K.input({ value: u.name, disabled: !!cur, spellcheck: 'false', autocomplete: 'off' });
    const comment = K.input({ value: u.comment || '' });
    const pw = K.input({ type: 'password', autocomplete: 'new-password' });
    const pw2 = K.input({ type: 'password', autocomplete: 'new-password' });
    const uid = K.input({ type: 'number', min: 10000, max: 59999, value: u.uid, disabled: !!cur });
    const groups = desired.groups || [];
    const prim = K.select([['', '(groupe personnel)']].concat(groups.map((g) => [g.name, g.name])), u.primary_group || '');
    const box = h('div', { class: 'checks' }, groups.length ? groups.map((g) => h('label', { class: 'check' },
      h('input', { type: 'checkbox', value: g.name, checked: u.groups.includes(g.name) }), h('span', {}, K.icon('users', 'ico-sm'), ' ', g.name, h('span', { class: 'muted' }, ' · GID ' + g.gid))))
      : h('span', { class: 'muted' }, 'Aucun groupe local : en créer un depuis cette page.'));
    const smb = K.check('Compte SMB', u.smb, {}, 'Mot de passe Samba : permet l\'accès aux partages SMB.');
    const dis = K.check('Compte désactivé', u.disabled, {}, 'Connexion refusée, fichiers conservés.');
    const build = () => ({ name: name.value.trim(), uid: +uid.value, primary_group: prim.value || null, comment: comment.value.trim(),
      groups: [...box.querySelectorAll('input:checked')].map((i) => i.value), smb: smb.input.checked, disabled: dis.input.checked });
    const steps = [
      { title: 'Identité', lead: 'Compte local de la machine (accès aux partages SMB/NFS).', render: () => K.form(
        K.row(K.field('Identifiant', name, cur ? 'L\'identifiant ne se modifie pas.' : 'minuscules, chiffres, tirets'), K.field('Nom complet ou commentaire', comment, 'facultatif'))),
      collect: (c, back) => { if (back || cur) return; if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(name.value.trim())) return 'Identifiant : minuscules, chiffres, tirets (32 caractères max).'; } },
    ];
    if (!cur) steps.push({ title: 'Mot de passe', lead: 'Transmis au moteur au moment de l\'application, jamais stocké par l\'API ni par le navigateur.',
      render: () => K.form(K.row(K.field('Mot de passe initial', pw, '8 caractères minimum'), K.field('Confirmation', pw2))),
      collect: (c, back) => { if (back) return; if (pw.value.length < 8) return 'Mot de passe : 8 caractères minimum.'; if (pw.value !== pw2.value) return 'Les mots de passe diffèrent.'; } });
    steps.push(
      { title: 'Groupes', lead: 'Groupes locaux dont le compte est membre.', render: () => K.form(K.field('Groupes', box),
        K.advanced('Options avancées', K.row(K.field('UID', uid, cur ? 'fixé à la création' : '10000 à 59999 ; proposé automatiquement'), K.field('Groupe principal', prim)), smb.el, dis.el)) },
      { title: 'Récapitulatif', lead: cur ? 'La modification est ajoutée aux changements en attente.' : 'Le compte est ajouté aux changements en attente.', render: (c) => {
        const n = c.result = build();
        return K.summary([['Identifiant', h('b', {}, n.name)], ['Commentaire', n.comment], ['UID', String(n.uid)],
          ['Groupe principal', n.primary_group || '(groupe personnel)'], ['Groupes', n.groups.join(', ')],
          ['Compte SMB', n.smb ? K.pill('oui', 'ok') : K.pill('non', 'off')], ['État', n.disabled ? K.pill('désactivé', 'warn') : K.pill('actif', 'ok')],
          cur ? null : ['Mot de passe', K.pill('saisi', 'ok', 'key-round')]]);
      } });
    K.wizard({ title: cur ? 'Modifier ' + u.name : 'Nouvel utilisateur', icon: cur ? 'user-cog' : 'user-plus', tone: 'identity', steps,
      finish: K.finishPending((c, now) => {
        const n = c.result;
        const secrets = cur ? {} : { ['user:' + n.name]: pw.value };
        K.change((d) => {
          const i = d.users.findIndex((x) => x.name === n.name);
          if (i >= 0) d.users[i] = n; else d.users.push(n);
        }, { secrets, label: (cur ? 'Utilisateur modifié : ' : 'Nouvel utilisateur : ') + n.name, icon: cur ? 'user-cog' : 'user-plus', now }).catch(K.err);
      }) });
  }

  function passwordDialog(name) {
    const pw = K.input({ type: 'password', autocomplete: 'new-password' });
    const pw2 = K.input({ type: 'password', autocomplete: 'new-password' });
    K.modal('Mot de passe de ' + name, K.form(K.note('Changement immédiat (hors plan) : le compte et son mot de passe Samba sont mis à jour.'),
      K.field('Nouveau mot de passe', pw, '8 caractères minimum'), K.field('Confirmation', pw2)),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Enregistrer', kind: 'btn-primary', icon: 'key-round', action: async () => {
      if (pw.value !== pw2.value) { K.toast('Les mots de passe diffèrent.', 'error'); return true; }
      await K.post('/api/users/' + encodeURIComponent(name) + '/password', { password: pw.value });
      K.toast('Mot de passe modifié.', 'ok');
    } }], { icon: 'key-round', tone: 'identity' });
  }

  K.pages.identity = {
    title: 'Utilisateurs & groupes',
    async render(el) {
      const [desired, obs] = await Promise.all([K.state(), K.get('/api/observe')]);
      const admin = K.can('admin');
      const real = obs.identity || { users: {}, groups: {} };
      const users = (desired.users || []).slice(), groups = (desired.groups || []).slice();
      for (const x of K.deletedOf('users', uId)) users.push(Object.assign({ _deleted: true }, x));
      for (const x of K.deletedOf('groups', gId)) groups.push(Object.assign({ _deleted: true }, x));
      const ad = obs.directory && obs.directory.mode === 'ad';
      const uSt = (u) => u._deleted ? 'deleted' : K.pendingOf('users', uId, u);
      const gSt = (g) => g._deleted ? 'deleted' : K.pendingOf('groups', gId, g);
      const membres = (g) => (desired.users || []).filter((u) => u.groups.includes(g.name) || u.primary_group === g.name);

      el.append(K.pageHead('Utilisateurs & groupes', 'Comptes locaux de la machine, utilisables dans les droits des partages.', admin ? [
        K.btn('Nouveau groupe', () => groupDialog(desired), '', {}, 'users'),
        K.btn('Nouvel utilisateur', () => userWizard(desired), 'btn-primary', {}, 'user-plus')] : null, {
        stats: [['user', String((desired.users || []).length), (desired.users || []).length > 1 ? 'utilisateurs' : 'utilisateur'], ['users', String((desired.groups || []).length), (desired.groups || []).length > 1 ? 'groupes' : 'groupe'],
          ['building-2', ad ? obs.directory.realm : 'non joint', 'Active Directory']] }));
      if (ad) el.append(K.note(h('span', {}, 'La machine est jointe à ', h('b', {}, obs.directory.realm), ' : les comptes et groupes du domaine s\'utilisent directement dans les droits SMB (ex. ',
        h('code', {}, obs.directory.workgroup + '\\dl-stockage-rw'), '). Les comptes locaux restent utiles pour les accès techniques.')));

      K.master(el, {
        filters: [
          { key: 'users', label: 'Utilisateurs', icon: 'user', test: (it, g) => g.key === 'u' },
          { key: 'groups', label: 'Groupes', icon: 'users', test: (it, g) => g.key === 'g' },
          { key: 'off', label: 'Désactivés', icon: 'circle-slash', test: (it, g) => g.key === 'u' && it.disabled },
          { key: 'pending', label: 'En attente', icon: 'clock', test: (it, g) => !!(g.key === 'u' ? uSt(it) : gSt(it)) }],
        groups: [
          { key: 'u', title: 'Utilisateurs locaux', icon: 'user', items: users, id: uId, cols: 3,
            actions: null,   // création par le bouton du haut de la page (2026-12-20)
            empty: K.empty('user', 'Aucun utilisateur local', 'Créez un compte pour un accès technique aux partages (sauvegarde, application), ou joignez un domaine Active Directory.',
              admin ? [K.btn('Créer un utilisateur', () => userWizard(desired), 'btn-primary', {}, 'user-plus'), h('a', { class: 'btn', href: '#/directory' }, K.icon('building-2'), 'Active Directory')] : null, true),
            row: (u) => {
              const st = uSt(u);
              return { icon: u.disabled ? 'circle-slash' : 'user', tone: 'identity', name: u.name, sub: u.comment || 'UID ' + u.uid, deleted: u._deleted,
                cols: [['UID', String(u.uid)], ['Groupes', [u.primary_group].concat(u.groups).filter(Boolean).join(', ')], ['SMB', u.smb ? 'oui' : 'non']],
                end: [K.pendingPill(st), !st ? (!real.users[u.name] ? K.pill('absent', 'danger') : u.disabled ? K.pill('désactivé', 'warn') : K.pill('actif', 'ok')) : null] };
            } },
          { key: 'g', title: 'Groupes locaux', icon: 'users', items: groups, id: gId, cols: 2,
            actions: null,   // création par le bouton du haut de la page (2026-12-20)
            empty: K.empty('users', 'Aucun groupe local', 'Les groupes simplifient les droits : un droit par groupe plutôt que par utilisateur.',
              admin ? K.btn('Créer un groupe', () => groupDialog(desired), 'btn-primary', {}, 'plus') : null, true),
            row: (g) => {
              const st = gSt(g);
              return { icon: 'users', tone: 'identity', name: g.name, sub: 'GID ' + g.gid, deleted: g._deleted,
                cols: [['Membres', K.plural(membres(g).length, 'membre')], ['GID', String(g.gid)]],
                end: [K.pendingPill(st), !st ? (real.groups[g.name] ? K.pill('présent', 'ok') : K.pill('absent', 'danger')) : null] };
            } }],
        detail: (it, g) => {
          if (g.key === 'u') {
            const u = it, st = uSt(u), r = real.users[u.name];
            return { icon: 'user', tone: 'identity', title: u.name, sub: 'Utilisateur local' + (u.comment ? ' · ' + u.comment : ''),
              status: [K.pendingPill(st), !st ? (!r ? K.pill('absent', 'danger') : u.disabled ? K.pill('désactivé', 'warn') : K.pill('actif', 'ok')) : null,
                u.smb ? K.pill('compte SMB', 'acc', 'share-2') : null],
              body: [
                K.dsection('Compte', 'id-card', K.kv([['UID', String(u.uid)], ['Groupe principal', u.primary_group || '(groupe personnel)'],
                  ['Shell', r ? r.shell : null], ['Commentaire', u.comment]])),
                K.dsection('Groupes', 'users', u.groups.length ? u.groups.map((x) => K.rel('users', x, 'groupe local')) : h('div', { class: 'muted' }, 'Membre d\'aucun groupe supplémentaire.'))],
              actions: admin && !u._deleted ? [K.btn('Modifier', () => userWizard(desired, u), '', {}, 'pencil'),
                r ? K.btn('Mot de passe', () => passwordDialog(u.name), '', {}, 'key-round') : null,
                K.btn('Supprimer', () => K.change((d) => { d.users = d.users.filter((x) => x.name !== u.name); }, { label: 'Supprimer l\'utilisateur ' + u.name, icon: 'trash-2' }), 'btn-danger', {}, 'trash-2')] : null };
          }
          const gr = it, st = gSt(gr), m = membres(gr);
          return { icon: 'users', tone: 'identity', title: gr.name, sub: 'Groupe local · GID ' + gr.gid,
            status: [K.pendingPill(st), !st ? (real.groups[gr.name] ? K.pill('présent', 'ok') : K.pill('absent', 'danger')) : null],
            body: [K.dsection('Membres', 'user', m.length ? m.map((u) => K.rel('user', u.name, u.primary_group === gr.name ? 'groupe principal' : 'membre')) : h('div', { class: 'muted' }, 'Aucun membre.'))],
            actions: admin && !gr._deleted ? [K.btn('Supprimer', () => K.change((d) => { d.groups = d.groups.filter((x) => x.name !== gr.name); }, { label: 'Supprimer le groupe ' + gr.name, icon: 'trash-2' }), 'btn-danger', {}, 'trash-2')] : null };
        },
      });
    }
  };

  /* ================================================================== Active Directory */
  async function joinWizard() {
    let haCl = null;
    try { const x = (await K.get('/api/ha')).agent || {}; haCl = x.enabled && x.cluster ? x.cluster : null; } catch (e) { /* sans HA */ }
    const realm = K.input({ value: '', placeholder: 'ad.exemple.lan', spellcheck: 'false' });
    const ou = K.input({ spellcheck: 'false' });
    const user = K.input({ autocomplete: 'off', spellcheck: 'false' });
    const pw = K.input({ type: 'password', autocomplete: 'off' });
    const checksBox = h('div');
    let checks = null;
    const runChecks = async () => {
      K.clear(checksBox).append(K.loading('Contrôles DNS, CLDAP et heure…'));
      try {
        checks = await K.post('/api/directory/checks', { realm: realm.value.trim() });
        const ok = checks.every((c) => c.ok);
        K.clear(checksBox).append(K.table([{ label: 'Contrôle', render: (c) => h('span', {}, K.icon(c.ok ? 'circle-check' : 'circle-x', 'ico-sm ' + (c.ok ? 'ok-txt' : 'danger-txt')), ' ', c.check) },
          { label: 'Résultat', render: (c) => K.pill(c.ok ? 'OK' : 'échec', c.ok ? 'ok' : 'danger') }, { label: 'Détail', key: 'detail' }], checks, { compact: true }),
        ok ? K.note('Tous les contrôles sont passés.', 'ok') : K.note('Des contrôles échouent : la jonction risque d\'échouer. Corriger (DNS de la machine, heure) ou continuer en connaissance de cause.', 'warn'),
        h('div', { class: 'btn-row' }, K.btn('Relancer les contrôles', runChecks, 'btn-sm', {}, 'refresh-cw')));
      } catch (e) { K.clear(checksBox).append(K.note('Contrôles impossibles : ' + (e.detail || e.message), 'danger'), K.btn('Relancer', runChecks, 'btn-sm', {}, 'refresh-cw')); }
    };
    K.wizard({ title: 'Joindre un domaine Active Directory', icon: 'building-2', tone: 'identity', steps: [
      { title: 'Domaine', lead: 'Nom DNS du domaine (realm). La machine doit utiliser un DNS du domaine (page Réseau).', render: () => K.form(
        K.field('Domaine', realm, 'ex. ad.exemple.lan ; le nom NetBIOS est découvert automatiquement'),
        K.advanced('Emplacement du compte machine', K.field('OU', ou, 'ex. OU=stockage,DC=exemple,DC=lan ; vide = conteneur Computers'))),
      collect: (c, back) => { if (back) return; if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(realm.value.trim())) return 'Domaine invalide (ex. ad.exemple.lan).'; checks = null; } },
      { title: 'Contrôles préalables', lead: 'Résolution DNS des contrôleurs, réponse CLDAP, écart d\'heure.', render: () => { if (!checks) setTimeout(runChecks, 0); return checksBox; } },
      { title: 'Compte autorisé', lead: 'Compte du domaine autorisé à joindre des machines. Utilisé une seule fois, jamais stocké.', render: () => K.form(
        K.row(K.field('Compte', user, 'ex. Administrator'), K.field('Mot de passe', pw))),
      collect: (c, back) => { if (back) return; if (!user.value.trim() || !pw.value) return 'Compte et mot de passe requis.'; } },
      { title: 'Récapitulatif', lead: 'La jonction s\'exécute tout de suite (hors plan) ; son déroulé s\'affiche en direct.', render: () => K.summary([
        ['Domaine', h('b', {}, realm.value.trim())], ['OU', ou.value.trim() || '(Computers)'], ['Compte', user.value.trim()],
        ['Contrôles', checks ? (checks.every((c) => c.ok) ? K.pill('tous passés', 'ok') : K.pill(checks.filter((c) => !c.ok).length + ' en échec', 'warn')) : K.pill('non lancés', 'off')],
        ['Ensuite', 'winbind, correspondance des ID idmap rid (plage 100000 et plus), groupe de travail SMB = nom NetBIOS'],
        ...(haCl ? [['Haute disponibilité', 'compte machine commun au cluster : ' + haCl.toUpperCase().slice(0, 15) + ' (adresse du cluster ; recopié sur le partenaire)']] : [])]) }],
    finish: [{ label: 'Joindre le domaine', kind: 'btn-primary', icon: 'building-2', action: async () => {
      const r = await K.post('/api/directory/join', { realm: realm.value.trim(), user: user.value.trim(), password: pw.value, ou: ou.value.trim() || null });
      pw.value = '';
      K.watchJob(r.job, 'Jonction à ' + realm.value.trim(), { icon: 'building-2' }).then(() => K.refresh());
    } }] });
  }

  function leaveDialog(d) {
    const user = K.input({ autocomplete: 'off' }), pw = K.input({ type: 'password', autocomplete: 'off' });
    const totp = K.input({ inputmode: 'numeric', maxlength: 6, autocomplete: 'one-time-code' });
    K.modal('Quitter ' + d.realm, K.form(K.note('Les partages SMB redeviennent locaux ; les droits accordés aux groupes du domaine ne seront plus résolus.', 'danger'),
      K.advanced('Supprimer aussi le compte machine dans l\'annuaire', K.row(K.field('Compte du domaine', user, 'facultatif'), K.field('Mot de passe', pw))),
      K.me.source === 'local' ? K.field('Code TOTP (ré-authentification)', totp) : null),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Quitter le domaine', kind: 'btn-danger-fill', icon: 'log-out', action: async () => {
      const r = await K.post('/api/directory/leave', { user: user.value.trim() || null, password: pw.value || null, totp: totp.value.trim() || undefined });
      await K.watchJob(r.job, 'Sortie du domaine', { icon: 'log-out' }); K.refresh();
    } }], { icon: 'triangle-alert', tone: 'block' });
  }

  K.pages.directory = {
    title: 'Active Directory',
    async render(el) {
      const d = await K.get('/api/directory');
      const admin = K.can('admin');
      if (d.mode !== 'ad') {
        el.append(K.pageHead('Active Directory', 'Mode local : la machine n\'est jointe à aucun domaine.', admin ? [K.btn('Joindre un domaine', () => joinWizard(), 'btn-primary', {}, 'building-2')] : null));
        el.append(h('section', { class: 'card' }, K.empty('building-2', 'Non joint à un domaine',
          'Joindre un domaine Active Directory permet d\'utiliser directement les comptes et groupes du domaine dans les droits des partages SMB (winbind, idmap rid). Pensez à fixer le nom d\'hôte et les DNS avant.',
          admin ? [K.btn('Joindre un domaine', () => joinWizard(), 'btn-primary', {}, 'building-2'), h('a', { class: 'btn', href: '#/network' }, K.icon('network'), 'DNS de la machine')] : null)));
        return;
      }
      const okAll = d.trust_ok && d.testjoin_ok && d.winbind === 'active';
      el.append(K.pageHead('Active Directory', 'Machine membre du domaine ' + d.realm + '.', admin ? [K.btn('Quitter le domaine…', () => leaveDialog(d), 'btn-danger', {}, 'log-out')] : null, {
        stats: [['building-2', d.realm, ''], ['hash', d.workgroup, 'NetBIOS'], ['server', d.ldap_server || d.dc || '?', 'contrôleur'],
          ['clock', (d.time_offset !== null && d.time_offset !== undefined ? d.time_offset : '?') + ' s', 'écart horaire']] }));
      const check = (icon, t, ok, txt) => h('div', { class: 'ad-check' }, K.tile(icon, ok ? 'shares' : 'block'), h('div', { class: 'o-main' }, h('b', {}, t), h('div', { class: 'muted' }, txt)),
        K.pill(ok ? 'OK' : 'échec', ok ? 'ok' : 'danger'));
      el.append(h('div', { class: 'grid' },
        K.card('État de la jonction', h('div', { class: 'ad-checks' },
          okAll ? h('div', { class: 'allgood' }, K.icon('circle-check'), h('div', {}, h('b', {}, 'Jonction saine'), h('div', { class: 'muted' }, 'Compte machine, test de jonction et winbind fonctionnent.'))) : null,
          check('key-round', 'Compte machine', d.trust_ok, d.trust || ''), check('badge-check', 'net ads testjoin', d.testjoin_ok, d.testjoin_ok ? 'jonction valide' : 'test en échec'),
          check('server-cog', 'winbind', d.winbind === 'active', 'service ' + d.winbind)), null, 'shield-check'),
        K.card('Domaine', K.kv([['Domaine (realm)', h('b', {}, d.realm)], ['NetBIOS', d.workgroup], ['OU', d.ou || '(Computers)'], ['Joint le', K.date(d.joined_at)],
          ['Contrôleur', d.ldap_server || d.dc], ['Écart horaire', d.time_offset !== null && d.time_offset !== undefined ? d.time_offset + ' s' : null],
          ['Correspondance des ID', 'idmap rid (plage 100000 et plus)']]), null, 'building-2')));
      el.append(K.card('Utiliser le domaine', h('div', {},
        K.note(h('span', {}, 'Dans les droits d\'un partage SMB, utiliser les groupes du domaine sous la forme ', h('code', {}, d.workgroup + '\\dl-stockage-rw'), ' ; l\'autocomplétion interroge l\'annuaire.')),
        h('div', { class: 'btn-row' }, h('a', { class: 'btn', href: '#/shares' }, K.icon('folder-tree'), 'Partages NFS / SMB'), h('a', { class: 'btn', href: '#/identity' }, K.icon('users'), 'Comptes locaux'))), null, 'info'));
    }
  };
})();
