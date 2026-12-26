/* kstore — administration : Système (machine, services, certificat), Mises à jour (kstore + apt), Accès & sécurité
   (Keycloak, compte de secours, jetons d'API), Configuration (export/import, révisions), Journal d'audit.
   Une entrée de menu par page, aucun onglet. */
'use strict';
(function () {
  const { h } = K;
  const RES_LBL = { ok: 'réussi', done: 'terminé', applied: 'appliquée', rolled_back: 'défaite (retour arrière)', running: 'en cours', failed: 'échec', error: 'erreur', denied: 'refusé' };
  const resPill = (r) => K.pill(RES_LBL[r] || r || '—', resKind(r), false);
  const resKind = (r) => ['ok', 'done', 'applied'].includes(r) ? 'ok' : r === 'rolled_back' ? 'warn' : r === 'running' ? 'info' : 'danger';
  const OP_ICON = (op) => /^login|logout/.test(op) ? 'log-in' : /^apply/.test(op) ? 'play' : /snapshot/.test(op) ? 'history' : /update|kstore/.test(op) ? 'circle-arrow-up'
    : /network/.test(op) ? 'network' : /directory|ad\./.test(op) ? 'building-2' : /disk/.test(op) ? 'hard-drive' : /token|oidc|access|tls|setup/.test(op) ? 'shield-check'
      : /config/.test(op) ? 'archive' : /service|reboot/.test(op) ? 'server-cog' : /user|password/.test(op) ? 'user' : 'activity';
  const OP_SEC = (op) => /snapshot/.test(op) ? 'snapshots' : /network/.test(op) ? 'network' : /directory|ad\.|user|password/.test(op) ? 'identity'
    : /disk/.test(op) ? 'disks' : /apply/.test(op) ? 'volumes' : 'system';

  function rebootDialog() {
    const host = (K.host && K.host.hostname) || (K.setup && K.setup.hostname) || '';
    K.confirmDanger('Redémarrer ' + host, 'Tous les partages (SMB, NFS, iSCSI, NVMe/TCP) seront interrompus pendant le redémarrage.', host, async (c, totp) => {
      await K.post('/api/reboot', { confirm: c, totp });
      K.toast('Redémarrage demandé. L\'interface sera de retour dans une à deux minutes.', 'warn', 15000);
    });
  }

  /* Formulaire Active Directory (LDAPS) de la connexion à l'interface (1.7.5) : page Accès & sécurité et étape « Accès
     centralisé » de l'assistant. opts.test : bouton Tester (liaison + identifiant d'essai) ; opts.onSaved après
     enregistrement ; opts.enable : case « Activer » (assistant). */
  K.adForm = function (ad, secretSet, opts = {}) {
    const r = ad.roles || {};
    const srv = h('textarea', { class: 'input mono', rows: 2, spellcheck: 'false', 'aria-label': 'serveurs LDAPS', placeholder: 'ldaps://dc01.exemple.lan:636' });
    srv.value = (ad.servers || []).join('\n');
    const base = K.input({ value: ad.base_dn || '', placeholder: 'DC=exemple,DC=lan' });
    const bind = K.input({ value: ad.bind_dn || '', placeholder: 'svc-kstore@exemple.lan' });
    const bpw = K.input({ type: 'password', autocomplete: 'off' });
    const attr = K.select([['sAMAccountName', 'sAMAccountName'], ['userPrincipalName', 'userPrincipalName'], ['uid', 'uid'], ['mail', 'mail']], ad.user_attr || 'sAMAccountName');
    const stls = K.check('StartTLS (serveurs ldap://)', !!ad.starttls);
    const vtls = K.check('Vérifier le certificat du serveur', ad.verify_tls !== false, {}, 'Recommandé. Décoché : connexion chiffrée mais serveur non authentifié.');
    const ca = h('textarea', { class: 'input mono', rows: 4, spellcheck: 'false', 'aria-label': 'certificat de l\'autorité', placeholder: '-----BEGIN CERTIFICATE-----' });
    ca.value = ad.ca_pem || '';
    const fa = K.input({ value: (r.admin || []).join(', ') }), fo = K.input({ value: (r.operator || []).join(', ') }), fr = K.input({ value: (r.reader || []).join(', ') });
    const act = opts.enable ? K.check('Activer la connexion Active Directory', true) : null;
    const corps = () => ({ servers: K.lines(srv.value), base_dn: base.value.trim(), bind_dn: bind.value.trim(), bind_password: bpw.value || undefined,
      user_attr: attr.value, starttls: stls.input.checked, verify_tls: vtls.input.checked, ca_pem: ca.value.trim(),
      roles: { admin: K.lines(fa.value), operator: K.lines(fo.value), reader: K.lines(fr.value) }, ...(act ? { enabled: act.input.checked } : {}) });
    const tu = K.input({ autocomplete: 'off' }), tp = K.input({ type: 'password', autocomplete: 'off' });
    const res = h('div', {});
    const f = K.form(
      ad.enabled !== undefined && !opts.enable ? h('div', { class: 'inline' }, ad.enabled ? K.pill('activé', 'ok') : K.pill('désactivé', 'off'),
        secretSet ? K.pill('mot de passe de liaison enregistré', 'ok', 'key-round') : K.pill('mot de passe de liaison absent', 'warn', 'key-round')) : null,
      act ? act.el : null,
      K.field('Serveurs (un par ligne)', srv, 'ldaps://dc01.exemple.lan:636 ; plusieurs serveurs : essayés dans l\'ordre'),
      K.row(K.field('Base de recherche', base), K.field('Attribut de l\'identifiant', attr)),
      K.row(K.field('Compte de liaison', bind, 'DN ou UPN d\'un compte de service en lecture'), K.field('Mot de passe du compte de liaison', bpw, secretSet ? 'enregistré — vide = inchangé' : 'non enregistré')),
      h('div', { class: 'label-upper' }, 'Rôles donnés par les groupes (séparés par des virgules)'),
      K.row(K.field('Administrateur', fa), K.field('Opérateur', fo, 'partages, quotas et snapshots'), K.field('Lecture', fr, 'consultation seule')),
      K.advanced('Certificat et chiffrement', vtls.el, stls.el, K.field('Certificat de l\'autorité (PEM, facultatif)', ca, 'vide = autorités du système')),
      opts.test ? K.advanced('Tester avec un compte', K.row(K.field('Identifiant d\'essai', tu), K.field('Mot de passe d\'essai', tp)), res) : null,
      h('div', { class: 'btn-row' },
        opts.test ? K.btn('Tester', async () => {
          const t = await K.post('/api/access/ad/test', { username: tu.value.trim() || undefined, password: tp.value || undefined });
          tp.value = '';
          K.clear(res).append(K.note(K.t('Liaison réussie sur {s} en {ms} ms.', { s: t.server || '?', ms: t.ms }) +
            (t.user ? ' ' + K.t('Utilisateur {u} : rôle {r} ; groupes : {g}.', { u: t.user, r: t.role ? K.t({ admin: 'Administrateur', operator: 'Opérateur', reader: 'Lecture' }[t.role]) : K.t('aucun'), g: (t.groups || []).join(', ') || '—' }) : ''), t.user && !t.role ? 'warn' : 'ok'));
        }, '', {}, 'search') : null,
        opts.noSave ? null : K.btn('Enregistrer', async () => { await K.put('/api/access/ad', corps()); bpw.value = ''; if (opts.onSaved) opts.onSaved(); }, 'btn-primary', {}, 'save')));
    f.corps = corps;
    f.actif = () => (act ? act.input.checked : true);
    return f;
  };

  /* ================================================================== Système : machine, services, certificat */
  K.pages.system = {
    title: 'Système',
    async render(el) {
      const admin = K.can('admin');
      const [hi, svc, st, t] = await Promise.all([K.get('/api/host'), K.get('/api/services'), K.state(), K.get('/api/tls')]);
      K.host = hi;
      const actifs = svc.filter((s) => s.active === 'active').length, echecs = svc.filter((s) => s.active === 'failed').length;
      el.append(K.pageHead('Système', (hi.os && hi.os.name || '') + ' · noyau ' + (hi.os && hi.os.kernel || '?'),
        admin ? K.btn('Redémarrer…', () => rebootDialog(), 'btn-danger', {}, 'power') : null,
        { stats: [['clock', K.duree(hi.uptime), 'en service'], ['memory-stick', K.bytes(hi.mem && hi.mem.available), 'RAM libre'],
          ['server-cog', actifs + '/' + svc.length, 'services actifs'], echecs ? ['triangle-alert', String(echecs), 'en échec'] : null] }));

      // ------------------------------------------------------------------ machine
      const grid = h('div', { class: 'grid' });
      el.append(grid);
      grid.append(K.card('Machine', K.kv([['Nom d\'hôte', h('b', {}, hi.hostname)], ['Système', hi.os && hi.os.name], ['Noyau', hi.os && hi.os.kernel],
        ['Virtualisation', hi.virt === 'none' ? 'machine physique' : hi.virt],
        ...(hi.model ? [['Modèle', hi.model]] : []), ['Architecture', hi.arch || '—'],
        ...((hi.temps || []).length ? [['Température', hi.temps.map((t) => t.sensor + ' ' + K.num(+t.celsius, 1) + ' °C').join(' · ')]] : []),
        ['En service depuis', K.duree(hi.uptime)],
        ['Charge', (hi.load || []).map((x) => K.num(+x, 2)).join(' · ')],
        ['Mémoire', h('span', {}, K.bar(K.pct((hi.mem.total - hi.mem.available), hi.mem.total)), K.bytes(hi.mem && hi.mem.available) + ' disponibles / ' + K.bytes(hi.mem && hi.mem.total))],
        ['Heure', K.pill(hi.ntp_synchronized ? 'synchronisée' : 'NON synchronisée', hi.ntp_synchronized ? 'ok' : 'warn', 'clock')], ['Fuseau', hi.timezone],
        ['Serveurs NTP', (hi.ntp_servers || []).join(', ') || 'valeurs par défaut de chrony']]), null, 'server'));
      if (admin) {
        const hn = K.input({ value: hi.hostname }), tz = K.input({ value: hi.timezone }), ntp = K.input({ value: (hi.ntp_servers || []).join(', ') });
        grid.append(K.card('Réglages de la machine', K.form(
          K.field('Nom d\'hôte', hn, 'minuscules, 15 caractères maximum ; à changer avant la jonction AD'),
          K.row(K.field('Fuseau horaire', tz, 'ex. Europe/Paris'), K.field('Serveurs NTP', ntp, 'séparés par des virgules')),
          h('div', { class: 'btn-row' }, K.btn('Enregistrer', async () => {
            const b = { timezone: tz.value.trim(), ntp: K.lines(ntp.value) };
            if (hn.value.trim() !== hi.hostname) b.hostname = hn.value.trim();
            await K.put('/api/host', b); K.toast('Réglages enregistrés.', 'ok'); K.setup = null; K.refresh();
          }, 'btn-primary', {}, 'save'))), null, 'sliders-horizontal'));
      }

      // ------------------------------------------------------------------ services
      const want = {};
      for (const s of st.services || []) want[s.name] = s.enabled;
      const svcPill = (s) => s.active === 'active' ? K.pill('actif (' + s.sub + ')', 'ok') : s.active === 'failed' ? K.pill('en échec', 'danger') : K.pill(s.active + ' (' + s.sub + ')', 'off');
      const SVC_ICON = { nfs: 'folder-tree', smb: 'folder-tree', iscsi: 'target', nvmet: 'zap', ssh: 'terminal', smartd: 'activity' };
      const SVC_SEC = { nfs: 'shares', smb: 'shares', iscsi: 'block', nvmet: 'block', smartd: 'disks' };
      el.append(h('div', { class: 'sep' }));
      K.master(el, {
        groups: [
          { key: 'partage', title: 'Services de partage', icon: 'server-cog', items: svc.filter((s) => s.service), id: (s) => s.unit, cols: 3,
            row: (s) => ({ icon: SVC_ICON[s.service] || 'server-cog', tone: SVC_SEC[s.service] || 'system', name: s.service.toUpperCase(), sub: s.unit,
              cols: [['Au démarrage', s.enabled], ['Voulu', s.service in want ? (want[s.service] ? 'activé' : 'désactivé') : 'selon les partages'], ['Chargé', s.loaded]],
              end: [svcPill(s)] }) },
          { key: 'systeme', title: 'Services système', icon: 'settings', items: svc.filter((s) => !s.service), id: (s) => s.unit, cols: 2,
            row: (s) => ({ icon: /kstore/.test(s.unit) ? 'package' : 'settings', tone: 'system', name: s.unit.replace(/\.service$/, ''), sub: s.unit,
              cols: [['Au démarrage', s.enabled], ['Sous-état', s.sub]], end: [svcPill(s)] }) },
        ],
        detail: (s) => ({
          icon: s.service ? (SVC_ICON[s.service] || 'server-cog') : 'settings', tone: s.service ? (SVC_SEC[s.service] || 'system') : 'system',
          title: s.service ? s.service.toUpperCase() : s.unit, sub: s.unit, status: [svcPill(s)],
          body: [K.dsection('État systemd', 'activity', K.kv([['Unité', h('span', { class: 'mono' }, s.unit)], ['Actif', s.active], ['Sous-état', s.sub],
            ['Au démarrage', s.enabled], ['Chargé', s.loaded], s.service ? ['État voulu', s.service in want ? (want[s.service] ? 'activé' : 'désactivé') : 'selon les partages configurés'] : null])),
          s.unit === 'kstore-agent.service' ? K.note('Le moteur kstore ne se redémarre pas depuis l\'interface (il porte les opérations en cours).') : null,
          s.unit === 'kstore-api.service' ? K.note('Redémarrer l\'API recharge l\'interface après quelques secondes.') : null],
          actions: admin ? [
            s.service ? K.btn(want[s.service] === false ? 'Activer' : 'Désactiver', () => K.change((d) => {
              const on = want[s.service] === false;
              const i = d.services.findIndex((x) => x.name === s.service);
              if (i >= 0) d.services[i].enabled = on; else d.services.push({ name: s.service, enabled: on });
            }, { label: 'service ' + s.service + (want[s.service] === false ? ' activé' : ' désactivé'), icon: 'server-cog' }), want[s.service] === false ? 'btn-primary' : '', {}, want[s.service] === false ? 'play' : 'circle-pause') : null,
            s.unit !== 'kstore-agent.service' ? K.btn('Redémarrer', async () => {
              await K.post('/api/services/action', { unit: s.unit, action: 'restart' }); K.toast(s.unit + ' redémarré.', 'ok');
              if (s.unit === 'kstore-api.service') setTimeout(() => location.reload(), 4000); else K.refresh();
            }, '', {}, 'refresh-cw') : null] : null,
        }),
        filters: [{ key: 'actifs', label: 'Actifs', icon: 'circle-check', test: (s) => s.active === 'active' }, { key: 'arretes', label: 'Arrêtés ou en échec', icon: 'circle-pause', test: (s) => s.active !== 'active' }],
      });

      // ------------------------------------------------------------------ certificat
      const tlsBody = h('div', { class: 'form' }, t.present ? K.kv([['Sujet', t.subject], ['Émetteur', t.issuer], ['Noms (SAN)', (t.san || []).join(', ')],
        ['Valide du', K.date(t.not_before)], ['Valide jusqu\'au', K.date(t.not_after)], ['Autosigné', t.self_signed ? K.pill('autosigné', 'warn', false) : K.pill('signé par une autorité', 'ok', false)],
        ['Empreinte SHA-256', h('span', { class: 'mono' }, t.sha256)]]) : K.note('Aucun certificat.', 'warn'));
      if (admin) {
        // 1.7.1 : le certificat est rechargé à chaud (pas de redémarrage) ; repli : redémarrage différé de l'API
        const tlsFait = (r, ok) => {
          K.toast(r && r.reloaded ? ok : 'Certificat en place ; l\'API redémarre, la page se recharge.', 'ok', 6000);
          setTimeout(() => location.reload(), r && r.reloaded ? 2000 : 6000);
        };
        const cert = h('textarea', { class: 'input', rows: 7, spellcheck: 'false', 'aria-label': 'certificat PEM' });
        const key = h('textarea', { class: 'input', rows: 7, spellcheck: 'false', 'aria-label': 'clé privée PEM' });
        tlsBody.append(K.advanced('Remplacer le certificat',
          K.field('Certificat (PEM, chaîne complète)', cert), K.field('Clé privée (PEM, non chiffrée)', key, 'Contrôles : correspondance clé/certificat, validité ; le certificat est pris en compte sans redémarrer l\'API.'),
          h('div', { class: 'btn-row' }, K.btn('Installer', async () => {
            const r = await K.post('/api/tls', { cert: cert.value, key: key.value }); key.value = '';
            tlsFait(r, 'Certificat installé et en service ; la page se recharge.');
          }, 'btn-primary', {}, 'upload'), K.btn('Régénérer un autosigné', async () => {
            tlsFait(await K.post('/api/tls/selfsigned'), 'Certificat autosigné régénéré et en service ; la page se recharge.');
          }, '', {}, 'refresh-cw'))));
      }
      el.append(h('div', { class: 'sep' }), K.card('Certificat HTTPS', tlsBody, null, 'lock-keyhole'));
    }
  };

  /* ================================================================== Mises à jour */
  function followSelfUpdate(prevVersion) {
    const log = h('pre', { class: 'joblog' });
    const status = h('div', { class: 'jobstatus' }, h('span', { class: 'spin' }), ' Mise à jour de kstore en cours (l\'interface redémarre)…');
    let stop = false;
    K.modal('Mise à jour de kstore', h('div', {}, status, log), [{ label: 'Fermer' }], { wide: true, sticky: true, icon: 'circle-arrow-up', tone: 'system', onClose: () => { stop = true; } });
    async function tick() {
      if (stop) return;
      let s;
      try { s = await K.api('GET', '/api/updates/kstore', undefined, { noAuthRedirect: true }); } catch (_) { setTimeout(tick, 2000); return; }
      if (s.log) { log.textContent = s.log; log.scrollTop = log.scrollHeight; }
      // clé USB : « essai » = nouvelle image écrite, la machine redémarre dessus (retour automatique en cas d'échec)
      if (s.state === 'running' || s.state === 'essai') { setTimeout(tick, 3000); return; }
      K.clear(status);
      if (s.state === 'done') {
        status.append(K.pill((s.result || 'kstore ' + s.installed + ' installé') + '. Rechargement de l\'interface dans 3 s.', 'ok'));
        setTimeout(() => location.reload(), 3000);
      } else if (s.state === 'rolled_back') {
        status.append(K.pill((s.result || 'échec : version précédente rétablie') +
          (s.healthy_after_rollback === false ? ' — ATTENTION : contrôle de santé en échec après retour arrière.' : ''), 'warn', 'rotate-ccw'));
      } else status.append(K.pill('État : ' + (s.state || 'inconnu') + ' · version installée ' + (s.installed || prevVersion), 'danger'));
    }
    setTimeout(tick, 2000);
  }

  /* clé USB : images système A/B en lecture seule, configuration enregistrée sur la clé seulement quand elle change */
  function usbCard(us, admin) {
    const emp = us.emplacements || {}, grub = us.grub || {}, conf = us.conf || {}, ram = us.ram || {}, pe = us.persist || {};
    const der = pe.dernier || {}, ess = us.dernier_essai || {};
    const ligne = (s) => {
      const v = emp[s] || {};
      const pills = [];
      if (us.slot === s) pills.push(K.pill('démarrée', 'ok', false));
      if (grub.kstore_slot === s) pills.push(K.pill('validée', 'info', false));
      if (grub.kstore_try === s) pills.push(K.pill('essai au prochain démarrage', 'warn', false));
      if (v.echec) pills.push(K.pill('n\'a pas démarré', 'danger', false));
      return { s: s.toUpperCase(), v: v.version || '—', k: v.noyau || '—', d: v.construite ? K.date(v.construite) : '—', p: pills, ok: !!v.version, slot: s };
    };
    const autre = us.slot === 'a' ? 'b' : 'a';
    const tbl = K.table([
      { label: 'Emplacement', render: (r) => h('b', {}, r.s) }, { label: 'Version', key: 'v', cls: 'mono' }, { label: 'Noyau', key: 'k', cls: 'mono' },
      { label: 'Écrite le', key: 'd' }, { label: 'État', render: (r) => r.p }], ['a', 'b'].map(ligne), { compact: true });
    const essaiTxt = ess.etat === 'retour_arriere' ? K.note(ess.resultat || 'retour arrière', 'warn')
      : ess.etat === 'reussi' ? K.note(ess.resultat || 'image validée', 'ok') : ess.etat === 'en_essai' ? K.note(K.t('Essai de l\'emplacement {s} en attente.', { s: (ess.slot || '?').toUpperCase() }), 'info') : null;
    const body = h('div', { class: 'form' },
      K.note(us.essai && !us.confirme ? 'Démarrage d\'essai en cours de validation : la configuration n\'est pas encore enregistrée sur la clé.'
        : 'Système en lecture seule sur la clé, fonctionnement en RAM. La configuration est écrite sur la clé seulement quand elle change ; une mise à jour écrit l\'emplacement libre et y démarre, avec retour automatique si le démarrage échoue.', 'info'),
      tbl, essaiTxt,
      K.kv([['Dernier enregistrement', der.ts ? h('span', {}, K.date(der.ts) + ' (' + K.ago(der.ts) + ') · ', K.bytes(der.octets || 0)) : 'aucun depuis le démarrage'],
        ['Enregistrements depuis le démarrage', String(pe.enregistrements_session || 0)],
        ['Écrit sur la clé depuis le démarrage', us.ecrit_cle === null || us.ecrit_cle === undefined ? '—' : K.bytes(us.ecrit_cle)],
        ['Partition de configuration', conf.taille ? K.bytes(conf.taille - conf.libre) + ' / ' + K.bytes(conf.taille) : '—'],
        ['RAM utilisée par le système', ram.taille ? K.bytes(ram.utilise) + ' / ' + K.bytes(ram.taille) : '—'],
        pe.erreur ? ['Erreur d\'enregistrement', K.pill(pe.erreur.message, 'danger', false)] : null]),
      admin ? h('div', { class: 'btn-row' },
        K.btn('Enregistrer la configuration maintenant', async () => {
          const r = await K.post('/api/usb/save');
          K.toast(r.enregistrement ? 'Configuration enregistrée sur la clé.' : 'Configuration inchangée : rien écrit sur la clé.', 'ok'); K.refresh();
        }, '', {}, 'save'),
        (emp[autre] || {}).version && !(emp[autre] || {}).echec ? K.btn(K.t('Démarrer sur l\'image de l\'emplacement {s}…', { s: autre.toUpperCase() }), () => {
          const host = (K.host && K.host.hostname) || (K.setup && K.setup.hostname) || '';
          K.confirmDanger(K.t('Démarrer sur l\'emplacement {s}', { s: autre.toUpperCase() }),
            K.t('Redémarrage immédiat sur kstore {v} ; retour automatique à l\'image actuelle si elle ne démarre pas.', { v: emp[autre].version }), host, async (c, totp) => {
              await K.post('/api/usb/basculer', { slot: autre, confirm: c, totp });
              K.toast('Redémarrage demandé. L\'interface sera de retour dans une à deux minutes.', 'warn', 15000);
            });
        }, 'btn-danger', {}, 'rotate-ccw') : null) : null);
    return K.card('Clé USB · images système A/B', body, null, 'layers');
  }

  K.pages.updates = {
    title: 'Mises à jour',
    async render(el) {
      const admin = K.can('admin');
      const u = await K.get('/api/updates');
      const apt = u.apt || {}, lc = u.last_check || {}, ks = u.kstore || {}, src = u.source || {};
      const kc = lc.kstore || {};
      const pk = apt.packages || [];
      const sec = pk.filter((p) => p.security).length;
      const avail = kc.ok && kc.available && kc.latest;
      const cur = ks.installed || kc.current || '—';
      el.append(K.pageHead('Mises à jour', 'Dernière vérification : ' + (lc.ts ? K.date(lc.ts) + ' (' + K.ago(lc.ts) + ')' : 'jamais') +
        (src.auto_check ? ' · automatique toutes les ' + src.interval_h + ' h' : ' · vérification automatique désactivée'),
      admin ? K.btn('Vérifier maintenant', async () => {
        const r = await K.post('/api/updates/check');
        await K.watchJob(r.job, 'Vérification des mises à jour', { icon: 'refresh-cw', onDone: () => K.loadUpdates() }); K.refresh();
      }, 'btn-primary', {}, 'refresh-cw') : null,
      { stats: [['package', cur, 'kstore installé'], ['cloud-download', kc.latest ? kc.latest.version : '—', 'dernière publiée'],
        ['package-check', String(pk.length), 'paquets Debian'], ['shield-alert', String(sec), 'de sécurité'], apt.reboot_required ? ['power', 'requis', 'redémarrage'] : null] }));

      // ------------------------------------------------------------------ kstore
      const kBody = h('div', { class: 'form' },
        h('div', { class: 'upd-hero' }, K.tile('package', 'system', 'otile-lg'),
          h('div', { class: 'o-main' }, h('div', { class: 'upd-ver' }, 'kstore ', h('b', {}, cur), avail ? [K.icon('arrow-right'), h('b', {}, kc.latest.version)] : null),
            h('div', { class: 'muted' }, kc.ok === false ? 'Vérification en échec : ' + kc.error : kc.latest ? 'Dernière publiée : ' + kc.latest.version + (kc.latest.released_at ? ' (' + K.date(kc.latest.released_at) + ')' : '') : 'Aucune version publiée connue')),
          avail ? K.pill('nouvelle version disponible', 'info', 'rocket') : kc.ok ? K.pill('à jour', 'ok') : kc.ok === false ? K.pill('vérification en échec', 'warn') : null),
        avail ? h('div', {}, h('div', { class: 'label-upper' }, 'Notes de version ' + kc.latest.version), h('pre', { class: 'pre' }, kc.latest.notes || '(aucune note)')) : null,
        avail && admin ? h('div', { class: 'inline' }, K.btn(['Mettre à jour ', h('span', { class: 'nocase' }, 'kstore ' + cur + ' → ' + kc.latest.version)], async () => {
          const r = await K.post('/api/updates/kstore');
          const j = await K.watchJob(r.job, 'Téléchargement et lancement de la mise à jour', { tolerateDown: true, icon: 'cloud-download' });
          if (j && j.state === 'done') followSelfUpdate(ks.installed);
        }, 'btn-primary btn-big', {}, 'circle-arrow-up'), h('span', { class: 'muted' }, 'Empreinte SHA-256 vérifiée ; retour automatique à la version précédente si le contrôle de santé échoue.')) : null,
        ks.state === 'running' ? K.btn('Suivre la mise à jour en cours', () => followSelfUpdate(ks.installed), '', {}, 'activity') : null,
        K.kv([['Source', h('span', { class: 'mono' }, src.source === 'github' ? 'GitHub · ' + (src.github_repo || 'gregoryrochevirt/kstore') : src.source === 'http' ? 'HTTP · ' + src.http_url : 'GitLab · ' + src.gitlab_url + ' · ' + src.project)],
          ['Paquets conservés (retour arrière)', (ks.kept || []).join(', ')],
          ks.state ? ['Dernière mise à jour', h('span', {}, K.pill(({ done: 'réussie', rolled_back: 'échec, retour arrière', running: 'en cours' }[ks.state] || ks.state),
            ks.state === 'done' ? 'ok' : ks.state === 'running' ? 'info' : 'warn', false), ' ', (ks.from || '?') + ' → ' + (ks.to || '?') + (ks.ended ? ' · ' + K.date(ks.ended) : ''))] : null]));
      if (admin) {
        const fichier = h('input', { type: 'file', accept: '.deb', class: 'input', 'aria-label': 'paquet kstore .deb' });
        kBody.append(K.advanced('Installer un paquet envoyé depuis ce poste',
          h('div', { class: 'inline' }, fichier, K.btn('Envoyer et mettre à jour', async () => {
            const f = fichier.files[0];
            if (!f) { K.toast('Choisir un fichier kstore_X.Y.Z_all.deb.', 'error'); return; }
            const fd = new FormData(); fd.append('file', f, f.name);
            const r = await fetch('/api/updates/kstore/upload', { method: 'POST', credentials: 'same-origin', body: fd,
              headers: { 'X-CSRF-Token': (K.me && K.me.csrf) || '', Accept: 'application/json' } });
            const d = await r.json().catch(() => ({}));
            if (!r.ok) { K.err({ detail: d.detail || ('HTTP ' + r.status) }); return; }
            const j = await K.watchJob(d.job, 'Mise à jour vers kstore ' + d.version, { tolerateDown: true, icon: 'upload' });
            if (j && j.state === 'done') followSelfUpdate(ks.installed);
          }, 'btn-primary', {}, 'upload')),
          h('div', { class: 'muted' }, 'Nom, paquet et version contrôlés ; version supérieure à l\'installée exigée ; même retour arrière automatique.')));
      }
      el.append(K.card('kstore', kBody, null, 'package'));
      if (ks.usb && ks.usb.actif) el.append(usbCard(ks.usb, admin));

      // ------------------------------------------------------------------ apt
      const sel = new Set();
      const rows = pk.map((p) => {
        let c = null;
        if (admin && !p.held) { c = h('input', { type: 'checkbox', class: 'pkg-check', checked: true, value: p.name, 'aria-label': 'mettre à jour ' + p.name }); sel.add(p.name);
          c.addEventListener('change', () => { c.checked ? sel.add(p.name) : sel.delete(p.name); }); }
        return Object.assign({ _c: c }, p);
      });
      const tbl = K.table([
        { label: '', render: (p) => p._c },
        { label: 'Paquet', render: (p) => h('span', { class: 'inline' }, K.icon(p.security ? 'shield-alert' : 'package', 'ico-sm'), h('b', {}, p.name)) },
        { label: 'Installé', key: 'installed', cls: 'mono' }, { label: 'Disponible', key: 'candidate', cls: 'mono' },
        { label: 'Type', render: (p) => [p.security ? K.pill('sécurité', 'warn', 'shield-alert') : K.pill('normal', 'off', false), p.held ? K.pill('bloqué', 'info', 'lock') : null] },
        { label: '', cls: 'actions', render: (p) => h('span', { class: 'btn-row' },
          K.btn('Changelog', async () => { const r = await K.get('/api/updates/changelog?package=' + encodeURIComponent(p.name));
            K.modal('Changelog · ' + p.name, h('pre', { class: 'pre' }, r.text), [{ label: 'Fermer' }], { wide: true, icon: 'file-text', tone: 'system' }); }, 'btn-sm', {}, 'file-text'),
          admin ? K.btn(p.held ? 'Débloquer' : 'Bloquer', async () => { await K.post('/api/updates/hold', { package: p.name, hold: !p.held }); K.refresh(); }, 'btn-sm btn-ghost', {}, p.held ? 'lock-keyhole' : 'lock') : null) }],
      rows, { compact: true });
      const aptBody = h('div', { class: 'form' },
        K.kv([['Système', (apt.os && apt.os.name) + ' · noyau ' + (apt.os && apt.os.kernel)], ['Index apt', apt.last_refresh ? K.date(apt.last_refresh) : '—'],
          ['Bloqués', (apt.holds || []).join(', ') || 'aucun']]),
        apt.reboot_required ? K.note('Redémarrage requis' + ((apt.reboot_pkgs || []).length ? ' (' + apt.reboot_pkgs.join(', ') + ')' : '') + '.', 'warn') : null,
        pk.length ? tbl : K.empty('package-check', 'Paquets Debian à jour', 'Aucune mise à jour de paquet disponible à la dernière vérification.', null, true),
        admin && pk.length ? h('div', { class: 'inline' }, K.btn('Mettre à jour les paquets cochés', async () => {
          const all = pk.filter((p) => !p.held).map((p) => p.name);
          const packages = sel.size === all.length ? [] : [...sel];
          if (!sel.size) { K.toast('Aucun paquet sélectionné.', 'error'); return; }
          const r = await K.post('/api/updates/apply', { packages });
          const j = await K.watchJob(r.job, 'Mise à jour des paquets', { icon: 'package', onDone: (job, extra) => {
            const res = job.result || {};
            if (res.reboot_required) extra.append(K.note('Redémarrage requis pour terminer la mise à jour.', 'warn'), K.btn('Redémarrer maintenant…', () => rebootDialog(), 'btn-danger', {}, 'power'));
          } });
          K.loadUpdates(); if (j) K.refresh();
        }, 'btn-primary btn-big', {}, 'download'), h('span', { class: 'muted' }, 'Tous cochés par défaut ; journal apt en direct.')) : null,
        apt.reboot_required && admin ? h('div', {}, K.btn('Redémarrer…', () => rebootDialog(), 'btn-danger', {}, 'power')) : null);
      el.append(K.card('Paquets Debian', aptBody, null, 'package-check'));

      // ------------------------------------------------------------------ source
      if (admin) {
        const url = K.input({ value: src.gitlab_url || '' }), proj = K.input({ value: src.project || '' });
        const repo = K.input({ value: src.github_repo || 'gregoryrochevirt/kstore', spellcheck: 'false' });
        const hurl = K.input({ value: src.http_url || '' });
        const iv = K.input({ type: 'number', min: 1, max: 168, value: src.interval_h });
        const auto = K.check('Vérification automatique', src.auto_check, {}, 'indicateur seulement : rien n\'est installé sans clic');
        const tok = K.input({ type: 'password', autocomplete: 'off' });
        const clr = K.check('Supprimer le jeton enregistré', false);
        const ghBox = K.field('Dépôt GitHub', repo, 'propriétaire/dépôt ; releases publiques, aucun jeton');
        const gitBox = h('div', { class: 'form' }, K.row(K.field('URL GitLab', url), K.field('Projet', proj, 'ex. groupe/kstore')),
          K.row(K.field('Jeton d\'accès en lecture (facultatif)', tok, 'vide = inchangé ; stocké hors base, jamais réaffiché'), h('div', { class: 'field' }, clr.el)));
        const httpBox = K.field('URL HTTP', hurl, 'dossier servant kstore-latest.json et le .deb (sortie de build-deb.sh) ; ex. http://depot.exemple.lan:8099');
        const typ = K.choices([{ value: 'github', icon: 'globe', tone: 'system', title: 'Releases GitHub', text: 'Versions publiques du projet, sans jeton.' },
          { value: 'gitlab', icon: 'git-branch', tone: 'system', title: 'Releases GitLab', text: 'Paquets publiés par la CI du projet.' },
          { value: 'http', icon: 'globe', tone: 'system', title: 'Serveur HTTP', text: 'N\'importe quel serveur web qui sert kstore-latest.json.' }], src.source || 'github', () => sync());
        const sync = () => { ghBox.hidden = typ.val() !== 'github'; gitBox.hidden = typ.val() !== 'gitlab'; httpBox.hidden = typ.val() !== 'http'; };
        sync();
        el.append(K.card('Source des mises à jour kstore', h('div', { class: 'form' },
          K.advanced('Modifier la source', K.field('Type de source', typ), ghBox, httpBox, gitBox, K.row(K.field('Intervalle de vérification (h)', iv), h('div', { class: 'field' }, auto.el)),
            h('div', { class: 'btn-row' }, K.btn('Enregistrer', async () => {
              await K.put('/api/updates/source', { source: typ.val(), github_repo: repo.value.trim(), http_url: hurl.value.trim(), gitlab_url: url.value.trim(), project: proj.value.trim(), interval_h: +iv.value, auto_check: auto.input.checked,
                token: tok.value || undefined, token_clear: clr.input.checked });
              K.toast('Source enregistrée.', 'ok'); K.refresh();
            }, 'btn-primary', {}, 'save')))), null, 'cloud-download'));
      }
    }
  };

  /* ================================================================== Accès & sécurité */
  K.pages.access = {
    title: 'Accès & sécurité',
    async render(el) {
      const [a, ssh, integ] = await Promise.all([K.get('/api/access'), K.get('/api/access/ssh').catch(() => null),
        K.get('/api/v1/vsphere/integration').catch(() => null)]);
      const c = a.oidc || {}, roles = c.roles || {};
      const ad = a.ad || {}, adr = ad.roles || {};
      el.append(K.pageHead('Accès & sécurité', 'Keycloak (OIDC), Active Directory (LDAPS), comptes locaux de secours, jetons d\'API',
        K.can('admin') ? [K.btn('Nouveau jeton', () => newToken(), 'btn-primary', {}, 'plus')] : null,
        { stats: [['key-round', c.enabled ? 'activé' : 'désactivé', 'Keycloak'], ['building-2', ad.enabled ? 'activé' : 'désactivé', 'Active Directory'],
          ['shield-check', String((a.local_admins || []).length), 'compte de secours'], ['fingerprint', String((a.tokens || []).length), 'jetons d\'API']] }));

      // ------------------------------------------------------------------ 1. méthodes d'accès (interrupteurs)
      const methode = (icon, nom, sous, on, fn) => {
        const sw = K.check(on ? 'activé' : 'désactivé', on, fn ? {} : { disabled: true });
        if (fn) sw.input.addEventListener('change', async () => {
          sw.input.disabled = true;
          try { await fn(sw.input.checked); K.toast(K.t('{m} : {e}.', { m: K.t(nom), e: K.t(sw.input.checked ? 'activé' : 'désactivé') }), 'ok'); K.setup = null; K.refresh(); }
          catch (e) { sw.input.checked = !sw.input.checked; K.err(e); } finally { sw.input.disabled = false; }
        });
        return h('div', { class: 'rel methode' }, K.tile(icon, 'system'), h('div', { class: 'r-main' }, h('b', {}, nom), h('div', { class: 'r-sub' }, sous)), h('div', { class: 'switch' }, sw.el));
      };
      el.append(K.card('Méthodes d\'accès', h('div', { class: 'form' },
        methode('key-round', 'Keycloak (OIDC)', c.issuer ? c.issuer : 'non configuré', !!c.enabled, (on) => K.put('/api/access/oidc', { enabled: on })),
        methode('building-2', 'Active Directory (LDAPS)', (ad.servers || []).length ? ad.servers.join(', ') : 'non configuré', !!ad.enabled, (on) => K.put('/api/access/ad', { enabled: on })),
        methode('shield-check', 'Comptes locaux', 'toujours actif : secours quand Keycloak ou l\'annuaire sont injoignables', true, null)), null, 'log-in'));

      // ------------------------------------------------------------------ 2. Keycloak
      const iss = K.input({ value: c.issuer || '' }), cid = K.input({ value: c.client_id || '' });
      const sec = K.input({ type: 'password', autocomplete: 'off' });
      const claim = K.input({ value: c.groups_claim || 'groups' });
      const pub = K.input({ value: c.public_url || '' });
      const ra = K.input({ value: (roles.admin || []).join(', ') }), ro = K.input({ value: (roles.operator || []).join(', ') }), rr = K.input({ value: (roles.reader || []).join(', ') });
      el.append(K.card('Keycloak (OIDC)', K.form(
        h('div', { class: 'inline' }, c.enabled ? K.pill('activé', 'ok') : K.pill('désactivé', 'off'), a.secret_set ? K.pill('secret enregistré', 'ok', 'key-round') : K.pill('secret absent', 'warn', 'key-round')),
        K.row(K.field('Issuer', iss, 'ex. https://sso.exemple.lan/realms/exemple'), K.field('Client', cid)),
        K.field('Secret du client', sec, a.secret_set ? 'enregistré — vide = inchangé' : 'non enregistré'),
        h('div', { class: 'label-upper' }, 'Rôles donnés par les groupes (séparés par des virgules)'),
        K.row(K.field('Administrateur', ra), K.field('Opérateur', ro, 'partages, quotas et snapshots'), K.field('Lecture', rr, 'consultation seule')),
        K.advanced('Options avancées', K.row(K.field('Claim des groupes', claim), K.field('URL publique (facultatif)', pub, 'si l\'interface est publiée derrière un proxy')),
          K.field('URI de redirection à déclarer dans Keycloak', h('code', { class: 'mono' }, a.redirect_uri))),
        h('div', { class: 'btn-row' }, K.btn('Tester', async () => { const r = await K.post('/api/access/oidc/test'); K.toast('OK : ' + r.issuer, 'ok'); }, '', {}, 'search'),
          K.btn('Enregistrer', async () => {
            await K.put('/api/access/oidc', { issuer: iss.value.trim(), client_id: cid.value.trim(), client_secret: sec.value || undefined,
              groups_claim: claim.value.trim(), public_url: pub.value.trim(), roles: { admin: K.lines(ra.value), operator: K.lines(ro.value), reader: K.lines(rr.value) } });
            K.toast('Configuration Keycloak enregistrée.', 'ok'); K.setup = null; K.refresh();
          }, 'btn-primary', {}, 'save'))), null, 'key-round'));

      // ------------------------------------------------------------------ 3. Active Directory (LDAPS)
      el.append(K.card('Active Directory (LDAPS)', K.adForm(ad, a.ad_secret_set, { test: true, onSaved: () => { K.toast('Configuration Active Directory enregistrée.', 'ok'); K.refresh(); } }), null, 'building-2'));

      // ------------------------------------------------------------------ 4. comptes locaux
      const grid = h('div', { class: 'grid' });
      el.append(grid);
      grid.append(K.card('Comptes locaux', h('div', { class: 'form' },
        K.table([
          { label: 'Identifiant', render: (x) => h('span', { class: 'inline' }, K.icon('shield-check', 'ico-sm'), h('b', {}, x.username)) },
          { label: 'Rôle', render: () => 'Administrateur' },
          { label: 'TOTP', render: (x) => x.totp ? K.pill('oui', 'ok', false) : K.pill('non', 'warn', false) },
          { label: 'Dernière connexion', render: (x) => x.last_login ? K.date(x.last_login) : 'jamais' }], a.local_admins || [], { compact: true }),
        K.note(h('span', {}, 'Compte de secours, toujours actif. Mot de passe et double authentification : menu utilisateur → ', h('a', { href: '#/account' }, 'Mon compte'),
          '. En cas de perte : console (compte kstore-ops), puis ', h('code', {}, 'sudo kstore-ctl reset-admin'), '.'))), null, 'shield-check'));

      const newToken = () => {
        const name = K.input({}), role = K.select([['reader', 'lecture'], ['operator', 'opérateur'], ['admin', 'administrateur'], ['vsphere', 'vSphere (stockage)']], 'reader');
        const days = K.input({ type: 'number', min: 1, max: 730, value: 90 });
        // rôle vSphere (intégration vCenter) : jeton seulement, portée limitée à /api/v1/vsphere (kstore/api/vsphere.py)
        const aide = K.note('Rôle vSphere : pour le plugin kstore de vCenter. Le jeton ne sert qu\'aux routes /api/v1/vsphere : créer, agrandir, supprimer les datastores NFS et iSCSI « vs-… », leurs accès et leurs snapshots. Tout le reste de l\'API lui est refusé.');
        const voir = () => { aide.hidden = role.value !== 'vsphere'; };
        role.addEventListener('change', voir); voir();
        K.modal('Nouveau jeton d\'API', K.form(K.field('Nom', name, 'minuscules, ex. supervision'), K.row(K.field('Rôle', role), K.field('Validité (jours)', days, '1 à 730')), aide),
          [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Créer', kind: 'btn-primary', icon: 'plus', action: async () => {
            const r = await K.post('/api/access/tokens', { name: name.value.trim(), role: role.value, days: +days.value });
            K.modal('Jeton créé', h('div', {}, K.note('Copier ce jeton maintenant : il ne sera plus affiché. En-tête : Authorization: Bearer <jeton>.', 'warn'),
              h('pre', { class: 'pre' }, r.token)), [{ label: 'Fermer', action: () => K.refresh() }], { icon: 'fingerprint', tone: 'system', sticky: true });
          } }], { icon: 'fingerprint', tone: 'system' });
      };
      grid.append(K.card('Jetons d\'API', (a.tokens || []).length ? K.table([
        { label: 'Nom', render: (x) => h('span', { class: 'inline' }, K.icon('fingerprint', 'ico-sm'), h('b', {}, x.name)) }, { label: 'Rôle', render: (x) => K.pill(x.role === 'vsphere' ? 'vSphere (stockage)' : x.role, 'acc', false) },
        { label: 'Expire', render: (x) => K.date(x.expires) }, { label: 'Dernier usage', render: (x) => x.last_used ? K.ago(x.last_used) : 'jamais' }, { label: 'Par', key: 'actor' },
        { label: '', cls: 'actions', render: (x) => K.btn('Révoquer', async () => { await K.del('/api/access/tokens/' + encodeURIComponent(x.id)); K.refresh(); }, 'btn-sm btn-danger', {}, 'trash-2') }],
      a.tokens, { compact: true }) : K.empty('fingerprint', 'Aucun jeton d\'API', 'Un jeton permet à un script ou à un outil de supervision d\'appeler l\'API avec un rôle limité.',
        K.btn('Nouveau jeton', newToken, 'btn-primary', {}, 'plus'), true),
      null, 'fingerprint'));   // création par le bouton du haut (2026-12-20)

      // accès SSH de maintenance : compte console kstore-ops (verrouillé et sans clé sur une OVA, une ISO générique
      // ou une image Pi), ouvert ici pour un diagnostic root puis refermé
      if (ssh) {
        const host = (K.host && K.host.hostname) || (K.setup && K.setup.hostname) || '';
        const keys = h('textarea', { class: 'input mono', rows: 3, spellcheck: 'false', 'aria-label': 'clés publiques SSH', placeholder: 'ssh-ed25519 AAAA… commentaire' });
        const pw = K.input({ type: 'password', autocomplete: 'new-password' });
        const ouvert = ssh.keys.length > 0;
        const envoyer = (enabled) => K.confirmDanger(enabled ? 'Ouvrir l\'accès SSH de maintenance' : 'Fermer l\'accès SSH de maintenance',
          enabled ? 'Le compte ' + ssh.user + ' (sudo) sera joignable en SSH avec ces clés. À refermer après le diagnostic.'
            : 'Les clés de ' + ssh.user + ' sont retirées et son sudo revient à « kstore-ctl reset-admin ». Son mot de passe de console de secours est gardé.', host, async (c, totp) => {
            await K.put('/api/access/ssh', { enabled, keys: keys.value.split('\n').map((x) => x.trim()).filter(Boolean),
              password: pw.value || undefined, confirm: c, totp });
            K.toast(enabled ? 'Accès SSH de maintenance ouvert.' : 'Accès SSH de maintenance fermé.', enabled ? 'warn' : 'ok'); K.refresh();
          });
        el.append(K.card('Accès SSH de maintenance', K.form(
          h('div', { class: 'inline' }, ouvert ? K.pill('ouvert', 'warn', 'lock-keyhole') : K.pill('fermé', 'ok', 'lock'),
            K.pill('mot de passe sudo ' + (ssh.password ? 'défini' : 'verrouillé'), ssh.password ? 'warn' : 'off', 'key-round'),
            K.pill('service SSH ' + (ssh.ssh_active ? 'actif' : 'arrêté'), ssh.ssh_active ? 'ok' : 'off', 'server-cog'),
            ssh.sudo ? (ssh.sudo === 'complet' ? K.pill('sudo complet', 'warn', 'shield-alert') : K.pill('sudo limité au secours (kstore-ctl)', 'ok', 'shield-check')) : null),
          ssh.keys.length ? K.table([{ label: 'Type', key: 'type' }, { label: 'Empreinte', render: (x) => h('code', { class: 'mono' }, x.fingerprint) }, { label: 'Commentaire', key: 'comment' }], ssh.keys, { compact: true }) : null,
          K.field('Clés publiques (une par ligne)', keys, ouvert ? 'remplacent les clés actuelles' : 'compte ' + ssh.user + ' : sudo complet tant que l\'accès est ouvert'),
          K.field('Mot de passe sudo (facultatif)', pw, '12 caractères minimum ; vide = inchangé'),
          K.note('Diagnostic root uniquement : l\'administration normale passe par cette interface. Accès fermé, ' + ssh.user + ' n\'a droit qu\'à « sudo kstore-ctl reset-admin » et « enroll-code » (secours en console). Confirmation par le nom de la machine et la ré-authentification.'),
          h('div', { class: 'btn-row' }, ouvert ? K.btn('Fermer l\'accès', () => envoyer(false), 'btn-danger', {}, 'lock') : null,
            K.btn(ouvert ? 'Remplacer les clés' : 'Ouvrir l\'accès', () => envoyer(true), 'btn-primary', {}, 'terminal'))), null, 'terminal'));
      }
      // intégration vCenter (désactivée par défaut) : origines HTTPS des vCenter autorisées à afficher l'interface
      // dans un cadre (frame-ancestors des pages de l'interface seulement, jamais de l'API) ; recopiées au pair en HA
      if (integ) {
        const orig = h('textarea', { class: 'input mono', rows: 3, spellcheck: 'false', 'aria-label': 'origines vCenter', placeholder: 'https://vc.exemple.lan' });
        orig.value = (integ.origines || []).join('\n');
        el.append(K.card('Intégration vCenter', K.form(
          h('div', { class: 'inline' }, integ.actif ? K.pill('activée', 'warn', 'puzzle') : K.pill('désactivée', 'off', 'puzzle')),
          K.field('Origines autorisées (une par ligne)', orig, 'https://hôte[:port] des vCenter enregistrés, sans chemin ; vide = désactivée'),
          K.note('Ces vCenter peuvent afficher les pages de l\'interface kstore dans un cadre du vSphere Client. L\'API n\'est jamais concernée ; les autres sites restent refusés. En haute disponibilité, le réglage est recopié sur le pair.'),
          h('div', { class: 'btn-row' }, K.btn('Enregistrer', async () => {
            await K.put('/api/v1/vsphere/integration', { origines: orig.value.split('\n').map((x) => x.trim()).filter(Boolean) });
            K.toast('Intégration vCenter enregistrée.', 'ok'); K.refresh();
          }, 'btn-primary', {}, 'save'))), null, 'puzzle'));
      }

    }
  };

  /* ================================================================== Configuration */
  K.pages.config = {
    title: 'Configuration',
    async render(el) {
      const revs = await K.get('/api/revisions');
      const ok = revs.filter((r) => r.status === 'applied').length;
      el.append(K.pageHead('Configuration', 'Fichier de configuration, sauvegarde chiffrée et historique des révisions', null,
        { stats: [['git-branch', String(revs.length), 'révisions'], ['circle-check', String(ok), 'appliquées'], revs[0] ? ['clock', K.ago(revs[0].ts), 'dernière'] : null] }));

      // ---- fichier de configuration (1.7.0) : export YAML, import avec aperçu des différences, nom + TOTP, audit
      const fpass = K.input({ type: 'password', autocomplete: 'new-password' });
      const ffile = h('input', { type: 'file', accept: '.yaml,.yml,.json,application/yaml,application/json', class: 'input', 'aria-label': 'fichier de configuration' });
      const fipass = K.input({ type: 'password', autocomplete: 'off' });
      const apercu = h('div');
      const fb = await K.get('/api/config/firstboot').catch(() => ({}));
      el.append(h('div', { class: 'grid' },
        K.card('Exporter le fichier de configuration', K.form(
          K.note('Fichier YAML (format kstore-config, version 1) : système, réseau, compte admin (hash), annuaire, haute disponibilité et stockage. Sans phrase de passe, aucun secret n\'est inclus ; avec, les secrets (TOTP, CHAP, Keycloak, jeton de mise à jour) sont chiffrés.'),
          K.field('Phrase de passe des secrets (facultative)', fpass, '12 caractères minimum ; vide = secrets exclus'),
          h('div', { class: 'btn-row' }, K.btn('Exporter', async () => {
            const txt = await K.api('POST', '/api/config/file/export', { passphrase: fpass.value || undefined }, { text: true });
            const blob = new Blob([txt], { type: 'application/yaml' });
            const a = h('a', { href: URL.createObjectURL(blob), download: 'kstore-config-' + ((K.setup && K.setup.hostname) || 'kstore') + '-' + new Date().toISOString().slice(0, 19).replace(/[:T]/g, '') + '.yaml' });
            document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
            fpass.value = ''; K.toast('Fichier de configuration exporté.', 'ok');
          }, 'btn-primary', {}, 'file-down'),
          h('a', { class: 'btn btn-ghost', href: '/api/config/file/schema', target: '_blank', rel: 'noopener' }, K.icon('file-json'), 'Schéma JSON'))), null, 'file-down'),
        K.card('Importer un fichier de configuration', K.form(
          K.note('Le fichier est validé puis comparé à cette machine : rien n\'est modifié avant votre confirmation (nom de la machine + code TOTP). Le stockage passe ensuite par le plan habituel.'),
          K.field('Fichier (YAML ou JSON)', ffile), K.field('Phrase de passe des secrets', fipass, 'seulement si le fichier contient des secrets chiffrés'),
          h('div', { class: 'btn-row' }, K.btn('Vérifier et comparer', async () => {
            if (!ffile.files.length) { K.toast('Choisir un fichier.', 'error'); return; }
            const text = await ffile.files[0].text();
            const pp = fipass.value;
            K.clear(apercu).append(K.loading());
            try {
              const r = await K.post('/api/config/file/preview', { text, passphrase: pp || undefined });
              montrerApercu(r, text, pp);
            } catch (e) { K.clear(apercu).append(K.note(K.t('Fichier refusé : {e}', { e: K.t(e.detail || e.message) }), 'danger')); }
          }, 'btn-primary', {}, 'file-search'))), null, 'file-up')));
      if (fb && fb.found) {
        el.append(K.card('Premier démarrage : fichier de configuration', K.form(
          K.kv([['Source', fb.source], ['Date', K.date(fb.ts)], ['Résultat', fb.error ? 'refusé' : fb.ok ? 'appliqué' : 'partiel']]),
          fb.error ? K.note(fb.error, 'danger') : null,
          (fb.sections || []).length ? K.table([{ label: 'Section', render: (x) => x.section }, { label: 'Résultat', render: (x) => K.pill(x.ok ? 'ok' : 'échec', x.ok ? 'ok' : 'danger') }, { label: 'Détail', render: (x) => x.detail }], fb.sections, { compact: true }) : null), null, 'rocket'));
      }
      el.append(apercu);

      function valeur(v) {
        if (v === null || v === undefined) return h('span', { class: 'muted' }, '—');
        return h('code', { class: 'mono' }, typeof v === 'string' ? v : JSON.stringify(v));
      }
      function montrerApercu(r, text, pp) {
        const choix = {};
        const blocs = r.sections.map((s) => {
          const vide = !s.changes.length;
          const c = K.check(s.title, !vide && s.applicable, { disabled: vide || !s.applicable });
          choix[s.key] = c.input;
          return h('div', { class: 'form' }, h('div', { class: 'inline' }, c.el,
            vide ? K.pill('identique', 'off', 'check') : K.pill(K.plural(s.changes.length, 'différence'), 'warn', 'git-compare'),
            s.applicable ? null : K.pill('non applicable', 'danger', 'ban')),
          s.note ? K.note(s.note, s.applicable ? 'info' : 'warn') : null,
          (s.destructive || []).length ? K.note(K.t('Disque effacé : {d}', { d: s.destructive.join(', ') }), 'danger') : null,
          vide ? null : K.advanced(K.t('Différences ({n})', { n: s.changes.length }), K.table([{ label: 'Champ', render: (x) => h('code', { class: 'mono' }, x.path) }, { label: 'Actuel', render: (x) => valeur(x.before) }, { label: 'Fichier', render: (x) => valeur(x.after) }], s.changes.slice(0, 300), { compact: true })));
        });
        const host = (K.setup && K.setup.hostname) || '';
        K.clear(apercu).append(K.card('Aperçu de l\'import', K.form(
          r.meta && r.meta.source_host ? K.note(K.t('Fichier exporté de {h} le {d} (kstore {v}).', { h: r.meta.source_host, d: r.meta.created || '?', v: r.meta.kstore_version || '?' })) : null,
          (r.install_only || []).length ? K.note(K.t('Sections lues seulement à l\'installation (ISO), ignorées ici : {s}.', { s: r.install_only.join(', ') })) : null,
          blocs,
          h('div', { class: 'btn-row' }, K.btn('Appliquer les sections cochées', () => {
            const sections = Object.keys(choix).filter((k) => choix[k].checked);
            if (!sections.length) { K.toast('Aucune section cochée.', 'error'); return; }
            const autres = sections.filter((k) => k !== 'storage');
            K.confirmDanger('Importer la configuration', K.t('Sections appliquées : {s}. Le réseau éventuel est appliqué en essai, à confirmer dans la page Réseau.', { s: sections.map((k) => K.t(r.sections.find((s) => s.key === k).title)).join(', ') }), host, async (c, totp) => {
              if (autres.length) {
                const a = await K.post('/api/config/file/apply', { text, passphrase: pp || undefined, sections: autres, confirm: c, totp });
                await K.watchJob(a.job, 'Import de la configuration', { icon: 'file-up' });
              }
              if (sections.includes('storage') && r.storage_desired) await K.planApply(r.storage_desired, {}, { reason: 'import du fichier de configuration' });
              K.refresh();
            });
          }, 'btn-primary', {}, 'play'))), null, 'git-compare'));
      }

      // ---- sauvegarde chiffrée au format 1.6 (toujours lisible)
      const pass = K.input({ type: 'password', autocomplete: 'new-password' });
      const file = h('input', { type: 'file', accept: 'application/json,.json', class: 'input', 'aria-label': 'fichier de configuration' });
      const ipass = K.input({ type: 'password', autocomplete: 'off' });
      el.append(K.advanced('Sauvegarde complète (format 1.6)', h('div', { class: 'grid' },
        K.card('Exporter la configuration', K.form(
          K.note('Fichier JSON : état désiré, réglages (Keycloak, mises à jour) et secrets (CHAP, secret OIDC) chiffrés avec la phrase de passe.'),
          K.field('Phrase de passe', pass, '12 caractères minimum ; indispensable pour réimporter'),
          h('div', { class: 'btn-row' }, K.btn('Exporter', async () => {
            const doc = await K.post('/api/config/export', { passphrase: pass.value });
            const blob = new Blob([JSON.stringify(doc, null, 1)], { type: 'application/json' });
            const a = h('a', { href: URL.createObjectURL(blob), download: 'kstore-config-' + ((K.setup && K.setup.hostname) || 'kstore') + '-' + new Date().toISOString().slice(0, 19).replace(/[:T]/g, '') + '.json' });
            document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
            pass.value = ''; K.toast('Configuration exportée.', 'ok');
          }, 'btn-primary', {}, 'file-down'))), null, 'file-down'),
        K.card('Importer une configuration', K.form(
          K.note('Les réglages et secrets sont restaurés ; l\'état désiré importé est présenté sous forme de plan avant toute application.', 'warn'),
          K.field('Fichier', file), K.field('Phrase de passe', ipass),
          h('div', { class: 'btn-row' }, K.btn('Importer et voir le plan', async () => {
            if (!file.files.length) { K.toast('Choisir un fichier.', 'error'); return; }
            let doc;
            try { doc = JSON.parse(await file.files[0].text()); } catch (e) { K.toast('Fichier JSON illisible : ' + e.message, 'error'); return; }
            const r = await K.post('/api/config/import', { document: doc, passphrase: ipass.value });
            ipass.value = '';
            await K.showPlan(r.desired, {}, r.plan, { reason: 'import de configuration' });
          }, 'btn-primary', {}, 'file-up'))), null, 'file-up'))));

      el.append(h('div', { class: 'sep' }));
      const detailCache = {};
      K.master(el, {
        groups: [{ key: 'rev', title: 'Révisions de la configuration', icon: 'git-branch', items: revs, id: (r) => r.id, cols: 2,
          row: (r) => ({ icon: r.status === 'applied' ? 'git-branch' : 'rotate-ccw', tone: r.status === 'applied' ? 'volumes' : 'block', name: 'Révision ' + r.id, sub: r.reason || '—',
            cols: [['Date', K.ago(r.ts)], ['Acteur', r.actor]], end: [resPill(r.status)] }),
          empty: K.empty('git-branch', 'Aucune révision', 'Chaque application d\'un plan crée une révision.', null, true) }],
        detail: (r) => {
          const res = h('div', {}, K.loading());
          const load = detailCache[r.id] || (detailCache[r.id] = K.get('/api/revisions/' + r.id));
          load.then((d) => K.clear(res).append(
            K.dsection('Résultat', 'list-checks', h('pre', { class: 'pre' }, JSON.stringify(d.result, null, 1))),
            K.dsection('État désiré', 'file-json', K.advanced('Afficher le JSON', h('pre', { class: 'pre' }, JSON.stringify(d.desired, null, 1)))))).catch((e) => K.clear(res).append(K.note(e.detail || e.message, 'danger')));
          return {
            icon: 'git-branch', tone: 'system', title: 'Révision ' + r.id, sub: K.date(r.ts) + ' · ' + r.actor, status: [resPill(r.status)],
            body: [K.dsection('Révision', 'info', K.kv([['Date', K.date(r.ts)], ['Acteur', r.actor], ['Motif', r.reason], ['Résultat', r.status]])), res],
            actions: K.can('admin') && r.status === 'applied' ? [K.btn('Revenir à cette révision', async () => {
              const d = await load;
              await K.planApply(d.desired, {}, { reason: 'retour à la révision ' + r.id });
            }, 'btn-primary', {}, 'rotate-ccw')] : null,
          };
        },
        filters: [{ key: 'ok', label: 'Appliquées', icon: 'circle-check', test: (r) => r.status === 'applied' }, { key: 'ko', label: 'Défaites ou en échec', icon: 'rotate-ccw', test: (r) => r.status !== 'applied' }],
      });
    }
  };

  /* ================================================================== Journaux : paquet de support, syslog distant */
  K.pages.logs = {
    title: 'Journaux',
    async render(el) {
      const [desired, obs, ha] = await Promise.all([K.desired(), K.get('/api/syslog').catch(() => ({})),
        K.get('/api/ha').catch(() => null)]);
      const cl = ha && ha.agent && ha.agent.enabled ? ha.agent : null;
      const sl = desired.syslog;
      el.append(K.pageHead('Journaux', 'Paquet de logs pour le support et envoi vers un serveur syslog', null,
        { stats: [['arrow-up-right', sl ? sl.host + ':' + sl.port : 'aucun', 'serveur syslog'], ['activity', obs.active ? 'actif' : 'arrêté', 'rsyslog']] }));

      // ---- paquet de support
      const pair = cl ? K.check('Inclure le paquet du partenaire (' + (cl.peer || 'autre nœud') + ')', true) : null;
      const pairBox = pair ? pair.input : null;
      const dl = K.btn('Télécharger le paquet de logs', async () => {
        K.toast('Préparation du paquet (jusqu\'à une minute)…', 'info', 60000);
        const r = await fetch('/api/support/bundle', { method: 'POST', credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': (K.me && K.me.csrf) || '' },
          body: JSON.stringify({ pair: !!(pairBox && pairBox.checked) }) });
        if (!r.ok) { let d = 'HTTP ' + r.status; try { d = (await r.json()).detail || d; } catch (_) { /* */ } K.toast(d, 'error', 9000); return; }
        const cd = r.headers.get('content-disposition') || '';
        const m = cd.match(/filename="?([^";]+)"?/);
        const a = h('a', { href: URL.createObjectURL(await r.blob()), download: m ? m[1] : 'kstore-support.tar.gz' });
        document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
        K.toast('Paquet de logs téléchargé.', 'ok');
      }, 'btn-primary', {}, 'download');
      const grid = h('div', { class: 'grid' });
      grid.append(K.card('Paquet de logs pour le support', K.form(
        K.note('Archive .tar.gz : journaux des 7 derniers jours (services kstore, stockage, partages, HA, noyau), état des disques, du réseau, de la réplication et des partages, versions des paquets, journal d\'audit. Mots de passe, jetons, clés et secrets sont masqués.'),
        pair ? pair.el : null, h('div', { class: 'btn-row' }, dl)), null, 'file-down'));

      // ---- syslog distant
      const host = K.input({ value: sl ? sl.host : '', placeholder: 'syslog.exemple.lan ou 10.0.0.10', 'aria-label': 'serveur syslog' });
      const port = K.input({ type: 'number', min: 1, max: 65535, value: sl ? sl.port : 514, 'aria-label': 'port' });
      const proto = K.select([['udp', 'UDP'], ['tcp', 'TCP'], ['tls', 'TCP + TLS']], sl ? sl.protocol : 'udp');
      const sev = K.select([['emerg', 'Urgence'], ['alert', 'Alerte'], ['crit', 'Critique'], ['err', 'Erreur'], ['warning', 'Avertissement'],
        ['notice', 'Notice'], ['info', 'Information'], ['debug', 'Débogage']], sl ? sl.severity : 'info');
      const ca = h('textarea', { class: 'input', rows: 4, spellcheck: 'false', placeholder: '-----BEGIN CERTIFICATE-----', 'aria-label': 'autorité de certification' }, sl && sl.ca ? sl.ca : '');
      const caField = K.field('Autorité de certification du serveur (facultatif)', ca, 'Vide : chiffré sans vérifier le serveur. Rempli : le nom du serveur doit figurer dans son certificat.');
      const majCa = () => { caField.style.display = proto.value === 'tls' ? '' : 'none'; };
      proto.addEventListener('change', majCa); majCa();
      const parDefaut = { udp: 514, tcp: 514, tls: 6514 };
      proto.addEventListener('change', () => { if (['514', '6514'].includes(port.value)) port.value = parDefaut[proto.value]; });
      const btns = h('div', { class: 'btn-row' });
      if (K.can('admin')) {
        btns.append(K.btn('Enregistrer', () => K.change((d) => {
          const v = { host: host.value.trim(), port: parseInt(port.value, 10) || 514, protocol: proto.value, severity: sev.value,
            ca: proto.value === 'tls' && ca.value.trim() ? ca.value.trim() : null };
          if (!v.host) { K.toast('Indiquer le serveur syslog.', 'error'); return false; }
          d.syslog = v;
        }, { label: 'serveur syslog ' + host.value.trim(), icon: 'arrow-up-right' }), 'btn-primary', {}, 'check'));
        if (sl) btns.append(K.btn('Arrêter l\'envoi', () => K.change((d) => { d.syslog = null; }, { label: 'arrêt de l\'envoi syslog', icon: 'arrow-up-right' }), '', {}, 'x'));
        if (sl) btns.append(K.btn('Envoyer un message de test', async () => {
          const r = await K.post('/api/syslog/test');
          K.toast('Message de test envoyé à ' + r.cible + ' (' + r.protocole + ') : « ' + r.message + ' »', 'ok', 9000);
        }, '', {}, 'arrow-up-right'));
      }
      grid.append(K.card('Serveur syslog distant', K.form(
        K.note('Les journaux de cette machine sont envoyés au serveur à partir de la sévérité choisie. Si le serveur est injoignable, ils sont gardés sur disque (512 Mio au plus) et envoyés à son retour.' + (cl ? ' En haute disponibilité, le réglage s\'applique aux deux nœuds.' : '')),
        K.row(K.field('Serveur', host), K.field('Port', port)),
        K.row(K.field('Protocole', proto), K.field('Sévérité minimale', sev)),
        caField,
        sl ? K.kv([['État', obs.active ? h('span', {}, K.dot('ok'), ' rsyslog actif') : h('span', {}, K.dot('ko'), ' rsyslog arrêté')]]) : null,
        btns), null, 'arrow-up-right'));
      el.append(grid);
    }
  };

  /* ================================================================== Journal d'audit */
  K.pages.audit = {
    title: 'Journal d\'audit',
    async render(el, q) {
      const before = q.get('before');
      const rows = await K.get('/api/audit?limit=200' + (before ? '&before=' + encodeURIComponent(before) : ''));
      const verif = h('span', { class: 'verif' });
      const echecs = rows.filter((r) => resKind(r.result) !== 'ok').length;
      el.append(K.pageHead('Journal d\'audit', 'Chaîné en SHA-256, en ajout seul, également envoyé à syslog' + (before ? ' · événements antérieurs au n° ' + before : ''),
        K.btn('Vérifier la chaîne', async () => {
          const r = await K.get('/api/audit/verify');
          K.clear(verif).append(r.ok ? K.pill(r.checked + ' événements vérifiés, chaîne intacte', 'ok', 'shield-check') : K.pill('chaîne rompue à l\'événement ' + r.broken_at, 'danger', 'shield-alert'));
        }, '', {}, 'shield-check'),
        { stats: [['scroll-text', String(rows.length), 'événements affichés'], ['triangle-alert', String(echecs), 'non réussis'], rows[0] ? ['clock', K.ago(rows[0].ts), 'dernier'] : null] }));
      el.append(h('div', { class: 'inline' }, verif));
      K.master(el, {
        groups: [{ key: 'ev', title: 'Événements', icon: 'scroll-text', items: rows, id: (r) => r.id, cols: 3,
          row: (r) => ({ icon: OP_ICON(r.op || ''), tone: OP_SEC(r.op || ''), name: r.op, sub: (r.object || '—'),
            cols: [['Heure', K.ago(r.ts)], ['Acteur', r.actor], ['IP', r.source_ip]], end: [resPill(r.result)] }),
          empty: K.empty('scroll-text', 'Aucun événement', '', null, true) }],
        detail: (r) => {
          let t = r.detail;
          try { t = JSON.stringify(JSON.parse(r.detail), null, 1); } catch (_) { /* texte brut */ }
          return {
            icon: OP_ICON(r.op || ''), tone: OP_SEC(r.op || ''), title: r.op, sub: 'Événement n° ' + r.id, status: [resPill(r.result)],
            body: [K.dsection('Événement', 'info', K.kv([['Numéro', String(r.id)], ['Heure', K.date(r.ts)], ['Acteur', r.actor], ['Adresse IP', h('span', { class: 'mono' }, r.source_ip || '—')],
              ['Opération', h('span', { class: 'mono' }, r.op)], ['Objet', r.object], ['Résultat', r.result]])),
            r.detail ? K.dsection('Détail', 'file-text', h('pre', { class: 'pre' }, t)) : null],
          };
        },
        filters: [{ key: 'ok', label: 'Réussis', icon: 'circle-check', test: (r) => resKind(r.result) === 'ok' }, { key: 'ko', label: 'Échecs et retours arrière', icon: 'triangle-alert', test: (r) => resKind(r.result) !== 'ok' },
          { key: 'apply', label: 'Changements', icon: 'play', test: (r) => /^apply/.test(r.op || '') }, { key: 'login', label: 'Connexions', icon: 'log-in', test: (r) => /^login|^logout/.test(r.op || '') }],
      });
      el.append(h('div', { class: 'btn-row' },
        before ? h('a', { class: 'btn', href: '#/audit' }, K.icon('chevron-left'), 'Événements les plus récents') : null,
        rows.length === 200 ? h('a', { class: 'btn', href: '#/audit?before=' + rows[rows.length - 1].id }, 'Événements plus anciens', K.icon('chevron-right')) : null));
    }
  };
})();
