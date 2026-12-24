/* kstore — Administration → Alertes : e-mails d'alerte (un par problème, rappel, « résolu »), rapport programmé,
   serveur SMTP (relais, Gmail, Microsoft 365 / Outlook en OAuth 2.0), destinataires, métriques Prometheus.
   Réglages = section « alerts » / « metrics » de l'état désiré (plan → apply) ; secrets envoyés à part au moteur,
   qui les chiffre (/etc/kstore/alertes). Moteur : kstore/agent/alertes.py ; API : kstore/api/alertes.py. */
(function () {
  const h = K.h;

  // profils prêts à l'emploi (doc des fournisseurs : Gmail mot de passe d'application ; Microsoft OAuth 2.0 XOAUTH2)
  const PROFILS = {
    generic: { host: '', port: 587, security: 'starttls', auth: 'password' },
    gmail: { host: 'smtp.gmail.com', port: 587, security: 'starttls', auth: 'password' },
    microsoft: { host: 'smtp.office365.com', port: 587, security: 'starttls', auth: 'xoauth2', oauth_tenant: 'organizations' },
    outlook: { host: 'smtp-mail.outlook.com', port: 587, security: 'starttls', auth: 'xoauth2', oauth_tenant: 'consumers' },
  };
  const NIVEAU = { danger: ['critique', 'danger'], warn: ['avertissement', 'warn'], info: ['information', 'info'] };
  const TYPE_ENVOI = { alert: 'alerte', reminder: 'rappel', resolved: 'résolu', event: 'événement', test: 'test', report: 'rapport' };
  const JOURS = [['Mon', 'lundi'], ['Tue', 'mardi'], ['Wed', 'mercredi'], ['Thu', 'jeudi'], ['Fri', 'vendredi'], ['Sat', 'samedi'], ['Sun', 'dimanche']];

  const ts = (s) => (s ? K.date(s) : '—');
  const titreProbleme = (p) => (K.lang === 'en' ? p.title_en || p.title : p.title);

  /* Autorisation Microsoft par code d'appareil : code affiché, l'administrateur se connecte sur la page Microsoft,
     kstore interroge Microsoft à l'intervalle demandé jusqu'à l'accord. */
  async function autoriserAppareil() {
    const r = await K.post('/api/alerts/oauth/device');
    const etat = h('div', { class: 'jobstatus' }, h('span', { class: 'spin' }), ' En attente de la connexion au compte Microsoft…');
    let fini = false, timer = null;
    const m = K.modal('Autoriser le compte Microsoft', h('div', { class: 'form' },
      K.note('Ouvrir la page Microsoft, saisir le code puis se connecter avec le compte d\'envoi et accepter l\'accès « envoyer des e-mails (SMTP) ».'),
      K.kv([['Page', h('a', { href: r.verification_uri, target: '_blank', rel: 'noopener' }, r.verification_uri)],
        ['Code', h('b', { class: 'mono' }, r.user_code)],
        ['Valable', K.t('{n} min', { n: Math.round(r.expires_in / 60) })]]),
      etat), [{ label: 'Fermer', kind: 'btn-ghost' }], { icon: 'key-round', tone: 'system', onClose: () => { fini = true; clearTimeout(timer); } });
    const tour = async (attente) => {
      if (fini) return;
      let p;
      try { p = await K.post('/api/alerts/oauth/device/poll'); } catch (e) { K.clear(etat).append(K.pill('Erreur : ' + (e.detail || e.message), 'danger')); return; }
      if (p.state === 'pending') { timer = setTimeout(() => tour(p.interval || attente), (p.interval || attente) * 1000); return; }
      if (p.state === 'done') { K.clear(etat).append(K.pill('Compte autorisé : jeton enregistré (chiffré).', 'ok')); K.toast('Compte Microsoft autorisé.', 'ok'); setTimeout(() => { m.close(); K.refresh(); }, 1500); return; }
      K.clear(etat).append(K.pill('Refusé : ' + (p.error || '?'), 'danger'));
    };
    timer = setTimeout(() => tour(r.interval || 5), (r.interval || 5) * 1000);
  }

  K.pages.alerts = {
    title: 'Alertes',
    async render(el, q) {
      const [desired, st] = await Promise.all([K.desired(), K.get('/api/alerts')]);
      const a = desired.alerts || null;
      const s = (a && a.smtp) || {};
      const admin = K.can('admin');
      const oauthRetour = q.get('oauth');
      if (oauthRetour) {
        if (oauthRetour === 'ok') K.toast('Compte Microsoft autorisé : jeton enregistré (chiffré).', 'ok', 8000);
        else K.toast('Autorisation Microsoft refusée : ' + oauthRetour, 'error', 12000);
        history.replaceState(null, '', '#/alerts');
      }
      const actifs = st.problems || [];
      const critiques = actifs.filter((p) => p.level === 'danger').length;
      el.append(K.pageHead('Alertes', 'E-mails d\'alerte et rapport programmé, métriques Prometheus', null, {
        stats: [['triangle-alert', String(actifs.length), 'problèmes en cours'], ['circle-x', String(critiques), 'critiques'],
          ['at-sign', a ? s.host + ':' + s.port : 'non configuré', 'serveur d\'envoi'],
          ['clock', st.last_cycle ? K.ago(st.last_cycle) : '—', 'dernier relevé']] }));
      if (!a) el.append(K.note('Aucun envoi configuré : les problèmes sont relevés et affichés ici, mais aucun e-mail ne part. Renseigner le serveur d\'envoi et les destinataires, puis enregistrer.', 'info'));
      else if (!a.enabled) el.append(K.note('Envoi des e-mails désactivé : les problèmes restent relevés ici.', 'warn'));
      if (st.cycle_error) el.append(K.note('Dernier envoi en échec : ' + st.cycle_error, 'danger'));
      if ((st.collect_errors || []).length) el.append(K.note('Relevé incomplet : ' + st.collect_errors.join(' ; '), 'warn'));

      // ------------------------------------------------------------------ problèmes en cours
      const grid = h('div', { class: 'grid' });
      grid.append(K.card('Problèmes en cours', K.form(
        K.table([
          { label: 'Gravité', render: (p) => K.pill(NIVEAU[p.level] ? NIVEAU[p.level][0] : p.level, NIVEAU[p.level] ? NIVEAU[p.level][1] : 'off') },
          { label: 'Problème', render: (p) => titreProbleme(p) },
          { label: 'Depuis', render: (p) => ts(p.first) },
          { label: 'E-mail', render: (p) => (p.notified_at ? K.t('envoyé {d}', { d: K.ago(p.notified_at) }) + (p.reminders ? ' · ' + K.t('{n} rappel(s)', { n: p.reminders }) : '')
            : p.confirmed ? 'pas encore envoyé' : 'à confirmer au prochain relevé') },
        ], actifs, { empty: 'Aucun problème : tout est OK.' }),
        K.note(K.t('Relevé toutes les {n} s. Un problème doit être vu sur deux relevés de suite avant l\'envoi ; il est déclaré résolu après deux relevés sans lui.', { n: st.interval || 60 }))),
      admin ? K.btn('Relever maintenant', async () => {
        const r = await K.post('/api/alerts/check');
        K.toast(r.skipped ? 'Relevé reporté : ' + r.skipped : K.t('{p} problème(s), {e} e-mail(s) envoyé(s).', { p: r.problems, e: r.sent }) + (r.errors && r.errors.length ? ' ' + r.errors[0] : ''), r.errors && r.errors.length ? 'warn' : 'ok', 8000);
        K.refresh();
      }, 'btn-sm', {}, 'refresh-cw') : null, 'triangle-alert'));

      // ------------------------------------------------------------------ serveur d'envoi
      const profilInit = s.provider === 'microsoft' && s.oauth_tenant === 'consumers' ? 'outlook' : (s.provider || 'generic');
      const host = K.input({ value: s.host || '', placeholder: 'smtp.exemple.lan', 'aria-label': 'serveur SMTP' });
      const port = K.input({ type: 'number', min: 1, max: 65535, value: s.port || 587, 'aria-label': 'port' });
      const secu = K.select([['starttls', 'STARTTLS (587)'], ['tls', 'TLS implicite (465)'], ['none', 'Aucun (relais interne)']], s.security || 'starttls');
      const verif = K.check('Vérifier le certificat du serveur', s.verify_tls !== false, {}, 'Décocher seulement pour un relais interne à certificat autosigné.');
      const authSel = K.select([['password', 'Compte et mot de passe'], ['xoauth2', 'OAuth 2.0 (Microsoft)'], ['none', 'Aucune']], s.auth || 'password');
      const user = K.input({ value: s.username || '', placeholder: 'kstore@exemple.lan', autocomplete: 'off', 'aria-label': 'compte' });
      const sender = K.input({ value: s.sender || '', placeholder: 'kstore@exemple.lan', 'aria-label': 'expéditeur' });
      const senderName = K.input({ value: s.sender_name || 'kstore', 'aria-label': 'nom de l\'expéditeur' });
      const tenant = K.input({ value: s.oauth_tenant || 'organizations', placeholder: 'organizations, consumers, contoso.onmicrosoft.com ou ID', 'aria-label': 'locataire' });
      const client = K.input({ value: s.oauth_client_id || '', placeholder: '00000000-0000-0000-0000-000000000000', 'aria-label': 'ID d\'application' });
      const profil = K.choices([
        { value: 'generic', icon: 'server', tone: 'system', title: 'Relais SMTP', text: 'Serveur de messagerie de l\'entreprise ou du fournisseur d\'accès.' },
        { value: 'gmail', icon: 'at-sign', tone: 'system', title: 'Gmail', text: 'smtp.gmail.com, mot de passe d\'application (validation en deux étapes).' },
        { value: 'microsoft', icon: 'key-round', tone: 'system', title: 'Microsoft 365', text: 'smtp.office365.com, OAuth 2.0 (application Entra ID).' },
        { value: 'outlook', icon: 'key-round', tone: 'system', title: 'Outlook.com', text: 'Compte personnel, OAuth 2.0.' },
      ], profilInit, (v) => {
        const p = PROFILS[v];
        if (p.host) host.value = p.host;
        port.value = p.port; secu.value = p.security; authSel.value = p.auth;
        if (p.oauth_tenant) tenant.value = p.oauth_tenant;
        maj();
      });
      let mdpCard = null, msCard = null;
      const userF = K.field('Compte', user, 'Adresse de connexion (pour Gmail et Microsoft : l\'adresse de la boîte).');
      const oauthF = h('div', { class: 'form' }, K.row(K.field('Locataire (tenant)', tenant, 'organizations (comptes professionnels), consumers (Outlook.com) ou le domaine / ID du locataire.'),
        K.field('ID d\'application (client)', client, 'Application enregistrée dans Entra ID (voir la procédure ci-dessous).')));
      const maj = () => {
        const au = authSel.value;
        userF.style.display = au === 'none' ? 'none' : '';
        oauthF.style.display = au === 'xoauth2' ? '' : 'none';
        mdpCard.style.display = au === 'password' ? '' : 'none';
        msCard.style.display = au === 'xoauth2' ? '' : 'none';
      };
      authSel.addEventListener('change', () => maj());

      // ------------------------------------------------------------------ réglages des alertes et du rapport
      const enabled = K.check('Envoyer les e-mails', a ? a.enabled : true);
      const lang = K.select([['fr', 'Français'], ['en', 'English']], a ? a.lang : (K.lang === 'en' ? 'en' : 'fr'));
      const pct = K.input({ type: 'number', min: 50, max: 99, value: a ? a.volume_pct : 85, 'aria-label': 'seuil' });
      const cert = K.input({ type: 'number', min: 1, max: 365, value: a ? a.cert_days : 21, 'aria-label': 'jours' });
      const rappel = K.input({ type: 'number', min: 0, max: 720, value: a ? a.reminder_hours : 24, 'aria-label': 'heures' });
      const resolu = K.check('E-mail « résolu » au retour à la normale', a ? a.resolved : true);
      const rapport = K.select([['daily', 'Quotidien'], ['weekly', 'Hebdomadaire'], ['off', 'Aucun']], a ? a.report : 'daily');
      const heure = K.input({ type: 'time', value: a ? a.report_at : '08:00', 'aria-label': 'heure' });
      const jour = K.select(JOURS, a ? a.report_weekday : 'Mon');
      const jourF = K.field('Jour', jour);
      const majRapport = () => { jourF.style.display = rapport.value === 'weekly' ? '' : 'none'; };
      rapport.addEventListener('change', majRapport); majRapport();

      // ------------------------------------------------------------------ destinataires
      const liste = h('div', { class: 'form' });
      const lignes = [];
      const ajouterLigne = (d) => {
        const adr = K.input({ type: 'email', value: d.address || '', placeholder: 'admin@exemple.lan', 'aria-label': 'adresse' });
        const kind = K.select([['both', 'Alertes et rapport'], ['alerts', 'Alertes seulement'], ['report', 'Rapport seulement']], d.kind || 'both');
        const l = { adr, kind };
        const row = K.row(K.field('Adresse', adr), K.field('Reçoit', kind),
          h('div', { class: 'field' }, h('span', { class: 'field-label' }, ' '), K.btn('Retirer', () => { row.remove(); lignes.splice(lignes.indexOf(l), 1); }, 'btn-sm', {}, 'x')));
        lignes.push(l); liste.append(row);
      };
      ((a && a.recipients) || []).forEach(ajouterLigne);
      if (!lignes.length) ajouterLigne({});

      const valeur = () => {
        const prov = profil.val() === 'outlook' ? 'microsoft' : profil.val();
        const au = authSel.value;
        return {
          enabled: enabled.input.checked, lang: lang.value,
          smtp: { provider: prov, host: host.value.trim(), port: parseInt(port.value, 10) || 587, security: secu.value, verify_tls: verif.input.checked,
            auth: au, username: au === 'none' ? null : (user.value.trim() || null), sender: sender.value.trim(), sender_name: senderName.value.trim() || 'kstore',
            oauth_tenant: au === 'xoauth2' ? tenant.value.trim() || null : null, oauth_client_id: au === 'xoauth2' ? client.value.trim() || null : null },
          recipients: lignes.map((l) => ({ address: l.adr.value.trim(), kind: l.kind.value })).filter((r) => r.address),
          volume_pct: parseInt(pct.value, 10) || 85, cert_days: parseInt(cert.value, 10) || 21, reminder_hours: Math.max(0, parseInt(rappel.value, 10) || 0),
          resolved: resolu.input.checked, report: rapport.value, report_at: heure.value || '08:00', report_weekday: jour.value,
        };
      };

      const btns = h('div', { class: 'btn-row' });
      if (admin) {
        btns.append(K.btn('Enregistrer', () => K.change((d) => {
          const v = valeur();
          if (!v.smtp.host || !v.smtp.sender) { K.toast('Indiquer le serveur et l\'adresse d\'expédition.', 'error'); return false; }
          if (!v.recipients.length) { K.toast('Indiquer au moins un destinataire.', 'error'); return false; }
          d.alerts = v;
        }, { label: 'alertes par e-mail (' + host.value.trim() + ')', icon: 'bell' }), 'btn-primary', {}, 'check'));
        btns.append(K.btn('Envoyer un e-mail de test', async () => {
          const r = await K.post('/api/alerts/test', { config: valeur() });
          K.toast(K.t('E-mail de test accepté par {s} ({t}) pour {to}.', { s: r.server, t: r.tls || 'sans TLS', to: (r.to || []).join(', ') }), 'ok', 10000);
        }, '', {}, 'at-sign'));
        if (a) btns.append(K.btn('Envoyer le rapport maintenant', async () => {
          const r = await K.post('/api/alerts/report');
          K.toast(K.t('Rapport envoyé à {to}.', { to: (r.to || []).join(', ') }), 'ok', 8000);
        }, '', {}, 'calendar-clock'));
        if (a) btns.append(K.btn('Supprimer la configuration', () => K.change((d) => { d.alerts = null; }, { label: 'suppression des alertes par e-mail', icon: 'bell' }), '', {}, 'x'));
      }

      grid.append(K.card('Serveur d\'envoi (SMTP)', K.form(profil,
        K.row(K.field('Serveur', host), K.field('Port', port)),
        K.row(K.field('Chiffrement', secu), K.field('Authentification', authSel)),
        verif.el, userF, oauthF,
        K.row(K.field('Adresse d\'expédition', sender, 'Gmail et Microsoft : la même adresse que le compte.'), K.field('Nom affiché', senderName))), null, 'at-sign'));

      // ---- mot de passe (chiffré par le moteur)
      const mdp = K.input({ type: 'password', autocomplete: 'new-password', 'aria-label': 'mot de passe' });
      const sec = st.secrets || {};
      mdpCard = K.card('Mot de passe SMTP', K.form(
        K.note(profil.val() === 'gmail' ? 'Gmail : saisir un mot de passe d\'application (compte Google → Sécurité → Validation en deux étapes → Mots de passe des applications), pas le mot de passe du compte.'
          : 'Le mot de passe est chiffré (AES-256-GCM) par le moteur dans /etc/kstore/alertes ; il n\'est jamais réaffiché ni exporté en clair.'),
        K.kv([['Enregistré', sec['smtp-password'] ? ts(sec['smtp-password']) : 'non']]),
        K.field('Nouveau mot de passe', mdp),
        admin ? h('div', { class: 'btn-row' }, K.btn('Enregistrer le mot de passe', async () => {
          if (!mdp.value) { K.toast('Saisir le mot de passe.', 'error'); return; }
          await K.put('/api/alerts/secret', { name: 'smtp-password', value: mdp.value });
          mdp.value = ''; K.toast('Mot de passe enregistré (chiffré).', 'ok'); K.refresh();
        }, 'btn-primary', {}, 'lock'), sec['smtp-password'] ? K.btn('Effacer', async () => {
          await K.put('/api/alerts/secret', { name: 'smtp-password', clear: true }); K.refresh();
        }, '', {}, 'x') : null) : null), null, 'lock');
      grid.append(mdpCard);

      // ---- Microsoft OAuth 2.0
      const oa = st.oauth || {};
      const enregistre = a && s.auth === 'xoauth2';
      const csec = K.input({ type: 'password', autocomplete: 'new-password', 'aria-label': 'secret client' });
      const redirect = 'https://' + location.host + '/api/alerts/oauth/callback';
      msCard = K.card('Microsoft 365 / Outlook : autorisation OAuth 2.0', K.form(
        K.kv([
          ['Compte autorisé', oa.authorized ? h('span', {}, K.dot('ok'), ' ' + K.t('oui, depuis {d}', { d: ts(oa.since) }) + ' (' + (oa.flow === 'device' ? K.t('code d\'appareil') : K.t('redirection')) + ')') : h('span', {}, K.dot('ko'), ' non')],
          ['Jeton d\'accès valable jusqu\'à', oa.access_until ? ts(oa.access_until) : '—'],
          ['Secret client', sec['oauth-client-secret'] ? K.t('enregistré {d}', { d: ts(sec['oauth-client-secret']) }) : 'aucun (application publique)'],
          ['URI de redirection', h('span', { class: 'mono' }, redirect)],
        ]),
        enregistre ? null : K.note('Enregistrer et appliquer d\'abord la configuration Microsoft (locataire, ID d\'application), puis autoriser le compte.', 'warn'),
        K.advanced('Procédure dans Entra ID (portail Azure)', h('ol', { class: 'steps' },
          h('li', {}, 'Entra ID → Inscriptions d\'applications → Nouvelle inscription ; comptes : ceux de l\'organisation (ou « tout compte Microsoft » pour Outlook.com).'),
          h('li', {}, 'Authentification → « Autoriser les flux clients publics » : Oui (code d\'appareil). Pour la redirection : plateforme « Applications mobiles et de bureau », URI ci-dessus.'),
          h('li', {}, 'Autorisations d\'API → Ajouter → API utilisées par mon organisation → Office 365 Exchange Online → Autorisations déléguées → SMTP.Send ; ajouter aussi offline_access (Microsoft Graph).'),
          h('li', {}, 'Exchange Online : SMTP AUTH doit être activé pour la boîte d\'envoi (Set-CASMailbox <boîte> -SmtpClientAuthenticationDisabled $false).'),
          h('li', {}, 'Copier l\'ID d\'application (client) et le locataire ici, enregistrer, appliquer, puis « Autoriser ».'))),
        K.field('Secret client (facultatif, application « Web » confidentielle)', csec),
        admin ? h('div', { class: 'btn-row' },
          K.btn('Autoriser (code d\'appareil)', () => autoriserAppareil(), 'btn-primary', { disabled: !enregistre }, 'key-round'),
          K.btn('Autoriser (redirection)', async () => { const r = await K.post('/api/alerts/oauth/start'); location.href = r.url; }, '', { disabled: !enregistre }, 'external-link'),
          K.btn('Enregistrer le secret client', async () => {
            if (!csec.value) { K.toast('Saisir le secret client.', 'error'); return; }
            await K.put('/api/alerts/secret', { name: 'oauth-client-secret', value: csec.value }); csec.value = ''; K.toast('Secret client enregistré (chiffré).', 'ok'); K.refresh();
          }, '', {}, 'lock'),
          oa.authorized ? K.btn('Retirer l\'autorisation', async () => { await K.del('/api/alerts/oauth'); K.refresh(); }, '', {}, 'x') : null) : null), null, 'key-round');
      grid.append(msCard);

      grid.append(K.card('Destinataires', K.form(liste,
        admin ? h('div', { class: 'btn-row' }, K.btn('Ajouter un destinataire', () => ajouterLigne({}), 'btn-sm', {}, 'plus')) : null), null, 'users'));

      grid.append(K.card('Alertes et rapport', K.form(enabled.el,
        K.row(K.field('Langue des e-mails', lang), K.field('Volume presque plein à partir de (%)', pct)),
        K.row(K.field('Certificat : alerter quand il expire dans moins de (jours)', cert), K.field('Rappel tant que le problème dure (heures, 0 = jamais)', rappel)),
        resolu.el,
        K.row(K.field('Rapport « tout est OK » / problèmes', rapport), K.field('Heure', heure), jourF),
        K.note('Alertes immédiates : disque en panne ou SMART dégradé, disque absent, RAID ou pool dégradé ou en reconstruction, erreurs ZFS, jobs en échec, réplication DRBD déconnectée, bascule HA, volume presque plein, certificat qui expire, échec de mise à jour, service de partage en échec. Le rapport donne l\'état des disques, des pools, des volumes, des partages et du cluster.'),
        st.last_report ? K.kv([['Dernier rapport', ts(st.last_report.ts) + ' · ' + st.last_report.subject]]) : null,
        st.timer && st.timer.active === 'active' ? K.kv([['Prochain rapport', st.timer.next || '—']]) : null,
        btns), null, 'calendar-clock'));
      maj();

      // ------------------------------------------------------------------ Prometheus
      const pub = K.check('Ouvert sans authentification', !!(desired.metrics && desired.metrics.public), {}, 'Déconseillé hors d\'un réseau d\'administration : noms des volumes et état de la machine visibles par tous.');
      const urlM = 'https://' + location.host + '/metrics';
      grid.append(K.card('Métriques Prometheus', K.form(
        K.kv([['Adresse', h('span', { class: 'mono' }, urlM)], ['Accès', desired.metrics && desired.metrics.public ? 'ouvert' : 'jeton d\'API (rôle Lecteur ou plus)']]),
        K.note('Débit, IOPS et latence par disque (compteurs /proc/diskstats), capacité des volumes et des pools, ratios de compression ZFS / VDO, état des RAID et du cluster HA, alertes actives, expiration du certificat. Créer un jeton d\'API en lecture dans Accès & sécurité.'),
        h('pre', { class: 'pre' }, 'scrape_configs:\n  - job_name: kstore\n    scheme: https\n    tls_config: { insecure_skip_verify: true }   # certificat autosigné\n    authorization: { credentials_file: /etc/prometheus/kstore.jeton }\n    static_configs: [ { targets: [\'' + location.host + '\'] } ]'),
        admin ? h('div', { class: 'btn-row' }, pub.el, K.btn('Enregistrer', () => K.change((d) => { d.metrics = pub.input.checked ? { public: true } : null; },
          { label: 'accès aux métriques Prometheus', icon: 'activity' }), '', {}, 'check'), h('a', { class: 'btn', href: '#/access' }, K.icon('key'), 'Jetons d\'API')) : null), null, 'activity'));

      // ------------------------------------------------------------------ derniers envois (pleine largeur)
      el.append(grid);
      el.append(K.card('Derniers envois', K.table([
        { label: 'Heure', render: (x) => ts(x.ts) },
        { label: 'Type', render: (x) => TYPE_ENVOI[x.kind] || x.kind },
        { label: 'Objet', render: (x) => x.subject },
        { label: 'Destinataires', render: (x) => (x.to || []).join(', ') },
        { label: 'Résultat', render: (x) => (x.ok ? K.pill(x.tls || 'envoyé', 'ok') : h('span', { title: x.error || '' }, K.pill('échec', 'danger'))) },
      ], (st.sent || []).slice(0, 20), { empty: 'Aucun envoi pour l\'instant.', compact: true }), null, 'inbox'));
    }
  };
})();
