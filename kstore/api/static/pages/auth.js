/* kstore — connexion (Keycloak / compte local de secours) et assistant de premier démarrage. */
'use strict';
(function () {
  const { h } = K;
  const LOGO = () => '/static/logo.svg?v=' + document.body.dataset.v;

  function brandSide() {
    const feat = (icon, sec, txt) => h('div', { class: 'auth-feat' }, K.tile(icon, sec), txt);
    return h('aside', { class: 'auth-side' },
      h('div', {},
        h('div', { class: 'brand-lg' }, h('img', { src: LOGO(), alt: '' }), h('span', { class: 'word' }, h('b', {}, 'k'), 'store')),
        h('p', { class: 'tagline' }, 'Le stockage de la machine, administré depuis le navigateur : chaque changement est prévisualisé, appliqué, et défait automatiquement en cas d\'échec.'),
        h('div', { class: 'auth-feats' },
          feat('database', 'volumes', 'Volumes LVM, RAID, ZFS'), feat('folder-tree', 'shares', 'Partages NFS et SMB'),
          feat('target', 'block', 'Cibles iSCSI et NVMe/TCP'), feat('history', 'snapshots', 'Snapshots planifiés'),
          feat('building-2', 'identity', 'Active Directory, Keycloak'), feat('rotate-ccw', 'network', 'Plan, apply, retour arrière'))),
      h('div', { class: 'auth-host' }, K.icon('server', 'ico-sm'), (K.setup && K.setup.hostname) || '', ' · ', 'Debian 13 · kstore ' + (document.body.dataset.v || '')),
      h('img', { class: 'auth-deco', src: LOGO(), alt: '' }));
  }

  K.pages.login = {
    title: 'Connexion',
    async render(el, q) {
      if (!K.setup) K.setup = await K.get('/api/setup/status');
      const nxt = q.get('next') || 'dashboard';
      const user = K.input({ autocomplete: 'username', value: 'kstore-admin' });
      const pw = K.input({ type: 'password', autocomplete: 'current-password' });
      const totp = K.input({ inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 6, class: 'input mono' });
      const go = h('button', { class: 'btn btn-primary btn-big btn-block', type: 'submit' }, K.icon('log-in'), 'Se connecter');
      const form = h('form', { class: 'form', onsubmit: async (e) => {
        e.preventDefault(); go.disabled = true;
        try {
          await K.api('POST', '/api/login/local', { username: user.value.trim(), password: pw.value, totp: totp.value.trim() }, { noAuthRedirect: true });
          K.me = await K.get('/api/me');
          K.loadUpdates();
          location.hash = '#/' + nxt.replace(/^\/+/, '');
        } catch (er) { K.err(er); } finally { go.disabled = false; }
      } },
      K.field('Identifiant', user), K.field('Mot de passe', pw), K.field('Code TOTP', totp, 'Les 6 chiffres affichés par l\'application d\'authentification ; vide si la double authentification n\'est pas activée.'), go);
      const erreur = q.get('erreur');
      el.append(h('div', { class: 'auth-wrap' }, brandSide(), h('div', { class: 'auth-main' }, h('div', { class: 'auth-card login-card' },
        K.langSelect ? h('div', { class: 'login-lang' }, K.langSelect(), K.themeSelect()) : null,
        h('h1', {}, 'Connexion'),
        h('p', { class: 'lead' }, 'Administration de ', h('b', { class: 'txt' }, K.setup.hostname || 'kstore'), '.'),
        erreur ? K.note('Échec de la connexion' + (q.get('detail') ? ' : ' + q.get('detail') : ' (' + erreur + ')'), 'danger') : null,
        K.setup.oidc ? [h('a', { class: 'btn btn-primary btn-big btn-block', href: '/auth/login?next=' + encodeURIComponent('/#/' + nxt) }, K.icon('key-round'), 'Se connecter avec Keycloak'),
          h('div', { class: 'or' }, 'ou compte local de secours')] : K.note('Keycloak n\'est pas configuré : connexion par le compte local de secours.'),
        form))));
    }
  };

  /* ------------------------------------------------------------------ premier démarrage */
  K.pages.setup = {
    title: 'Premier démarrage',
    async render(el) {
      K.setup = await K.get('/api/setup/status');
      let etape = K.setup.needs_enrollment ? 0 : (K.me ? 2 : -1);
      if (etape === -1) { location.hash = '#/login'; return; }
      const titres = [['Code d\'enrôlement', 'key-round'], ['Compte de secours', 'shield-check'], ['Machine', 'server'], ['Keycloak', 'building-2'], ['Terminé', 'rocket']];
      let session = null;
      const steps = h('ol', { class: 'wiz-steps' });
      const main = h('div', { class: 'wiz-main' });
      el.append(h('div', { class: 'setup-wrap' },
        h('div', { class: 'setup-brand' }, h('img', { src: LOGO(), alt: '' }), h('span', { class: 'word' }, h('b', {}, 'k'), 'store'),
          h('span', { class: 'host-chip' }, K.icon('server', 'ico-sm'), K.setup.hostname || '')),
        h('section', { class: 'card setup-card' }, h('div', { class: 'card-head' }, K.icon('wand-sparkles'), h('h2', { class: 'card-title' }, 'Assistant de premier démarrage'),
          K.langSelect ? h('div', { class: 'login-lang-head' }, K.langSelect(), K.themeSelect()) : null),
          h('div', { class: 'wiz' }, steps, main))));

      function cadre(titre, lead, body) {
        K.add(K.clear(steps), titres.map(([t], i) => h('li', { class: 'wiz-step' + (i === etape ? ' cur' : i < etape ? ' done' : '') },
          h('span', { class: 'n' }, i < etape ? K.icon('check') : String(i + 1)), h('span', { class: 't' }, t))));
        K.add(K.clear(main), h('h3', {}, titre), lead ? h('p', { class: 'wiz-lead' }, lead) : null, body);
        const f = main.querySelector('input:not([disabled])'); if (f) setTimeout(() => f.focus(), 30);
      }

      function e0() {
        if (K.setup.pending_admin) return e0fichier();
        const code = K.input({ autocomplete: 'off', spellcheck: 'false', class: 'input code-input', 'aria-label': 'code d\'enrôlement' });
        cadre('Code d\'enrôlement', 'Ce code prouve que vous avez accès à la console de la machine.', h('form', { class: 'form', onsubmit: async (e) => {
          e.preventDefault();
          try { session = await K.api('POST', '/api/setup/start', { code: code.value.trim() }, { noAuthRedirect: true }); etape = 1; e1(); } catch (er) { K.err(er); }
        } }, K.note(h('span', {}, 'Le code est affiché sur la console de la machine (et dans /etc/issue). En console : ', h('code', {}, 'sudo kstore-ctl enroll-code'), '.')),
        K.field('Code d\'enrôlement', code, 'Format XXXX-XXXX-XXXX-XXXX'),
        h('div', { class: 'btn-row' }, h('button', { class: 'btn btn-primary', type: 'submit' }, 'Continuer', K.icon('chevron-right')))));
      }

      function e0fichier() {
        // compte admin défini par le fichier de configuration (1.7.0) : identifiant + mot de passe du fichier
        const user = K.input({ value: K.setup.pending_admin, autocomplete: 'username' });
        const pw = K.input({ type: 'password', autocomplete: 'current-password' });
        cadre('Compte défini par le fichier de configuration', 'Le fichier de configuration a créé le compte admin de secours : saisir son identifiant et son mot de passe, puis enrôler le code TOTP.', h('form', { class: 'form', onsubmit: async (e) => {
          e.preventDefault();
          try { session = await K.api('POST', '/api/setup/start', { username: user.value.trim(), password: pw.value }, { noAuthRedirect: true }); etape = 1; e1(); } catch (er) { K.err(er); }
        } }, K.row(K.field('Identifiant', user), K.field('Mot de passe', pw, 'celui choisi à l\'installation ou dans le fichier')),
        h('div', { class: 'btn-row' }, h('button', { class: 'btn btn-primary', type: 'submit' }, 'Continuer', K.icon('chevron-right')))));
      }

      // écran commun des appliances (1.7.4) : QR code (SVG du serveur), secret en texte dessous, URI en dernier
      function blocQr(qr, session) {
        return h('div', { class: 'qr-bloc' }, h('div', { class: 'label-upper' }, 'Scanner le QR code'), qr,
          K.field('Secret TOTP', h('code', { class: 'mono qr-secret' }, session.totp_secret.replace(/(.{4})(?=.)/g, '$1 ')), 'À saisir dans l\'application si le QR code ne peut pas être scanné.'),
          K.advanced('URI otpauth', h('code', { class: 'mono' }, session.otpauth_uri)));
      }

      function e1() {
        if (session.pending) return e1fichier();
        const qr = h('div', { class: 'qr' });
        if (session.qr_svg) {
          const doc = new DOMParser().parseFromString(session.qr_svg, 'image/svg+xml');
          const svg = doc.documentElement;
          if (svg && svg.nodeName.toLowerCase() === 'svg') {
            svg.querySelectorAll('script, foreignObject').forEach((n) => n.remove());
            qr.append(document.importNode(svg, true));
          }
        }
        const user = K.input({ value: 'kstore-admin', autocomplete: 'username' });
        const pw = K.input({ type: 'password', autocomplete: 'new-password' });
        const pw2 = K.input({ type: 'password', autocomplete: 'new-password' });
        const totp = K.input({ inputmode: 'numeric', maxlength: 6, autocomplete: 'one-time-code', class: 'input mono' });
        // double authentification facultative (1.7.4) : cochée d'office ici (le QR code est sous les yeux) ;
        // décochée, le compte se connecte par mot de passe et la ré-authentification demande ce mot de passe
        const avec = K.check('Activer la double authentification (TOTP)', true, {}, 'Recommandé : code à 6 chiffres de l\'application d\'authentification à chaque connexion.');
        const blocTotp = h('div', { class: 'form' }, blocQr(qr, session),
          K.row(K.field('Code TOTP affiché par l\'application', totp), h('div')));
        avec.input.addEventListener('change', () => { blocTotp.style.display = avec.input.checked ? '' : 'none'; });
        cadre('Compte local de secours', 'Toujours disponible, même sans Keycloak.', h('form', { class: 'form', onsubmit: async (e) => {
          e.preventDefault();
          if (pw.value !== pw2.value) { K.toast('Les mots de passe diffèrent.', 'error'); return; }
          try {
            await K.api('POST', '/api/setup/finish', { setup_token: session.setup_token, username: user.value.trim(), password: pw.value, totp: totp.value.trim(), totp_enabled: avec.input.checked }, { noAuthRedirect: true });
            K.setup = await K.get('/api/setup/status');
            K.me = await K.get('/api/me');
            etape = 2; e2();
          } catch (er) { K.err(er); }
        } },
        h('div', { class: 'label-upper' }, 'Compte'),
        K.row(K.field('Identifiant', user), h('div')),
        K.row(K.field('Mot de passe', pw, '12 caractères minimum'), K.field('Confirmation', pw2)),
        h('div', { class: 'label-upper' }, 'Double authentification'),
        avec.el, blocTotp,
        h('div', { class: 'btn-row' }, h('button', { class: 'btn btn-primary', type: 'submit' }, K.icon('shield-check'), 'Créer le compte'))));
      }

      function e1fichier() {
        const qr = h('div', { class: 'qr' });
        if (session.qr_svg) {
          const svg = new DOMParser().parseFromString(session.qr_svg, 'image/svg+xml').documentElement;
          if (svg && svg.nodeName.toLowerCase() === 'svg') { svg.querySelectorAll('script, foreignObject').forEach((n) => n.remove()); qr.append(document.importNode(svg, true)); }
        }
        const totp = K.input({ inputmode: 'numeric', maxlength: 6, autocomplete: 'one-time-code', class: 'input mono' });
        cadre('Double authentification', 'Scanner le QR code avec l\'application TOTP, puis saisir le code affiché.', h('form', { class: 'form', onsubmit: async (e) => {
          e.preventDefault();
          try {
            await K.api('POST', '/api/setup/finish', { setup_token: session.setup_token, totp: totp.value.trim() }, { noAuthRedirect: true });
            K.setup = await K.get('/api/setup/status');
            K.me = await K.get('/api/me');
            etape = 2; e2();
          } catch (er) { K.err(er); }
        } },
        K.field('Compte', h('code', {}, session.username)), blocQr(qr, session),
        K.row(K.field('Code TOTP affiché par l\'application', totp), h('div')),
        h('div', { class: 'btn-row' }, h('button', { class: 'btn btn-primary', type: 'submit' }, K.icon('shield-check'), 'Activer le compte'))));
      }

      async function e2() {
        let host = {};
        try { host = await K.get('/api/host'); } catch (er) { K.err(er); }
        const hn = K.input({ value: host.hostname || '' });
        const tz = K.input({ value: host.timezone || 'Europe/Paris' });
        const ntp = K.input({ value: (host.ntp_servers || []).join(', ') });
        cadre('Identité de la machine', 'Le nom d\'hôte devient le nom NetBIOS en cas de jonction à un domaine : à fixer maintenant.', h('div', { class: 'form' },
          K.row(K.field('Nom d\'hôte', hn, 'minuscules, 15 caractères maximum (limite NetBIOS)'), K.field('Fuseau horaire', tz)),
          K.advanced('Serveurs NTP', K.field('Serveurs NTP', ntp, 'séparés par des virgules ; vide = valeurs par défaut de chrony')),
          h('div', { class: 'btn-row' },
            K.btn('Enregistrer et continuer', async () => {
              const b = { timezone: tz.value.trim(), ntp: K.lines(ntp.value) };
              if (hn.value.trim() && hn.value.trim() !== host.hostname) b.hostname = hn.value.trim();
              await K.put('/api/host', b); K.setup.hostname = b.hostname || K.setup.hostname; etape = 3; e3();
            }, 'btn-primary', {}, 'save'),
            K.btn('Passer', () => { etape = 3; e3(); }, 'btn-ghost'))));
      }

      function e3() {
        const iss = K.input({ value: 'https://sso.exemple.lan/realms/exemple' });
        const cid = K.input({ value: 'kstore' });
        const sec = K.input({ type: 'password', autocomplete: 'off' });
        const fc = K.input({ value: 'dl-stockage-fc' }), rw = K.input({ value: 'dl-stockage-rw' }), ro = K.input({ value: 'dl-stockage-ro' });
        cadre('Connexion Keycloak (facultatif)', 'Sans Keycloak, seul le compte local de secours permet de se connecter. Modifiable plus tard dans Accès & sécurité.', h('div', { class: 'form' },
          K.row(K.field('Issuer', iss), K.field('Client', cid)), K.field('Secret du client', sec),
          K.advanced('Groupes donnant les rôles', K.row(K.field('Administrateur', fc), K.field('Opérateur', rw), K.field('Lecture', ro))),
          h('div', { class: 'btn-row' },
            K.btn('Activer Keycloak', async () => {
              await K.put('/api/access/oidc', { enabled: true, issuer: iss.value.trim(), client_id: cid.value.trim(), client_secret: sec.value || undefined,
                roles: { admin: K.lines(fc.value), operator: K.lines(rw.value), reader: K.lines(ro.value) } });
              etape = 4; e4();
            }, 'btn-primary', {}, 'key-round'),
            K.btn('Passer', () => { etape = 4; e4(); }, 'btn-ghost'))));
      }

      function e4() {
        const next = (icon, sec, t, txt, href) => h('a', { class: 'rel', href }, K.tile(icon, sec), h('div', { class: 'r-main' }, h('b', {}, t), h('div', { class: 'r-sub' }, txt)), K.icon('chevron-right', 'ico-sm'));
        cadre('kstore est prêt', 'Étapes suivantes conseillées :', h('div', { class: 'form' },
          next('hard-drive', 'disks', 'Disques', 'Vérifier les disques et créer un groupe (LVM, RAID ou ZFS).', '#/disks'),
          next('database', 'volumes', 'Volumes', 'Créer un volume avec l\'assistant.', '#/volumes'),
          next('folder-tree', 'shares', 'Partages', 'Publier le volume en NFS ou SMB.', '#/shares'),
          h('div', { class: 'btn-row' }, K.btn('Ouvrir le tableau de bord', () => { K.loadUpdates(); location.hash = '#/dashboard'; }, 'btn-primary', {}, 'layout-dashboard'))));
      }

      [e0, e1, e2, e3, e4][Math.max(0, etape)]();
    }
  };
})();
