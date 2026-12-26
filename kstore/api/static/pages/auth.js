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
      if (!K.setup || K.setup.ad === undefined) K.setup = await K.get('/api/v1/setup/status');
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
        } catch (er) {
          if (er.key === 'auth.totp_requis') { totp.focus(); }
          K.err(er);
        } finally { go.disabled = false; }
      } },
      K.field(K.setup.ad ? 'Identifiant (compte local ou Active Directory)' : 'Identifiant', user), K.field('Mot de passe', pw),
      K.field('Code TOTP', totp, 'Les 6 chiffres affichés par l\'application d\'authentification ; vide si la double authentification n\'est pas activée.'), go,
      h('div', { class: 'login-foot' }, h('a', { href: '#/about' }, K.icon('info', 'ico-sm'), 'À propos de kstore')));
      const erreur = q.get('erreur');
      el.append(h('div', { class: 'auth-wrap' }, brandSide(), h('div', { class: 'auth-main' }, h('div', { class: 'auth-card login-card' },
        K.langSelect ? h('div', { class: 'login-lang' }, K.langSelect(), K.themeSelect()) : null,
        h('h1', {}, 'Connexion'),
        h('p', { class: 'lead' }, 'Administration de ', h('b', { class: 'txt' }, K.setup.hostname || 'kstore'), '.'),
        erreur ? K.note('Échec de la connexion' + (q.get('detail') ? ' : ' + q.get('detail') : ' (' + erreur + ')'), 'danger') : null,
        K.setup.oidc ? [h('a', { class: 'btn btn-primary btn-big btn-block', href: '/auth/login?next=' + encodeURIComponent('/#/' + nxt) }, K.icon('key-round'), 'Se connecter avec Keycloak'),
          h('div', { class: 'or' }, K.setup.ad ? 'ou compte Active Directory / compte local' : 'ou compte local de secours')]
          : K.note(K.setup.ad ? 'Connexion par un compte Active Directory ou par le compte local de secours.' : 'Keycloak n\'est pas configuré : connexion par le compte local de secours.'),
        form))));
    }
  };

  /* ------------------------------------------------------------------ premier démarrage
     Assistant commun des applis (docs/socle-administration-applis.md § 2.3 du workspace, 1.7.5) : Code d'enrôlement →
     Compte administrateur → Double authentification → Machine → Accès centralisé → Terminé. Une étape sans objet est
     retirée de la frise (code : compte préparé par le fichier ou l'OVF ; double authentification : case décochée). */
  const ETAPES = { code: ['Code d\'enrôlement', 'key-round'], account: ['Compte administrateur', 'user'], totp: ['Double authentification', 'shield-check'],
    machine: ['Machine', 'server'], access: ['Accès centralisé', 'building-2'], done: ['Terminé', 'rocket'] };

  K.pages.setup = {
    title: 'Premier démarrage',
    async render(el) {
      const st = K.setup = await K.get('/api/v1/setup/status');
      let etapes = (st.steps || Object.keys(ETAPES)).slice();
      let cur;
      if (st.needs_enrollment) cur = etapes[0];
      else if (K.me) { etapes = ['machine', 'access', 'done']; cur = 'machine'; }
      else { location.hash = '#/login'; return; }
      let session = null, qr = null, avecTotp = true;
      const steps = h('ol', { class: 'wiz-steps' });
      const main = h('div', { class: 'wiz-main' });
      el.append(h('div', { class: 'setup-wrap' },
        h('div', { class: 'setup-brand' }, h('img', { src: LOGO(), alt: '' }), h('span', { class: 'word' }, h('b', {}, 'k'), 'store'),
          h('span', { class: 'host-chip' }, K.icon('server', 'ico-sm'), st.hostname || '')),
        h('section', { class: 'card setup-card' }, h('div', { class: 'card-head' }, K.icon('wand-sparkles'), h('h2', { class: 'card-title' }, 'Premier démarrage'),
          K.langSelect ? h('div', { class: 'login-lang-head' }, K.langSelect(), K.themeSelect()) : null),
          h('div', { class: 'wiz' }, steps, main))));

      const aller = (e) => { cur = e; ECRANS[e](); };
      const apres = (e) => etapes[etapes.indexOf(e) + 1];
      function cadre(titre, lead, body) {
        const i0 = etapes.indexOf(cur);
        K.add(K.clear(steps), etapes.map((k, i) => h('li', { class: 'wiz-step' + (i === i0 ? ' cur' : i < i0 ? ' done' : '') },
          h('span', { class: 'n' }, i < i0 ? K.icon('check') : String(i + 1)), h('span', { class: 't' }, ETAPES[k][0]))));
        K.add(K.clear(main), h('h3', {}, titre), lead ? h('p', { class: 'wiz-lead' }, lead) : null, body);
        const f = main.querySelector('input:not([disabled]):not([type=checkbox])'); if (f) setTimeout(() => f.focus(), 30);
      }
      const suivant = (txt, icon) => h('div', { class: 'btn-row' }, h('button', { class: 'btn btn-primary', type: 'submit' }, icon ? K.icon(icon) : null, txt || 'Continuer', icon ? null : K.icon('chevron-right')));
      async function compteCree() {
        K.setup = await K.get('/api/v1/setup/status');
        K.me = await K.get('/api/me');
        aller(apres(etapes.includes('totp') ? 'totp' : 'account'));
      }

      const ECRANS = {
        // 1. code d'enrôlement (mot de passe vide dans l'OVF ou installation sans compte)
        code() {
          const code = K.input({ autocomplete: 'off', spellcheck: 'false', class: 'input code-input', 'aria-label': 'code d\'enrôlement' });
          cadre('Code d\'enrôlement', 'Ce code prouve que vous avez accès à la console de la machine.', h('form', { class: 'form', onsubmit: async (e) => {
            e.preventDefault();
            try { session = (await K.api('POST', '/api/v1/setup/start', { code: code.value.trim() }, { noAuthRedirect: true })).session; aller('account'); } catch (er) { K.err(er); }
          } }, K.note(h('span', {}, 'Le code est affiché sur la console de la VM (et dans /etc/issue). En console : ', h('code', {}, 'sudo kstore-ctl enroll-code'), '.')),
          K.field('Code d\'enrôlement', code, 'Format XXXX-XXXX-XXXX-XXXX'), suivant()));
        },
        // 2. compte administrateur
        account() {
          if (st.pending_admin) {
            // compte préparé par le fichier de configuration ou l'OVF (double authentification demandée)
            const user = K.input({ value: st.pending_admin, autocomplete: 'username' });
            const pw = K.input({ type: 'password', autocomplete: 'current-password' });
            cadre('Compte administrateur', 'Le compte a été préparé au déploiement (fichier de configuration ou propriétés de l\'OVA) : saisir son identifiant et son mot de passe, puis activer la double authentification.', h('form', { class: 'form', onsubmit: async (e) => {
              e.preventDefault();
              try { qr = await K.api('POST', '/api/v1/setup/account', { username: user.value.trim(), password: pw.value }, { noAuthRedirect: true }); session = qr.session; aller('totp'); } catch (er) { K.err(er); }
            } }, K.row(K.field('Identifiant', user), K.field('Mot de passe', pw, 'celui donné au déploiement')), suivant()));
            return;
          }
          const user = K.input({ value: st.admin_user || 'kstore-admin', autocomplete: 'username' });
          const pw = K.input({ type: 'password', autocomplete: 'new-password' });
          const pw2 = K.input({ type: 'password', autocomplete: 'new-password' });
          // double authentification facultative : cochée d'office (le QR code est montré à l'étape suivante)
          const avec = K.check('Activer la double authentification (TOTP)', avecTotp && st.totp_default !== false, {}, 'Recommandé : code à 6 chiffres de l\'application d\'authentification à chaque connexion.');
          const majFrise = () => {
            avecTotp = avec.input.checked;
            const sans = etapes.filter((x) => x !== 'totp');
            etapes = avecTotp ? sans.slice(0, sans.indexOf('account') + 1).concat(['totp'], sans.slice(sans.indexOf('account') + 1)) : sans;
            cadreSteps();
          };
          avec.input.addEventListener('change', majFrise);
          cadre('Compte administrateur', 'Compte local de l\'interface, toujours disponible, même sans Keycloak ni annuaire. Le compte console kstore-ops prend le même mot de passe.', h('form', { class: 'form', onsubmit: async (e) => {
            e.preventDefault();
            if (pw.value !== pw2.value) { K.toast('Les deux mots de passe diffèrent.', 'error'); return; }
            try {
              const r = await K.api('POST', '/api/v1/setup/account', { session, username: user.value.trim(), password: pw.value, password2: pw2.value, totp: avec.input.checked }, { noAuthRedirect: true });
              if (r.created) { await compteCree(); return; }
              qr = r; aller('totp');
            } catch (er) { K.err(er); }
          } },
          K.row(K.field('Identifiant', user, '3 à 32 caractères : minuscule en tête, puis minuscules, chiffres, « _ » ou « - »'), h('div')),
          K.row(K.field('Mot de passe', pw, '12 caractères minimum'), K.field('Confirmation', pw2)),
          avec.el, suivant()));
          majFrise();
        },
        // 3. double authentification : QR code du serveur, clé secrète, lien otpauth replié, code à 6 chiffres
        totp() {
          const code = K.input({ inputmode: 'numeric', maxlength: 6, autocomplete: 'one-time-code', class: 'input mono' });
          cadre('Double authentification', 'Scanner le QR code avec l\'application d\'authentification (Google Authenticator, FreeOTP, Microsoft Authenticator…), puis saisir le code affiché.', h('form', { class: 'form', onsubmit: async (e) => {
            e.preventDefault();
            try { await K.api('POST', '/api/v1/setup/totp', { session, code: code.value.trim() }, { noAuthRedirect: true }); await compteCree(); } catch (er) { K.err(er); }
          } }, K.field('Compte', h('code', {}, qr.username)), K.blocQr(qr.qr_svg, qr.totp_secret, qr.otpauth),
          K.row(K.field('Code à 6 chiffres affiché par l\'application', code), h('div')), suivant('Activer', 'shield-check')));
        },
        // 4. machine : nom d'hôte, fuseau, NTP (préremplis, OVF compris)
        async machine() {
          let host = {};
          try { host = await K.get('/api/host'); } catch (er) { K.err(er); }
          const hn = K.input({ value: host.hostname || '' });
          const tz = K.input({ value: host.timezone || 'Europe/Paris' });
          const ntp = K.input({ value: (host.ntp_servers || []).join(', ') });
          cadre('Machine', 'Le nom d\'hôte devient le nom NetBIOS en cas de jonction à un domaine : à fixer maintenant.', h('div', { class: 'form' },
            K.row(K.field('Nom d\'hôte', hn, 'minuscules, 15 caractères maximum (limite NetBIOS)'), K.field('Fuseau horaire', tz)),
            K.advanced('Serveurs NTP', K.field('Serveurs NTP', ntp, 'séparés par des virgules ; vide = valeurs par défaut de chrony')),
            h('div', { class: 'btn-row' },
              K.btn('Enregistrer', async () => {
                const b = { timezone: tz.value.trim(), ntp: K.lines(ntp.value) };
                if (hn.value.trim() && hn.value.trim() !== host.hostname) b.hostname = hn.value.trim();
                await K.put('/api/v1/setup/machine', b); K.setup.hostname = b.hostname || K.setup.hostname; aller('access');
              }, 'btn-primary', {}, 'save'),
              K.btn('Garder ces valeurs', () => aller('access'), 'btn-ghost'))));
        },
        // 5. accès centralisé : Keycloak (OIDC) et Active Directory (LDAPS), facultatifs
        async access() {
          let a = {};
          try { a = await K.get('/api/access'); } catch (_) { /* valeurs par défaut */ }
          const o = a.oidc || {}, r = o.roles || {};
          const kc = K.check('Activer Keycloak (OIDC)', false);
          const iss = K.input({ value: o.issuer || 'https://sso.exemple.lan/realms/exemple' });
          const cid = K.input({ value: o.client_id || 'kstore' });
          const sec = K.input({ type: 'password', autocomplete: 'off' });
          const fc = K.input({ value: (r.admin || ['dl-stockage-fc']).join(', ') }), rw = K.input({ value: (r.operator || ['dl-stockage-rw']).join(', ') }), ro = K.input({ value: (r.reader || ['dl-stockage-ro']).join(', ') });
          const kcCorps = h('div', { class: 'form' }, K.row(K.field('Issuer', iss), K.field('Client', cid)), K.field('Secret du client', sec),
            K.advanced('Groupes donnant les rôles', K.row(K.field('Administrateur', fc), K.field('Opérateur', rw), K.field('Lecture', ro))));
          const adc = K.check('Activer Active Directory (LDAPS)', false);
          const adf = K.adForm(Object.assign({}, a.ad || {}, { enabled: undefined }), a.ad_secret_set, { noSave: true });
          const montre = () => { kcCorps.style.display = kc.input.checked ? '' : 'none'; adf.style.display = adc.input.checked ? '' : 'none'; };
          kc.input.addEventListener('change', montre); adc.input.addEventListener('change', montre); montre();
          const corps = () => {
            const b = {};
            if (kc.input.checked) b.oidc = { enabled: true, issuer: iss.value.trim(), client_id: cid.value.trim(), client_secret: sec.value || undefined,
              roles: { admin: K.lines(fc.value), operator: K.lines(rw.value), reader: K.lines(ro.value) } };
            if (adc.input.checked) b.ad = Object.assign(adf.corps(), { enabled: true });
            return b;
          };
          const res = h('div', {});
          cadre('Accès centralisé (facultatif)', 'Sans Keycloak ni annuaire, seul le compte local permet de se connecter. Modifiable plus tard dans Accès & sécurité.', h('div', { class: 'form' },
            h('div', { class: 'label-upper' }, 'Keycloak (OIDC)'), kc.el, kcCorps,
            h('div', { class: 'label-upper' }, 'Active Directory (LDAPS)'), adc.el, adf, res,
            h('div', { class: 'btn-row' },
              K.btn('Tester', async () => {
                const b = corps();
                if (!b.oidc && !b.ad) { K.toast('Rien à tester : cocher Keycloak ou Active Directory.', 'warn'); return; }
                await K.put('/api/v1/setup/access', b);
                K.clear(res);
                if (b.oidc) { const t = await K.post('/api/access/oidc/test'); res.append(K.note('Keycloak : ' + t.issuer, 'ok')); }
                if (b.ad) { const t = await K.post('/api/access/ad/test', {}); res.append(K.note(K.t('Active Directory : liaison réussie sur {s} en {ms} ms.', { s: t.server || '?', ms: t.ms }), 'ok')); }
              }, '', {}, 'search'),
              K.btn('Enregistrer', async () => {
                const b = corps();
                if (b.oidc || b.ad) await K.put('/api/v1/setup/access', b);
                aller('done');
              }, 'btn-primary', {}, 'save'),
              K.btn('Passer', () => aller('done'), 'btn-ghost'))));
        },
        // 6. terminé : récapitulatif, secours, liens Ports et Accès & sécurité
        async done() {
          let f = {};
          try { f = await K.post('/api/v1/setup/finish', {}); } catch (er) { K.err(er); }
          const next = (icon, sec, t, txt, href) => h('a', { class: 'rel', href }, K.tile(icon, sec), h('div', { class: 'r-main' }, h('b', {}, t), h('div', { class: 'r-sub' }, txt)), K.icon('chevron-right', 'ico-sm'));
          cadre('kstore est prêt', null, h('div', { class: 'form' },
            K.kv([['Adresse', h('code', {}, location.origin + '/')], ['Compte', h('b', {}, f.user || (K.me && K.me.name) || '')],
              ['Double authentification', f.totp ? K.pill('oui', 'ok', 'shield-check') : K.pill('non', 'warn', 'shield')],
              ['Keycloak', f.oidc ? 'activé' : 'désactivé'], ['Active Directory', f.ad ? 'activé' : 'désactivé'],
              ['Mot de passe oublié', h('span', {}, 'console de la VM, compte kstore-ops, puis ', h('code', {}, 'sudo kstore-ctl reset-admin'))]]),
            next('shield-check', 'system', 'Accès & sécurité', 'Keycloak, Active Directory, comptes locaux, jetons d\'API.', '#/access'),
            next('ethernet-port', 'system', 'Ports', 'Flux réseau à ouvrir dans les pare-feu.', '#/ports'),
            next('hard-drive', 'disks', 'Disques', 'Vérifier les disques et créer un groupe (LVM, RAID ou ZFS).', '#/disks'),
            h('div', { class: 'btn-row' }, K.btn('Ouvrir l\'administration', () => { K.loadUpdates(); location.hash = '#/dashboard'; }, 'btn-primary', {}, 'layout-dashboard'))));
        },
      };
      function cadreSteps() {
        const i0 = etapes.indexOf(cur);
        K.add(K.clear(steps), etapes.map((k, i) => h('li', { class: 'wiz-step' + (i === i0 ? ' cur' : i < i0 ? ' done' : '') },
          h('span', { class: 'n' }, i < i0 ? K.icon('check') : String(i + 1)), h('span', { class: 't' }, ETAPES[k][0]))));
      }
      aller(cur);
    }
  };
})();
