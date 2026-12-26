/* kstore — « Mon compte » (menu utilisateur) et « À propos » (pied du menu, aussi sans session), 1.7.5.
   Règle commune des applis locales : docs/socle-administration-applis.md § 3.2 et § 3.3 du workspace. */
'use strict';
(function () {
  const { h } = K;
  const LOGO = () => '/static/logo.svg?v=' + document.body.dataset.v;

  /* ================================================================== Mon compte */
  K.pages.account = {
    title: 'Mon compte',
    async render(el) {
      const me = await K.get('/api/v1/me');
      K.me = Object.assign(K.me || {}, me);
      const local = me.source === 'local';
      el.append(K.pageHead('Mon compte', me.name + ' · ' + K.t(me.role_label || me.role), null, { icon: 'user' }));
      el.append(K.card('Compte', K.kv([
        ['Identifiant', h('b', {}, me.name)],
        ['Rôle', me.role_label || me.role],
        ['Méthode de connexion', K.methodLabel(me.source)],
        local ? ['Double authentification (TOTP)', me.totp ? K.pill('activée', 'ok', 'shield-check') : K.pill('désactivée', 'warn', 'shield')] : null,
        local && me.created ? ['Créé le', K.date(me.created)] : null,
        local ? ['Dernière connexion', me.last_login ? K.date(me.last_login) : 'jamais'] : null,
        me.source !== 'local' && (me.groups || []).length ? ['Groupes', (me.groups || []).slice(0, 12).join(', ')] : null,
      ]), null, 'user'));
      if (!local) {
        el.append(K.note(me.source === 'ad' ? 'Compte Active Directory : le mot de passe se change dans l\'annuaire.'
          : 'Compte Keycloak : le mot de passe et la double authentification se gèrent dans Keycloak.', 'info'));
        return;
      }
      const grid = h('div', { class: 'grid' });
      el.append(grid);

      // ------------------------------------------------------------------ mot de passe
      const cur = K.input({ type: 'password', autocomplete: 'current-password' });
      const pw = K.input({ type: 'password', autocomplete: 'new-password' });
      const pw2 = K.input({ type: 'password', autocomplete: 'new-password' });
      grid.append(K.card('Changer le mot de passe', K.form(
        K.field('Mot de passe actuel', cur),
        K.row(K.field('Nouveau mot de passe', pw, '12 caractères minimum'), K.field('Confirmation', pw2)),
        K.note('Le compte console kstore-ops prend le même mot de passe (secours : console, puis sudo kstore-ctl reset-admin).'),
        h('div', { class: 'btn-row' }, K.btn('Changer le mot de passe', async () => {
          if (pw.value !== pw2.value) { K.toast('Les deux mots de passe diffèrent.', 'error'); return; }
          const r = await K.post('/api/v1/me/password', { current: cur.value, password: pw.value, password2: pw2.value });
          cur.value = pw.value = pw2.value = '';
          K.toast(r.detail || 'Mot de passe changé.', 'ok');
        }, 'btn-primary', {}, 'key-round'))), null, 'key-round'));

      // ------------------------------------------------------------------ double authentification
      const zone = h('div', { class: 'form' });
      const dessine = () => {
        K.clear(zone);
        if (K.me.totp) {
          const code = K.input({ inputmode: 'numeric', maxlength: 6, autocomplete: 'one-time-code', class: 'input mono' });
          zone.append(h('div', { class: 'inline' }, K.pill('activée', 'ok', 'shield-check')),
            K.note('Chaque connexion demande le code à 6 chiffres de l\'application d\'authentification.', 'ok'),
            K.row(K.field('Code à 6 chiffres affiché par l\'application', code, 'exigé pour désactiver'), h('div')),
            h('div', { class: 'btn-row' }, K.btn('Désactiver la double authentification', async () => {
              const r = await K.post('/api/v1/me/totp/disable', { code: code.value.trim() });
              K.me.totp = false; K.toast(r.detail || 'Double authentification désactivée.', 'warn'); dessine();
            }, 'btn-danger', {}, 'shield')));
        } else {
          zone.append(h('div', { class: 'inline' }, K.pill('désactivée', 'warn', 'shield')),
            K.note('Connexion par mot de passe seul. Recommandé : activer la double authentification (application TOTP : Google Authenticator, FreeOTP, Microsoft Authenticator…).', 'warn'),
            h('div', { class: 'btn-row' }, K.btn('Activer la double authentification', async () => {
              const s = await K.post('/api/v1/me/totp/start');
              const code = K.input({ inputmode: 'numeric', maxlength: 6, autocomplete: 'one-time-code', class: 'input mono' });
              K.clear(zone).append(K.blocQr(s.qr_svg, s.totp_secret, s.otpauth),
                K.row(K.field('Code à 6 chiffres affiché par l\'application', code), h('div')),
                h('div', { class: 'btn-row' },
                  K.btn('Activer', async () => {
                    const r = await K.post('/api/v1/me/totp/enable', { code: code.value.trim() });
                    K.me.totp = true; K.toast(r.detail || 'Double authentification activée.', 'ok'); dessine();
                  }, 'btn-primary', {}, 'shield-check'),
                  K.btn('Annuler', () => dessine(), 'btn-ghost')));
              const f = zone.querySelector('input'); if (f) setTimeout(() => f.focus(), 30);
            }, 'btn-primary', {}, 'shield-check')));
        }
      };
      dessine();
      grid.append(K.card('Double authentification', zone, null, 'shield-check'));
    }
  };

  /* ================================================================== À propos */
  K.pages.about = {
    title: 'À propos',
    async render(el) {
      const a = await K.get('/api/about');
      const res = h('div', { class: 'about-res' });
      const montre = (lc) => {
        K.clear(res);
        if (!a.session) { res.append(K.note(h('span', {}, 'Versions publiées : ', h('a', { href: a.repository + '/releases', target: '_blank', rel: 'noopener' }, a.repository + '/releases')), 'info')); return; }
        const k = (lc || {}).kstore;
        if (!k) { res.append(K.note('Aucune vérification des mises à jour faite pour l\'instant.', 'info')); return; }
        if (!k.ok) res.append(K.note('Vérification en échec : ' + (k.error || '?'), 'warn'));
        else if (k.available) res.append(K.note(h('span', {}, K.t('Version {v} disponible.', { v: k.latest.version }), ' ', h('a', { href: '#/updates' }, 'Ouvrir la page Mises à jour')), 'warn'));
        else res.append(K.note(K.t('kstore est à jour (version {v}).', { v: a.version }), 'ok'));
        const apt = (lc || {}).apt || {};
        if (apt.count) res.append(K.note(h('span', {}, K.plural(apt.count, 'paquet Debian') + ' ', 'à mettre à jour', ' — ', h('a', { href: '#/updates' }, 'Mises à jour')), 'info'));
        if (lc.ts) res.append(h('div', { class: 'about-ts' }, 'Dernière vérification : ', K.date(lc.ts)));
      };
      montre(a.last_check);
      const src = a.update_source || {};
      const verifier = async (ev) => {
        if (!K.can('admin')) { K.toast('Vérification réservée aux administrateurs.', 'warn'); return; }
        const btn = ev && ev.currentTarget;
        K.clear(res).append(K.loading('Vérification des mises à jour…'));
        if (btn) btn.disabled = true;
        try {
          const r = await K.post('/api/updates/check');
          for (;;) {   // suivi de la tâche, comme K.watchJob (une lecture par seconde)
            const j = await K.get('/api/jobs/' + encodeURIComponent(r.job));
            if (j.state !== 'running') break;
            await new Promise((ok) => setTimeout(ok, 1000));
          }
          const lc = await K.get('/api/updates/last');
          K.upd = lc;
          montre(lc);
        } catch (e) { K.clear(res).append(K.note('Erreur : ' + (e.detail || e.message), 'danger')); } finally { if (btn) btn.disabled = false; }
      };
      const corps = h('div', { class: 'about' },
        h('div', { class: 'about-head' }, h('img', { src: LOGO(), alt: '' }),
          h('div', {}, h('div', { class: 'about-nom' }, h('b', {}, 'k'), 'store'), h('div', { class: 'about-ver' }, K.t('Version {v}', { v: a.version }), ' · ', a.base))),
        // slogan voulu par l'auteur (2026-12-20) : humour assumé, l'IA peut se tromper comme les humains
        h('blockquote', { class: 'about-slogan' }, h('p', {}, 'L\'intelligence artificielle est formidable, ne lui faites pas confiance.'),
          h('p', { class: 'about-slogan-2' }, 'kstore a été écrit avec l\'aide d\'une IA : malgré tous ses talents, elle se trompe parfois, exactement comme les humains. Vérifiez vos sauvegardes 😊')),
        K.kv([
          ['Auteurs', a.authors],
          ['Licence', h('a', { href: a.license_url, target: '_blank', rel: 'noopener' }, a.license)],
          ['Dépôt', h('a', { href: a.repository, target: '_blank', rel: 'noopener' }, a.repository)],
          a.source_archive ? ['Code source de cette version', h('a', { href: a.source_archive, target: '_blank', rel: 'noopener' }, 'v' + a.version + '.tar.gz')] : null,
          a.session ? ['Source des mises à jour', src.source === 'github' ? 'GitHub (releases)' : src.source === 'gitlab' ? 'GitLab (releases)' : src.source === 'http' ? h('span', {}, 'Serveur HTTP', ' · ', h('span', { class: 'mono' }, src.url || '—')) : 'Fichier déposé (.deb)'] : null,
        ]),
        h('div', { class: 'label-upper' }, 'Mises à jour'), res,
        a.session ? h('div', { class: 'btn-row' }, K.btn('Vérifier les mises à jour', verifier, 'btn-primary', {}, 'refresh-cw')) : null);
      if (!K.me) {
        // sans session : page nue, lien vers la connexion
        el.append(h('div', { class: 'about-bare' }, h('section', { class: 'card' }, h('div', { class: 'card-head' }, K.icon('info'), h('h2', { class: 'card-title' }, 'À propos de kstore'),
          h('div', { class: 'login-lang-head' }, K.langSelect(), K.themeSelect())), h('div', { class: 'card-body' }, corps,
          h('div', { class: 'btn-row' }, h('a', { class: 'btn', href: '#/login' }, K.icon('log-in'), 'Connexion'))))));
        return;
      }
      el.append(K.pageHead('À propos', 'kstore ' + a.version, null, { icon: 'info' }), h('div', { class: 'about-page' }, K.card('À propos de kstore', corps, null, 'info')));
    }
  };
})();
