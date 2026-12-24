/* kstore — stockage objet S3 : passerelle kstore-s3gw (buckets = dossiers des volumes, HTTPS avec le certificat kstore),
   buckets, clés d'accès (secret montré une seule fois, conservé chiffré). */
'use strict';
(function () {
  const { h } = K;
  const DEFAUT = { enabled: true, address: '0.0.0.0', port: 9000, region: 'us-east-1', buckets: [], keys: [] };
  const fsVols = (d) => (d.volumes || []).filter((v) => v.fs !== 'none');
  const host = () => location.hostname;
  const dossier = (d, b) => { const v = (d.volumes || []).find((x) => x.name === b.volume); return (v ? '/srv/kstore/' + v.name : '?') + '/' + (b.subpath || 's3/' + b.name); };

  function reglages(desired) {
    const s = desired.s3 || DEFAUT;
    const on = K.check('Passerelle S3 active', s.enabled !== false);
    const addr = K.input({ value: s.address, spellcheck: 'false' });
    const port = K.input({ type: 'number', min: 1024, max: 65535, value: s.port });
    const region = K.input({ value: s.region, spellcheck: 'false' });
    K.modal('Passerelle S3', h('div', { class: 'form' }, on.el,
      K.row(K.field('Adresse d\'écoute', addr, '0.0.0.0 = toutes les interfaces'), K.field('Port HTTPS', port, '9000 par défaut ; pare-feu actif : ouvrir « S3 » dans Réseau')),
      K.field('Région', region, 'Nom de région annoncé aux clients (us-east-1 par défaut).')),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Ajouter aux changements', kind: 'btn-primary', icon: 'list-checks', action: () =>
      K.change((d) => { d.s3 = Object.assign({}, DEFAUT, d.s3 || {}, { enabled: on.input.checked, address: addr.value.trim(), port: +port.value, region: region.value.trim() }); },
        { label: 'passerelle S3', icon: 'boxes' }) }], { icon: 'boxes', tone: 'shares' });
  }

  function bucketWizard(desired, cur) {
    const vols = fsVols(desired);
    if (!vols.length) { K.toast('Créez d\'abord un volume avec un système de fichiers.', 'warn'); return; }
    const name = K.input({ value: cur ? cur.name : '', disabled: !!cur, spellcheck: 'false' });
    const vol = K.select(vols.map((v) => [v.name, v.name + ' · ' + v.fs]), cur ? cur.volume : vols[0].name);
    const sub = K.input({ value: cur ? cur.subpath : '', spellcheck: 'false' });
    K.modal(cur ? 'Bucket ' + cur.name : 'Nouveau bucket', h('div', { class: 'form' },
      K.field('Nom du bucket', name, '3 à 63 caractères : minuscules, chiffres, point, tiret.'),
      K.row(K.field('Volume', vol), K.field('Dossier', sub, 'vide = s3/<bucket> à la racine du volume')),
      K.note('Les objets sont des fichiers ordinaires de ce dossier (propriétaire kstore-s3, droits 0750) ; le dossier est créé à l\'application du plan.')),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Ajouter aux changements', kind: 'btn-primary', icon: 'list-checks', action: () => {
      const n = name.value.trim();
      if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(n)) { K.toast('Nom de bucket invalide (3 à 63 : minuscules, chiffres, point, tiret).', 'error'); return true; }
      const b = { name: n, volume: vol.value, subpath: sub.value.trim() };
      return K.change((d) => {
        d.s3 = d.s3 || structuredClone(DEFAUT);
        const i = d.s3.buckets.findIndex((x) => x.name === n);
        if (i >= 0) d.s3.buckets[i] = b; else d.s3.buckets.push(b);
      }, { label: (cur ? 'bucket modifié ' : 'bucket ') + n, icon: 'boxes' });
    } }], { icon: 'boxes', tone: 'shares' });
  }

  function cleWizard(desired, cur) {
    const buckets = ((desired.s3 || {}).buckets || []).map((b) => b.name);
    const name = K.input({ value: cur ? cur.name : '', spellcheck: 'false' });
    const tous = K.check('Tous les buckets', cur ? cur.buckets.includes('*') : !buckets.length);
    const coches = {};
    const liste = h('div', { class: 'checks-col' }, buckets.map((b) => { const c = K.check(b, cur ? cur.buckets.includes(b) : false); coches[b] = c.input; return c.el; }));
    const acc = K.select([['rw', 'lecture-écriture'], ['ro', 'lecture seule']], cur ? cur.access : 'rw');
    const sync = () => { liste.hidden = tous.input.checked; };
    tous.input.addEventListener('change', sync); sync();
    K.modal(cur ? 'Clé ' + cur.name : 'Nouvelle clé d\'accès', h('div', { class: 'form' },
      K.field('Nom (libellé)', name, 'ex. veeam, rclone-pc'), K.field('Accès', acc), tous.el, liste,
      cur ? null : K.note('Le secret est affiché une seule fois, juste après la création. Il est conservé chiffré sur kstore.')),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: cur ? 'Ajouter aux changements' : 'Créer la clé', kind: 'btn-primary', icon: 'key-round', action: async () => {
      const n = name.value.trim();
      if (!/^[A-Za-z0-9][A-Za-z0-9 _.@-]{0,63}$/.test(n)) { K.toast('Nom : lettres, chiffres, espace, _ . @ -', 'error'); return true; }
      const bs = tous.input.checked ? ['*'] : buckets.filter((b) => coches[b].checked);
      if (!bs.length) { K.toast('Au moins un bucket.', 'error'); return true; }
      let k;
      if (cur) k = Object.assign({}, cur, { name: n, buckets: bs, access: acc.value });
      else {
        const r = await K.post('/api/s3/keys');
        k = { access_key: r.access_key, name: n, buckets: bs, access: acc.value };
        K.modal('Clé créée', h('div', {}, K.note('Notez le secret maintenant : il ne sera plus jamais affiché. La clé fonctionne après « Appliquer ».', 'warn'),
          K.kv([['Access key', h('code', {}, r.access_key)], ['Secret key', h('code', {}, r.secret_key)]])), [{ label: 'J\'ai noté le secret' }], { icon: 'key-round', sticky: true });
      }
      await K.change((d) => {
        d.s3 = d.s3 || structuredClone(DEFAUT);
        const i = d.s3.keys.findIndex((x) => x.access_key === k.access_key);
        if (i >= 0) d.s3.keys[i] = k; else d.s3.keys.push(k);
      }, { label: (cur ? 'clé S3 modifiée ' : 'clé S3 ') + n, icon: 'key-round' });
    } }], { icon: 'key-round', tone: 'shares' });
  }

  K.pages.s3 = {
    title: 'Stockage objet S3',
    async render(el) {
      const [desired, st] = await Promise.all([K.state(), K.get('/api/s3')]);
      const admin = K.can('admin');
      const s = desired.s3;
      const svc = st.service || {};
      const url = 'https://' + host() + ':' + (s ? s.port : 9000);
      el.append(K.pageHead(null, 'Passerelle S3 compatible (HTTPS, signature V4) : chaque bucket est un dossier d\'un volume kstore.',
        admin ? [K.btn('Réglages', () => reglages(desired), '', {}, 'settings'), s ? K.btn('Nouvelle clé', () => cleWizard(desired), '', {}, 'key-round') : null,
          K.btn('Nouveau bucket', () => bucketWizard(desired), 'btn-primary', {}, 'plus')] : [],
        { stats: [['boxes', String(s ? s.buckets.length : 0), 'buckets'], ['key-round', String(s ? s.keys.length : 0), 'clés'],
          ['activity', svc.active ? K.t('en service') : K.t('arrêtée'), 'passerelle']] }));
      if (!s) {
        el.append(h('section', { class: 'card' }, K.empty('boxes', 'Stockage objet S3 non configuré',
          'Pour les logiciels de sauvegarde (Veeam, restic, rclone…) et les applications qui parlent S3. Créez un bucket sur un volume, puis une clé d\'accès.',
          admin ? K.btn('Créer un bucket', () => bucketWizard(desired), 'btn-primary', {}, 'plus') : null)));
        return;
      }
      el.append(K.card('Point d\'accès', h('div', {}, K.kv([['URL', h('code', {}, url)], ['Région', h('code', {}, s.region)],
        ['Style d\'adressage', K.t('chemin (https://hôte:port/bucket/objet) ou hôte virtuel')],
        ['Certificat', st.tls && st.tls.sha256 ? h('code', {}, 'SHA-256 ' + st.tls.sha256) : K.t('certificat de l\'interface web (page Accès & sécurité)')],
        ['État', svc.active ? K.pill('en service', 'ok') : K.pill(svc.state || 'arrêtée', s.enabled ? 'danger' : 'off')]]),
      K.dsection('Exemples', 'terminal', h('pre', { class: 'pre' },
        'aws --endpoint-url ' + url + ' s3 ls\n' +
        'rclone config create kstore s3 provider Other endpoint ' + url + ' access_key_id <clé> secret_access_key <secret>')),
      K.note('Certificat autosigné : installez le certificat de kstore (ou une autorité) sur les clients, sinon --no-verify-ssl. Pas de versionnement ni de verrouillage d\'objets (immutabilité Veeam non disponible).')), null, 'boxes'));
      const bid = (b) => b.name, kid = (k) => k.access_key;
      const cles = (b) => s.keys.filter((k) => k.buckets.includes('*') || k.buckets.includes(b.name));
      const del = (quoi, x) => K.change((d) => {
        if (quoi === 'b') { d.s3.buckets = d.s3.buckets.filter((y) => y.name !== x.name); d.s3.keys = d.s3.keys.map((k) => Object.assign(k, { buckets: k.buckets.filter((n) => n !== x.name) })).filter((k) => k.buckets.length); }
        else d.s3.keys = d.s3.keys.filter((y) => y.access_key !== x.access_key);
      }, { label: quoi === 'b' ? 'retrait du bucket ' + x.name + ' (données conservées)' : 'révocation de la clé ' + x.name, icon: 'trash-2' });
      K.master(el, {
        groups: [
          { key: 'b', title: 'Buckets', icon: 'boxes', items: s.buckets, id: bid, cols: 3,
            empty: K.empty('boxes', 'Aucun bucket', 'Un bucket publie un dossier d\'un volume.', admin ? K.btn('Créer un bucket', () => bucketWizard(desired), 'btn-primary', {}, 'plus') : null, true),
            row: (b) => ({ icon: 'boxes', tone: 'shares', name: b.name, sub: url + '/' + b.name,
              cols: [['Volume', b.volume], ['Dossier', h('span', { class: 'mono' }, dossier(desired, b))], ['Clés', String(cles(b).length)]],
              end: [(svc.buckets || []).includes(b.name) ? K.pill('publié', 'ok') : K.pill('à appliquer', 'pending')] }) },
          { key: 'k', title: 'Clés d\'accès', icon: 'key-round', items: s.keys, id: kid, cols: 3,
            empty: K.empty('key-round', 'Aucune clé', 'Une clé (access key + secret) donne accès à un ou plusieurs buckets.', admin && s.buckets.length ? K.btn('Créer une clé', () => cleWizard(desired), 'btn-primary', {}, 'plus') : null, true),
            row: (k) => ({ icon: 'key-round', tone: 'shares', name: k.name, sub: k.access_key,
              cols: [['Accès', k.access === 'ro' ? K.t('lecture seule') : K.t('lecture-écriture')], ['Buckets', k.buckets.includes('*') ? K.t('tous') : k.buckets.join(', ')], ['Clé', h('span', { class: 'mono' }, k.access_key.slice(0, 8) + '…')]],
              end: [(svc.keys || []).includes(k.access_key) ? K.pill('active', 'ok') : K.pill('à appliquer', 'pending')] }) }],
        detail: (it, g) => {
          if (g.key === 'b') {
            const b = it;
            return { icon: 'boxes', tone: 'shares', title: b.name, sub: 'Bucket S3 · volume ' + b.volume,
              body: [K.dsection('Emplacement', 'folder-open', K.kv([['URL', h('code', {}, url + '/' + b.name)], ['Dossier', h('code', {}, dossier(desired, b))], ['Volume', h('a', { href: '#/volumes' }, b.volume)]])),
                K.dsection('Clés autorisées', 'key-round', cles(b).length ? cles(b).map((k) => K.rel('key-round', k.name, k.access_key + ' · ' + (k.access === 'ro' ? K.t('lecture seule') : K.t('lecture-écriture')))) : K.note('Aucune clé : bucket inaccessible.', 'warn'))],
              actions: admin ? [K.btn('Modifier', () => bucketWizard(desired, b), '', {}, 'pencil'), K.btn('Retirer', () => del('b', b), 'btn-danger', {}, 'trash-2')] : null };
          }
          const k = it;
          return { icon: 'key-round', tone: 'shares', title: k.name, sub: 'Clé d\'accès S3',
            body: [K.dsection('Clé', 'key-round', K.kv([['Access key', h('code', {}, k.access_key)], ['Secret', K.t('montré une seule fois à la création ; conservé chiffré')],
              ['Accès', k.access === 'ro' ? K.t('lecture seule') : K.t('lecture-écriture')], ['Buckets', k.buckets.includes('*') ? K.t('tous') : k.buckets.join(', ')]]))],
            actions: admin ? [K.btn('Modifier', () => cleWizard(desired, k), '', {}, 'pencil'), K.btn('Révoquer', () => del('k', k), 'btn-danger', {}, 'trash-2')] : null };
        },
      });
    }
  };
})();
