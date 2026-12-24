/* kstore — agrégation de capacité (2026-12-23) : un nœud « tête » réunit ses disques et les LUN iSCSI exportées par
   d'autres kstore (« membres ») ; les partages sont servis sur une seule adresse (celle de la tête, ou l'IP flottante
   du cluster quand deux agrégats forment un cluster HA actif / passif). Voir README, « Agrégation de capacité ».
   Membre : assistant « Exporter vers une tête » (groupe LVM + volume bloc + cible iSCSI CHAP réservée à la tête,
   par l'état désiré habituel) puis jeton membre. Tête : assistant « Créer un agrégat » (jetons des membres →
   sessions iSCSI ; usage simple : groupe LVM ordinaire sur disques locaux + LUN ; usage ha : disque de la haute
   disponibilité), état des membres, perte d'un membre signalée en rouge. */
'use strict';
(function () {
  const { h } = K;
  const GIB = 2 ** 30;
  const USAGES = { simple: 'Groupe de stockage (simple)', ha: 'Disque répliqué d\'un cluster HA (2 agrégats)' };

  /* secret CHAP de 16 caractères (exigence iSCSI : 12 à 16), tiré par le navigateur, transmis une fois au moteur */
  function secretChap() {
    const a = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
    const r = crypto.getRandomValues(new Uint8Array(16));
    return Array.from(r, (x) => a[x % a.length]).join('');
  }
  const ipv4 = (net) => (net.interfaces || []).flatMap((i) => (i.addresses || []).filter((a) => /^\d+\.\d+\.\d+\.\d+\//.test(a))
    .map((a) => [a.split('/')[0], i.name + ' — ' + a]));
  const hote = () => ((K.setup && K.setup.hostname) || 'kstore').toLowerCase().replace(/[^a-z0-9-]/g, '-');

  function copier(txt) {
    const ta = h('textarea', { class: 'input mono', rows: 4, readonly: true }, txt);
    return h('div', { class: 'form' }, ta, h('div', { class: 'btn-row' }, K.btn('Copier', async () => {
      try { await navigator.clipboard.writeText(txt); K.toast('Copié.', 'ok'); } catch (_) { ta.select(); K.toast('Sélectionné : Ctrl+C pour copier.'); }
    }, '', {}, 'copy')));
  }

  /* ------------------------------------------------------------------ membre : exporter des disques vers une tête */
  function assistantMembre(disks, desired, net) {
    const libres = K.freeDisks(disks, desired);
    const adresses = ipv4(net);
    K.wizard({
      title: 'Exporter des disques vers une tête', icon: 'share-2', tone: 'network',
      ctx: { disks: [], head: '', address: adresses.length ? adresses[adresses.length - 1][0] : '' },
      steps: [
        { title: 'Disques', lead: 'Disques entiers, vides, réservés à l\'agrégat : ils seront effacés et présentés à la tête comme un seul disque.', render: (c) => {
          const box = h('div', { class: 'checks' });
          if (!libres.length) box.append(K.empty('hard-drive', 'Aucun disque libre', 'Ajouter un disque à la machine ou effacer un disque existant.', null, true));
          for (const d of libres) box.append(h('label', { class: 'check' }, h('input', { type: 'checkbox', value: d.byid, checked: c.disks.includes(d.byid) }),
            K.icon('hard-drive', 'ico-sm'), h('span', {}, K.short(d.byid) + ' (' + d.name + ', ' + K.bytes(d.size) + ')')));
          c._box = box; return box;
        }, collect: (c, back) => {
          c.disks = [...c._box.querySelectorAll('input:checked')].map((i) => i.value);
          if (!back && !c.disks.length) return 'Choisir au moins un disque.';
        } },
        { title: 'Tête', lead: 'La tête est le kstore qui réunira la capacité et servira les partages. Son nom d\'initiateur est affiché sur sa page Agrégation.', render: (c) => {
          const iqn = K.input({ value: c.head, spellcheck: 'false' });
          const adr = K.select(adresses.length ? adresses : [['', 'aucune adresse IPv4']], c.address);
          c._iqn = iqn; c._adr = adr;
          return K.form(K.field('Initiateur iSCSI de la tête', iqn, 'Seule cette tête pourra ouvrir la cible (ACL + CHAP).'),
            K.field('Adresse de ce nœud joignable par la tête', adr, 'De préférence le réseau de stockage. La cible n\'écoute que sur cette adresse.'));
        }, collect: (c, back) => {
          c.head = c._iqn.value.trim(); c.address = c._adr.value;
          if (back) return;
          if (!/^iqn\.\d{4}-\d{2}\.[a-z0-9.-]+(:[A-Za-z0-9.:_-]{1,200})?$/.test(c.head)) return 'Initiateur iSCSI invalide (iqn.AAAA-MM.domaine:nom).';
          if (!c.address) return 'Choisir une adresse.';
        } },
        { title: 'Récapitulatif', lead: 'Rien n\'est appliqué avant l\'aperçu du plan.', render: (c) => {
          const total = c.disks.reduce((a, b) => a + ((disks.find((d) => d.byid === b) || {}).size || 0), 0);
          c.size = Math.floor(total / GIB) - 1;
          return h('div', {}, K.summary([['Disques', h('div', {}, c.disks.map((x) => h('div', { class: 'mono' }, K.short(x))))],
            ['Groupe LVM', h('b', {}, 'agg-export')], ['Volume exporté', 'agg-export, ' + c.size + ' Gio (bloc)'],
            ['Cible iSCSI', h('span', { class: 'mono' }, 'iqn.2026-12.lan.kstore:agg-' + hote())], ['Adresse', c.address],
            ['Tête autorisée', h('span', { class: 'mono' }, c.head)]]),
          K.note('Après l\'application : « Jeton membre » sur cette page, à coller dans l\'assistant de la tête.'));
        } },
      ],
      finish: [{ label: 'Voir le plan', kind: 'btn-primary', icon: 'play', action: async (c) => {
        if (c.size < 1) throw new Error(K.t('Disques trop petits (1 Gio minimum utile).'));
        const ref = 'agg-export-chap';
        // secret CHAP enregistré d'abord sur le moteur (comme la page iSCSI) : le plan le relit
        await K.post('/api/secrets/chap', { ref, value: secretChap() });
        return K.change((d) => {
          if ((d.volume_groups || []).some((g) => g.name === 'agg-export')) { K.toast('Un export d\'agrégat existe déjà sur ce nœud.', 'error'); return false; }
          d.volume_groups.push({ name: 'agg-export', pvs: c.disks, thin_pool: null });
          d.volumes.push({ name: 'agg-export', vg: 'agg-export', size_gib: c.size, thin: false, fs: 'none', acl_master: 'posix', quota: false });
          d.iscsi_targets.push({ iqn: 'iqn.2026-12.lan.kstore:agg-' + hote(), portals: [c.address], port: 3260, auth: 'chap',
            chap_user: 'kagg-' + hote(), chap_secret: ref, mutual_user: null, mutual_secret: null,
            luns: [{ lun: 0, volume: 'agg-export' }], acls: [{ initiator: c.head, luns: [0] }] });
        }, { label: 'export vers la tête ' + c.head, icon: 'share-2', now: true });
      } }],
    });
  }

  async function jetonMembre(e) {
    const totp = K.input({ inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 6 });
    K.modal('Jeton membre', h('div', {}, K.note('Le jeton contient le secret CHAP de la cible : à coller seulement dans l\'assistant de la tête.', 'warn'),
      K.me && K.me.source === 'local' ? K.field('Code TOTP (ré-authentification)', totp) : null),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Afficher le jeton', kind: 'btn-primary', icon: 'key-round', action: async () => {
      const r = await K.post('/api/agregat/jeton-membre', { iqn: e.iqn, totp: totp.value.trim() });
      K.modal('Jeton membre', h('div', {}, K.kv([['Adresse', r.address], ['Taille', K.bytes(r.size)], ['Tête autorisée', h('span', { class: 'mono' }, r.head)]]),
        copier(r.jeton)), [{ label: 'Fermer' }], { icon: 'key-round', tone: 'network' });
    } }], { icon: 'key-round', tone: 'network' });
  }

  /* ------------------------------------------------------------------ tête : créer un agrégat / ajouter un membre */
  function lireJetons(txt) { return String(txt || '').split(/\s+/).map((s) => s.trim()).filter(Boolean); }

  async function connecter(jetons, usage, totp) {
    const r = await K.post('/api/agregat/membres', { jetons, usage, totp });
    const j = await K.watchJob(r.job, 'Connexion aux membres', { icon: 'combine' });
    if (!j || j.state !== 'done') throw new Error(K.t('Connexion aux membres en échec : rien n\'a été écrit sur les disques.'));
    return j.result || {};
  }

  /* agrégat déjà en HA : résultat de l'agrandissement à chaud (ha.agrandir_agregat) */
  function bilanAgrandi(a) {
    if (!a) return;
    const txt = a.erreur ? K.t('Copie locale agrandie ({l}), mais : {e}', { l: K.bytes(a.lv_apres), e: a.erreur })
      : a.drbd_apres > (a.drbd_avant || 0) ? K.t('Disque répliqué agrandi : {a} → {b}', { a: K.bytes(a.drbd_avant), b: K.bytes(a.drbd_apres) })
        + (a.pvresize ? '' : ' — ' + K.t('appliquer le plan sur le nœud actif (PV agrandi)'))
        : a.cs && a.cs !== 'Connected' ? K.t('Copie locale agrandie ({l}) ; réplication coupée ({c}) : une fois les deux copies agrandies et la réplication reprise, bouton « Agrandir le disque répliqué ».', { l: K.bytes(a.lv_apres), c: a.cs })
        : K.t('Copie locale agrandie ({l}) ; le disque répliqué ({d}) grandira quand l\'autre tête aura ajouté son membre.', { l: K.bytes(a.lv_apres), d: K.bytes(a.drbd_apres) });
    K.toast(txt, a.erreur ? 'error' : 'ok', 12000);
  }

  function assistantTete(disks, desired, initiator, haOn) {
    const libres = K.freeDisks(disks, desired).filter((d) => d.transport !== 'iscsi');
    K.wizard({
      title: 'Créer un agrégat', icon: 'combine', tone: 'network',
      ctx: { usage: 'simple', jetons: '', disks: [], name: 'agregat', totp: '' },
      steps: [
        { title: 'Usage', lead: 'Que deviendra la capacité réunie ?', render: (c) => {
          const ch = K.choices([
            { value: 'simple', icon: 'layers', tone: 'disks', title: USAGES.simple, text: 'Un groupe LVM sur les disques de ce nœud et des membres : capacité = somme, servie sur l\'adresse de ce nœud. Aucune redondance : un membre perdu rend les données indisponibles.' },
            { value: 'ha', icon: 'split', tone: 'network', title: USAGES.ha, text: 'Les LUN des membres complètent le disque répliqué de la haute disponibilité. Deux têtes (chacune avec ses membres) forment un cluster actif / passif sur une IP flottante ; la perte d\'un nœud, tête ou membre, est couverte par l\'autre agrégat.' }], c.usage,
          (v) => { c.usage = v; });
          c._ch = ch; return h('div', { class: 'form' }, ch, haOn ? K.note('Cluster HA actif / passif déjà en place : en usage HA, les LUN agrandissent à chaud la copie locale du disque répliqué (faire de même sur l\'autre tête).') : null);
        }, collect: (c) => { c.usage = c._ch.val(); } },
        { title: 'Membres', lead: 'Sur chaque membre : page Agrégation → « Exporter vers une tête » avec l\'initiateur ci-dessous, puis « Jeton membre ».', render: (c) => {
          const ta = h('textarea', { class: 'input mono', rows: 5, spellcheck: 'false' }, c.jetons);
          c._ta = ta;
          return K.form(K.field('Initiateur iSCSI de cette tête', h('div', {}, copier(initiator))), K.field('Jetons membre', ta, 'Un jeton par ligne.'));
        }, collect: (c, back) => {
          c.jetons = c._ta.value;
          if (!back && !lireJetons(c.jetons).length) return 'Coller au moins un jeton membre.';
          if (!back && lireJetons(c.jetons).some((j) => !j.startsWith('kagg1.'))) return 'Jeton membre illisible (il commence par « kagg1. »).';
        } },
        { title: 'Disques locaux', skip: (c) => c.usage !== 'simple', lead: 'Disques de ce nœud ajoutés au groupe (facultatif), et nom du groupe.', render: (c) => {
          const box = h('div', { class: 'checks' });
          for (const d of libres) box.append(h('label', { class: 'check' }, h('input', { type: 'checkbox', value: d.byid, checked: c.disks.includes(d.byid) }),
            K.icon('hard-drive', 'ico-sm'), h('span', {}, K.short(d.byid) + ' (' + d.name + ', ' + K.bytes(d.size) + ')')));
          if (!libres.length) box.append(h('div', { class: 'muted' }, 'Aucun disque local libre : le groupe ne contiendra que les LUN des membres.'));
          const name = K.input({ value: c.name, spellcheck: 'false' });
          c._box = box; c._name = name;
          return K.form(box, K.field('Nom du groupe', name, 'minuscules, chiffres, tirets'));
        }, collect: (c, back) => {
          c.disks = [...c._box.querySelectorAll('input:checked')].map((i) => i.value);
          c.name = c._name.value.trim();
          if (!back && !/^[a-z][a-z0-9-]{0,30}$/.test(c.name)) return 'Nom invalide (minuscules, chiffres, tirets ; commence par une lettre).';
          if (!back && (desired.volume_groups || []).some((g) => g.name === c.name)) return 'Ce nom de groupe existe déjà.';
        } },
        { title: 'Récapitulatif', lead: 'Les sessions iSCSI sont ouvertes d\'abord ; rien n\'est écrit sur les LUN avant l\'aperçu du plan (simple) ou la création du cluster (HA).', render: (c) => {
          const totp = K.input({ inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 6 });
          c._totp = totp;
          return h('div', {}, K.summary([['Usage', USAGES[c.usage]], ['Membres', K.plural(lireJetons(c.jetons).length, 'jeton')],
            c.usage === 'simple' ? ['Groupe', h('b', {}, c.name)] : null,
            c.usage === 'simple' ? ['Disques locaux', c.disks.length ? h('div', {}, c.disks.map((x) => h('div', { class: 'mono' }, K.short(x)))) : 'aucun'] : null]),
          c.usage === 'ha' ? K.note(haOn ? 'Les LUN sont ajoutées à chaud à la copie locale du disque répliqué. Le disque répliqué prend la taille de la plus petite des deux copies : ajouter aussi un membre à l\'autre tête.'
            : 'Ensuite : page Haute disponibilité → « Configurer » sur cette tête (créer le cluster) puis sur l\'autre tête (rejoindre). Le disque local choisi et les LUN des membres forment le disque répliqué.') : null,
          K.me && K.me.source === 'local' ? K.field('Code TOTP (ré-authentification)', totp) : null);
        }, collect: (c) => { c.totp = c._totp.value.trim(); } },
      ],
      finish: [{ label: 'Connecter les membres', kind: 'btn-primary', icon: 'combine', action: async (c) => {
        const res = await connecter(lireJetons(c.jetons), c.usage, c.totp);
        const membres = res.members || [];
        if (c.usage === 'ha' && res.agrandi) { bilanAgrandi(res.agrandi); K.refresh(); return; }
        if (c.usage === 'ha') { K.toast('Membres connectés : configurer maintenant la haute disponibilité.', 'ok', 9000); K.go('ha'); return; }
        await K.change((d) => {
          d.volume_groups.push({ name: c.name, pvs: [...c.disks, ...membres.map((m) => m.byid)], thin_pool: null });
        }, { label: 'agrégat ' + c.name, icon: 'combine', now: true });
      } }],
    });
  }

  function ajouterMembre(head, desired) {
    const ta = h('textarea', { class: 'input mono', rows: 4, spellcheck: 'false' });
    const vgs = [...new Set(head.members.map((m) => m.vg).filter(Boolean))];
    const totp = K.input({ inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 6 });
    const enHa = head.usage === 'ha' && head.ha;
    K.modal('Ajouter un membre', h('div', {}, K.field('Jetons membre', ta, 'Un jeton par ligne.'),
      enHa ? K.note('Les LUN agrandissent à chaud la copie locale du disque répliqué ; le disque répliqué prend la taille de la plus petite des deux copies : ajouter aussi un membre à l\'autre tête.')
        : vgs.length ? K.note(K.t('Les LUN seront ajoutées au groupe {g} (aperçu du plan ensuite).', { g: vgs[0] })) : null,
      K.me && K.me.source === 'local' ? K.field('Code TOTP (ré-authentification)', totp) : null),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Connecter', kind: 'btn-primary', icon: 'combine', action: async () => {
      const res = await connecter(lireJetons(ta.value), head.usage, totp.value.trim());
      const membres = res.members || [];
      if (enHa) { bilanAgrandi(res.agrandi); K.refresh(); return; }
      if (vgs.length) await K.change((d) => { const g = d.volume_groups.find((x) => x.name === vgs[0]); if (!g) return false; g.pvs.push(...membres.map((m) => m.byid)); },
        { label: 'agrégat ' + vgs[0] + ' : ' + K.plural(membres.length, 'membre') + ' ajouté(s)', icon: 'combine', now: true });
      else K.refresh();
    } }], { icon: 'combine', tone: 'network', wide: true });
    void desired;
  }

  function redimensionner() {
    const totp = K.input({ inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 6 });
    K.modal('Agrandir le disque répliqué', h('div', {}, K.note('« drbdadm resize » : le disque répliqué prend la taille de la plus petite des deux copies, la nouvelle zone est synchronisée de l\'actif vers le passif ; sur le nœud actif, le PV est agrandi.'),
      K.me && K.me.source === 'local' ? K.field('Code TOTP (ré-authentification)', totp) : null),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Agrandir', kind: 'btn-primary', icon: 'circle-arrow-up', action: async () => {
      const r = await K.post('/api/agregat/redimensionner', { totp: totp.value.trim() });
      K.toast(K.t('Disque répliqué : {a} → {b}', { a: K.bytes(r.drbd_avant), b: K.bytes(r.drbd_apres) }) + (r.pvresize ? '' : ' — ' + K.t('appliquer le plan sur le nœud actif (PV agrandi)')), 'ok', 12000);
      K.refresh();
    } }], { icon: 'circle-arrow-up', tone: 'network' });
  }

  function etatMembre(m) {
    if (m.state === 'ok') return K.pill('connecté', 'ok');
    return K.pill('PERDU' + (m.lost_since ? ' depuis ' + K.date(m.lost_since) : ''), 'danger', 'unplug');
  }

  K.pages.agregat = {
    title: 'Agrégation',
    async render(el) {
      const [st, disks, desired, net, obs, ha] = await Promise.all([K.get('/api/agregat'), K.get('/api/disks'), K.state(), K.get('/api/network'),
        K.get('/api/observe'), K.get('/api/ha').catch(() => null)]);
      const admin = K.can('admin');
      const head = st.head;
      const exports = st.exports || [];
      const vgsObs = (obs.storage || {}).vgs || {};
      const ag = (ha && ha.agent) || {};
      const vgsAgg = head ? [...new Set(head.members.map((m) => m.vg).filter(Boolean))] : [];
      const capacite = vgsAgg.reduce((a, n) => a + ((vgsObs[n] || {}).size || 0), 0);
      const perdus = head ? head.members.filter((m) => m.state !== 'ok') : [];
      // copie locale plus grande que le disque répliqué (DRBD : la plus petite des deux copies, plus ses métadonnées) :
      // l'autre tête a grandi après celle-ci, ou la réplication était coupée → « drbdadm resize » à refaire
      const hh = head && head.ha;
      const aGrandir = hh && hh.drbd_size && hh.copie_size && hh.copie_size - hh.drbd_size > 256 * 2 ** 20 && (hh.drbd || {}).cs === 'Connected';

      el.append(K.pageHead(null, 'Réunir la capacité de plusieurs kstore sur une seule adresse : une tête, des membres qui lui exportent leurs disques en iSCSI.',
        admin ? [!head && !exports.length ? K.btn('Exporter vers une tête (membre)', () => assistantMembre(disks, desired, net), '', {}, 'share-2') : null,
          !exports.length && !head ? K.btn('Créer un agrégat (tête)', async () => { const r = await K.post('/api/agregat/preparer'); assistantTete(disks, desired, r.initiator, !!(ha && ha.agent && ha.agent.enabled && ag.mode === 'ap')); }, 'btn-primary', {}, 'combine') : null,
          head && (head.usage === 'simple' || (head.ha && ag.mode === 'ap')) ? K.btn('Ajouter un membre', () => ajouterMembre(head, desired), 'btn-primary', {}, 'plus') : null,
          aGrandir ? K.btn('Agrandir le disque répliqué', () => redimensionner(), '', {}, 'circle-arrow-up') : null] : null,
        { stats: head ? [['combine', String(head.members.length), 'membres'], ['hard-drive', K.bytes(head.remote_size), 'capacité des membres'],
          head.usage === 'simple' ? ['layers', K.bytes(capacite), 'capacité de l\'agrégat'] : ['split', head.ha ? K.bytes(head.ha.drbd_size || ((head.ha.local_size || 0) + head.remote_size)) : '—', 'disque répliqué'],
          ['unplug', String(perdus.length), 'perdus']] : [] }));

      if (aGrandir) el.append(K.note(K.t('Copie locale ({l}) plus grande que le disque répliqué ({d}) : une fois les deux têtes agrandies, « Agrandir le disque répliqué ».', { l: K.bytes(hh.copie_size), d: K.bytes(hh.drbd_size) }), 'warn'));
      if (!st.iscsiadm) el.append(K.note('open-iscsi absent : mettre kstore à jour (dépendance du paquet).', 'warn'));
      if (perdus.length) {
        el.append(K.note(h('div', {}, h('b', {}, K.t('Membre perdu : {l}', { l: perdus.map((m) => m.name + ' (' + m.address + ')').join(', ') })), ' — ',
          head.usage === 'ha' ? 'la copie locale du cluster HA ne sert plus ; le service passe par l\'autre tête et la copie sera rattachée au retour du membre.'
            : 'les données logées sur ce membre sont indisponibles (aucune redondance). Rallumer ou reconnecter le membre : la session iSCSI reprend seule.'), 'danger'));
      }

      if (head) {
        el.append(K.card('Tête de l\'agrégat — ' + USAGES[head.usage], h('div', {},
          K.kv([['Initiateur iSCSI', h('span', { class: 'mono' }, st.initiator)],
            head.usage === 'simple' ? ['Groupe(s)', vgsAgg.length ? vgsAgg.map((n) => h('a', { href: '#/disks?sel=vg:' + encodeURIComponent(n) }, n + ' (' + K.bytes((vgsObs[n] || {}).size) + ')')) : 'aucun : créer le groupe dans « Disques »'] : null,
            head.usage === 'ha' ? ['Cluster HA', head.ha ? K.t('{c} · IP {v} · copie locale {d} · {r}', { c: head.ha.cluster, v: head.ha.vip, d: (head.ha.drbd || {}).disk || '—', r: K.t(head.ha.role || '—') }) : 'pas encore créé : page Haute disponibilité'] : null,
            hh ? ['Disque répliqué', K.t('{d} (copie locale {l})', { d: K.bytes(hh.drbd_size), l: K.bytes(hh.copie_size) })] : null,
            ['Adresse de service', head.usage === 'ha' ? (ag.vip || 'IP flottante du cluster') : 'adresses de ce nœud (page Réseau)']]),
          K.table([{ label: 'Membre', render: (m) => h('b', {}, m.name) }, { label: 'Adresse', render: (m) => m.address + ':' + m.port },
            { label: 'Cible', render: (m) => h('span', { class: 'mono' }, m.target) }, { label: 'Taille', render: (m) => K.bytes(m.size) },
            { label: 'LUN', render: (m) => h('span', { class: 'mono' }, K.short(m.byid)) }, { label: 'État', render: etatMembre },
            { label: '', render: (m) => admin ? K.btn('Retirer…', () => K.confirmDanger('Retirer le membre ' + m.name,
              'La session iSCSI est fermée. Refusé tant que la LUN porte un groupe ou le cluster HA.', m.name,
              async (c, totp) => { await K.post('/api/agregat/membres/retirer', { name: m.name, confirm: c, totp }); K.toast('Membre retiré.', 'ok'); K.refresh(); }), 'btn-ghost', {}, 'trash-2') : null }],
          head.members)), null, 'combine'));
      }
      if (exports.length) {
        el.append(K.card('Ce nœud est membre d\'un agrégat', K.table([
          { label: 'Cible', render: (e) => h('span', { class: 'mono' }, e.iqn) }, { label: 'Adresse', render: (e) => e.portals.join(', ') + ':' + e.port },
          { label: 'Tête autorisée', render: (e) => h('span', { class: 'mono' }, e.head.join(', ')) }, { label: 'Volume', render: (e) => e.volume },
          { label: 'Tête connectée', render: (e) => e.connected ? K.pill('oui', 'ok') : K.pill('non', 'warn') },
          { label: '', render: (e) => admin ? K.btn('Jeton membre', () => jetonMembre(e), '', {}, 'key-round') : null }], exports),
        null, 'share-2'));
      }
      if (!head && !exports.length) {
        el.append(K.empty('combine', 'Aucun agrégat', 'Sur chaque membre : « Exporter vers une tête ». Sur la tête : « Créer un agrégat » avec les jetons des membres. Pour la haute disponibilité : deux têtes, chacune avec ses membres, puis un cluster actif / passif.',
          null));
      }
    },
  };
})();
