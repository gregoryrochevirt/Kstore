/* kstore — haute disponibilité actif / passif ou actif / actif avec témoin : état du cluster, maintenance, bascule,
   création, témoin. */
'use strict';
(function () {
  const { h } = K;
  const ROLE = { active: ['Actif', 'ok', 'circle-check'], passive: ['Passif', 'info', 'circle-dot'] };
  const DISK = { UpToDate: 'ok', Inconsistent: 'warn', Outdated: 'warn', DUnknown: 'off', Diskless: 'danger' };
  const quand = (t) => (t ? new Date(t * 1000).toLocaleString(K.locale()) : '—');

  const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
  const ipNum = (ip) => ip.split('.').reduce((n, o) => n * 256 + (+o), 0);
  /* L'adresse ip appartient-elle au réseau de cidr (« 10.0.0.31/24 ») ? */
  const dansReseau = (ip, cidr) => {
    const [net, len] = cidr.split('/'); const n = +len;
    if (!IPV4.test(ip) || !IPV4.test(net) || !(n >= 0 && n <= 32)) return false;
    const bloc = 2 ** (32 - n);
    return Math.floor(ipNum(ip) / bloc) === Math.floor(ipNum(net) / bloc);
  };
  /* Jeton d'appairage : JSON en base64url (réglages vus depuis ce nœud + clé partagée). */
  const lireJeton = (t) => {
    try {
      const s = t.trim().replace(/-/g, '+').replace(/_/g, '/');
      const d = JSON.parse(atob(s + '='.repeat((4 - (s.length % 4)) % 4)));
      return d && typeof d === 'object' && d.key && d.cluster && d.vip ? d : null;
    } catch (_) { return null; }
  };
  const mono = (t) => h('span', { class: 'mono' }, t);
  const LIB = { cluster: 'Nom du cluster', node: 'Nom de ce nœud', peer: 'Nom du nœud partenaire', peer_mgmt: 'Adresse de management du partenaire',
    vip: 'Adresse IP du cluster', local_ip: 'Adresse de réplication de ce nœud', peer_ip: 'Adresse de réplication du partenaire' };

  /* edit : statut du nœud (cluster déjà configuré) → assistant réduit « Modifier le réseau » (management, stockage). */
  function setupWizard(disks, ifaces, edit, role, host, agg) {
    // agrégat de capacité (usage ha, page Agrégation) : les LUN iSCSI des membres complètent le disque local choisi ;
    // elles ne sont pas proposées comme disque de données (2026-12-24, lot L)
    const membres = (agg && agg.head && agg.head.usage === 'ha' ? agg.head.members : []) || [];
    const lunsMembres = new Set(membres.map((m) => m.byid));
    const libres = disks.filter((d) => d.byid && !d.os && d.empty !== false && !lunsMembres.has(d.byid));
    const noteAgregat = () => membres.length ? K.note(h('div', {}, h('b', {}, K.t('Agrégat : {n} ajoutée(s) au disque choisi', { n: K.plural(membres.length, 'LUN de membre', 'LUN de membres') })), ' — ',
      membres.map((m) => m.name + ' (' + K.bytes(m.size) + (m.state === 'ok' ? '' : ', ' + K.t('PERDU')) + ')').join(', '),
      '. ', K.t('Actif / passif seulement ; l\'autre tête apporte sa propre capacité.'))) : null;
    const adr = (n) => (ifaces.find((i) => i.name === n) || { addresses: [] }).addresses;
    const lib = (i) => [i.name, i.name + (i.addresses.length ? ' — ' + i.addresses.join(', ') : ' — ' + K.t('sans adresse'))];
    // ports d'un agrégat et interface de réplication : jamais proposés pour le management ni le stockage
    const horsRep = (i) => !i.master && i.name !== 'bondrep' && !(edit && i.name === edit.rep_iface);
    const mgmts = ifaces.filter((i) => i.addresses.length && horsRep(i)).map(lib);
    const porteuses = ifaces.filter((i) => ['ethernet', 'bond', 'bridge'].includes(i.kind) && horsRep(i)).map(lib);
    const locales = ifaces.flatMap((i) => i.addresses.map((x) => x.split('/')[0]));
    const sansPfx = (x) => String(x).split('/')[0];
    const reseauCidr = (x) => reseau(x);
    const ro = (c) => c.mode === 'rejoindre';
    const tem = (c) => c.mode === 'temoin';
    const aa = (c) => c.cluster_mode === 'aa';
    // 3 nœuds sans témoin (2026-12-20) : nœuds 1 (crée le cluster), 2 et 3 ; anneau A → 2, B → 3, C → 1
    const n3 = (c) => c.cluster_mode === 'n3';
    const L3 = 'ABC';
    const rang = (c) => Math.max(0, (c.nodes || []).findIndex((n) => n.name === c.node));
    const n3Noms = (c) => (c.nodes || []).map((n) => n.name);
    const duJeton = (txt) => K.note(K.t(txt) + ' ' + K.t('Valeur fixée par le premier nœud (jeton d\'appairage).'));
    /* Raccordement d'un réseau du nœud (p = 'm' management, 's' stockage) : interface existante ou VLAN créé par kstore. */
    const raccordement = (c, p, o) => {
      c['_' + p + 'vlink'] = K.select(porteuses, c[p + '_vlink'] || (porteuses[0] || [''])[0]);
      c['_' + p + 'vid'] = K.input({ value: c[p + '_vid'] || '', placeholder: p === 'm' ? '10' : '30', inputmode: 'numeric' });
      c['_' + p + 'vaddr'] = K.input({ value: c[p + '_vaddr'] || '', placeholder: o.addrEx, spellcheck: 'false' });
      c['_' + p + 'if'] = K.select(o.ifs, c[p + '_if'] || (o.ifs[0] || [''])[0]);
      const blocVlan = h('div', {}, K.row(K.field('Interface porteuse', c['_' + p + 'vlink']), K.field('ID de VLAN (1-4094)', c['_' + p + 'vid']),
        K.field(o.addrLabel, c['_' + p + 'vaddr'], o.addrHint)), o.note || null);
      const blocIf = K.field('Interface', c['_' + p + 'if'], o.ifHint);
      const voir = (v) => { blocVlan.style.display = v === 'vlan' ? '' : 'none'; blocIf.style.display = v === 'if' ? '' : 'none'; };
      c['_' + p + 'mode'] = K.choices([
        { value: 'if', icon: 'ethernet-port', tone: 'network', title: 'Interface existante', text: 'Port physique, agrégat (bond) ou pont déjà configuré.' },
        { value: 'vlan', icon: 'network', tone: 'network', title: 'VLAN', text: o.vlanText }], c[p + '_mode'] || 'if', voir);
      voir(c[p + '_mode'] || 'if');
      return h('div', { class: 'form' }, h('div', { class: 'field' }, h('span', { class: 'field-label' }, 'Raccordement'), c['_' + p + 'mode']), blocVlan, blocIf);
    };
    const lireRacc = (c, p) => {
      c[p + '_mode'] = c['_' + p + 'mode'].val(); c[p + '_if'] = c['_' + p + 'if'].value;
      c[p + '_vlink'] = c['_' + p + 'vlink'].value; c[p + '_vid'] = c['_' + p + 'vid'].value.trim(); c[p + '_vaddr'] = c['_' + p + 'vaddr'].value.trim();
    };
    const verifRacc = (c, p, nom, addrObl) => {
      if (c[p + '_mode'] === 'vlan') {
        if (!c[p + '_vlink']) return K.t('VLAN de {nom} : interface porteuse requise.', { nom: K.t(nom) });
        if (!/^\d+$/.test(c[p + '_vid']) || +c[p + '_vid'] < 1 || +c[p + '_vid'] > 4094) return K.t('VLAN de {nom} : ID de 1 à 4094.', { nom: K.t(nom) });
        if (addrObl && !c[p + '_vaddr']) return K.t('VLAN de {nom} : adresse de ce nœud obligatoire (forme 10.0.10.31/24).', { nom: K.t(nom) });
        if (c[p + '_vaddr'] && !/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(c[p + '_vaddr'])) return K.t('VLAN de {nom} : adresse de la forme 10.0.10.31/24.', { nom: K.t(nom) });
        c[p + '_iface'] = c[p + '_vlink'] + '.' + c[p + '_vid'];
      } else {
        if (!c[p + '_if']) return K.t('Interface de {nom} requise.', { nom: K.t(nom) });
        c[p + '_iface'] = c[p + '_if'];
      }
    };
    /* Réseaux (adresse/préfixe) portés par l'interface de management ou de stockage choisie. */
    const reseauxDe = (c, p) => (c[p + '_mode'] === 'vlan' ? (c[p + '_vaddr'] ? [c[p + '_vaddr']] : []) : adr(c[p + '_if']));
    const ifTxt = (c, p) => (c[p + '_mode'] === 'vlan'
      ? K.t('VLAN {id} sur {lien}', { id: c[p + '_vid'], lien: c[p + '_vlink'] }) + ' → ' + c[p + '_iface'] + (c[p + '_vaddr'] ? ', ' + c[p + '_vaddr'] : ', ' + K.t('sans adresse propre'))
      : c[p + '_iface'] + (adr(c[p + '_iface']).length ? ' — ' + adr(c[p + '_iface']).join(', ') : ''));
    const etapes = [
        { title: 'Rôle', lead: 'Le premier nœud crée le cluster ; les autres le rejoignent avec le jeton d\'appairage du premier. En actif / actif, une 3e machine kstore sert de témoin ; à 3 nœuds, pas de témoin.', render: (c) => {
          c._ch = K.choices([
            { value: 'creer', icon: 'server', tone: 'system', title: 'Créer le cluster', text: 'Premier nœud : il devient actif, son disque de données fait foi.' },
            { value: 'rejoindre', icon: 'split', tone: 'system', title: 'Rejoindre un cluster', text: 'Second nœud (ou 2e et 3e à 3 nœuds) : il reçoit une copie complète des données.' },
            { value: 'temoin', icon: 'eye', tone: 'system', title: 'Témoin', text: 'Troisième machine d\'un cluster actif / actif : elle départage les deux nœuds, ne stocke rien.' }], c.mode);
          return c._ch;
        }, collect: (c) => {
          c.mode = c._ch.val();
          // bug 12 (1.7.1) : stockage local dans la configuration → création et ajout refusés (aussi par le moteur)
          if (['creer', 'rejoindre'].includes(c.mode) && (K._haLocal || []).length) return K.t('Stockage local hors du disque répliqué : {l}. Un cluster ne sert que le disque répliqué ; l\'autre nœud ne pourrait pas reprendre ces données. Supprimer ces objets (page Stockage) avant de créer ou de rejoindre un cluster.', { l: K._haLocal.join(', ') });
        } },

        { title: 'Témoin', skip: (c) => !tem(c), lead: 'Ce kstore devient le témoin d\'un cluster actif / actif. Il répond aux deux nœuds sur son adresse de management (UDP 7796) ; il ne stocke aucune donnée du cluster.', render: (c) => {
          c._tjeton = h('textarea', { class: 'input mono', rows: 5, spellcheck: 'false' }, c.tjeton || '');
          return K.form(K.field('Jeton d\'appairage du cluster', c._tjeton, 'Sur un nœud du cluster : page Haute disponibilité, bouton « Jeton d\'appairage ».'));
        }, collect: (c, back) => {
          c.tjeton = c._tjeton.value.trim();
          if (back) return;
          const j = lireJeton(c.tjeton);
          if (!j) return 'Jeton d\'appairage illisible : recopiez-le en entier.';
          if (j.mode !== 'aa') return 'Ce cluster est en actif / passif : le témoin ne sert qu\'en actif / actif.';
          if (!locales.includes(j.temoin)) return K.t('Le cluster attend son témoin à l\'adresse {ip}, absente de ce kstore.', { ip: j.temoin });
        } },

        { title: 'Cluster', skip: tem, lead: 'Identité du cluster et de ses nœuds.', render: (c) => {
          if (ro(c)) {
            c._jeton = h('textarea', { class: 'input mono', rows: 5, spellcheck: 'false' }, c.jeton || '');
            return K.form(
              K.field('Jeton d\'appairage', c._jeton, 'Sur le premier nœud : page Haute disponibilité, bouton « Jeton d\'appairage ». Il apporte le nom du cluster, les noms des nœuds, les adresses de réplication et l\'adresse IP du cluster.'));
          }
          const f = (k, ex) => (c['_' + k] = K.input({ value: c[k] || '', title: K.t('ex. {v}', { v: ex }), placeholder: ex, spellcheck: 'false' }));
          c._cm = K.choices([
            { value: 'ap', icon: 'circle-dot', tone: 'system', title: 'Actif / passif', text: 'Un nœud sert tout, l\'autre garde une copie et prend le relais.' },
            { value: 'aa', icon: 'split', tone: 'system', title: 'Actif / actif avec témoin', text: 'Chaque nœud sert ses propres données (deux disques, deux adresses) ; un témoin départage en cas de coupure.' },
            { value: 'n3', icon: 'server', tone: 'system', title: '3 nœuds', text: 'Trois nœuds, chacun sert ses données et garde la copie de celles du précédent ; la majorité (2 sur 3) décide, sans témoin.' }],
          c.cluster_mode || 'ap', (v) => { b2.style.display = v === 'n3' ? 'none' : ''; b3.style.display = v === 'n3' ? '' : 'none'; });
          if (!c.node && host) c.node = host;
          const b2 = h('div', { class: 'form' }, K.row(K.field(LIB.node, f('node', 'kstore-01a')), K.field(LIB.peer, f('peer', 'kstore-01b'))),
            K.field('Nom système du partenaire (uname -n)', f('peer_host', 'kstore-01b'), 'Nom d\'hôte renvoyé par « uname -n » sur le partenaire : DRBD s\'en sert pour l\'identifier.'));
          c._node3 = K.input({ value: c.node || '', placeholder: 'kstore-01a', spellcheck: 'false' });
          const b3 = h('div', { class: 'form' }, K.row(K.field('Nœud 1 — ce nœud', c._node3, K.t('Son nom système (uname -n) : {h}.', { h: host || '?' })),
            K.field('Nœud 2', f('node2', 'kstore-01b')), K.field('Nœud 3', f('node3', 'kstore-01c'))),
            K.note('Chaque nœud doit porter, avant de rejoindre, son nom système exact (page Système). Le nœud 2 gardera la copie des données A, le nœud 3 celle de B, ce nœud celle de C.'));
          b2.style.display = (c.cluster_mode || 'ap') === 'n3' ? 'none' : ''; b3.style.display = (c.cluster_mode || 'ap') === 'n3' ? '' : 'none';
          return K.form(
            h('div', { class: 'field' }, h('span', { class: 'field-label' }, 'Mode'), c._cm),
            K.field(LIB.cluster, f('cluster', 'cl-stockage')), b2, b3);
        }, collect: (c, back) => {
          if (ro(c)) {
            c.jeton = c._jeton.value.trim();
            if (back) return;
            if (!c.jeton) return 'Jeton d\'appairage requis.';
            c.j = lireJeton(c.jeton);
            if (!c.j) return 'Jeton d\'appairage illisible : recopiez-le en entier depuis le premier nœud.';
            if (membres.length && c.j.mode && c.j.mode !== 'ap') return 'Agrégat : haute disponibilité actif / passif seulement (2 têtes, chacune avec ses membres).';
            if (c.j.mode === 'n3') {
              c.cluster_mode = 'n3'; c.cluster = c.j.cluster; c.nodes = c.j.nodes || []; c.prefix = String(c.j.prefix);
              c.vips = c.j.vips || {}; c.vip = c.vips.kha;
              const i = c.nodes.findIndex((n) => n.name === host);
              if (i < 0) return K.t('Ce kstore s\'appelle {h} : renommez-le d\'abord (page Système) en {noms}.', { h: host || '?', noms: c.nodes.slice(1).map((n) => n.name).join(' ' + K.t('ou') + ' ') });
              if (i === 0) return K.t('{h} est le nœud 1 : c\'est lui qui crée le cluster.', { h: host });
              c.node = host; c.local_ip = c.nodes[i].rep_ip;
              return;
            }
            for (const k of ['cluster', 'node', 'peer', 'peer_host', 'local_ip', 'peer_ip', 'peer_mgmt', 'vip', 'prefix', 'vip_b', 'temoin']) c[k] = String(c.j[k] === undefined ? '' : c.j[k]);
            c.cluster_mode = c.j.mode === 'aa' ? 'aa' : 'ap';
            return;
          }
          c.cluster_mode = c._cm.val();
          if (!back && membres.length && c.cluster_mode !== 'ap') return 'Agrégat : haute disponibilité actif / passif seulement (2 têtes, chacune avec ses membres).';
          for (const k of ['cluster', 'node', 'peer', 'peer_host', 'node2', 'node3']) c[k] = c['_' + k].value.trim();
          if (n3(c)) {
            c.node = c._node3.value.trim();
            if (back) return;
            for (const [k, lib] of [['cluster', LIB.cluster], ['node', 'Nœud 1'], ['node2', 'Nœud 2'], ['node3', 'Nœud 3']])
              if (!/^[a-z][a-z0-9-]{0,30}$/.test(c[k])) return K.t('{c} : minuscules, chiffres et tirets, commence par une lettre (31 caractères au plus).', { c: K.t(lib) });
            if (new Set([c.node, c.node2, c.node3]).size !== 3) return 'Les trois nœuds doivent porter des noms différents.';
            if (host && c.node !== host) return K.t('Nœud 1 : ce nœud s\'appelle {h} (nom système) ; renommez-le d\'abord (page Système) ou utilisez ce nom.', { h: host });
            c.nodes = [c.node, c.node2, c.node3].map((name) => ({ name }));
            return;
          }
          if (back) return;
          for (const k of ['cluster', 'node', 'peer']) if (!/^[a-z][a-z0-9-]{0,30}$/.test(c[k])) return K.t('{c} : minuscules, chiffres et tirets, commence par une lettre (31 caractères au plus).', { c: K.t(LIB[k]) });
          if (c.node === c.peer) return 'Les deux nœuds doivent porter des noms différents.';
          if (!/^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$/.test(c.peer_host)) return 'Nom système du partenaire : nom d\'hôte invalide.';
        } },

        { title: 'Management', skip: tem, lead: 'Réseau d\'administration : interface web, SSH, supervision. Il sert aussi de second chemin de surveillance entre les deux nœuds.', render: (c) => {
          const r = raccordement(c, 'm', {
            ifs: mgmts, ifHint: 'Garde son adresse actuelle.',
            addrLabel: 'Adresse de management de ce nœud', addrHint: 'Obligatoire, préfixe compris.', addrEx: '10.0.10.31/24',
            vlanText: 'Créé par kstore sur une interface existante, avec l\'adresse de management du nœud.',
            note: K.note('Le management passe sur un nouveau VLAN : une fois la configuration appliquée, l\'interface web de ce nœud sera joignable à sa nouvelle adresse de management.', 'warn') });
          const aide = 'Sans arbitre, le partenaire n\'est déclaré perdu que s\'il ne répond plus ni sur la réplication ni sur le management.';
          if (n3(c)) {
            if (ro(c) || c.mode === 'reseau') return K.form(r, h('div', { class: 'sep' }), K.kv(c.nodes.filter((n) => n.name !== c.node).map((n) => [K.t('Management de {n}', { n: n.name }), mono(n.mgmt_ip)])),
              duJeton('Les trois nœuds se surveillent par la réplication et par le management.'));
            c._m2 = K.input({ value: c.m2 || '', placeholder: '10.0.0.32', spellcheck: 'false' });
            c._m3 = K.input({ value: c.m3 || '', placeholder: '10.0.0.33', spellcheck: 'false' });
            return K.form(r, h('div', { class: 'sep' }), K.row(K.field(K.t('Management de {n}', { n: c.node2 }), c._m2), K.field(K.t('Management de {n}', { n: c.node3 }), c._m3)),
              K.note('Un nœud qui ne voit plus aucun des deux autres, ni par la réplication ni par le management, gèle ses écritures puis lâche son adresse.'));
          }
          if (ro(c)) return K.form(r, h('div', { class: 'sep' }), K.kv([['Management du partenaire', mono(c.peer_mgmt + ' (' + c.peer + ')')]]
            .concat(aa(c) ? [['Témoin', mono(c.temoin)]] : [])), duJeton(aa(c) ? 'Le témoin est joint par le management (UDP 7796).' : aide));
          c._peer_mgmt = K.input({ value: c.peer_mgmt || '', placeholder: '10.0.0.32', spellcheck: 'false' });
          c._temoin = K.input({ value: c.temoin || '', placeholder: '10.0.0.33', spellcheck: 'false' });
          return K.form(r, h('div', { class: 'sep' }), K.field(LIB.peer_mgmt, c._peer_mgmt, K.t('Adresse de management du partenaire.') + (aa(c) ? '' : ' ' + K.t(aide))),
            aa(c) ? K.field('Adresse du témoin', c._temoin, 'Adresse de management d\'un 3e kstore (rôle « Témoin »), joint en UDP 7796. Sans réponse du partenaire, un nœud ne reprend ses données que si le témoin confirme qu\'il ne le voit plus.') : null);
        }, collect: (c, back) => {
          lireRacc(c, 'm');
          if (n3(c)) {
            if (!ro(c) && c.mode !== 'reseau') { c.m2 = c._m2.value.trim(); c.m3 = c._m3.value.trim(); }
            if (back) return;
            const err = verifRacc(c, 'm', 'management', true);
            if (err) return err;
            c.mgmt_iface = c.m_iface;
            if (ro(c) || c.mode === 'reseau') return;
            const m1 = sansPfx(reseauxDe(c, 'm')[0] || '');
            if (!IPV4.test(m1)) return 'Interface de management sans adresse IPv4.';
            for (const [k, n] of [['m2', c.node2], ['m3', c.node3]]) if (!IPV4.test(c[k])) return K.t('{c} : adresse IPv4 attendue.', { c: K.t('Management de {n}', { n }) });
            if (new Set([m1, c.m2, c.m3]).size !== 3) return 'Les trois adresses de management doivent être différentes.';
            c.mgmt_ips = [m1, c.m2, c.m3];
            return;
          }
          if (!ro(c)) { c.peer_mgmt = c._peer_mgmt.value.trim(); c.temoin = c._temoin.value.trim(); }
          if (back) return;
          const err = verifRacc(c, 'm', 'management', true);
          if (err) return err;
          c.mgmt_iface = c.m_iface;
          if (!IPV4.test(c.peer_mgmt)) return K.t('{c} : adresse IPv4 attendue.', { c: K.t(LIB.peer_mgmt) });
          if (aa(c) && !IPV4.test(c.temoin)) return 'Adresse du témoin : adresse IPv4 attendue.';
          if (aa(c) && [c.peer_mgmt, ...reseauxDe(c, 'm').map(sansPfx)].includes(c.temoin)) return 'Le témoin doit être une 3e machine, pas un des deux nœuds.';
        } },

        { title: 'Stockage', skip: tem, lead: 'Réseau qui transporte NFS, SMB, iSCSI et NVMe/TCP, sur une autre interface que le management (le VLAN eth0.30 et eth0 sont deux interfaces différentes). L\'adresse IP du cluster (VIP) y est portée par le nœud actif et le suit à chaque bascule.', render: (c) => {
          const ports = ifaces.filter((i) => i.name !== c.mgmt_iface && horsRep(i) && (i.kind !== 'virtuel' || i.addresses.length)).map(lib);
          const r = raccordement(c, 's', {
            ifs: ports, ifHint: ports.length ? null : 'Aucune autre interface que le management : choisissez un VLAN.',
            addrLabel: 'Adresse de ce nœud sur le VLAN', addrHint: 'Facultative, préfixe compris.', addrEx: '10.0.30.31/24',
            vlanText: 'Créé par kstore sur une interface existante (rôle stockage).' });
          let vip;
          if (n3(c) && ro(c)) vip = K.kv(['kha', 'khb', 'khc'].map((r, i) => [K.t('Adresse {l} (données de {n})', { l: L3[i], n: c.nodes[i].name }), mono(c.vips[r] + '/' + c.prefix)]));
          else if (n3(c)) {
            c._prefix = K.input({ value: c.prefix || '24', inputmode: 'numeric' });
            c._v3 = ['vip', 'vip_b', 'vip_c'].map((k, i) => (c['_' + k] = K.input({ value: c[k] || '', placeholder: '10.0.30.4' + (i + 1), spellcheck: 'false' })));
            vip = h('div', {}, K.row(K.field(K.t('Adresse {l} (données de {n})', { l: 'A', n: c.node }), c._vip), K.field(K.t('Adresse {l} (données de {n})', { l: 'B', n: c.node2 }), c._vip_b),
              K.field(K.t('Adresse {l} (données de {n})', { l: 'C', n: c.node3 }), c._vip_c), K.field('Préfixe', c._prefix)),
              K.note('Dans le réseau de stockage, hors du réseau de management. Chaque adresse suit le nœud qui sert ses données.'));
          }
          else if (ro(c)) vip = K.kv([[aa(c) ? K.t('Adresse {l} (données de {n})', { l: 'A', n: c.peer }) : 'Adresse IP du cluster (VIP)', mono(c.vip + '/' + c.prefix)]]
            .concat(aa(c) ? [[K.t('Adresse {l} (données de {n})', { l: 'B', n: c.node }), mono(c.vip_b + '/' + c.prefix)]] : []));
          else {
            c._vip = K.input({ value: c.vip || '', placeholder: '10.0.30.30', spellcheck: 'false' });
            c._prefix = K.input({ value: c.prefix || '24', inputmode: 'numeric' });
            c._vip_b = K.input({ value: c.vip_b || '', placeholder: '10.0.30.31', spellcheck: 'false' });
            vip = h('div', {}, K.row(K.field(aa(c) ? 'Adresse A (données de ce nœud)' : 'Adresse IP du cluster (VIP)', c._vip, 'Dans le réseau de stockage, hors du réseau de management.'), K.field('Préfixe', c._prefix)),
              aa(c) ? K.field('Adresse B (données du partenaire)', c._vip_b, 'Même réseau de stockage. Chaque adresse suit le nœud qui sert ses données.') : null);
          }
          return K.form(r, h('div', { class: 'sep' }), vip, ro(c) ? duJeton('Portée par le nœud actif sur l\'interface de stockage choisie ici.') : null);
        }, collect: (c, back) => {
          lireRacc(c, 's');
          if (!ro(c)) { c.vip = c._vip.value.trim(); c.prefix = c._prefix.value.trim(); c.vip_b = c._vip_b.value.trim(); }
          if (n3(c) && !ro(c)) c.vip_c = c._vip_c.value.trim();
          if (back) return;
          const err = verifRacc(c, 's', 'stockage', false);
          if (err) return err;
          if (c.s_iface === c.mgmt_iface) return K.t('Le stockage doit être sur une autre interface que le management ({i}).', { i: c.mgmt_iface });
          c.iface = c.s_iface;
          if (n3(c) && !ro(c)) {
            for (const [k, l] of [['vip_b', 'B'], ['vip_c', 'C']]) {
              if (!IPV4.test(c[k])) return K.t('{c} : adresse IPv4 attendue.', { c: K.t('Adresse {l}', { l }) });
              if (!dansReseau(c[k], c.vip + '/' + c.prefix)) return K.t('Adresse {l} hors du réseau de l\'adresse A ({r}).', { l, r: reseauCidr(c.vip + '/' + c.prefix) });
            }
            if (new Set([c.vip, c.vip_b, c.vip_c]).size !== 3) return 'Les adresses A, B et C doivent être différentes.';
            c.vips = { kha: c.vip, khb: c.vip_b, khc: c.vip_c };
          }
          if (n3(c) && ro(c)) return;
          if (!IPV4.test(c.vip)) return 'Adresse IP du cluster : adresse IPv4 attendue.';
          if (aa(c) && !IPV4.test(c.vip_b)) return 'Adresse B : adresse IPv4 attendue.';
          if (aa(c) && c.vip_b === c.vip) return 'Les adresses A et B doivent être différentes.';
          if (aa(c) && !dansReseau(c.vip_b, c.vip + '/' + c.prefix)) return K.t('Adresse {l} hors du réseau de l\'adresse A ({r}).', { l: 'B', r: reseauCidr(c.vip + '/' + c.prefix) });
          if (!/^\d+$/.test(c.prefix) || +c.prefix < 8 || +c.prefix > 32) return 'Préfixe de l\'adresse IP du cluster : 8 à 32.';
          const m = reseauxDe(c, 'm').find((x) => dansReseau(c.vip, x));
          if (m) return K.t('Adresse IP du cluster {ip} dans le réseau de management ({r}) : elle doit appartenir au réseau de stockage.', { ip: c.vip, r: m });
          const st = reseauxDe(c, 's');
          if (st.length && !st.some((x) => dansReseau(c.vip, x)))
            return K.t('Adresse IP du cluster {ip} hors du réseau de l\'interface de stockage ({r}).', { ip: c.vip, r: st.join(', ') });
        } },

        { title: 'Réplication', skip: tem, lead: 'Lien de réplication synchrone (DRBD) et de surveillance entre les deux nœuds : son propre réseau, distinct du management et du stockage, idéalement en câbles directs. Plusieurs ports : kstore les agrège (bond active-backup), un câble coupé ne coupe pas la copie.', render: (c) => {
          const ports = ifaces.filter((i) => i.kind === 'ethernet' && (!i.master || i.master === 'bondrep') && ![c.mgmt_iface, c.iface, (c.mgmt_iface || '').split('.')[0], (c.iface || '').split('.')[0]].includes(i.name));
          c._r_box = h('div', { class: 'checks' });
          const coches = c.r_ifaces || (c.r_mode === 'ports' ? [] : []);
          for (const i of ports) c._r_box.append(h('label', { class: 'check' }, h('input', { type: 'checkbox', value: i.name, checked: coches.includes(i.name) }),
            K.icon('ethernet-port', 'ico-sm'), h('span', {}, i.name + (i.addresses.length ? ' — ' + i.addresses.join(', ') + ' ' + K.t('(sera remplacée)') : ' — ' + K.t('sans adresse')))));
          if (!ports.length) c._r_box.append(K.note('Aucun port libre en dehors du management et du stockage.', 'warn'));
          c._r_addr = K.input({ value: c.r_addr || (c.local_ip ? c.local_ip + '/' + (c.r_pfx || 24) : ''), placeholder: '10.0.20.31/24', spellcheck: 'false' });
          const blocPorts = h('div', {}, h('div', { class: 'field' }, h('span', { class: 'field-label' }, 'Ports de réplication'), c._r_box),
            K.field('Adresse de réplication de ce nœud', c._r_addr, ro(c) ? K.t('Imposée par le jeton : {ip} (préfixe au choix).', { ip: c.local_ip }) : 'Préfixe compris. Même dernier octet que les autres adresses du nœud, de préférence.'));
          c._local_ip = K.input({ value: c.local_ip || '', placeholder: '10.0.20.31', spellcheck: 'false' });
          const blocExist = ro(c) ? K.note(K.t('L\'adresse {ip} doit déjà être configurée sur l\'interface de réplication (page Réseau).', { ip: c.local_ip }))
            : K.field(LIB.local_ip, c._local_ip, 'Déjà configurée sur l\'interface de réplication (page Réseau).');
          const voir = (v) => { blocPorts.style.display = v === 'ports' ? '' : 'none'; blocExist.style.display = v === 'exist' ? '' : 'none'; };
          c._r_mode = K.choices([
            { value: 'ports', icon: 'ethernet-port', tone: 'network', title: 'Ports dédiés', text: 'kstore configure le ou les ports choisis (plusieurs : agrégat active-backup).' },
            { value: 'exist', icon: 'network', tone: 'network', title: 'Adresse déjà configurée', text: 'Interface de réplication préparée dans la page Réseau.' }], c.r_mode || 'ports', voir);
          voir(c.r_mode || 'ports');
          c._peer_ip = K.input({ value: c.peer_ip || '', placeholder: '10.0.20.32', spellcheck: 'false' });
          return K.form(h('div', { class: 'field' }, h('span', { class: 'field-label' }, 'Raccordement'), c._r_mode), blocPorts, blocExist, h('div', { class: 'sep' }),
            n3(c) && ro(c) ? K.kv(c.nodes.filter((n) => n.name !== c.node).map((n) => [n.name, mono(n.rep_ip)]))
              : n3(c) ? K.row(K.field(K.t('Réplication de {n}', { n: c.node2 }), c._r2 = K.input({ value: c.r2 || '', placeholder: '10.0.20.32', spellcheck: 'false' })),
                K.field(K.t('Réplication de {n}', { n: c.node3 }), c._r3 = K.input({ value: c.r3 || '', placeholder: '10.0.20.33', spellcheck: 'false' })))
              : ro(c) ? K.kv([['Partenaire', mono(c.peer_ip + ' (' + c.peer + ')')]]) : K.field(LIB.peer_ip, c._peer_ip));
        }, collect: (c, back) => {
          c.r_mode = c._r_mode.val(); c.r_ifaces = [...c._r_box.querySelectorAll('input:checked')].map((i) => i.value); c.r_addr = c._r_addr.value.trim();
          if (!ro(c)) { c.peer_ip = c._peer_ip.value.trim(); if (c.r_mode === 'exist') c.local_ip = c._local_ip.value.trim(); }
          if (n3(c) && !ro(c)) { c.r2 = c._r2.value.trim(); c.r3 = c._r3.value.trim(); }
          if (back) return;
          if (n3(c)) {
            if (c.r_mode === 'ports') {
              if (!c.r_ifaces.length) return 'Choisissez au moins un port de réplication.';
              if (!/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(c.r_addr)) return 'Adresse de réplication : forme 10.0.20.31/24.';
              if (ro(c) && sansPfx(c.r_addr) !== c.local_ip) return K.t('Le cluster attend ce nœud à l\'adresse de réplication {ip}.', { ip: c.local_ip });
              c.local_ip = sansPfx(c.r_addr);
            }
            if (!IPV4.test(c.local_ip)) return K.t('{c} : adresse IPv4 attendue.', { c: K.t(LIB.local_ip) });
            const autresR = ro(c) ? c.nodes.filter((n) => n.name !== c.node).map((n) => n.rep_ip) : [c.r2, c.r3];
            if (!ro(c)) for (const [k, n] of [['r2', c.node2], ['r3', c.node3]]) if (!IPV4.test(c[k])) return K.t('{c} : adresse IPv4 attendue.', { c: K.t('Réplication de {n}', { n }) });
            if (new Set([c.local_ip, ...autresR]).size !== 3) return 'Les trois adresses de réplication doivent être différentes.';
            for (const [p, nom] of [['m', 'management'], ['s', 'stockage']])
              for (const ip of [c.local_ip, ...autresR]) {
                const n = reseauxDe(c, p).find((x) => dansReseau(ip, x));
                if (n) return K.t('Adresse de réplication {ip} dans le réseau de {nom} ({r}) : la réplication doit avoir son propre réseau.', { ip, nom: K.t(nom), r: reseauCidr(n) });
              }
            if (c.r_mode === 'ports') for (const ip of autresR) if (!dansReseau(ip, c.r_addr)) return K.t('Adresse {ip} hors du réseau de réplication ({r}).', { ip, r: reseauCidr(c.r_addr) });
            if (c.r_mode === 'exist' && !locales.includes(c.local_ip)) return K.t('{c} {ip} : configurée sur aucune interface.', { c: K.t(LIB.local_ip), ip: c.local_ip });
            if (!ro(c)) c.nodes = [c.node, c.node2, c.node3].map((name, i) => ({ name, rep_ip: [c.local_ip, c.r2, c.r3][i], mgmt_ip: c.mgmt_ips[i] }));
            return;
          }
          if (c.r_mode === 'ports') {
            if (!c.r_ifaces.length) return 'Choisissez au moins un port de réplication.';
            if (!/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(c.r_addr)) return 'Adresse de réplication : forme 10.0.20.31/24.';
            if (ro(c) && sansPfx(c.r_addr) !== c.local_ip) return K.t('Le premier nœud attend ce nœud à l\'adresse {ip}.', { ip: c.local_ip });
            c.local_ip = sansPfx(c.r_addr);
          }
          for (const k of ['local_ip', 'peer_ip']) if (!IPV4.test(c[k])) return K.t('{c} : adresse IPv4 attendue.', { c: K.t(LIB[k]) });
          if (new Set([c.local_ip, c.peer_ip, c.vip].concat(aa(c) ? [c.vip_b, c.temoin] : [])).size !== (aa(c) ? 5 : 3)) return 'Les adresses de réplication des deux nœuds et l\'adresse IP du cluster doivent être différentes.';
          for (const [p, nom] of [['m', 'management'], ['s', 'stockage']])
            for (const ip of [c.local_ip, c.peer_ip]) {
              const n = reseauxDe(c, p).find((x) => dansReseau(ip, x));
              if (n) return K.t('Adresse de réplication {ip} dans le réseau de {nom} ({r}) : la réplication doit avoir son propre réseau.', { ip, nom: K.t(nom), r: reseauCidr(n) });
            }
          if (c.r_mode === 'ports' && !dansReseau(c.peer_ip, c.r_addr)) return K.t('Adresse du partenaire {ip} hors du réseau de réplication ({r}).', { ip: c.peer_ip, r: reseauCidr(c.r_addr) });
          if (c.r_mode === 'exist' && !locales.includes(c.local_ip))
            return K.t('{c} {ip} : configurée sur aucune interface. Ajoutez-la d\'abord sur l\'interface de réplication (page Réseau), ou choisissez « Ports dédiés ».', { c: K.t(LIB.local_ip), ip: c.local_ip });
        } },

        { title: 'Disque', skip: tem, lead: 'Disque de données répliqué en synchrone sur le partenaire (même taille sur les deux nœuds). Son contenu sera effacé.', render: (c) => {
          if (!libres.length) return K.note('Aucun disque libre : il faut un disque de données vierge dédié à la réplication (deux en actif / actif).', 'warn');
          const ch = (v) => K.choices(libres.map((d) => ({ value: d.byid, icon: 'hard-drive', tone: 'disks', title: d.name + ' — ' + K.bytes(d.size), text: d.byid })), v);
          c._disk = ch(c.disk || libres[0].byid);
          if (n3(c)) {
            const i = rang(c), prev = c.nodes[(i + 2) % 3].name;
            c._disk_b = ch(c.disk_b || (libres[1] || libres[0]).byid);
            return h('div', { class: 'form' }, h('div', { class: 'field' }, h('span', { class: 'field-label' }, K.t('Disque {l} — données servies par ce nœud', { l: L3[i] })), c._disk),
              h('div', { class: 'field' }, h('span', { class: 'field-label' }, K.t('Disque copie de {l} — données de {n}', { l: L3[(i + 2) % 3], n: prev })), c._disk_b));
          }
          if (!aa(c)) return membres.length ? h('div', { class: 'form' }, c._disk, noteAgregat()) : c._disk;
          c._disk_b = ch(c.disk_b || (libres[1] || libres[0]).byid);
          return h('div', { class: 'form' }, h('div', { class: 'field' }, h('span', { class: 'field-label' }, K.t('Disque {l} — données servies par {n}', { l: 'A', n: ro(c) ? c.peer : c.node })), c._disk),
            h('div', { class: 'field' }, h('span', { class: 'field-label' }, K.t('Disque {l} — données servies par {n}', { l: 'B', n: ro(c) ? c.node : c.peer })), c._disk_b));
        }, collect: (c, back) => {
          if (!libres.length) return back ? undefined : 'Aucun disque libre.';
          c.disk = c._disk.val(); c.disk_b = aa(c) || n3(c) ? c._disk_b.val() : null;
          if (back) return;
          if (n3(c) && c.disk === c.disk_b) return 'Choisissez deux disques différents : un pour ses données, un pour la copie.';
          if (n3(c) && libres.length < 2) return '3 nœuds : deux disques libres nécessaires.';
          if (aa(c) && c.disk === c.disk_b) return 'Choisissez deux disques différents : un par ensemble de données (A et B).';
          if (aa(c) && libres.length < 2) return 'Actif / actif : deux disques libres nécessaires.';
        } },

        { title: 'Récapitulatif', skip: tem, lead: 'Vérifiez avant de configurer : le disque choisi sera effacé.', render: (c) => n3(c) ? h('div', {},
          K.dsection('Cluster', 'split', K.summary([
            ['Cluster', c.cluster], ['Mode', '3 nœuds, sans témoin (majorité 2 sur 3)'],
            ['Ce nœud', c.node + ' — ' + K.t(ro(c) ? 'rejoint le cluster, sert les données {l}' : 'crée le cluster, sert les données {l}', { l: L3[rang(c)] })]].concat(
            c.nodes.map((n, i) => [K.t('Nœud {n}', { n: i + 1 }), mono(K.t('{n} — réplication {r}, management {m}', { n: n.name, r: n.rep_ip, m: n.mgmt_ip }))])))),
          K.dsection('Réseaux de ce nœud', 'network', K.summary([['Management', mono(ifTxt(c, 'm'))], ['Stockage', mono(ifTxt(c, 's'))],
            ['Réplication', mono(c.local_ip + (c.r_mode === 'ports' ? ' ' + K.t('sur') + ' ' + (c.r_ifaces.length > 1 ? 'bondrep = ' + c.r_ifaces.join(' + ') : c.r_ifaces[0]) : ''))]])),
          K.dsection('Adresses du stockage', 'network', K.summary(['kha', 'khb', 'khc'].map((r, i) => [K.t('Adresse {l}', { l: L3[i] }), mono(c.vips[r] + '/' + c.prefix + ' — ' + c.nodes[i].name)]))),
          K.dsection('Disques (effacés puis répliqués)', 'hard-drive', K.summary([[K.t('Données {l}', { l: L3[rang(c)] }), mono(c.disk)], [K.t('Copie de {l}', { l: L3[(rang(c) + 2) % 3] }), mono(c.disk_b)]])))
          : h('div', {},
          K.dsection('Cluster', 'split', K.summary([
            ['Cluster', c.cluster],
            ['Mode', aa(c) ? K.t('actif / actif avec témoin {ip}', { ip: c.temoin }) : 'actif / passif'],
            ['Ce nœud', c.node + ' ' + K.t(aa(c) ? (ro(c) ? '— rejoint le cluster, servira les données B' : '— crée le cluster, sert les données A')
              : ro(c) ? '— rejoint le cluster, devient passif' : '— crée le cluster, devient actif')],
            ['Partenaire', c.peer + (c.peer_host && c.peer_host !== c.peer ? ' ' + K.t('(nom système {h})', { h: c.peer_host }) : '')]])),
          K.dsection('Management', 'monitor', K.summary([
            ['Ce nœud', mono(ifTxt(c, 'm'))],
            ['Partenaire', mono(c.peer_mgmt)]])),
          K.dsection('Stockage', 'network', K.summary([
            ['Ce nœud', mono(ifTxt(c, 's'))],
            ['IP du cluster (VIP)', h('span', {}, mono(c.vip + '/' + c.prefix), aa(c) ? ' — adresse A' : ' — portée par le nœud actif sur ', aa(c) ? null : mono(c.iface))]]
            .concat(aa(c) ? [['Adresse B', mono(c.vip_b + '/' + c.prefix)]] : []))),
          K.dsection('Réplication', 'git-compare-arrows', K.summary([
            ['Adresses', mono(c.local_ip + ' (' + c.node + ') ↔ ' + c.peer_ip + ' (' + c.peer + ')')]]
            .concat(c.r_mode === 'ports' ? [['Ports', mono(c.r_ifaces.length > 1 ? 'bondrep = ' + c.r_ifaces.join(' + ') + ' (active-backup)' : c.r_ifaces[0])]] : []))),
          K.dsection('Disque de données', 'hard-drive', K.summary([[aa(c) ? 'Disque A, effacé puis répliqué' : 'Effacé puis répliqué', mono(c.disk)]]
            .concat(aa(c) ? [['Disque B, effacé puis répliqué', mono(c.disk_b)]] : [])
            .concat(membres.map((m) => [K.t('LUN du membre {n}, effacée', { n: m.name }), mono(m.byid + ' — ' + K.bytes(m.size))]))
            .concat(membres.length ? [['Capacité de cette copie', K.bytes(membres.reduce((a, m) => a + m.size, (libres.find((d) => d.byid === c.disk) || {}).size || 0))]] : [])))) },
    ];
    if (edit && edit.mode === 'n3') {
      const V = edit.vips || {}, pf = String(edit.prefix || sansPfx(V.kha || '').split('/')[1] || '24');
      const vipsTxt = (v) => RES3.map(([r, L]) => L + ' ' + sansPfx(v[r] || '')).join(' · ');
      K.wizard({
        title: 'Modifier le réseau du cluster', icon: 'network', tone: 'system',
        ctx: { mode: 'reseau', cluster_mode: 'n3', node: edit.node, nodes: edit.nodes, prefix: pf,
          vip: sansPfx(V.kha || ''), vip_b: sansPfx(V.khb || ''), vip_c: sansPfx(V.khc || ''),
          m_mode: 'if', m_if: edit.mgmt_iface, s_mode: edit.iface === edit.mgmt_iface ? 'vlan' : 'if', s_if: edit.iface },
        steps: etapes.filter((e) => ['Management', 'Stockage'].includes(e.title)).concat([{ title: 'Récapitulatif',
          lead: K.t('Ce nœud uniquement : {n}. Les données et la réplication ne changent pas ; faites la même modification sur les deux autres nœuds.', { n: edit.node }),
          render: (c) => h('div', {},
            K.dsection('Management', 'monitor', K.summary([['Avant', mono(edit.mgmt_iface + ' — ' + edit.mgmt_ip)], ['Après', mono(ifTxt(c, 'm'))]])),
            K.dsection('Stockage', 'network', K.summary([
              ['Avant', h('span', {}, mono(edit.iface), ' — ', mono(vipsTxt(V) + ' /' + pf))],
              ['Après', h('span', {}, mono(c.s_mode === 'vlan' ? ifTxt(c, 's') : c.iface), ' — ', mono(vipsTxt(c.vips) + ' /' + c.prefix))]])),
            RES3.some(([r]) => sansPfx(V[r] || '') !== c.vips[r]) || String(c.prefix) !== pf
              ? K.note('Les adresses du stockage changent : faites la même modification sur les deux autres nœuds, avec les mêmes adresses, sinon une reprise ramènerait les anciennes.', 'warn') : null,
            K.note('Les données servies par ce nœud passent tout de suite sur la nouvelle interface ou adresse (coupure de quelques secondes pour les hyperviseurs et serveurs).', 'info')) }]),
        finish: [{ label: 'Appliquer', kind: 'btn-primary', icon: 'check', action: async (c) => {
          const params = { mgmt_iface: c.mgmt_iface, iface: c.iface, prefix: +c.prefix, vips: c.vips };
          if (c.s_mode === 'vlan') params.vlan = { link: c.s_vlink, id: +c.s_vid, address: c.s_vaddr || null };
          if (c.m_mode === 'vlan') params.vlan_mgmt = { link: c.m_vlink, id: +c.m_vid, address: c.m_vaddr };
          await K.post('/api/ha/reseau', { params });
          K.toast(K.t('Réseau du cluster modifié sur {n}.', { n: edit.node }), 'ok'); K.refresh();
        } }],
      });
      return;
    }
    if (edit) {
      const vlanTxt = (c) => (c.vip !== edit.vip.split('/')[0] || String(c.prefix) !== edit.vip.split('/')[1]
        ? K.note(K.t('L\'adresse IP du cluster change : faites la même modification sur {p}, avec la même adresse IP du cluster, sinon une bascule ramènerait l\'ancienne.', { p: edit.peer }), 'warn') : null);
      K.wizard({
        title: 'Modifier le réseau du cluster', icon: 'network', tone: 'system',
        ctx: { mode: 'reseau', node: edit.node, peer: edit.peer, peer_mgmt: edit.peer_mgmt, vip: edit.vip.split('/')[0], prefix: edit.vip.split('/')[1],
          cluster_mode: edit.mode === 'aa' ? 'aa' : 'ap', vip_b: sansPfx(edit.vip_b || ''), temoin: edit.temoin || '',
          m_mode: 'if', m_if: edit.mgmt_iface, s_mode: edit.iface === edit.mgmt_iface ? 'vlan' : 'if', s_if: edit.iface,
          local_ip: edit.local_ip, peer_ip: edit.peer_ip, r_mode: 'exist', r_ifaces: (edit.rep_membres || []).length ? edit.rep_membres : (edit.rep_iface ? [edit.rep_iface] : []) },
        steps: etapes.filter((e) => ['Management', 'Stockage', 'Réplication'].includes(e.title)).concat([{ title: 'Récapitulatif', lead: K.t('Ce nœud uniquement : {n}. Les données ne changent pas ; une réplication déplacée se reconnecte quand {p} a fait la même modification.', { n: edit.node, p: edit.peer }), render: (c) => h('div', {},
          K.dsection('Management', 'monitor', K.summary([
            ['Avant', mono(edit.mgmt_iface + ' — ' + edit.mgmt_ip)], ['Après', mono(ifTxt(c, 'm'))], ['Partenaire', mono(c.peer_mgmt)]])),
          K.dsection('Stockage', 'network', K.summary([
            ['Avant', h('span', {}, mono(edit.iface), ' — IP du cluster ', mono(edit.vip))],
            ['Après', h('span', {}, mono(ifTxt(c, 's')), ' — IP du cluster ', mono(c.vip + '/' + c.prefix))]]
            .concat(aa(c) ? [['Adresse B', mono(c.vip_b + '/' + c.prefix)], ['Témoin', mono(c.temoin)]] : []))),
          K.dsection('Réplication', 'git-compare-arrows', K.summary([
            ['Avant', mono(edit.local_ip + ' ↔ ' + edit.peer_ip + (edit.rep_iface ? ' (' + edit.rep_iface + ')' : ''))],
            ['Après', mono(c.local_ip + ' ↔ ' + c.peer_ip + (c.r_mode === 'ports' ? ' (' + (c.r_ifaces.length > 1 ? 'bondrep = ' + c.r_ifaces.join(' + ') : c.r_ifaces[0]) + ')' : ''))]])),
          c.local_ip !== edit.local_ip || c.peer_ip !== edit.peer_ip ? K.note(K.t('La réplication change d\'adresse : faites la même modification sur {p} (adresses inversées). Entre les deux, chaque nœud continue de servir ses données.', { p: edit.peer }), 'warn') : null,
          vlanTxt(c),
          edit.vip_here ? K.note('Ce nœud est actif : l\'adresse IP du cluster passe sur la nouvelle interface de stockage (coupure de quelques secondes pour les hyperviseurs et serveurs).', 'info') : null) }]),
        finish: [{ label: 'Appliquer', kind: 'btn-primary', icon: 'check', action: async (c) => {
          const params = { mgmt_iface: c.mgmt_iface, iface: c.iface, vip: c.vip, prefix: +c.prefix, peer_mgmt: c.peer_mgmt, peer_ip: c.peer_ip, local_ip: c.local_ip };
          if (aa(c)) Object.assign(params, { vip_b: c.vip_b, temoin: c.temoin });
          if (c.s_mode === 'vlan') params.vlan = { link: c.s_vlink, id: +c.s_vid, address: c.s_vaddr || null };
          if (c.m_mode === 'vlan') params.vlan_mgmt = { link: c.m_vlink, id: +c.m_vid, address: c.m_vaddr };
          if (c.r_mode === 'ports') params.replication = { ifaces: c.r_ifaces, address: c.r_addr };
          await K.post('/api/ha/reseau', { params });
          K.toast(K.t('Réseau du cluster modifié sur {n}.', { n: edit.node }), 'ok');
          K.refresh();
        } }],
      });
      return;
    }
    K.wizard({
      title: 'Configurer la haute disponibilité', icon: 'split', tone: 'system',
      ctx: { mode: role || 'creer', prefix: 24, m_mode: 'if', s_mode: ifaces.filter((i) => i.addresses.length && horsRep(i)).length > 1 ? 'if' : 'vlan' },
      steps: etapes,
      finish: [{ label: 'Configurer', kind: 'btn-danger-fill', icon: 'split', action: async (c) => {
        if (tem(c)) {
          const r = await K.post('/api/ha/temoin', { jeton: c.tjeton });
          K.toast(K.t('Ce kstore est le témoin du cluster {c}.', { c: Object.keys((r.temoin || {}).clusters || {}).join(', ') }), 'ok');
          K.refresh();
          return;
        }
        const params = n3(c) ? (c.mode === 'rejoindre' ? { mode: 'rejoindre', jeton: c.jeton, node: c.node, iface: c.iface, mgmt_iface: c.mgmt_iface, disk: c.disk, disk_b: c.disk_b }
          : { mode: 'creer', cluster_mode: 'n3', cluster: c.cluster, node: c.node, nodes: c.nodes, vips: c.vips, prefix: +c.prefix, iface: c.iface, mgmt_iface: c.mgmt_iface, disk: c.disk, disk_b: c.disk_b })
          : c.mode === 'rejoindre' ? { mode: 'rejoindre', jeton: c.jeton, iface: c.iface, mgmt_iface: c.mgmt_iface, disk: c.disk }
          : { mode: 'creer', cluster: c.cluster, node: c.node, peer: c.peer, peer_host: c.peer_host, local_ip: c.local_ip, peer_ip: c.peer_ip,
            peer_mgmt: c.peer_mgmt, vip: c.vip, prefix: +c.prefix, iface: c.iface, mgmt_iface: c.mgmt_iface, disk: c.disk };
        if (aa(c) && !n3(c)) {
          params.disk_b = c.disk_b;
          if (c.mode === 'creer') Object.assign(params, { cluster_mode: 'aa', vip_b: c.vip_b, temoin: c.temoin });
        }
        const deux = aa(c) || n3(c);
        const disques = [c.disk].concat(deux ? [c.disk_b] : []).map((x) => x.split('/').pop());
        if (c.s_mode === 'vlan') params.vlan = { link: c.s_vlink, id: +c.s_vid, address: c.s_vaddr || null };
        if (c.m_mode === 'vlan') params.vlan_mgmt = { link: c.m_vlink, id: +c.m_vid, address: c.m_vaddr };
        if (c.r_mode === 'ports') params.replication = { ifaces: c.r_ifaces, address: c.r_addr };
        K.confirmDanger(K.t('Effacer {d}', { d: disques.join(' ' + K.t('et') + ' ') }), disques.length > 1 ? 'Toutes les données de ces disques seront perdues.' : 'Toutes les données de ce disque seront perdues.', disques[0], async (_n, totp) => {
          const r = await K.post('/api/ha/setup', { params, confirm: [c.disk].concat(deux ? [c.disk_b] : []), totp: totp || undefined });
          await K.watchJob(r.job, 'Haute disponibilité', { icon: 'split', onDone: (j, extra) => {
            const jt = j.result && j.result.jeton;
            if (jt) extra.append(K.note(n3(c) ? K.t('Jeton à coller sur {a} puis sur {b} (« Rejoindre un cluster ») :', { a: c.node2, b: c.node3 }) : 'Jeton à coller sur le second nœud (« Rejoindre un cluster ») :'), h('pre', { class: 'joblog mono' }, jt));
          } });
          K.refresh();
        });
        return false;
      } }],
    });
  }

  // Schéma rempli avec l'état réel du cluster (2026-12-20 : « tu dégages tout ça et tu places les infos sur les
  // schémas » — plus de cartes « Ce nœud / Partenaire / Réplication DRBD » ; nœud actif réel, pas celui de l'exemple)
  const sansPrefixe = (ip) => String(ip || '').split('/')[0];
  const reseau = (cidr) => {
    const [ip, pl] = String(cidr || '').split('/'); const n = parseInt(pl, 10);
    const o = ip.split('.').map(Number); if (o.length !== 4 || isNaN(n)) return '';
    const v = ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0, m = n ? (0xffffffff << (32 - n)) >>> 0 : 0, r = (v & m) >>> 0;
    return [r >>> 24, (r >>> 16) & 255, (r >>> 8) & 255, r & 255].join('.') + '/' + n;
  };
  const vlan = (ifc) => /\./.test(ifc || '') ? K.t('VLAN {id} sur {lien}', { id: ifc.split('.').pop(), lien: ifc.split('.')[0] }) : K.t('sans VLAN');
  const copie = (dk) => dk === 'UpToDate' ? K.t('à jour') : (dk || K.t('inconnue'));
  const heure = (t) => {
    if (!t) return '';
    const d = new Date(t * 1000), z = (x) => String(x).padStart(2, '0'), auj = new Date().toDateString() === d.toDateString();
    return K.t('depuis {h}', { h: (auj ? '' : z(d.getDate()) + '/' + z(d.getMonth() + 1) + ' ') + z(d.getHours()) + ':' + z(d.getMinutes()) });
  };

  function schemaReel(st) {
    const a = st.agent, d = st.daemon || {}, p = d.peer || {}, dr = a.drbd || {}, vip = sansPrefixe(a.vip);
    const moi = { nom: a.node, role: a.role, maint: a.maintenance, vivant: true, mgmt: a.mgmt_ip, mgmtIf: a.mgmt_iface,
      st: sansPrefixe(a.st_ip), stIf: a.iface, rep: a.local_ip, repIf: a.rep_iface, disk: dr.disk, since: a.since, liens: a.liens, roles: a.roles || {} };
    const lui = { nom: a.peer, role: p.role, maint: p.maint, vivant: !!d.peer_alive, mgmt: a.peer_mgmt, mgmtIf: p.mgmt_iface,
      st: sansPrefixe(p.st_ip), stIf: p.iface, rep: a.peer_ip, repIf: p.rep_iface, disk: dr.peer_disk, since: p.since, liens: d.peer_alive ? p.liens : null, roles: p.roles || {} };
    // maintenance coupée (2026-12-24) : réplication et lien HA coupés volontairement — le nœud n'est pas « injoignable »
    const coupe = a.coupe_lien ? moi : (a.pairs_coupes || []).includes(a.peer) ? lui : null;
    if (coupe) { coupe.maint = true; coupe.coupe = true; if (coupe === lui) { lui.vivant = true; lui.role = 'passive'; } else lui.vivant = true; }
    const actif = moi.role === 'active' ? moi : lui.role === 'active' ? lui : moi, autre = actif === moi ? lui : moi;
    // nœuds fixes sur les deux schémas : le premier par nom à gauche (« a »), l'autre à droite — une bascule ne les
    // déplace pas, seuls l'actif, les liens et les états changent (2026-12-20)
    const [A, B] = moi.nom <= lui.nom ? [moi, lui] : [lui, moi];
    // cartes supplémentaires d'un rôle (page Réseau) : affichées à côté de la carte principale (2026-12-20)
    const autres = (n, r, prim) => (n.roles[r] || []).filter((e) => e.iface && e.iface !== prim);
    // bond de réplication (créé par kstore) : ses ports sont les deux câbles du schéma ; sinon 2e interface de réplication
    const membresRep = (n) => ((n.roles.replication || []).find((e) => e.iface === n.repIf) || {}).membres || [];
    const rep2 = (n) => { const m = membresRep(n); return m.length > 1 ? { iface: m[1].iface, ip: n.rep, up: m[1].up, bond: true } : autres(n, 'replication', n.repIf)[0]; };
    const deuxRep = !!(rep2(A) && rep2(B));
    const cote = (n) => (n === A ? 'a' : 'b');
    let etat = 'ok', souci = null;
    if (!lui.vivant) { etat = 'panne'; souci = lui; }
    else if (moi.maint) { etat = 'maint'; souci = moi; }
    else if (lui.maint) { etat = 'maint'; souci = lui; }
    const secours = souci || autre;
    const seen = d.seen || {}, vu = (x) => x === null || x === undefined ? K.t('jamais') : x + ' s';
    // chemins de surveillance : battement reçu depuis moins de 5 s ; liens coupés (câble, interface) en rouge
    const okR = seen.repl !== null && seen.repl !== undefined && seen.repl < 5, okM = seen.mgmt !== null && seen.mgmt !== undefined && seen.mgmt < 5;
    const hbEtat = okR && okM ? 'ok' : okR || okM ? 'partiel' : 'ko', cpEtat = dr.cs === 'Connected' ? 'ok' : 'ko';
    // « Ses données » d'après la connexion DRBD, pas seulement l'état du disque : lien de réplication coupé, le passif
    // se croit encore « UpToDate » alors qu'il ne reçoit plus rien (2026-12-20)
    const cible = /SyncTarget|WFBitMapT|PausedSyncT/.test(dr.cs || '') ? moi : /SyncSource|WFBitMapS|PausedSyncS/.test(dr.cs || '') ? lui : null;
    const donnees = (n) => {
      if (coupe) return n === coupe ? ['Copie figée pendant la maintenance', 'warn-t'] : ['Seule copie à jour', 'warn-t'];
      if (!n.vivant) return ['Injoignable', 'ko-t'];
      if (cible) return n === cible ? [K.t('Resynchronisation {p}', { p: dr.sync !== undefined ? dr.sync + ' %' : K.t('en cours') }), 'warn-t'] : ['Envoie les changements', ''];
      if (dr.cs === 'Connected') return n.disk === 'UpToDate' ? ['Copie à jour', ''] : [K.t('Copie {d}', { d: n.disk || K.t('inconnue') }), 'warn-t'];
      return n === actif ? ['Seule copie à jour', 'warn-t'] : ['Copie en retard', 'ko-t'];
    };
    const t = {
      vip, 'vers-a': K.t('pointe vers {n}', { n: actif.nom }), 'vers-b': K.t('pointe vers {n}', { n: actif.nom }), 'c-nom-a': A.nom, 'c-nom-b': B.nom,
      'c-don-a': donnees(A)[0], 'c-don-b': donnees(B)[0],
      'c-depuis-a': heure(A.since), 'c-depuis-b': heure(B.since),
      hb: coupe ? 'Lien HA coupé volontairement (maintenance)' : !lui.vivant ? K.t('Plus de nouvelles de {n}', { n: lui.nom }) : etat === 'maint' ? 'Surveillance en pause : maintenance'
        : hbEtat === 'partiel' ? K.t('Un seul chemin : {x}', { x: K.t(okR ? 'management coupé' : 'réplication coupée') })
          : K.t('Vus il y a {r} (réplication) · {m} (management)', { r: vu(seen.repl), m: vu(seen.mgmt) }),
      cp1: coupe ? 'Réplication coupée (maintenance)' : dr.sync !== undefined ? (dr.finish ? K.t('Resynchronisation {p}, fin dans {f}', { p: dr.sync + ' %', f: dr.finish }) : K.t('Resynchronisation {p}', { p: dr.sync + ' %' }))
        : dr.cs === 'Connected' ? K.t('Copie en temps réel ({cs})', { cs: dr.cs }) : K.t('Copie arrêtée ({cs})', { cs: dr.cs || K.t('DRBD arrêté') }),
      cp2: dr.oos_kib ? K.t('{n} à recopier', { n: K.bytes(dr.oos_kib * 1024) })
        : p.hash ? (p.hash === a.state_hash ? 'configuration identique' : 'configuration en cours de copie') : '',
      'c-st': reseau(a.vip), 'c-mg': a.mgmt_net || [A.mgmt, B.mgmt].join(' · '), acces: K.t('accès via {ip}', { ip: vip }),
      'l-rep': deuxRep && rep2(A).bond ? A.repIf + ' ↔ ' + B.repIf + ' (active-backup)'
        : deuxRep ? (A.repIf || '?') + ' ↔ ' + (B.repIf || '?') + ' · ' + rep2(A).iface + ' ↔ ' + rep2(B).iface
        : K.t('réplication {a} ↔ {b}', { a: A.repIf || '?', b: B.repIf || '?' }),
      surv: K.t('Surveillance par deux chemins : la réplication ({r}) et le management ({m}).', { r: moi.repIf || '?', m: moi.mgmtIf || '?' }),
      't-setup': 'Raccordement', 't-setup2': 'cluster ' + a.cluster,
    };
    const c = { 'c-don-a': 'donnee ' + donnees(A)[1], 'c-don-b': 'donnee ' + donnees(B)[1] }, down = [];
    // même information sur le schéma du raccordement, en deux lignes (2026-12-20)
    if (lui.vivant && etat !== 'maint' && hbEtat !== 'partiel') { t['hb-r'] = K.t('Vus il y a {r} (réplication)', { r: vu(seen.repl) }); t['hb-m'] = vu(seen.mgmt) + ' (management)'; }
    else { t['hb-r'] = t.hb; t['hb-m'] = ''; }
    t['st-adr'] = K.t('Adresse du stockage {l}', { l: vip }); t['st-vers'] = K.t('pointe vers {n}', { n: actif.nom });
    if (hbEtat !== 'ok' && !coupe) { c.hb = 'et ko'; c['hb-r'] = 'et ko'; c['hb-m'] = 'et ko'; }
    if (coupe) { c.hb = 'et'; c['hb-r'] = 'et'; c['hb-m'] = 'et'; t['hb-r'] = 'Lien HA coupé'; t['hb-m'] = 'volontairement'; }
    if (cpEtat === 'ko') { c.cp1 = coupe ? 'et' : 'et ko'; t['l-rep'] = coupe ? 'réplication coupée volontairement' : 'réplication coupée'; c['l-rep'] = coupe ? 'et' : 'et ko'; }
    [['a', A], ['b', B]].forEach(([x, n]) => {
      const [rl, rc] = !n.vivant ? ['Injoignable', 'ko'] : n.maint ? ['Maintenance', 'warn'] : n.role === 'active' ? ['Actif', 'ok'] : ['Secours', 'on'];
      const porte = n === actif;
      t['c-etat-' + x] = rl; c['c-etat-' + x] = 'etat ' + rc; c['c-pt-' + x] = 'pt ' + rc;
      t['s-pillt-' + x] = porte ? 'adresse flottante' : 'reprise si bascule';
      c['s-pill-' + x] = porte ? 'pill st' : 'pill attente'; c['s-pillip-' + x] = porte ? 'pill-ip' : 'pill-ip off';
      c['s-pillt-' + x] = porte ? 'pill-t' : 'pill-t off';
      Object.assign(t, {
        ['s-nom-' + x]: n.nom, ['s-role-' + x]: rl, ['s-mi-' + x]: n.mgmtIf || '?', ['s-mv-' + x]: vlan(n.mgmtIf), ['s-mip-' + x]: n.mgmt || '?',
        ['s-si-' + x]: n.stIf || '?', ['s-sv-' + x]: vlan(n.stIf), ['s-sip-' + x]: n.st || '?',
        ['s-ri-' + x]: n.repIf || '?', ['s-rs-' + x]: '', ['s-rip-' + x]: n.rep || '?',
        ['s-rn-' + x]: K.t('vers {ip}, port {p}', { ip: (n === moi ? lui : moi).rep || '?', p: a.port_drbd }),
        ['s-dk-' + x]: K.t('Disque de données HA : copie {c}', { c: copie(n.disk) }),
        ['l-mi-' + x]: n.mgmtIf || '?', ['l-si-' + x]: n.stIf || '?', ['l-mv-' + x]: n.mgmtIf || '?', ['l-sv-' + x]: n.stIf || '?',
        ['l-r0-' + x]: n.repIf || '?', ['l-r1-' + x]: '',
      });
      c['s-pt-' + x] = 'pt ' + rc; c['s-role-' + x] = 'etat ' + rc;
      const L = n.liens || {};
      if (L.mgmt === false) { down.push('mg-' + x); t['s-mv-' + x] = 'lien coupé'; c['s-mv-' + x] = 'sous ko-t'; c['l-mi-' + x] = 'et ko'; c['l-mv-' + x] = 'et ko'; }
      if (L.st === false) { down.push('st-' + x); t['s-sv-' + x] = 'lien coupé'; c['s-sv-' + x] = 'sous ko-t'; c['l-si-' + x] = 'et ko'; c['l-sv-' + x] = 'et ko'; }
      if (L.rep === false) { down.push('rp', 'rp-' + x); t['s-rn-' + x] = 'lien coupé'; c['s-rn-' + x] = 'sous ko-t'; c['l-r0-' + x] = 'et ko'; }
      // cartes supplémentaires : management, stockage, réplication
      const joint = (prim, ip, ex) => [[prim || '?', ip || '?'], ...ex.map((e) => [e.iface, e.ip || '?'])];
      [['mgmt', n.mgmtIf, n.mgmt, 'mi', 'mip', 'mv', ['l-mi-', 'l-mv-']], ['storage', n.stIf, n.st, 'si', 'sip', 'sv', ['l-si-', 'l-sv-']]]
        .forEach(([r, prim, ip, ki, kip, kv, kl]) => {
          const ex = autres(n, r, prim);
          if (!ex.length) return;
          const j = joint(prim, ip, ex);
          t['s-' + ki + '-' + x] = j.map((e) => e[0]).join(' + '); t['s-' + kip + '-' + x] = j.map((e) => e[1]).join(' · ');
          kl.forEach((k) => { t[k + x] = j.map((e) => e[0]).join(' · '); });
          const hs = ex.filter((e) => e.up === false);
          if (hs.length) { t['s-' + kv + '-' + x] = K.t('{i} coupé', { i: hs.map((e) => e.iface).join(', ') }); c['s-' + kv + '-' + x] = 'sous ko-t'; }
        });
      const r2 = rep2(n);
      if (r2 && r2.bond) {
        // DRBD 8.4 n'a qu'un chemin : les ports sont agrégés sous lui (bond active-backup)
        const m = membresRep(n);
        t['s-ri-' + x] = n.repIf + ' = ' + m.map((e) => e.iface).join(' + '); t['s-rip-' + x] = n.rep || '?';
        if (t['s-rn-' + x] !== 'lien coupé') t['s-rn-' + x] = K.t('port {p} · agrégat active-backup', { p: a.port_drbd });
        t['l-r0-' + x] = m[0].iface;
        if (deuxRep) t['l-r1-' + x] = m[1].iface;
        const hs = m.filter((e) => e.up === false);
        if (m[0].up === false) { c['l-r0-' + x] = 'et ko'; }
        if (m[1].up === false) { down.push('rp2', 'rp2-' + x); c['l-r1-' + x] = 'et ko'; }
        if (hs.length && L.rep !== false) { t['s-rn-' + x] = K.t('{i} coupé, réplication par {j}', { i: hs.map((e) => e.iface).join(', '), j: m.filter((e) => e.up !== false).map((e) => e.iface).join(', ') }); c['s-rn-' + x] = 'sous warn-t'; }
      } else if (r2) {
        t['s-ri-' + x] = (n.repIf || '?') + ' + ' + r2.iface; t['s-rip-' + x] = (n.rep || '?') + ' · ' + (r2.ip || '?');
        if (deuxRep) t['l-r1-' + x] = r2.iface;
        if (r2.up === false) { down.push('rp2', 'rp2-' + x); c['l-r1-' + x] = 'et ko'; t['s-rn-' + x] = K.t('{i} : lien coupé', { i: r2.iface }); c['s-rn-' + x] = 'sous ko-t'; }
      }
    });
    if (cpEtat === 'ko' && !down.includes('rp')) down.push('rp');
    const v = (moi.stIf || '').includes('.') && moi.stIf.split('.')[0] === moi.mgmtIf ? 'vst'
      : (moi.mgmtIf || '').includes('.') && moi.mgmtIf.split('.')[0] === moi.stIf ? 'vmg' : 'port';
    const expl = coupe
      ? ['warn', K.t('Maintenance de {n}', { n: coupe.nom }), K.t('{n} en maintenance — réplication et lien HA coupés volontairement. {a} sert l\'adresse {ip} seul et retient ce qui change ; à la sortie : lien HA d\'abord, resynchronisation ensuite, puis seulement remise en service de {n}.',
        { n: coupe.nom, a: (coupe === moi ? lui : moi).nom, ip: vip })]
      : etat === 'panne'
      ? ['ko', K.t('{n} injoignable', { n: lui.nom }), K.t('Plus de nouvelles de {n} ni par la réplication ni par le management.', { n: lui.nom }) + ' '
        + K.t(moi.role === 'active' ? '{m} sert l\'adresse {ip}.' : '{m} prend le relais après 10 s sans nouvelles.', { m: moi.nom, ip: vip })]
      : etat === 'maint'
        ? ['warn', K.t('Maintenance de {n}', { n: souci.nom }), K.t('{a} sert l\'adresse {ip} et retient ce qui change ; au retour de {s}, seules les données modifiées lui sont recopiées.',
          { a: actif.nom, ip: vip, s: souci.nom })]
        : cpEtat === 'ko' ? ['warn', 'Réplication coupée', K.t('{a} sert l\'adresse {ip} et retient ce qui change ; {s} n\'est plus à jour et ne peut pas prendre le relais tant que la réplication n\'est pas revenue (resynchronisation automatique au retour).',
          { a: actif.nom, ip: vip, s: secours.nom })]
        : hbEtat === 'partiel' ? ['warn', 'Surveillance par un seul chemin', K.t('Les deux serveurs se voient encore par {x} ; rebranchez {y} pour retrouver la double surveillance.',
          { x: K.t(okR ? 'la réplication' : 'le management'), y: K.t(okR ? 'le management' : 'la réplication') })]
        : ['ok', 'Tout va bien', K.t('{a} est actif et sert l\'adresse {ip}. Chaque écriture est copiée sur {s} avant d\'être confirmée ; {s2} est prêt à prendre le relais.',
          { a: actif.nom, ip: vip, s: secours.nom, s2: secours.nom })];
    const live = { etat, var: v, rep1: !/^bond/.test(moi.repIf || '') && !deuxRep, expl, t, c, actif: cote(actif), souci: souci ? cote(souci) : '', hb: hbEtat, cp: cpEtat, down };
    // icône « ouvrir l'interface » à côté du nom de chaque nœud (2026-12-20)
    live.h = {};
    [A, B].forEach((n) => { if (n.mgmt) live.h['c-nom-' + cote(n)] = live.h['s-nom-' + cote(n)] = 'https://' + n.mgmt + '/'; });
    if (a.mode === 'aa') actifActif(st, live, { moi, lui, A, B, cote, etat, souci, coupe });
    return avecEtapes(K.haSchema(live), st);
  }

  /* Actif / actif avec témoin : deux adresses (A = ressource kha, B = khb), chacune vers le nœud qui sert ses données,
     état de la copie de chaque ensemble, témoin (2026-12-20). Nœuds toujours fixes : 01a à gauche, 01b à droite. */
  const NOM_RES = { kha: 'A', khb: 'B' };
  function actifActif(st, live, o) {
    const a = st.agent, d = st.daemon || {}, p = d.peer || {}, R = a.ressources || {}, { moi, lui, A, B, cote } = o, t = live.t, c = live.c;
    const tient = (n, r) => (n === moi ? (R[r] || {}).role === 'active' : n.vivant && !n.coupe && ((p.res || {})[r] || {}).role === 'active');
    const porteur = (r) => [A, B].find((n) => tient(n, r)) || null;
    const vipA = sansPrefixe(a.vip), vipB = sansPrefixe(a.vip_b);
    // adresse de gauche = ressource dont le nœud préféré est 01a (gauche) : pas de liens croisés (2026-12-20)
    const rg = (R.kha || {}).pref === B.nom ? 'khb' : 'kha', rd = rg === 'kha' ? 'khb' : 'kha';
    const vipDe = (r) => (r === 'kha' ? vipA : vipB);
    const pa = porteur(rg), pb = porteur(rd);
    live.mode = 'aa'; live.pa = pa ? cote(pa) : ''; live.pb = pb ? cote(pb) : '';
    live.actif = live.pa || live.pb || 'a';
    const cs = (r) => ((R[r] || {}).drbd || {}).cs, dk = (r, n) => ((R[r] || {}).drbd || {})[n === moi ? 'disk' : 'peer_disk'];
    const toutCopie = ['kha', 'khb'].every((r) => cs(r) === 'Connected');
    const sync = ['kha', 'khb'].map((r) => [r, (R[r] || {}).drbd || {}]).filter(([, x]) => x.sync !== undefined);
    t.vip = vipDe(rg); t['vip-b'] = vipDe(rd);
    t['nom-pa'] = K.t('Adresse du stockage {l}', { l: NOM_RES[rg] }); t['nom-pb'] = K.t('Adresse du stockage {l}', { l: NOM_RES[rd] });
    t['vers-pa'] = pa ? K.t('pointe vers {n}', { n: pa.nom }) : 'personne ne la sert';
    t['vers-pb'] = pb ? K.t('pointe vers {n}', { n: pb.nom }) : 'personne ne la sert';
    c['vers-pa'] = pa ? 'cible' : 'cible ko-t'; c['vers-pb'] = pb ? 'cible' : 'cible ko-t';
    t.cp1 = sync.length ? K.t('Resynchronisation {p}', { p: sync.map(([r, x]) => NOM_RES[r] + ' ' + x.sync + ' %').join(', ') })
      : toutCopie ? 'A et B copiées en temps réel' : K.t('Copie arrêtée : {l}', { l: ['kha', 'khb'].filter((r) => cs(r) !== 'Connected').map((r) => NOM_RES[r]).join(' ' + K.t('et') + ' ') });
    t.cp2 = toutCopie && !sync.length ? 'sur les deux serveurs' : ['kha', 'khb'].map((r) => NOM_RES[r] + ' ' + (cs(r) || K.t('arrêtée'))).join(' · ');
    c.cp1 = toutCopie || sync.length ? 'et' : 'et ko';
    if (!toutCopie) live.cp = 'ko';
    const sert = (n) => ['kha', 'khb'].filter((r) => tient(n, r)).map((r) => NOM_RES[r]);
    [['a', A], ['b', B]].forEach(([x, n]) => {
      const s_ = sert(n);
      const [rl, rc] = !n.vivant ? ['Injoignable', 'ko'] : n.maint ? ['Maintenance', 'warn'] : s_.length ? [s_.length > 1 ? 'Actif pour A et B' : 'Actif', 'ok'] : ['En attente', 'on'];
      t['c-sert-' + x] = rl; c['c-sert-' + x] = 'etat ' + rc; c['c-pt-' + x] = 'pt ' + rc;
      t['s-role-' + x] = rl; c['s-role-' + x] = 'etat ' + rc; c['s-pt-' + x] = 'pt ' + rc;
      const aj = ['kha', 'khb'].map((r) => [r, dk(r, n)]);
      const don = !n.vivant ? ['Injoignable', 'ko-t']
        : aj.every(([r, v]) => v === 'UpToDate' && cs(r) === 'Connected') ? ['A et B à jour', '']
          : [aj.map(([r, v]) => NOM_RES[r] + ' ' + (v === 'UpToDate' ? K.t(cs(r) === 'Connected' || tient(n, r) ? 'à jour' : 'en retard') : (v || '?'))).join(' · '), 'warn-t'];
      t['c-don-' + x] = don[0]; c['c-don-' + x] = 'donnee ' + don[1];
      const vips = [tient(n, 'kha') ? vipA : null, tient(n, 'khb') ? vipB : null].filter(Boolean);
      t['s-pillv-' + x] = vips.length ? vips.join(' · ') : 'aucune adresse';
      t['s-pillab-' + x] = s_.length ? (s_.length > 1 ? '' : K.t('adresse {l}', { l: s_[0] })) : 'reprise si besoin';
      c['s-pill-' + x] = vips.length ? 'pill st' : 'pill attente';
      c['s-pillip-' + x] = vips.length ? 'pill-ip' : 'pill-ip off'; c['s-pillt-' + x] = vips.length ? 'pill-t' : 'pill-t off';
      t['s-dk-' + x] = K.t('Disques HA : {d}', { d: K.t(don[0]) });
    });
    t['st-adr'] = t['nom-pa'] + ' ' + vipDe(rg); t['st-vers'] = t['vers-pa'];
    t['st-adr-b'] = t['nom-pb'] + ' ' + vipDe(rd); t['st-vers-b'] = t['vers-pb'];
    t.acces = 'accès via A ou B';
    // témoin : vu par ce nœud, et ce qu'il dit du partenaire
    const tm = d.temoin || {}, tmMoi = !!tm.ok, tmLui = tm.pair !== null && tm.pair !== undefined && tm.pair < 5;
    live.tm = [tmMoi ? null : cote(moi), tmLui ? null : cote(lui)].filter(Boolean);
    if (!tmMoi && !tmLui) live.tm.push('ko');
    t['tm-ip'] = (a.temoin || '?') + (tmMoi ? '' : ' — ' + K.t('injoignable'));
    c['tm-ip'] = tmMoi ? 'sous' : 'sous ko-t';
    t.tm = !tmMoi ? K.t('injoignable depuis {n}', { n: moi.nom }) : !tmLui ? K.t('ne voit plus {n}', { n: lui.nom }) : 'voit les deux serveurs';
    c.tm = tmMoi && tmLui ? 'sous' : 'sous ko-t';
    t.tm2 = K.t('il départage {a} et {b} si l\'un ne répond plus', { a: A.nom, b: B.nom });
    const qui = (r) => { const n = porteur(r); return n ? n.nom : K.t('personne'); };
    live.expl = o.coupe
      ? ['warn', K.t('Maintenance de {n}', { n: o.coupe.nom }), K.t('{n} en maintenance — réplication et lien HA coupés volontairement. {o} sert {r} seul et retient ce qui change ; à la sortie : lien HA d\'abord, resynchronisation ensuite, puis retour des données de {n}.',
        { n: o.coupe.nom, o: (o.coupe === moi ? lui : moi).nom, r: sert(o.coupe === moi ? lui : moi).join(' ' + K.t('et') + ' ') || '—' })]
      : !lui.vivant
      ? ['ko', K.t('{n} injoignable', { n: lui.nom }), K.t('Plus de nouvelles de {n} ni par la réplication ni par le management.', { n: lui.nom }) + ' '
        + (tmMoi ? (tmLui ? K.t('Le témoin voit encore {l} : {m} ne prend rien (simple coupure de liens).', { l: lui.nom, m: moi.nom })
          : K.t('Le témoin ne le voit plus non plus : {m} reprend ses données après 20 s.', { m: moi.nom })) : K.t('Le témoin ne répond pas non plus : {m} se met en retrait pour ne rien servir en double.', { m: moi.nom }))
        + ' ' + K.t('A → {a}, B → {b}.', { a: qui('kha'), b: qui('khb') })]
      : o.etat === 'maint'
        ? ['warn', K.t('Maintenance de {n}', { n: o.souci.nom }), K.t('{o} sert {r}. Au retour de {n}, seules les données modifiées lui sont recopiées, puis ses données lui reviennent toutes seules.',
          { o: (o.souci === moi ? lui : moi).nom, r: sert(o.souci === moi ? lui : moi).join(' ' + K.t('et') + ' '), n: o.souci.nom })]
        : !toutCopie ? ['warn', 'Réplication coupée', K.t('Chaque nœud garde ce qu\'il sert (A → {a}, B → {b}) et retient ce qui change ; le témoin empêche tout vol de données tant que les deux nœuds sont vivants. Resynchronisation automatique au retour du lien.',
          { a: qui('kha'), b: qui('khb') })]
        : !tmMoi || !tmLui ? ['warn', 'Témoin injoignable', K.t('Rien ne bouge : A → {a}, B → {b}. Sans témoin, une panne d\'un nœud ne serait pas reprise automatiquement.', { a: qui('kha'), b: qui('khb') })]
        : ['ok', 'Tout va bien', K.t('{x} et {y} servent chacun leurs données : A ({va}) → {a}, B ({vb}) → {b}. Chaque écriture est copiée sur l\'autre nœud avant d\'être confirmée ; le témoin {t} voit les deux.',
          { x: A.nom, y: B.nom, va: vipA, a: qui('kha'), vb: vipB, b: qui('khb'), t: a.temoin || '' })];
  }

  /* 3 nœuds sans témoin (2026-12-20) : nœuds fixes dans l'ordre de l'anneau (nœud 1 à gauche), adresse A/B/C vers le
     nœud qui la sert réellement, état de chaque copie, liens coupés, cadres des nœuds en maintenance / injoignables. */
  const RES3 = [['kha', 'A'], ['khb', 'B'], ['khc', 'C']];
  function schemaN3(st) {
    const a = st.agent, d = st.daemon || {}, P = d.peers || {}, vivants = d.peers_alive || {}, seen = d.seen || {};
    const X = ['a', 'b', 'c'];
    const N = (a.nodes || []).map((n, i) => {
      const moi = n.name === a.node, p = P[n.name] || {};
      const res = moi ? Object.fromEntries(Object.entries(a.ressources || {}).map(([r, x]) => [r, { role: x.role, disk: (x.drbd || {}).disk, cs: (x.drbd || {}).cs,
        pdsk: (x.drbd || {}).peer_disk, sync: (x.drbd || {}).sync }])) : (p.res || {});
      const cp = moi ? !!a.coupe_lien : (a.pairs_coupes || []).includes(n.name);
      return { x: X[i], i, nom: n.name, moi, coupe: cp, vivant: moi || cp || !!vivants[n.name], maint: cp || (moi ? a.maintenance : !!p.maint), res: cp && !moi ? {} : res,
        mgmt: n.mgmt_ip, rep: n.rep_ip, roles: (moi ? a.roles : p.roles) || {}, mgmtIf: moi ? a.mgmt_iface : p.mgmt_iface,
        stIf: moi ? a.iface : p.iface, st: sansPrefixe(moi ? a.st_ip : p.st_ip), repIf: moi ? a.rep_iface : p.rep_iface };
    });
    const tient = (n, r) => n.vivant && (n.res[r] || {}).role === 'active';
    const porteur = (r) => N.find((n) => tient(n, r)) || null;
    // état de la copie d'une ressource : vu par un nœud vivant qui la porte (le serveur d'abord)
    const vue = (r) => { const n = porteur(r) || N.find((m) => m.vivant && m.res[r]); return n ? n.res[r] : {}; };
    const t = {}, c = {}, p3 = [], cp3 = [], sync3 = [], s3 = [], down3 = [];
    RES3.forEach(([r, L]) => {
      const n = porteur(r), v = vue(r);
      t['n3-vip-' + L] = sansPrefixe((a.vips || {})[r]);
      t['n3-vers-' + L] = n ? K.t('pointe vers {n}', { n: n.nom }) : 'personne ne la sert';
      c['n3-vers-' + L] = n ? 'cible' : 'cible ko-t';
      if (n) p3.push(L + '-' + n.x);
      if (/Sync/.test(v.cs || '')) { sync3.push(L); t['n3-cp-' + L] = K.t('resynchro {l}', { l: L + (v.sync !== undefined ? ' ' + v.sync + ' %' : '') }); }
      else if (v.cs === 'Connected') t['n3-cp-' + L] = K.t('copie {l}', { l: L });
      else { cp3.push(L); t['n3-cp-' + L] = K.t('copie {l} coupée', { l: L }); }
    });
    const etatCopie = (n, r) => {
      const x = n.res[r] || {};
      if (!x.disk) return '?';
      // copie intacte sans pair joignable : ni prouvée à jour ni en retard (un nœud seul ne peut pas le savoir)
      if (x.disk === 'UpToDate') return x.cs === 'Connected' || tient(n, r) ? 'à jour' : 'non confirmée';
      if (/Inconsistent/.test(x.disk) && /Sync/.test(x.cs || '')) return 'en resynchro' + (x.sync !== undefined ? ' ' + x.sync + ' %' : '');
      return x.disk === 'Outdated' ? 'en retard' : x.disk;
    };
    N.forEach((n) => {
      const own = RES3[n.i], cp = RES3[(n.i + 2) % 3];
      const sert = RES3.filter(([r]) => tient(n, r)).map(([, L]) => L);
      const [rl, rc] = !n.vivant ? ['Injoignable', 'ko'] : n.maint ? ['Maintenance', 'warn'] : sert.length ? [sert.length > 1 ? K.t('Actif pour {l}', { l: sert.join(' ' + K.t('et') + ' ') }) : 'Actif', 'ok'] : ['En attente', 'on'];
      if (!n.vivant) s3.push(n.x + '-panne'); else if (n.maint) s3.push(n.x + '-maint');
      t['c3-nom-' + n.x] = n.nom; t['c3-etat-' + n.x] = rl; c['c3-etat-' + n.x] = 'etat ' + rc; c['c3-pt-' + n.x] = 'pt ' + rc;
      t['s3-nom-' + n.x] = n.nom; t['s3-role-' + n.x] = rl; c['s3-role-' + n.x] = 'etat ' + rc; c['s3-pt-' + n.x] = 'pt ' + rc;
      const e1 = etatCopie(n, own[0]), e2 = etatCopie(n, cp[0]);
      // texte court (cadre du nœud) : le pourcentage de resynchro est déjà sur le lien ; même état → une seule fois
      const court = (e) => e.replace(/ [0-9.]+ %$/, ''), k1 = court(e1), k2 = court(e2);
      const don = !n.vivant ? K.t('Injoignable') : k1 === 'non confirmée' && k2 === 'non confirmée' ? K.t('{o}, copie de {c} à confirmer', { o: own[1], c: cp[1] })
        : k1 === k2 ? K.t('{o} et copie {c} {e}', { o: own[1], c: cp[1], e: K.t(k1) })
        : K.t('{o} {e1} · copie {c} {e2}', { o: own[1], e1: K.t(k1), c: cp[1], e2: K.t(k2) });
      const ok = n.vivant && /à jour/.test(etatCopie(n, own[0])) && /à jour/.test(etatCopie(n, cp[0]));
      t['c3-don-' + n.x] = don; c['c3-don-' + n.x] = 'donnee ' + (n.vivant ? (ok ? '' : 'warn-t') : 'ko-t');
      t['s3-dk-' + n.x] = n.vivant ? K.t('Disques HA : {d}', { d: don }) : 'Disques HA : injoignable'; c['s3-dk-' + n.x] = 'sous ' + (ok ? '' : n.vivant ? 'warn-t' : 'ko-t');
      t['s3-mi-' + n.x] = n.mgmtIf || '?'; t['s3-mip-' + n.x] = n.mgmt || '?'; t['l3-mi-' + n.x] = n.mgmtIf || '?';
      t['s3-ri-' + n.x] = n.repIf || '?'; t['s3-rip-' + n.x] = n.rep || '?'; t['l3-ri-' + n.x] = n.repIf || '?';
      const vl = (i) => (String(i || '').includes('.') ? K.t('VLAN {id} sur {lien}', { id: i.split('.')[1], lien: i.split('.')[0] }) : '');
      t['s3-sv-' + n.x] = vl(n.stIf) || (n.stIf && n.stIf === n.mgmtIf ? 'même port' : n.mgmtIf && n.mgmtIf.includes('.') ? 'sans VLAN' : 'port séparé');
      t['s3-mv-' + n.x] = vl(n.mgmtIf);
      t['s3-si-' + n.x] = n.stIf || '?'; t['s3-sip-' + n.x] = n.st || '?'; t['l3-si-' + n.x] = n.stIf || '?';
      const vips = RES3.filter(([r]) => tient(n, r)).map(([r]) => sansPrefixe(a.vips[r]));
      t['s3-pillv-' + n.x] = vips.length ? vips.join(' · ') : 'aucune adresse';
      t['s3-pillt-' + n.x] = sert.length === 1 ? K.t('adresse {l}', { l: sert[0] }) : sert.length ? '' : 'reprise si besoin';
      c['s3-pill-' + n.x] = vips.length ? 'pill st' : 'pill attente';
      c['s3-pillip-' + n.x] = vips.length ? 'pill-ip' : 'pill-ip off'; c['s3-pillt-' + n.x] = vips.length ? 'pill-t' : 'pill-t off';
      // liens coupés : interface d'un rôle arrêtée (câble débranché) ; nœud injoignable : tous ses liens
      const bas = (role) => !n.vivant || (n.roles[role] || []).some((e) => e.up === false);
      [['mg', 'mgmt'], ['rp', 'replication'], ['st', 'storage']].forEach(([k, role]) => { if (bas(role)) down3.push(k + '-' + n.x); });
    });
    const moi = N.find((n) => n.moi) || N[0];
    const vu = (x) => (x === null || x === undefined ? K.t('jamais') : x + ' s');
    t['n3-surv'] = K.t('{m} voit {l}', { m: moi.nom, l: N.filter((n) => !n.moi).map((n) => K.t('{n} il y a {r} (réplication) · {g} (management)',
      { n: n.nom, r: vu((seen[n.nom] || {}).repl), g: vu((seen[n.nom] || {}).mgmt) })).join(' ; ') });
    t['n3-quorum'] = K.t('Majorité : {n} nœud(s) sur 3 se voient ; un nœud seul gèle ses écritures et lâche ses adresses.', { n: 1 + N.filter((n) => !n.moi && n.vivant).length });
    t['c3-mg'] = a.mgmt_net || '';
    t['c3-rp-net'] = a.rep_net || '';
    t['c3-rp'] = 'non routé';
    t['c3-st'] = reseau(a.vip);
    t['surv3'] = K.t('Surveillance par deux chemins entre les trois nœuds : la réplication ({r}) et le management ({m}).', { r: moi.repIf || '?', m: moi.mgmtIf || '?' });
    t['t-setup'] = 'Raccordement'; t['t-setup2'] = 'cluster ' + a.cluster;
    const morts = N.filter((n) => !n.vivant), maints = N.filter((n) => n.vivant && n.maint);
    const qui = RES3.map(([r, L]) => L + ' → ' + ((porteur(r) || {}).nom || K.t('personne'))).join(', ');
    const expl = morts.length > 1 ? ['ko', 'Deux nœuds injoignables', K.t('{m} est seul : sans majorité il ne sert rien (écritures gelées, adresses lâchées) plutôt que de risquer des données divergentes. Il reprend dès qu\'un autre nœud revient.', { m: moi.nom }) + ' ' + qui + '.']
      : morts.length ? ['ko', K.t('{n} injoignable', { n: morts[0].nom }), K.t('Plus de nouvelles de {n} ni par la réplication ni par le management.', { n: morts[0].nom }) + ' '
        + K.t('Les deux autres nœuds ont la majorité : son voisin reprend ses données s\'il en a la copie à jour.') + ' ' + qui + '.']
      : maints.length ? ['warn', K.t('Maintenance de {n}', { n: maints.map((n) => n.nom).join(' ' + K.t('et') + ' ') }), K.t('Ses données sont servies par son voisin. Au retour, seules les données modifiées lui sont recopiées, puis ses données lui reviennent toutes seules.') + ' ' + qui + '.']
      : cp3.length ? ['warn', K.t('Copie coupée : {l}', { l: cp3.join(', ') }), K.t('Chaque nœud garde ce qu\'il sert ({q}) et retient ce qui change ; resynchronisation automatique au retour du lien.', { q: qui })]
      : sync3.length ? ['warn', K.t('Resynchronisation {p}', { p: sync3.join(', ') }), K.t('Les copies se remettent à jour ; tant qu\'une copie n\'est pas à jour, son nœud ne peut pas reprendre ces données.') + ' ' + qui + '.']
      : ['ok', 'Tout va bien', K.t('Chaque nœud sert ses données ({l}). Chaque écriture est copiée sur le nœud voisin avant d\'être confirmée ; les trois se surveillent.',
        { l: RES3.map(([r, L]) => L + ' ' + sansPrefixe(a.vips[r]) + ' → ' + ((porteur(r) || {}).nom || '?')).join(', ') })];
    // raccordement : stockage en VLAN sur le port du management (vst), management en VLAN sur le port du stockage
    // (vmg), sinon ports séparés ; d'après les interfaces de ce nœud (« lien.numéro » = VLAN créé par kstore)
    const lien = (i) => String(i || '').split('.')[0];
    const varN3 = a.iface === a.mgmt_iface ? 'vst'
      : a.iface && a.iface.includes('.') && lien(a.iface) === lien(a.mgmt_iface) ? 'vst'
      : a.mgmt_iface && a.mgmt_iface.includes('.') && lien(a.mgmt_iface) === lien(a.iface) ? 'vmg' : 'port';
    const hl = {};
    N.forEach((n) => { if (n.mgmt) hl['c3-nom-' + n.x] = hl['s3-nom-' + n.x] = 'https://' + n.mgmt + '/'; });
    const nc = N.filter((n) => n.coupe);
    const expl2 = nc.length ? ['warn', K.t('Maintenance de {n}', { n: nc.map((n) => n.nom).join(' ' + K.t('et') + ' ') }),
      K.t('{n} en maintenance — réplication et lien HA coupés volontairement. Ses données sont servies par son voisin ; à la sortie : lien HA d\'abord, resynchronisation ensuite, puis retour de ses données.', { n: nc.map((n) => n.nom).join(' ' + K.t('et') + ' ') }) + ' ' + qui + '.'] : expl;
    return avecEtapes(K.haSchema({ etat: 'ok', mode: 'n3', var: varN3, expl: expl2, t, c, p3, cp3, sync3, s3, down3, actif: 'a', hb: 'ok', cp: 'ok', h: hl }), st);
  }

  /* Étapes de la dernière entrée / sortie de maintenance (demande du 2026-12-24) : affichées sous les deux
     schémas tant que la procédure tourne, a échoué ou que le nœud est en maintenance. */
  const ETAPE = {
    entree: { bascule: 'Bascule des données vers l\'autre nœud', replication: 'Réplication coupée proprement', lien: 'Lien HA coupé proprement' },
    sortie: { lien: 'Lien HA rétabli et cohérence vérifiée', synchro: 'Resynchronisation jusqu\'à UpToDate/UpToDate', activation: 'Nœud remis en service' },
    arret: { services: 'Services du cluster arrêtés' },
    reprise: { reprise: 'Cluster remis en service par ce nœud' },
  };
  const SENS = { entree: 'Entrée en maintenance', sortie: 'Sortie de maintenance', arret: 'Arrêt du cluster', reprise: 'Remise en service du cluster' };
  const ETAT_ETAPE = { attente: ['à faire', 'off'], encours: ['en cours', 'warn'], fait: ['fait', 'ok'], echec: ['échec', 'ko'] };
  function avecEtapes(el, st) {
    const a = st.agent, pr = (st.daemon || {}).proc || {};
    if (!pr.sens || !(pr.etapes || []).length) return el;
    const recent = !pr.fin || pr.erreur || a.maintenance || Date.now() / 1000 - pr.fin < 120;
    if (!recent) return el;
    const hm = (t) => (t ? new Date(t * 1000).toLocaleTimeString(K.locale()) : '');
    const bloc = () => h('div', { class: 'ha-etapes' + (pr.erreur ? ' ko' : pr.fin ? ' ok' : ' warn') },
      h('b', {}, K.t(SENS[pr.sens] || pr.sens) + ' — ' + a.node + (pr.fin ? (pr.erreur ? ' — ' + K.t('échec') : ' — ' + K.t('terminée')) : ' — ' + K.t('en cours'))),
      h('ol', {}, ...(pr.etapes || []).map((e) => {
        const [lib, cl] = ETAT_ETAPE[e.etat] || [e.etat, 'off'];
        return h('li', { class: 'et-' + cl }, h('span', { class: 'pt-' + cl }),
          h('span', { class: 'et-lib' }, K.t(((ETAPE[pr.sens] || {})[e.id]) || e.id)),
          h('span', { class: 'et-etat' }, K.t(lib) + (e.t ? ' · ' + hm(e.t) : '')),
          e.detail ? h('span', { class: 'et-detail mono' }, e.detail) : null);
      })));
    el.querySelectorAll('.explication').forEach((b) => b.parentNode.insertBefore(bloc(), b));
    return el;
  }

  /* Ce kstore est le témoin d'un ou plusieurs clusters actif / actif : nœuds vus, dernier contact, retrait. */
  function carteTemoin(w) {
    const lignes = [];
    Object.entries(w.clusters || {}).forEach(([cl, x]) => Object.keys(x.nodes).forEach((n) => lignes.push({ cl, n, vu: x.nodes[n], ip: x.adresses[n] })));
    const retirer = (cl) => K.confirmDanger(K.t('Retirer le témoin du cluster {c}', { c: cl }), 'Le cluster perd son 3e vote : une panne d\'un nœud ne serait plus reprise automatiquement.', cl,
      async () => { await K.del('/api/ha/temoin/' + encodeURIComponent(cl)); K.refresh(); });
    const carte = K.card(K.t('Témoin — service {s}, UDP {p}', { s: w.service || '?', p: w.port }), K.table([
      { label: 'Cluster', key: 'cl' }, { label: 'Nœud', key: 'n' }, { label: 'Adresse', render: (e) => mono(e.ip || '—') },
      { label: 'Dernier contact', render: (e) => (e.vu === null ? K.badge('jamais', 'warn') : e.vu < 5 ? K.badge(K.t('il y a {n} s', { n: e.vu }), 'ok') : K.badge(K.t('il y a {n} s', { n: e.vu }), 'danger')) },
      { label: '', render: (e, i) => (K.can('admin') && lignes.findIndex((x) => x.cl === e.cl) === lignes.indexOf(e) ? K.btn('Retirer', () => retirer(e.cl), 'btn-ghost btn-sm', {}, 'trash-2') : h('span')) }],
    lignes, { compact: true, empty: 'Aucun cluster.' }), null, 'eye');
    carte.style.marginBottom = '16px';   // écart avec le schéma qui suit (propriété CSSOM, admise par la CSP)
    return carte;
  }

  /* Cluster actif / passif existant → actif / actif : 2e disque (effacé), adresse B, témoin. Sur les deux nœuds. */
  function versActifActif(a, disks) {
    const libres = disks.filter((x) => x.byid && !x.os && x.empty !== false);
    if (!libres.length) { K.toast('Aucun disque libre : il faut un 2e disque vierge, de même taille sur les deux nœuds.', 'warn', 8000); return; }
    K.wizard({
      title: 'Passer en actif / actif', icon: 'split', tone: 'system', ctx: { vip_b: '', temoin: '' },
      steps: [
        { title: 'Adresses', lead: K.t('Les données actuelles (A, adresse {ip}) restent sur le nœud qui les sert. Un 2e ensemble (B) est créé, servi par l\'autre nœud sur sa propre adresse. Même saisie sur les deux nœuds.', { ip: a.vip }), render: (c) => {
          c._vb = K.input({ value: c.vip_b, placeholder: '10.0.30.31', spellcheck: 'false' });
          c._tm = K.input({ value: c.temoin, placeholder: '10.0.0.33', spellcheck: 'false' });
          return K.form(K.field('Adresse B', c._vb, K.t('Dans le réseau de stockage de {ip}.', { ip: a.vip })),
            K.field('Adresse du témoin', c._tm, 'Adresse de management d\'un 3e kstore, configuré ensuite en « Témoin » avec le jeton d\'appairage.'));
        }, collect: (c, back) => {
          c.vip_b = c._vb.value.trim(); c.temoin = c._tm.value.trim();
          if (back) return;
          if (!IPV4.test(c.vip_b) || !dansReseau(c.vip_b, a.vip)) return K.t('Adresse B : IPv4 du réseau de {r} attendue.', { r: reseau(a.vip) });
          if (!IPV4.test(c.temoin)) return 'Adresse du témoin : IPv4 attendue.';
        } },
        { title: 'Disque B', lead: 'Disque vierge dédié aux données B, de même taille que celui du partenaire. Son contenu sera effacé.', render: (c) => {
          c._d = K.choices(libres.map((x) => ({ value: x.byid, icon: 'hard-drive', tone: 'disks', title: x.name + ' — ' + K.bytes(x.size), text: x.byid })), c.disk_b || libres[0].byid);
          return c._d;
        }, collect: (c) => { c.disk_b = c._d.val(); } },
        { title: 'Récapitulatif', lead: 'Les données A ne sont pas touchées ; le disque B est effacé.', render: (c) => K.summary([
          ['Données A', h('span', {}, mono(a.vip), ' — restent sur ', a.role === 'active' ? a.node : a.peer)],
          ['Données B', h('span', {}, mono(c.vip_b + '/' + a.vip.split('/')[1]), ' — servies par ', a.role === 'active' ? a.peer : a.node)],
          ['Témoin', mono(c.temoin + ':7796')], ['Disque B (effacé)', mono(c.disk_b)]]) }],
      finish: [{ label: 'Passer en actif / actif', kind: 'btn-danger-fill', icon: 'split', action: (c) => {
        const dk = c.disk_b.split('/').pop();
        K.confirmDanger(K.t('Effacer {d}', { d: dk }), 'Toutes les données de ce disque seront perdues.', dk, async (_n, totp) => {
          const r = await K.post('/api/ha/actif-actif', { params: { disk_b: c.disk_b, vip_b: c.vip_b, temoin: c.temoin }, confirm: [c.disk_b], totp: totp || undefined });
          await K.watchJob(r.job, 'Actif / actif', { icon: 'split' });
          K.refresh();
        });
        return false;
      } }],
    });
  }

  /* Maintenance par étapes (2026-12-24) : entrée / sortie (la procédure tourne dans le démon, ses étapes s'affichent
     sous les schémas), « Arrêter le cluster » sur le dernier nœud en service quand tous les autres sont en
     maintenance (bug 6). */
  function boutonsMaint(a, d) {
    const out = [];
    if (d.en_cours) return [K.btn('Procédure en cours…', () => {}, '', { disabled: true }, 'hourglass')];
    const autres = a.mode === 'n3' ? (a.nodes || []).map((n) => n.name).filter((n) => n !== a.node) : [a.peer];
    const tousCoupes = autres.length && autres.every((n) => (a.pairs_coupes || []).includes(n));
    if (a.maintenance) {
      out.push(K.btn(a.arret ? 'Remettre le cluster en service' : 'Sortir de maintenance', async () => {
        await K.post('/api/ha/maintenance', { on: false });
        K.toast(a.arret ? 'Remise en service du cluster lancée.' : 'Sortie de maintenance lancée : lien HA, resynchronisation, puis remise en service (étapes sous le schéma).', 'ok', 8000);
        K.refresh();
      }, 'btn-primary', {}, 'circle-check'));
    } else if (tousCoupes) {
      out.push(K.btn('Arrêter le cluster', () => K.confirmDanger(K.t('Arrêter le cluster {c}', { c: a.cluster }),
        K.t('{n} est le dernier nœud en service : il cesse de servir les données (adresses, partages, cibles), puis peut être éteint. Au redémarrage, « Remettre le cluster en service » sur {n} d\'abord, puis sortir les autres nœuds de maintenance.', { n: a.node }), a.cluster,
        async (c, totp) => { await K.post('/api/ha/arret', { confirm: c, totp }); K.toast('Arrêt du cluster lancé.', 'warn', 8000); K.refresh(); }), 'btn-danger', {}, 'power'));
    } else {
      out.push(K.btn('Mettre en maintenance', async () => {
        await K.post('/api/ha/maintenance', { on: true });
        K.toast('Mise en maintenance lancée : bascule, réplication coupée, lien HA coupé (étapes sous le schéma).', 'ok', 8000);
        K.refresh();
      }, 'btn-primary', {}, 'circle-pause'));
    }
    return out;
  }
  function notesMaint(el, a, d) {
    if (a.coupe_lien) el.append(K.note('Ce nœud est en maintenance : réplication et lien HA coupés volontairement. Il peut être mis à jour, redémarré ou éteint sans effet sur le cluster ; « Sortir de maintenance » rétablit d\'abord le lien HA, resynchronise ensuite, puis seulement le remet en service.', 'info'));
    else if (a.arret) el.append(K.note('Cluster arrêté : ce nœud ne sert plus rien et peut être éteint. Ses copies sont les plus récentes : au redémarrage, « Remettre le cluster en service » ici d\'abord.', 'warn'));
    (a.pairs_coupes || []).forEach((n) => el.append(K.note(K.t('{n} en maintenance — réplication et lien HA coupés volontairement : ce nœud sert seul ; aucune bascule, aucune alerte à son sujet jusqu\'à sa sortie de maintenance.', { n }), 'info')));
    // bug 7 : réplication arrêtée sur un nœud en maintenance sans coupure voulue (procédure interrompue)
    const cs = Object.values(a.ressources || { kha: { drbd: a.drbd } }).map((x) => (x.drbd || {}).cs);
    if (a.maintenance && !a.coupe_repl && !a.arret && !d.en_cours && cs.some((x) => x && x !== 'Connected' && !/Sync/.test(x)))
      el.append(K.note(K.t('Réplication arrêtée ({cs}) sur ce nœud en maintenance, sans coupure voulue : « Sortir de maintenance » la reprend (resynchronisation) avant de remettre le nœud en service.', { cs: cs.join(', ') }), 'warn'));
    const pr = d.proc || {};
    if (pr.erreur && !d.en_cours) el.append(K.note(K.t('{s} : échec — {e}', { s: K.t(SENS[pr.sens] || pr.sens), e: pr.erreur }), 'danger'));
  }

  // nœud en maintenance : mettre à jour, redémarrer, éteindre (refusés par l'API hors maintenance), 2026-12-20
  function actionsMaint(a) {
    if (!a.maintenance || !K.can('admin')) return [];
    return [
      K.btn('Mettre à jour', () => K.modal(K.t('Mettre à jour {n}', { n: a.node }), K.note('Tous les paquets disponibles (apt) sont installés sur ce nœud en maintenance. Redémarrez-le ensuite si le noyau a changé.', 'info'),
        [{ label: 'Annuler' }, { label: 'Mettre à jour', kind: 'btn-primary', icon: 'download', action: async () => {
          const r = await K.post('/api/ha/noeud', { action: 'update' });
          K.watchJob(r.job, K.t('Mise à jour de {n}', { n: a.node }), { icon: 'download' });
        } }], { icon: 'download' }), '', {}, 'download'),
      K.btn('Redémarrer', () => K.confirmDanger(K.t('Redémarrer {n}', { n: a.node }), K.t('Ce nœud est en maintenance : ses données sont servies par {p}. Il revient en maintenance après le redémarrage.', { p: a.mode === 'n3' ? K.t('son voisin') : a.peer }), a.node,
        async (c, totp) => { await K.post('/api/ha/noeud', { action: 'reboot', confirm: c, totp }); K.toast('Redémarrage demandé.', 'warn', 15000); }), '', {}, 'rotate-ccw'),
      K.btn('Éteindre', () => K.confirmDanger(K.t('Éteindre {n}', { n: a.node }), K.t('Ce nœud est en maintenance : ses données sont servies par {p}. Il faudra le rallumer à la main (console, iDRAC, hyperviseur).', { p: a.mode === 'n3' ? K.t('son voisin') : a.peer }), a.node,
        async (c, totp) => { await K.post('/api/ha/noeud', { action: 'poweroff', confirm: c, totp }); K.toast('Arrêt demandé.', 'warn', 15000); }), 'btn-danger', {}, 'power'),
    ];
  }

  // retirer un nœud (perdu ou en maintenance) et préparer son remplaçant : jeton à coller sur la machine neuve
  function remplacer(a, d) {
    const n3 = a.mode === 'n3';
    const cands = n3 ? (a.nodes || []).filter((x) => x.name !== a.node && (!(d.peers_alive || {})[x.name] || ((d.peers || {})[x.name] || {}).maint)).map((x) => x.name)
      : (!d.peer_alive || (d.peer || {}).maint ? [a.peer] : []);
    if (!cands.length) { K.toast('Aucun nœud à retirer : un nœud se retire quand il est perdu (injoignable) ou en maintenance.', 'warn', 8000); return; }
    K.wizard({
      title: 'Remplacer un nœud', icon: 'git-compare-arrows', tone: 'system', ctx: { old: cands[0], name: '', host: '', rep_ip: '', mgmt_ip: '' },
      steps: [
        { title: 'Remplaçant', lead: K.t('Le nœud retiré sort du cluster ; une machine kstore neuve prend sa place et reçoit une copie complète de ses données. À faire sur {q}, avec les mêmes valeurs.', { q: K.t(n3 ? 'chacun des deux nœuds restants' : 'ce nœud') }), render: (c) => {
          c._o = K.choices(cands.map((x) => ({ value: x, icon: 'server', tone: 'system', title: x, text: n3 ? 'nœud retiré' : 'partenaire retiré' })), c.old);
          c._n = K.input({ value: c.name, placeholder: 'kstore-01d', spellcheck: 'false' });
          c._r = K.input({ value: c.rep_ip, placeholder: n3 ? '10.0.21.184' : '10.0.20.33', spellcheck: 'false' });
          c._m = K.input({ value: c.mgmt_ip, placeholder: '10.0.0.184', spellcheck: 'false' });
          return h('div', {}, c._o, K.form(K.field('Nom du remplaçant', c._n, 'Son nom système (page Système) : il doit être le même.'),
            K.field('Adresse de réplication', c._r, 'Dans le réseau de réplication, configurée sur le remplaçant.'),
            K.field('Adresse de management', c._m, 'Adresse de son interface d\'administration.')));
        }, collect: (c, back) => {
          c.old = c._o.val(); c.name = c._n.value.trim(); c.rep_ip = c._r.value.trim(); c.mgmt_ip = c._m.value.trim();
          if (back) return;
          if (!/^[a-z0-9][a-z0-9-]{0,30}$/.test(c.name)) return 'Nom : minuscules, chiffres, tirets.';
          if (!IPV4.test(c.rep_ip) || !IPV4.test(c.mgmt_ip)) return 'Adresses : IPv4 attendues.';
        } },
        { title: 'Récapitulatif', lead: K.t('Les données restent servies par {q} pendant toute l\'opération.', { q: n3 ? K.t('les nœuds restants') : a.node }), render: (c) => h('div', {}, K.summary([
          ['Retiré', mono(c.old)], ['Remplaçant', mono(c.name)], ['Réplication', mono(c.rep_ip)], ['Management', mono(c.mgmt_ip)]]),
          K.note(K.t('Ensuite, sur la machine neuve : Haute disponibilité → Configurer → Rejoindre, avec le jeton affiché ici. Elle reçoit une copie complète, puis reprend ses données toutes seules.') + (a.mode === 'aa' ? ' ' + K.t('Recollez aussi ce jeton sur le témoin (rôle Témoin) : il doit connaître le nouveau nœud.') : ''), 'info')) }],
      finish: [{ label: 'Retirer et remplacer', kind: 'btn-danger-fill', icon: 'git-compare-arrows', action: (c) => {
        K.confirmDanger(K.t('Retirer {n} du cluster', { n: c.old }), K.t('{n} ne pourra plus revenir tel quel : seule une machine qui rejoint avec le nouveau jeton reprend sa place.', { n: c.old }), c.old, async (_n, totp) => {
          const params = { old: c.old, name: c.name, host: c.name, rep_ip: c.rep_ip, mgmt_ip: c.mgmt_ip };
          const r = await K.post('/api/ha/remplacer', { params, totp: totp || undefined });
          K.modal('Jeton du remplaçant', h('div', {}, K.note(K.t('À coller sur {n} (« Rejoindre un cluster »). Il contient la clé partagée du cluster.', { n: c.name }), 'warn'), h('pre', { class: 'joblog mono' }, r.jeton)), [{ label: 'Fermer' }], { icon: 'key-round' });
          K.refresh();
        });
        return false;
      } }],
    });
  }

  /* Réglages de performance de la réplication DRBD (persistants, recopiés sur le pair, appliqués à chaud). */
  const DRBD_LIB = [
    ['resync_rate_mib', 'resync-rate', 'Débit de départ de la resynchronisation (Mo/s).'],
    ['c_plan_ahead', 'c-plan-ahead', 'Régulateur dynamique, en dixièmes de seconde ; 0 = débit fixe (resync-rate).'],
    ['c_fill_target_mib', 'c-fill-target', 'Données en vol visées par le régulateur (Mo).'],
    ['c_min_rate_mib', 'c-min-rate', 'Débit minimal garanti à la resynchronisation pendant les écritures des clients (Mo/s).'],
    ['c_max_rate_mib', 'c-max-rate', 'Plafond de la resynchronisation (Mo/s).'],
    ['max_buffers', 'max-buffers', 'Tampons de réception (pages de 4 Kio).'],
    ['max_epoch_size', 'max-epoch-size', 'Écritures entre deux barrières.'],
    ['sndbuf_kib', 'sndbuf-size', 'Tampon d\'envoi TCP (Kio) ; 0 = automatique.'],
    ['rcvbuf_kib', 'rcvbuf-size', 'Tampon de réception TCP (Kio) ; 0 = automatique.'],
  ];
  async function reglagesDrbd() {
    const r = await K.get('/api/ha/drbd');
    const inp = {};
    const champs = DRBD_LIB.map(([k, nom, aide]) => {
      inp[k] = K.input({ type: 'number', min: r.bornes[k][0], max: r.bornes[k][1], step: 1, value: r.reglages[k], 'aria-label': nom });
      return K.field(h('code', {}, nom), inp[k], K.t(aide) + ' ' + K.t('Défaut {d}, de {a} à {b}.', { d: r.defauts[k], a: r.bornes[k][0], b: r.bornes[k][1] }));
    });
    const enService = Object.entries(r.actuels || {}).map(([res, v]) => h('div', {}, h('b', {}, res), ' : ',
      h('code', {}, DRBD_LIB.map(([k, nom]) => nom + ' ' + (v[k] || '—')).join(' ; '))));
    const body = h('div', {}, K.note('Valeurs communes au cluster : enregistrées sur ce nœud, recopiées sur le pair avec la configuration et appliquées à chaud (drbdadm adjust), sans coupure. Elles restent après un redémarrage.'),
      h('div', { class: 'form' }, ...champs),
      enService.length ? K.dsection('En service (drbdsetup show)', 'activity', h('div', { class: 'mono' }, ...enService)) : null);
    K.modal('Réglages de la réplication', body, [
      { label: 'Valeurs par défaut', kind: 'btn-ghost', left: true, action: () => { for (const [k] of DRBD_LIB) inp[k].value = r.defauts[k]; return true; } },
      { label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Enregistrer et appliquer', kind: 'btn-primary', icon: 'check', action: async () => {
        const reglages = {};
        for (const [k] of DRBD_LIB) reglages[k] = parseInt(inp[k].value, 10);
        await K.put('/api/ha/drbd', { reglages });
        K.toast('Réglages de la réplication appliqués.', 'ok');
      } }], { icon: 'gauge', wide: true });
  }
  const btnDrbd = () => K.btn('Réglages de la réplication', () => reglagesDrbd().catch(K.err), '', {}, 'gauge');

  // schéma illustré du cluster (généré par tools/docs/schema-ha.py → pages/ha-schema.js) : même élément d'un
  // rafraîchissement à l'autre (5 s), la situation choisie (maintenance, panne…) reste affichée (2026-12-20)
  const schema = () => (K._haSchemaEl = K._haSchemaEl || K.haSchema());

  K.pages.ha = {
    title: 'Haute disponibilité',
    async render(el) {
      const st = await K.get('/api/ha');
      if (!st.agent.enabled) {
        const [disks, net, hote, agg] = await Promise.all([K.get('/api/disks'), K.get('/api/network'), K.get('/api/host').catch(() => ({})),
          K.get('/api/agregat').catch(() => null)]);
        const w = st.agent.temoin;
        if (w) {
          // ce kstore est le témoin d'un cluster actif / actif : il ne stocke rien, il départage les deux nœuds
          const cls = Object.keys(w.clusters || {});
          el.append(K.pageHead(K.t(cls.length > 1 ? 'Témoin des clusters {c}' : 'Témoin du cluster {c}', { c: cls.join(', ') }),
            'Ce kstore départage les deux nœuds d\'un cluster actif / actif : il leur dit depuis combien de temps il a vu l\'autre. Il ne stocke aucune donnée du cluster.',
            K.can('admin') ? [K.btn('Ajouter un cluster', () => setupWizard(disks, net.interfaces, null, 'temoin', hote.hostname), 'btn-primary', {}, 'plus')] : [],
            { icon: 'eye' }), carteTemoin(w));
          const sc = schema(); el.append(sc);
          const b = sc.querySelector('.hs-btn[data-mode="aa"]'); if (b && b.getAttribute('aria-pressed') !== 'true') b.click();
          clearTimeout(K._haT);
          K._haT = setTimeout(() => { if (K.cur === 'ha') K.refresh(); }, 5000);
          return;
        }
        K._haLocal = st.agent.stockage_local || [];
        el.append(K.pageHead('Haute disponibilité', 'Deux nœuds kstore (actif / passif, ou actif / actif avec témoin) ou trois nœuds sans témoin, disques de données répliqués en synchrone.'),
          K.empty('split', 'Haute disponibilité non configurée',
            'Actif / passif : le nœud actif sert NFS, SMB, iSCSI et NVMe/TCP sur l\'adresse IP du cluster (VIP), dans le réseau de stockage ; le passif garde une copie synchrone par le lien de réplication. Bascule automatique si l\'actif ne répond plus pendant 5 s ni sur la réplication ni sur le management ; mode maintenance pour les interventions.',
            K.can('admin') ? K.btn('Configurer', () => setupWizard(disks, net.interfaces, null, null, hote.hostname, agg), 'btn-primary', {}, 'settings') : null));
        if (K._haLocal.length) el.append(K.note(K.t('Stockage local hors du disque répliqué : {l}. Un cluster ne sert que le disque répliqué ; l\'autre nœud ne pourrait pas reprendre ces données. Supprimer ces objets (page Stockage) avant de créer ou de rejoindre un cluster.', { l: K._haLocal.join(', ') }), 'warn'));
        el.append(schema());
        return;
      }
      const a = st.agent, d = st.daemon || {};
      const admin = K.can('admin');
      const actions = [];
      if (a.mode === 'n3') {
        // 3 nœuds : maintenance = confier ses données au voisin ; pas de « Basculer » (chaque nœud sert les siennes)
        if (admin) actions.push(...boutonsMaint(a, d));
        const morts = Object.entries(d.peers_alive || {}).filter(([, v]) => !v).map(([n]) => n).filter((n) => !(a.pairs_coupes || []).includes(n));
        // « Forcer » seulement pour une ressource de ce nœud que personne ne sert (dernier nœud gelé, démarrage seul)
        const servie = (r) => (a.ressources[r] || {}).role === 'active' || Object.entries(d.peers || {}).some(([n, p]) => (d.peers_alive || {})[n] && ((p.res || {})[r] || {}).role === 'active');
        const libres = Object.keys(a.ressources || {}).filter((r) => !servie(r));
        if (admin && morts.length && libres.length && !a.coupe_lien && !a.coupe_repl) actions.push(K.btn('Forcer l\'activation', () => K.confirmDanger(K.t('Forcer {n} à servir {r}', { n: a.node, r: libres.map((r) => ({ kha: 'A', khb: 'B', khc: 'C' })[r]).join(' ' + K.t('et') + ' ') }),
          K.t(morts.length > 1 ? 'À n\'utiliser que si {n} sont réellement arrêtés : sinon deux nœuds serviraient des données divergentes.' : 'À n\'utiliser que si {n} est réellement arrêté : sinon deux nœuds serviraient des données divergentes.', { n: morts.join(' ' + K.t('et') + ' ') }), a.node,
          async (_n, totp) => { await K.post('/api/ha/force', { totp: totp || undefined }); K.refresh(); }), 'btn-danger', {}, 'power'));
        if (admin) actions.push(K.btn('Modifier le réseau', async () => {
          const net = await K.get('/api/network');
          setupWizard([], net.interfaces, a);
        }, '', {}, 'network'));
        actions.push(...actionsMaint(a));
        if (admin) actions.push(K.btn('Remplacer un nœud', () => remplacer(a, d), '', {}, 'git-compare-arrows'));
        if (admin) actions.push(btnDrbd());
        if (admin) actions.push(K.btn('Jeton d\'appairage', async () => {
          const r = await K.get('/api/ha/jeton');
          K.modal('Jeton d\'appairage', h('div', {}, K.note('À coller sur les nœuds 2 et 3 (« Rejoindre un cluster »). Il contient la clé partagée du cluster.', 'warn'), h('pre', { class: 'joblog mono' }, r.jeton)), [{ label: 'Fermer' }], { icon: 'key-round' });
        }, 'btn-ghost', {}, 'key-round'));
        el.append(K.pageHead('Cluster ' + a.cluster, K.t('3 nœuds sans témoin — {n} — adresses {a}', { n: (a.nodes || []).map((n) => n.name).join(', '),
          a: RES3.map(([r, L]) => L + ' ' + sansPrefixe((a.vips || {})[r])).join(', ') }), actions, { icon: 'split' }));
        if (d.error) el.append(K.note(K.t('Démon kstore-ha : {e}', { e: K.t(d.error) }), 'danger'));
        if (d.alert) el.append(K.note(d.alert, 'warn'));
        if (d.ecart) el.append(K.note(d.ecart, 'warn'));
        notesMaint(el, a, d);
        for (const [r, x] of Object.entries(a.ressources || {}))
          if (x.incomplete) el.append(K.note(K.t('Données {l} : reprises par ce nœud mais leur configuration n\'a pas pu être appliquée en entier ; l\'adresse {ip} n\'est pas posée tant qu\'une application n\'a pas réussi.', { l: ({ kha: 'A', khb: 'B', khc: 'C' })[r], ip: x.vip }), 'danger'));
        const porteurA = ((a.ressources || {}).kha || {}).role === 'active' ? a.node
          : (Object.entries(d.peers || {}).find(([, p]) => ((p.res || {}).kha || {}).role === 'active') || [])[0];
        if (porteurA !== a.node) el.append(K.note(K.t('3 nœuds : la configuration (volumes, partages, cibles) se modifie sur le nœud qui sert les données A ({n}) ; ce nœud applique ensuite sa part en quelques secondes.',
          { n: porteurA || K.t('aucun pour l\'instant') })));
        el.append(schemaN3(st), K.card('Événements', K.table([{ label: 'Heure', render: (e) => quand(e.t) }, { label: 'Événement', key: 'msg' }],
          (d.events || []).slice().reverse(), { compact: true, empty: 'Aucun événement depuis le démarrage du démon.' }), null, 'scroll-text'));
        clearTimeout(K._haT);
        K._haT = setTimeout(() => { if (K.cur === 'ha') K.refresh(); }, d.en_cours ? 2000 : 5000);
        return;
      }
      const aa = a.mode === 'aa';
      const coupeIci = a.coupe_lien || a.coupe_repl, pairCoupe = (a.pairs_coupes || []).includes(a.peer);
      if (admin) actions.push(...boutonsMaint(a, d));
      if (admin && aa) {
        // actif / actif : chacun sert ses données ; maintenance = rendre ce qu'il sert à l'autre, pas de « Basculer »
        const libres = Object.keys(a.ressources || {}).filter((r) => a.ressources[r].role !== 'active');
        if (!d.peer_alive && !pairCoupe && !coupeIci && libres.length) actions.push(K.btn('Forcer l\'activation', () => K.confirmDanger(K.t('Forcer {n} à servir {r}', { n: a.node, r: libres.map((r) => NOM_RES[r]).join(' ' + K.t('et') + ' ') }),
          K.t('À n\'utiliser que si {p} est réellement arrêté : sinon les deux nœuds serviraient des données divergentes.', { p: a.peer }), a.node,
          async (_n, totp) => { await K.post('/api/ha/force', { totp: totp || undefined }); K.refresh(); }), 'btn-danger', {}, 'power'));
      }
      if (admin && !aa && a.role === 'active' && !pairCoupe) {
        actions.push(K.btn(['Basculer vers ', h('span', { class: 'nocase' }, a.peer)], async () => {
          await K.post('/api/ha/switchover'); K.toast(K.t('{p} est actif.', { p: a.peer }), 'ok'); K.refresh();
        }, '', {}, 'refresh-cw'));
      }
      if (admin && !aa && a.role === 'passive') {
        if (!d.peer_alive && !pairCoupe && !coupeIci) actions.push(K.btn('Forcer l\'activation', () => K.confirmDanger(K.t('Forcer l\'activation de {n}', { n: a.node }),
          K.t('À n\'utiliser que si {p} est réellement arrêté : sinon les deux nœuds serviraient des données divergentes.', { p: a.peer }), a.node,
          async (_n, totp) => { await K.post('/api/ha/force', { totp: totp || undefined }); K.refresh(); }), 'btn-danger', {}, 'power'));
      }
      if (admin) actions.push(K.btn('Modifier le réseau', async () => {
        const net = await K.get('/api/network');
        setupWizard([], net.interfaces, Object.assign({ peer_mgmt: a.peer_mgmt }, a));
      }, '', {}, 'network'));
      actions.push(...actionsMaint(a));
      if (admin) actions.push(K.btn(K.t('Remplacer {p}', { p: a.peer }), () => remplacer(a, d), '', {}, 'git-compare-arrows'));
      if (admin) actions.push(btnDrbd());
      if (admin && !aa) actions.push(K.btn('Passer en actif / actif', async () => {
        const disks = await K.get('/api/disks');
        versActifActif(a, disks);
      }, '', {}, 'split'));
      if (admin) actions.push(K.btn('Jeton d\'appairage', async () => {
        const r = await K.get('/api/ha/jeton');
        K.modal('Jeton d\'appairage', h('div', {}, K.note('À coller sur le second nœud (« Rejoindre un cluster »). Il contient la clé partagée du cluster.', 'warn'), h('pre', { class: 'joblog mono' }, r.jeton)), [{ label: 'Fermer' }], { icon: 'key-round' });
      }, 'btn-ghost', {}, 'key-round'));
      el.append(K.pageHead('Cluster ' + a.cluster, a.node + ' ↔ ' + a.peer + ' ' + (aa ? K.t('— actif / actif, adresses {a} et {b}, témoin {t}', { a: a.vip, b: a.vip_b, t: a.temoin })
        : K.t('— IP du cluster {ip}', { ip: a.vip })), actions, { icon: 'split' }));
      if (d.error) el.append(K.note(K.t('Démon kstore-ha : {e}', { e: K.t(d.error) }), 'danger'));
      notesMaint(el, a, d);
      if (a.iface === a.mgmt_iface) el.append(K.note(h('span', {}, 'Le stockage (IP du cluster) partage l\'interface de management. Séparez-les avec « Modifier le réseau », sur les deux nœuds.'), 'warn'));
      if (d.ecart) el.append(K.note(d.ecart, 'warn'));
      for (const [r, x] of Object.entries(a.ressources || {}))
        if (x.incomplete) el.append(K.note(K.t('Données {l} : reprises par ce nœud mais leur configuration n\'a pas pu être appliquée en entier ; l\'adresse {ip} n\'est pas posée tant qu\'une application (« Appliquer ») n\'a pas réussi. Voir le journal d\'audit.', { l: r === 'kha' ? 'A' : 'B', ip: x.vip }), 'danger'));
      // actif / actif : alerte d'état (témoin injoignable, lien coupé…) qui suit la situation ; seule celle d'un double
      // détenteur après une coupure reste jusqu'à l'acquittement
      if (d.alert && aa && !/deux nœuds/.test(d.alert)) el.append(K.note(d.alert, 'warn'));
      else if (d.alert) el.append(K.note(h('span', {}, d.alert, ' — les écritures reçues par le nœud qui a rendu la main pendant la coupure sont perdues. ',
        admin ? K.btn('Acquitter', async () => { await K.post('/api/ha/ack'); K.refresh(); }, 'btn-ghost', {}, 'check') : null), 'danger'));
      if (aa && a.role !== 'active') el.append(K.note(K.t('Actif / actif : la configuration (volumes, partages, cibles) se modifie sur le nœud qui sert les données A ({n}) ; ce nœud applique ensuite sa part (données B) en quelques secondes.',
        { n: (((d.peer || {}).res || {}).kha || {}).role === 'active' ? a.peer : K.t('aucun pour l\'instant') })));
      else if (!aa && a.role === 'passive') el.append(K.note('Nœud passif : la configuration (volumes, partages, cibles) se modifie sur le nœud actif et est recopiée ici.'));
      el.append(schemaReel(st), K.card('Événements', K.table([{ label: 'Heure', render: (e) => quand(e.t) }, { label: 'Événement', key: 'msg' }],
          (d.events || []).slice().reverse(), { compact: true, empty: 'Aucun événement depuis le démarrage du démon.' }), null, 'scroll-text'));
      clearTimeout(K._haT);
      K._haT = setTimeout(() => { if (K.cur === 'ha') K.refresh(); }, d.en_cours ? 2000 : 5000);
    },
  };
})();
