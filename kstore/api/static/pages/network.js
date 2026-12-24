/* kstore — réseau : interfaces physiques, bonds, bridges, VLAN, IPv4/IPv6, routes, DNS, liaison des services,
   pare-feu nftables par service. Les modifications vont dans un BROUILLON réseau (en mémoire, propre à cette page) ;
   « Essayer » l'applique à l'essai avec retour arrière automatique (120 s par défaut) tant qu'il n'est pas confirmé. */
'use strict';
(function () {
  const { h } = K;
  const ROLES = [['mgmt', 'administration'], ['storage', 'stockage'], ['replication', 'réplication']];
  const ROLE_LBL = { mgmt: 'administration', storage: 'stockage', replication: 'réplication', member: 'membre d\'agrégat' };
  const SERVICES = [['web', 'Interface web (443)', 'monitor'], ['ssh', 'SSH (22)', 'terminal'], ['smb', 'SMB (445)', 'folder-tree'],
    ['nfs', 'NFS (111, 2049, 20048…)', 'folder-tree'], ['iscsi', 'iSCSI (3260)', 'target'], ['nvme', 'NVMe/TCP (4420)', 'zap'],
    ['s3', 'S3 (HTTPS, 9000 par défaut)', 'boxes'], ['repl', 'Réception des réplications (SSH, 2222 par défaut)', 'cloud-download']];
  const KIND_ICON = { ethernet: 'ethernet-port', bond: 'merge', vlan: 'tag', bridge: 'git-merge' };
  const KIND_LBL = { ethernet: 'Ethernet', bond: 'Bond', vlan: 'VLAN 802.1Q', bridge: 'Bridge' };

  /* brouillon réseau : survit aux rafraîchissements de la page, oublié après « Essayer » ou « Abandonner » */
  let draft = null;

  const clone = (x) => structuredClone(x);
  const vlanName = (v) => v.name || (v.link + '.' + v.id);
  const speed = (m) => m ? (m >= 1000 ? K.num(m / 1000, Number.isInteger(m / 1000) ? 0 : 1) + ' Gb/s' : m + ' Mb/s') : '—';
  const routesTxt = (rs) => (rs || []).map((r) => r.to + ' via ' + r.via + (r.metric != null ? ' metric ' + r.metric : '')).join(', ');

  function parseRoutes(txt) {
    return K.lines(txt).map((r) => {
      const m = r.match(/^(\S+)\s+via\s+(\S+)(?:\s+metric\s+(\d+))?$/);
      if (!m) throw new Error('route illisible : ' + r);
      return { to: m[1], via: m[2], metric: m[3] ? +m[3] : null };
    });
  }

  /* Adressage normalisé (champs envoyés pour chaque interface, comme en 1.0). */
  function addrOf(c) {
    c = c || {};
    return { role: c.role && c.role !== 'member' ? c.role : 'mgmt', dhcp4: !!c.dhcp4, dhcp6: !!c.dhcp6, addresses: c.addresses || [],
      gateway4: c.gateway4 || null, gateway6: c.gateway6 || null, dns: c.dns || [], search: c.search || [], mtu: +c.mtu || 1500,
      routes: (c.routes || []).map((r) => ({ to: r.to, via: r.via, metric: r.metric != null ? +r.metric : null })) };
  }

  /* Bloc d'adressage commun (ethernet, bond, bridge, VLAN) : essentiel visible, IPv6/DNS/routes repliés. */
  function addrBlock(c) {
    c = c || {};
    const role = K.select(ROLES, c.role && c.role !== 'member' ? c.role : 'mgmt');
    const dhcp4 = K.check('DHCP IPv4', !!c.dhcp4);
    const dhcp6 = K.check('DHCP / SLAAC IPv6', !!c.dhcp6);
    const addr = K.input({ value: (c.addresses || []).join(', ') });
    const gw4 = K.input({ value: c.gateway4 || '' });
    const gw6 = K.input({ value: c.gateway6 || '' });
    const dns = K.input({ value: (c.dns || []).join(', ') });
    const search = K.input({ value: (c.search || []).join(', ') });
    const mtu = K.input({ type: 'number', min: 576, max: 9216, value: c.mtu || 1500 });
    const routes = K.input({ value: routesTxt(c.routes) });
    const el = h('div', { class: 'form' },
      K.row(K.field('Rôle', role, 'administration, stockage ou réplication'), K.field('MTU', mtu, '9000 = trames jumbo (iSCSI/NFS) ; tout le chemin doit suivre')),
      h('div', {}, dhcp4.el),
      K.row(K.field('Adresses statiques (CIDR)', addr, 'ex. 10.0.0.150/24, fd00::150/64 — plusieurs possibles'),
        K.field('Passerelle IPv4', gw4, 'ex. 10.0.0.254 — une seule par machine')),
      K.advanced('IPv6, DNS et routes statiques',
        h('div', {}, dhcp6.el),
        K.row(K.field('Passerelle IPv6', gw6), K.field('DNS', dns, 'séparés par des virgules')),
        K.row(K.field('Domaines de recherche', search, 'ex. exemple.lab'),
          K.field('Routes statiques', routes, '« réseau via passerelle [metric n] », séparées par des virgules ; ex. 10.98.0.0/24 via 10.99.0.254 metric 50'))));
    return { el, val: () => ({ role: role.value, dhcp4: dhcp4.input.checked, dhcp6: dhcp6.input.checked, addresses: K.lines(addr.value),
      gateway4: gw4.value.trim() || null, gateway6: gw6.value.trim() || null, dns: K.lines(dns.value), search: K.lines(search.value),
      mtu: +mtu.value, routes: parseRoutes(routes.value) }) };
  }

  function addrSummary(a) {
    return [['Rôle', ROLE_LBL[a.role] || a.role], ['Adressage', (a.dhcp4 ? 'DHCP IPv4' : 'statique') + (a.dhcp6 ? ' · DHCP/SLAAC IPv6' : '')],
      ['Adresses', a.addresses.join(', ')], ['Passerelle IPv4', a.gateway4], ['Passerelle IPv6', a.gateway6], ['DNS', a.dns.join(', ')],
      ['Recherche', a.search.join(', ')], ['Routes', routesTxt(a.routes)], ['MTU', String(a.mtu)]];
  }

  /* ------------------------------------------------------------------ brouillon */
  function baseFrom(net) {
    const phys = net.interfaces.filter((i) => i.kind === 'ethernet');
    const c = net.config;
    const eth = {};
    for (const i of phys) {
      const x = c ? (c.ethernets || []).find((e) => e.name === i.name) : { name: i.name, role: 'mgmt', dhcp4: i.dhcp, addresses: i.dhcp ? [] : i.addresses, mtu: i.mtu };
      eth[i.name] = x ? clone(x) : null;
    }
    const fw = c && c.firewall ? clone(c.firewall) : { enabled: false, rules: SERVICES.map(([k]) => ({ service: k, sources: [], interfaces: [] })) };
    return { eth, bonds: clone((c && c.bonds) || []), bridges: clone((c && c.bridges) || []), vlans: clone((c && c.vlans) || []),
      firewall: fw, web_listen: (c && c.web_listen) || null, timeout: 120, changes: [], base: null };
  }
  function ensureDraft(net) {
    if (!draft) { draft = baseFrom(net); draft.base = JSON.stringify(baseFrom(net)); }
    return draft;
  }
  function note(label) { if (!draft.changes.includes(label)) draft.changes.push(label); }
  /* Configuration complète envoyée à POST /api/network/try (format 1.0 : interfaces membres ou non configurées omises). */
  function buildConfig(d) {
    return {
      ethernets: Object.entries(d.eth).filter(([, c]) => c && c.role !== 'member').map(([name, c]) => Object.assign({ name }, addrOf(c))),
      bonds: d.bonds.map((b) => Object.assign({ name: b.name, mode: b.mode || 'active-backup', hash_policy: b.hash_policy || 'layer3+4', interfaces: b.interfaces || [] }, addrOf(b))),
      bridges: d.bridges.map((b) => Object.assign({ name: b.name, interfaces: b.interfaces || [], stp: !!b.stp }, addrOf(b))),
      vlans: d.vlans.map((v) => Object.assign({ link: v.link, id: +v.id }, addrOf(v))),
      web_listen: d.web_listen || null,
      firewall: { enabled: !!d.firewall.enabled, rules: (d.firewall.rules || []).map((r) => ({ service: r.service, sources: r.sources || [], interfaces: r.interfaces || [] })) },
    };
  }

  /* ------------------------------------------------------------------ essai en cours */
  function pendingCard(p) {
    const left = h('span', { class: 'net-count' });
    const tick = () => {
      const s = Math.max(0, p.deadline - Math.floor(Date.now() / 1000));
      left.textContent = s + ' s';
      if (s > 0 && document.body.contains(left)) setTimeout(tick, 1000);
      else if (document.body.contains(left)) setTimeout(() => K.refresh(), 4000);
    };
    setTimeout(tick, 0);
    const mg = [].concat(p.config.ethernets || [], p.config.bonds || [], p.config.bridges || [], p.config.vlans || [])
      .filter((e) => e.role === 'mgmt').flatMap((e) => e.addresses || []).map((a) => a.split('/')[0]).filter((a) => !a.includes(':'));
    const ici = location.hostname;
    return h('section', { class: 'net-trial' },
      h('div', { class: 'net-trial-head' }, h('span', { class: 'net-trial-ico' }, K.icon('hourglass')),
        h('div', { class: 'o-main' }, h('h2', {}, 'Essai réseau en cours'),
          h('div', { class: 'muted' }, 'Sans confirmation avant l\'échéance, l\'ancienne configuration (netplan, pare-feu, adresse de l\'interface web) est rétablie automatiquement.')),
        h('div', { class: 'net-left' }, h('span', { class: 'muted' }, 'retour arrière dans'), left)),
      mg.length && !mg.includes(ici) ? K.note('L\'adresse d\'administration change : ouvrir ' + mg.map((a) => 'https://' + a + '/').join(' ou ') +
        ', se reconnecter et confirmer depuis la nouvelle adresse.', 'warn') : null,
      mg.filter((a) => a !== ici).length ? h('div', { class: 'btn-row' }, mg.filter((a) => a !== ici).map((a) =>
        h('a', { class: 'btn', href: 'https://' + a + '/#/network', target: '_blank', rel: 'noopener' }, K.icon('external-link'), 'Ouvrir https://' + a + '/'))) : null,
      K.advanced('Configuration à l\'essai (JSON)', h('pre', { class: 'pre' }, JSON.stringify(p.config, null, 1))),
      K.can('admin') ? h('div', { class: 'btn-row' },
        K.btn('Confirmer la configuration', async () => { await K.post('/api/network/confirm'); K.toast('Configuration réseau confirmée.', 'ok'); K.refresh(); }, 'btn-primary btn-big', {}, 'circle-check'),
        K.btn('Revenir tout de suite', async () => { await K.post('/api/network/rollback'); K.toast('Configuration précédente rétablie.', 'ok'); K.refresh(); }, 'btn-danger btn-big', {}, 'rotate-ccw')) : null);
  }

  /* ------------------------------------------------------------------ barre du brouillon réseau */
  function draftBar(d) {
    const delay = K.input({ type: 'number', min: 30, max: 600, value: d.timeout });
    delay.addEventListener('change', () => { d.timeout = +delay.value || 120; });
    return h('section', { class: 'net-draft' }, K.icon('clipboard-list', 'ico-lg'),
      h('div', { class: 'pb-txt' }, h('div', { class: 'pb-title' }, 'Brouillon réseau : ' + K.plural(d.changes.length, 'modification') + ' — rien n\'est encore appliqué'),
        h('div', { class: 'pb-list' }, d.changes.map((c) => h('span', { class: 'pb-item' }, c))),
        K.advanced('Délai de confirmation', K.field('Délai avant retour arrière automatique (s)', delay, '30 à 600 s ; si l\'adresse d\'administration change, confirmer depuis la nouvelle adresse'))),
      h('div', { class: 'btn-row' },
        h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => { draft = null; K.refresh(); } }, K.icon('undo-2'), 'Abandonner'),
        K.btn('Essayer (retour automatique en ' + d.timeout + ' s)', async () => {
          let config;
          try { config = buildConfig(d); } catch (e) { K.err(e); return; }
          const r = await K.post('/api/network/try', { config, timeout: d.timeout });
          draft = null;
          K.toast('Essai appliqué : confirmer avant ' + K.date(r.deadline) + '.', 'warn', 9000);
          setTimeout(() => K.refresh(), 3000);
        }, 'btn-primary', {}, 'play')));
  }

  /* ------------------------------------------------------------------ dialogues d'édition */
  function editEthernet(d, name, real) {
    const c = d.eth[name];
    const on = K.check('Configurée', !!c && c.role !== 'member', {}, 'sinon : membre d\'un agrégat ou inutilisée');
    const ab = addrBlock(c && c.role !== 'member' ? c : { role: 'mgmt', mtu: real ? real.mtu : 1500 });
    const sync = () => { ab.el.hidden = !on.input.checked; };
    on.input.addEventListener('change', sync); sync();
    K.modal('Interface ' + name, h('div', { class: 'form' }, on.el, ab.el), [{ label: 'Annuler', kind: 'btn-ghost' },
      { label: 'Garder dans le brouillon', kind: 'btn-primary', icon: 'list-checks', action: () => {
        if (on.input.checked) d.eth[name] = Object.assign({ name }, ab.val());
        else d.eth[name] = c && c.role === 'member' ? c : null;
        note('interface ' + name); K.refresh();
      } }], { icon: 'ethernet-port', tone: 'network', wide: true });
  }

  function membersChecks(names, sel) {
    const box = h('div', { class: 'checks' }, names.length ? names.map((n) => h('label', { class: 'check' }, h('input', { type: 'checkbox', value: n, checked: (sel || []).includes(n) }), h('span', {}, n)))
      : h('span', { class: 'muted' }, 'aucune interface disponible'));
    box.val = () => [...box.querySelectorAll('input:checked')].map((i) => i.value);
    return box;
  }

  /* Assistant (création) ou modale (modification) pour bond, bridge, VLAN. */
  function virtualWizard(d, net, kind, cur) {
    const phys = net.interfaces.filter((i) => i.kind === 'ethernet').map((i) => i.name);
    const parents = phys.concat(d.bonds.map((b) => b.name), d.bridges.map((b) => b.name));
    const x = cur ? clone(cur) : (kind === 'bond' ? { name: 'bond' + d.bonds.length, mode: 'active-backup', hash_policy: 'layer3+4', interfaces: [], role: 'storage', mtu: 1500 }
      : kind === 'bridge' ? { name: 'br' + d.bridges.length, interfaces: [], stp: false, role: 'mgmt', mtu: 1500 }
        : { link: parents[0] || '', id: '', role: 'storage', mtu: 1500 });
    let ab = null;
    const step1 = {
      title: kind === 'vlan' ? 'Parent et identifiant' : 'Nom et membres',
      lead: kind === 'bond' ? 'Agrégat de plusieurs cartes : secours (active-backup) ou LACP.' : kind === 'bridge' ? 'Pont logiciel entre interfaces.' : 'Interface étiquetée 802.1Q sur une interface parente.',
      render: (ctx) => {
        if (kind === 'bond') {
          ctx.nameI = K.input({ value: x.name, disabled: !!cur });
          ctx.mode = K.choices([{ value: 'active-backup', icon: 'shield-check', tone: 'network', title: 'active-backup', text: 'Secours : une carte active, les autres en attente. Aucun réglage côté commutateur.' },
            { value: '802.3ad', icon: 'merge', tone: 'network', title: 'LACP 802.3ad', text: 'Agrégation de débit ; le commutateur doit être configuré en LACP.' }], x.mode, (v) => { x.mode = v; });
          ctx.members = membersChecks(phys, x.interfaces);
          ctx.hash = K.select(['layer3+4', 'layer2+3', 'layer2'], x.hash_policy || 'layer3+4');
          return h('div', { class: 'form' }, K.field('Nom', ctx.nameI, 'ex. bond0'), K.field('Mode', ctx.mode), K.field('Cartes membres', ctx.members),
            K.advanced('Options LACP', K.field('Politique de hachage', ctx.hash, 'layer3+4 répartit par flux IP/port')));
        }
        if (kind === 'bridge') {
          ctx.nameI = K.input({ value: x.name, disabled: !!cur });
          ctx.members = membersChecks(phys.concat(d.bonds.map((b) => b.name)), x.interfaces);
          ctx.stp = K.check('STP (Spanning Tree)', !!x.stp, {}, 'à activer si le pont peut créer une boucle');
          return h('div', { class: 'form' }, K.field('Nom', ctx.nameI, 'ex. br0'), K.field('Membres', ctx.members), K.advanced('Options du pont', ctx.stp.el));
        }
        ctx.link = K.select(parents, x.link);
        ctx.idI = K.input({ type: 'number', min: 1, max: 4094, value: x.id });
        return h('div', { class: 'form' }, K.row(K.field('Interface parente', ctx.link, 'carte physique, bond ou bridge'), K.field('Identifiant VLAN', ctx.idI, '1 à 4094')));
      },
      collect: (ctx, back) => {
        if (kind === 'bond') { x.name = ctx.nameI.value.trim(); x.interfaces = ctx.members.val(); x.hash_policy = ctx.hash.value; if (!back && !x.name) return 'Nom requis.'; if (!back && x.interfaces.length < 1) return 'Choisir au moins une carte.'; }
        else if (kind === 'bridge') { x.name = ctx.nameI.value.trim(); x.interfaces = ctx.members.val(); x.stp = ctx.stp.input.checked; if (!back && !x.name) return 'Nom requis.'; }
        else { x.link = ctx.link.value; x.id = +ctx.idI.value; if (!back && !(x.id >= 1 && x.id <= 4094)) return 'Identifiant VLAN entre 1 et 4094.'; }
        return undefined;
      },
    };
    const step2 = {
      title: 'Adressage', lead: 'Rôle, adresses et MTU. IPv6, DNS et routes sont dans les options repliées.',
      render: () => { ab = addrBlock(x); return ab.el; },
      collect: () => { Object.assign(x, ab.val()); return undefined; },
    };
    const label = () => kind === 'vlan' ? 'VLAN ' + vlanName(x) : kind + ' ' + x.name;
    const step3 = {
      title: 'Récapitulatif', lead: 'Ajouté au brouillon réseau : rien n\'est appliqué avant « Essayer ».',
      render: () => K.summary([['Type', KIND_LBL[kind]], kind === 'vlan' ? ['Parent', x.link] : ['Nom', x.name], kind === 'vlan' ? ['Identifiant', String(x.id)] : null,
        kind === 'bond' ? ['Mode', x.mode] : null, kind !== 'vlan' ? ['Membres', (x.interfaces || []).join(', ')] : null, kind === 'bridge' ? ['STP', x.stp ? 'oui' : 'non'] : null]
        .concat(addrSummary(addrOf(x)))),
    };
    const list = kind === 'bond' ? d.bonds : kind === 'bridge' ? d.bridges : d.vlans;
    K.wizard({
      title: (cur ? 'Modifier ' : 'Nouveau ') + (kind === 'vlan' ? 'VLAN' : kind), icon: KIND_ICON[kind], tone: 'network', steps: [step1, step2, step3],
      finish: [{ label: cur ? 'Garder dans le brouillon' : 'Ajouter au brouillon', kind: 'btn-primary', icon: 'list-checks', action: () => {
        if (kind === 'vlan') delete x.name;
        const idf = kind === 'vlan' ? (y) => y === cur : (y) => y.name === x.name;
        const i = cur ? list.indexOf(cur) : list.findIndex(idf);
        if (i >= 0) list[i] = x; else list.push(x);
        if (kind === 'bond') for (const m of x.interfaces) d.eth[m] = Object.assign({}, d.eth[m] || { name: m }, { role: 'member' });
        note(label()); K.refresh();
      } }],
    });
  }

  /* ------------------------------------------------------------------ page */
  K.pages.network = {
    title: 'Réseau',
    async render(el) {
      const net = await K.get('/api/network');
      const admin = K.can('admin');
      const editable = admin && !net.pending;
      const d = editable ? ensureDraft(net) : baseFrom(net);
      const ifs = net.interfaces;
      const phys = ifs.filter((i) => i.kind === 'ethernet');
      const up = ifs.filter((i) => i.state === 'UP').length;
      const gw = (net.routes || []).find((r) => r.to === 'default');
      el.append(K.pageHead('Réseau', 'netplan · essai avec retour arrière automatique · pare-feu nftables par service',
        editable ? [K.btn('Nouveau bond', () => virtualWizard(d, net, 'bond'), '', {}, 'merge'), K.btn('Nouveau VLAN', () => virtualWizard(d, net, 'vlan'), '', {}, 'tag'),
          K.btn('Nouveau bridge', () => virtualWizard(d, net, 'bridge'), '', {}, 'git-merge')] : null,
        { stats: [['ethernet-port', String(ifs.length), K.plural(ifs.length, 'interface').replace(/^\d+ /, '')], ['activity', String(up), 'actives'],
          ['route', gw ? gw.via : '—', 'passerelle'], ['brick-wall', d.firewall.enabled ? 'actif' : 'désactivé', 'pare-feu']] }));

      if (net.pending) el.append(pendingCard(net.pending));
      if (net.last_rollback) el.append(K.note('Dernier retour arrière automatique : ' + K.date(net.last_rollback.ts) + ' — ' + net.last_rollback.reason, 'warn'));
      if (editable && d.changes.length) el.append(draftBar(d));

      // ------------------------------------------------------------------ liste des interfaces
      const realOf = (name) => ifs.find((i) => i.name === name) || null;
      const baseCfg = net.config || {};
      const items = [];
      for (const b of d.bonds) items.push({ kind: 'bond', name: b.name, cfg: b, real: realOf(b.name), st: (baseCfg.bonds || []).some((x) => x.name === b.name) ? null : 'new' });
      for (const b of d.bridges) items.push({ kind: 'bridge', name: b.name, cfg: b, real: realOf(b.name), st: (baseCfg.bridges || []).some((x) => x.name === b.name) ? null : 'new' });
      for (const v of d.vlans) items.push({ kind: 'vlan', name: vlanName(v), cfg: v, real: realOf(vlanName(v)), st: (baseCfg.vlans || []).some((x) => vlanName(x) === vlanName(v)) ? null : 'new' });
      for (const i of ifs.filter((x) => ['bond', 'bridge', 'vlan'].includes(x.kind) && !items.some((y) => y.name === x.name))) {
        const wasCfg = [].concat(baseCfg.bonds || [], baseCfg.bridges || [], (baseCfg.vlans || []).map((v) => ({ name: vlanName(v) }))).some((x) => x.name === i.name);
        items.push({ kind: i.kind, name: i.name, cfg: null, real: i, st: wasCfg ? 'deleted' : null });
      }
      const ethItems = phys.map((i) => ({ kind: 'ethernet', name: i.name, cfg: d.eth[i.name], real: i, st: null }));
      if (draft && editable) {
        const b0 = JSON.parse(draft.base);
        for (const e of ethItems) if (JSON.stringify(b0.eth[e.name] || null) !== JSON.stringify(d.eth[e.name] || null)) e.st = 'modified';
        for (const it of items) if (!it.st && it.cfg) {
          const list = b0[it.kind === 'bond' ? 'bonds' : it.kind === 'bridge' ? 'bridges' : 'vlans'];
          const o = list.find((x) => (it.kind === 'vlan' ? vlanName(x) : x.name) === it.name);
          if (o && JSON.stringify(o) !== JSON.stringify(it.cfg)) it.st = 'modified';
        }
      }

      const statePill = (r) => !r ? K.pill('absente', 'off') : r.state === 'UP' ? K.pill(r.carrier ? speed(r.speed_mbps) : 'UP', 'ok', false)
        : r.state === 'UNKNOWN' ? K.pill('inconnu', 'warn', false) : K.pill(r.state + (r.carrier ? '' : ' · sans lien'), 'danger', false);
      const cfgTxt = (it) => {
        const c = it.cfg;
        if (!c) return it.kind === 'ethernet' ? 'non configurée' : 'hors configuration kstore';
        if (c.role === 'member') return 'membre d\'agrégat';
        return (c.dhcp4 ? 'DHCP' : (c.addresses || []).join(', ') || 'sans adresse');
      };
      const row = (it) => ({
        icon: KIND_ICON[it.kind] || 'ethernet-port', tone: 'network', name: it.name, deleted: it.st === 'deleted',
        sub: KIND_LBL[it.kind] + (it.real && it.real.mac ? ' · ' + it.real.mac : '') + (it.real && it.real.driver ? ' · ' + it.real.driver : ''),
        cols: [['Adresses', it.real && (it.real.addresses || []).length ? it.real.addresses.join(', ') : (it.real && it.real.master ? 'membre de ' + it.real.master : cfgTxt(it))],
          ['Rôle', it.cfg ? (ROLE_LBL[it.cfg.role] || it.cfg.role || '—') : '—'], ['MTU', it.real ? String(it.real.mtu) : (it.cfg ? String(it.cfg.mtu || 1500) : '—')]],
        end: [K.pendingPill(it.st), statePill(it.real)],
      });
      const detail = (it) => {
        const r = it.real, c = it.cfg;
        const acts = [];
        if (editable && it.st !== 'deleted') {
          if (it.kind === 'ethernet') acts.push(K.btn('Modifier', () => editEthernet(d, it.name, r), 'btn-primary', {}, 'pencil'));
          else if (c) {
            acts.push(K.btn('Modifier', () => virtualWizard(d, net, it.kind, c), 'btn-primary', {}, 'pencil'));
            acts.push(K.btn('Retirer', () => {
              const list = it.kind === 'bond' ? d.bonds : it.kind === 'bridge' ? d.bridges : d.vlans;
              list.splice(list.indexOf(c), 1);
              if (it.kind === 'bond') for (const m of c.interfaces || []) if (d.eth[m] && d.eth[m].role === 'member') d.eth[m] = null;
              note('retrait ' + it.name); K.refresh();
            }, 'btn-danger', {}, 'trash-2'));
          }
        }
        return {
          icon: KIND_ICON[it.kind] || 'ethernet-port', tone: 'network', title: it.name, sub: KIND_LBL[it.kind] + (c && c.role ? ' · ' + (ROLE_LBL[c.role] || c.role) : ''),
          status: [statePill(r), K.pendingPill(it.st)],
          body: [
            K.dsection('État réel', 'activity', r ? K.kv([['Lien', r.carrier ? 'présent' : 'absent'], ['État', r.state], ['Vitesse', speed(r.speed_mbps)], ['MAC', h('span', { class: 'mono' }, r.mac || '—')],
              ['MTU', String(r.mtu)], ['Adresses', h('span', { class: 'mono' }, (r.addresses || []).join(', ') || '—')], ['Obtenues par DHCP', r.dhcp ? 'oui' : 'non'],
              ['Membre de', r.master], ['Pilote', r.driver]]) : K.note('Interface absente du système : elle sera créée à l\'essai.')),
            K.dsection('Configuration' + (draft && editable ? ' (brouillon)' : ''), 'sliders-horizontal', c ? (c.role === 'member' ? K.note('Membre d\'un agrégat : l\'adressage est porté par le bond ou le bridge.')
              : K.kv([it.kind === 'bond' ? ['Mode', c.mode] : null, it.kind === 'bond' ? ['Hachage', c.hash_policy] : null, it.kind !== 'ethernet' && it.kind !== 'vlan' ? ['Membres', (c.interfaces || []).join(', ')] : null,
                it.kind === 'vlan' ? ['Parent', c.link] : null, it.kind === 'vlan' ? ['VLAN id', String(c.id)] : null, it.kind === 'bridge' ? ['STP', c.stp ? 'oui' : 'non'] : null]
                .concat(addrSummary(addrOf(c))))) : K.note(it.kind === 'ethernet' ? 'Non configurée par kstore (inutilisée).' : 'Interface hors configuration kstore.')),
          ],
          actions: acts,
        };
      };
      K.master(el, {
        groups: [
          { key: 'eth', title: 'Interfaces physiques', icon: 'ethernet-port', items: ethItems, id: (x) => x.name, cols: 3, row,
            empty: K.empty('ethernet-port', 'Aucune interface physique', 'Aucune carte réseau détectée.', null, true) },
          { key: 'virt', title: 'Agrégats, bridges et VLAN', icon: 'merge', items, id: (x) => x.kind + '-' + x.name, cols: 3, row,
            empty: K.empty('merge', 'Aucun agrégat ni VLAN', 'Un bond regroupe plusieurs cartes (secours ou LACP) ; un VLAN sépare le trafic de stockage sur une même carte.',
              editable ? [K.btn('Nouveau bond', () => virtualWizard(d, net, 'bond'), 'btn-primary', {}, 'merge'), K.btn('Nouveau VLAN', () => virtualWizard(d, net, 'vlan'), '', {}, 'tag')] : null, true) },
        ],
        detail,
        filters: [{ key: 'up', label: 'Actives', icon: 'activity', test: (x) => x.real && x.real.state === 'UP' },
          { key: 'pending', label: 'Modifiées', icon: 'clock', test: (x) => !!x.st }],
      });

      // ------------------------------------------------------------------ routes, DNS, nom d'hôte
      const grid = h('div', { class: 'grid' });
      el.append(h('div', { class: 'sep' }), grid);
      grid.append(K.card('Routes et résolution', h('div', { class: 'form' },
        K.table([{ label: 'Destination', render: (r) => h('span', { class: 'mono' }, r.to || 'default') }, { label: 'Via', render: (r) => h('span', { class: 'mono' }, r.via || '—') },
          { label: 'Interface', key: 'dev' }, { label: 'Métrique', render: (r) => r.metric != null ? String(r.metric) : '—' }], net.routes || [], { compact: true, empty: 'Aucune route.' }),
        K.kv([['DNS', (net.dns || []).join(', ')], ['Recherche', (net.search || []).join(', ')]])), null, 'route'));

      const host = await K.get('/api/host').catch(() => null);
      if (host) {
        const hn = K.input({ value: host.hostname || '', disabled: !admin });
        const ntp = K.input({ value: (host.ntp_servers || []).join(', '), disabled: !admin });
        grid.append(K.card('Nom d\'hôte et NTP', K.form(K.field('Nom d\'hôte', hn, 'minuscules, 15 caractères maximum'),
          K.field('Serveurs NTP (chrony)', ntp, 'séparés par des virgules ; vide = valeurs par défaut'),
          h('div', { class: 'inline' }, K.pill(host.ntp_synchronized ? 'heure synchronisée' : 'heure NON synchronisée', host.ntp_synchronized ? 'ok' : 'warn', 'clock'),
            admin ? K.btn('Enregistrer', async () => { await K.put('/api/host', { hostname: hn.value.trim(), ntp: K.lines(ntp.value) }); K.toast('Enregistré.', 'ok'); K.setup = null; K.refresh(); }, 'btn-primary', {}, 'save') : null)),
        null, 'server'));
      }

      // ------------------------------------------------------------------ liaison des services
      const web = K.input({ value: d.web_listen || '', disabled: !editable });
      web.addEventListener('change', () => { d.web_listen = web.value.trim() || null; note('liaison de l\'interface web'); K.refresh(); });
      el.append(h('div', { class: 'sep' }), K.card('Liaison des services', K.form(
        K.field('Interface web : adresse d\'écoute', web, 'une adresse statique configurée ci-dessus, ou vide pour toutes les adresses'),
        K.note('iSCSI : portails par cible (page iSCSI / NVMe). SMB : interfaces dans les réglages SMB, NFS : adresse d\'écoute dans les réglages NFS (page Partages). Le pare-feu ci-dessous restreint en plus chaque service par interface et par source.')),
      null, 'link'));

      // ------------------------------------------------------------------ pare-feu par service
      const fw = d.firewall;
      const fwOn = K.check('Activer le pare-feu', !!fw.enabled, { disabled: !editable }, 'tout ce qui n\'est pas autorisé ci-dessous est refusé');
      fwOn.input.addEventListener('change', () => { fw.enabled = fwOn.input.checked; note('pare-feu'); K.refresh(); });
      const rules = SERVICES.map(([k, label, icon]) => {
        const r = (fw.rules || []).find((x) => x.service === k);
        const on = K.check('', !!r, { disabled: !editable, 'aria-label': 'autoriser ' + label });
        const src = K.input({ value: r ? (r.sources || []).join(', ') : '', disabled: !editable || !r, 'aria-label': 'sources autorisées ' + label });
        const ifl = K.input({ value: r ? (r.interfaces || []).join(', ') : '', disabled: !editable || !r, 'aria-label': 'interfaces ' + label });
        const save = () => {
          fw.rules = (fw.rules || []).filter((x) => x.service !== k);
          if (on.input.checked) fw.rules.push({ service: k, sources: K.lines(src.value), interfaces: K.lines(ifl.value) });
          fw.rules.sort((a, b) => SERVICES.findIndex((s) => s[0] === a.service) - SERVICES.findIndex((s) => s[0] === b.service));
          note('pare-feu'); K.refresh();
        };
        on.input.addEventListener('change', save); src.addEventListener('change', save); ifl.addEventListener('change', save);
        return h('div', { class: 'fw-row' + (r ? '' : ' off') }, on.el, h('div', { class: 'fw-svc' }, K.tile(icon, k === 'iscsi' || k === 'nvme' ? 'block' : k === 'web' || k === 'ssh' ? 'system' : 'shares'),
          h('div', {}, h('b', {}, label), h('div', { class: 'muted' }, r ? 'autorisé' : 'refusé'))),
        K.field('Sources autorisées (CIDR)', src), K.field('Interfaces', ifl));
      });
      el.append(K.card('Pare-feu nftables par service', h('div', { class: 'form' },
        h('div', { class: 'inline' }, fwOn.el, fw.enabled ? K.pill('actif · ' + K.plural((fw.rules || []).length, 'règle'), 'ok', 'brick-wall') : K.pill('désactivé', 'warn', 'brick-wall')),
        K.note('ICMP, DHCP et les connexions établies restent autorisés. La règle « Interface web » est obligatoire quand le pare-feu est actif. Sources : réseaux CIDR séparés par des virgules (ex. 10.0.0.0/24) ; interfaces : ex. ens33, bond0 ; vide = toutes.'),
        h('div', { class: 'fw-list' }, rules),
        net.firewall ? K.advanced('Règles nftables générées (actuelles)', h('pre', { class: 'pre' }, net.firewall)) : null), null, 'brick-wall'));
      if (editable) el.append(K.note('Les modifications d\'interfaces, de liaison et de pare-feu s\'accumulent dans le brouillon réseau ; « Essayer » les applique ensemble avec retour arrière automatique.'));
    }
  };
})();
