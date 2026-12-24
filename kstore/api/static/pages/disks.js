/* kstore — disques physiques et agrégats (groupes LVM avec pool fin, RAID mdadm, pools ZFS, JBOD).
   Liste d'objets + panneau de détail ; assistant « Nouveau groupe de disques » ; effacement d'un disque (confirmation + TOTP) ;
   1.7.0 : remplacement / agrandissement, secours et cache SSD, tâches planifiées (pages/entretien.js). */
'use strict';
(function () {
  const { h } = K;

  const diskLabel = (d) => K.short(d.byid || d.path) + ' (' + d.name + ', ' + K.bytes(d.size) + ')';

  /* rôle réel d'un disque d'après l'observation */
  function roleOf(d, obs) {
    if (d.os) return { role: 'system', label: 'Système', kind: 'info', icon: 'server' };
    const id = d.byid;
    for (const vg of Object.values(obs.vgs || {})) {
      const pv = (vg.pvs || []).find((p) => p.id === id);
      if (pv) return { role: 'used', label: pv.cache_for ? 'Cache SSD · ' + pv.cache_for : 'LVM · ' + vg.name, kind: 'acc', icon: pv.cache_for ? 'zap' : 'layers', obj: vg.name };
    }
    for (const r of Object.values(obs.raids || {})) {
      if ((r.disks || []).includes(id)) return { role: 'used', label: 'RAID · ' + r.name, kind: 'acc', icon: 'layers', obj: r.name };
      if ((r.spares || []).includes(id)) return { role: 'used', label: 'RAID · ' + r.name + ' (secours)', kind: 'acc', icon: 'circle-dot', obj: r.name };
      if ((r.faulty || []).includes(id)) return { role: 'used', label: 'RAID · ' + r.name + ' (en panne)', kind: 'danger', icon: 'triangle-alert', obj: r.name };
    }
    const ROLES_ZFS = [['disks', ''], ['spares', ' (secours)'], ['cache', ' (cache SSD)'], ['log', ' (journal SSD)']];
    for (const z of Object.values(obs.zpools || {})) for (const [k, t] of ROLES_ZFS) if ((z[k] || []).includes(id)) return { role: 'used', label: 'ZFS · ' + z.name + t, kind: 'acc', icon: 'layers', obj: z.name };
    for (const v of Object.values(obs.volumes || {})) {
      if (v.backing && v.backing.disk === id) return { role: 'used', label: 'Volume · ' + v.name, kind: 'acc', icon: 'database', obj: v.name };
      if (v.backing && (v.backing.jbod || []).includes(id)) return { role: 'used', label: 'JBOD · ' + v.name, kind: 'acc', icon: 'combine', obj: v.name };
    }
    if (d.empty) return { role: 'free', label: 'Libre', kind: 'ok', icon: 'circle-check' };
    return { role: 'signature', label: 'Signature : ' + (d.fstype || d.pttype || 'partitions'), kind: 'warn', icon: 'triangle-alert' };
  }

  /* disques vides non réservés par l'état désiré (brouillon compris) */
  function freeDisks(disks, desired) {
    const used = new Set();
    for (const vg of desired.volume_groups || []) vg.pvs.forEach((p) => used.add(p));
    for (const r of desired.raids || []) r.disks.forEach((p) => used.add(p));
    for (const r of desired.raids || []) (r.spares || []).forEach((p) => used.add(p));
    for (const z of desired.zpools || []) [...z.disks, ...(z.spares || []), ...(z.cache || []), ...(z.log || [])].forEach((p) => used.add(p));
    for (const v of desired.volumes || []) { if (v.disk) used.add(v.disk); if (v.cache) used.add(v.cache); (v.jbod || []).forEach((p) => used.add(p)); }
    return disks.filter((d) => !d.os && d.byid && d.empty && !used.has(d.byid));
  }
  K.freeDisks = freeDisks;

  /* ------------------------------------------------------------------ assistant « Nouveau groupe de disques » */
  function newGroupWizard(disks, desired, preset) {
    const libres = freeDisks(disks, desired);
    const raidLibres = (desired.raids || []).filter((r) => !(desired.volume_groups || []).some((vg) => vg.pvs.includes('/dev/md/' + r.name))
      && !(desired.volumes || []).some((v) => v.md === r.name));
    const NOMS = { lvm: 'vg-data', raid: 'md-data', zfs: 'tank', jbod: 'jbod' };
    const TYPES = { lvm: 'Groupe LVM', raid: 'RAID mdadm', zfs: 'Pool ZFS', jbod: 'JBOD' };
    const JBOD = { lvm: 'groupe LVM étalé', zfs: 'pool ZFS sans redondance', mergerfs: 'mergerfs (un système de fichiers par disque)' };
    K.wizard({
      title: 'Nouveau groupe de disques', icon: 'layers', tone: 'disks',
      ctx: { type: preset || 'lvm', disks: [], name: NOMS[preset || 'lvm'], thin: true, tsize: 50, level: '1', layout: 'mirror', jbod: 'mergerfs', jfs: 'ext4' },
      steps: [
        { title: 'Type', lead: 'Comment regrouper les disques ?', render: (c) => {
          const ch = K.choices([
            { value: 'lvm', icon: 'layers', tone: 'disks', title: 'Groupe LVM', text: 'Volumes souples, pool fin et snapshots. Recommandé.' },
            { value: 'raid', icon: 'copy', tone: 'disks', title: 'RAID mdadm', text: 'Redondance matérielle logicielle (miroir, parité). Pour machine physique.' },
            { value: 'zfs', icon: 'cylinder', tone: 'disks', title: 'Pool ZFS', text: 'Sommes de contrôle, datasets, snapshots ZFS. Pour machine physique.' },
            { value: 'jbod', icon: 'combine', tone: 'disks', title: 'JBOD', text: 'Tous les disques comme un seul, capacité = somme. Aucune redondance.' }], c.type,
          (v) => { if (c.name === NOMS[c.type]) c.name = NOMS[v]; c.type = v; });
          c._ch = ch;
          return h('div', { class: 'form' }, ch, K.note('RAID et ZFS sont prévus pour les machines physiques ; ils restent utilisables en VM pour les tests.'));
        }, collect: (c) => { c.type = c._ch.val(); } },
        { title: 'Disques', lead: 'Disques entiers, vides et non utilisés.', render: (c) => {
          const box = h('div', { class: 'checks' });
          if (!libres.length && !(c.type === 'lvm' && (raidLibres.length || K.haDevs.length))) box.append(K.empty('hard-drive', 'Aucun disque libre', 'Ajouter un disque à la machine ou effacer un disque existant.', null, true));
          for (const d of libres) box.append(h('label', { class: 'check' }, h('input', { type: 'checkbox', value: d.byid, checked: c.disks.includes(d.byid) }),
            K.icon('hard-drive', 'ico-sm'), h('span', {}, diskLabel(d))));
          // disques répliqués HA : kha (actif / passif, ou données A) et khb (données B en actif / actif) détenus ici
          if (c.type === 'lvm') K.haDevs.filter(([dv]) => !(desired.volume_groups || []).some((vg) => vg.pvs.includes(dv))).forEach(([dv, lib]) =>
            box.append(h('label', { class: 'check' }, h('input', { type: 'checkbox', value: dv, checked: c.disks.includes(dv) }),
              K.icon('split', 'ico-sm'), h('span', {}, lib + ' (DRBD ' + dv + ')'))));
          if (c.type === 'lvm') for (const r of raidLibres) box.append(h('label', { class: 'check' }, h('input', { type: 'checkbox', value: '/dev/md/' + r.name, checked: c.disks.includes('/dev/md/' + r.name) }),
            K.icon('layers', 'ico-sm'), h('span', {}, 'RAID ' + r.name + ' (comme PV)')));
          c._box = box;
          return box;
        }, collect: (c, back) => {
          c.disks = [...c._box.querySelectorAll('input:checked')].map((i) => i.value);
          if (back) return;
          if (!c.disks.length) return 'Choisir au moins un disque.';
          if (c.type !== 'lvm' && ((c.type === 'raid' && c.level !== '0') || (c.type === 'zfs' && c.layout !== 'stripe')) && c.disks.length < 2) return 'Une disposition redondante demande au moins deux disques.';
          if (c.type === 'jbod' && c.disks.length < 2) return 'Un JBOD réunit au moins deux disques.';
          if (c.type === 'jbod' && c.disks.some((x) => !x.startsWith('/dev/disk/'))) return 'JBOD : disques entiers seulement.';
        } },
        { title: 'Options', lead: 'Valeurs par défaut sensées ; à ajuster si besoin.', render: (c) => {
          const name = K.input({ value: c.name, spellcheck: 'false' });
          c._name = name;
          const f = h('div', { class: 'form' }, K.field('Nom', name, 'minuscules, chiffres, tirets'));
          if (c.type === 'lvm') {
            const thin = K.check('Pool fin (thin)', c.thin, {}, 'Requis pour les snapshots et le provisionnement fin des volumes.');
            const ts = K.input({ type: 'number', min: 1, value: c.tsize });
            c._thin = thin.input; c._ts = ts;
            f.append(thin.el, K.advanced('Taille du pool fin', K.field('Taille du pool fin (Gio)', ts, 'Extension automatique à 80 % de 20 % s\'il reste de la place dans le groupe.')));
          } else if (c.type === 'raid') {
            const lv = K.select([['1', 'RAID 1 (miroir)'], ['5', 'RAID 5'], ['6', 'RAID 6'], ['10', 'RAID 10'], ['0', 'RAID 0 (sans redondance)']], c.level);
            c._lv = lv; f.append(K.field('Niveau', lv));
          } else if (c.type === 'jbod') {
            const m = K.radios('jbod', Object.entries(JBOD), c.jbod);
            const fs = K.select([['ext4', 'ext4'], ['xfs', 'XFS']], c.jfs);
            c._jm = m; c._jfs = fs;
            f.append(K.field('Méthode', m), K.field('Système de fichiers (mergerfs)', fs, 'mergerfs : un système de fichiers par disque, réunis en un seul partage de fichiers (NFS / SMB, pas de LUN). Le nom devient celui du volume.'),
              K.note('Aucune redondance. LVM étalé et ZFS sans redondance : la perte d\'un disque perd tout. mergerfs : la perte d\'un disque perd seulement les fichiers de ce disque.', 'warn'));
          } else {
            const lay = K.select([['mirror', 'miroir'], ['raidz1', 'RAID-Z1'], ['raidz2', 'RAID-Z2'], ['stripe', 'agrégat (sans redondance)']], c.layout);
            c._lay = lay; f.append(K.field('Disposition', lay));
          }
          return f;
        }, collect: (c, back) => {
          c.name = c._name.value.trim();
          if (c._thin) { c.thin = c._thin.checked; c.tsize = +c._ts.value; }
          if (c._lv) c.level = c._lv.value;
          if (c._lay) c.layout = c._lay.value;
          if (c._jm) { c.jbod = c._jm.val(); c.jfs = c._jfs.value; }
          if (!back && !/^[a-z][a-z0-9-]*$/.test(c.name)) return 'Nom invalide (minuscules, chiffres, tirets ; commence par une lettre).';
          if (!back && c.type === 'jbod' && c.jbod === 'mergerfs' && (desired.volumes || []).some((v) => v.name === c.name)) return 'Un volume porte déjà ce nom.';
        } },
        { title: 'Récapitulatif', lead: 'Rien n\'est appliqué avant l\'aperçu du plan.', render: (c) => K.summary([
          ['Type', TYPES[c.type]], ['Nom', h('b', {}, c.name)],
          ['Disques', h('div', {}, c.disks.map((x) => h('div', { class: 'mono' }, K.short(x))))],
          c.type === 'lvm' ? ['Pool fin', c.thin ? 'oui, ' + c.tsize + ' Gio' : 'non'] : null,
          c.type === 'raid' ? ['Niveau', 'RAID ' + c.level] : null,
          c.type === 'zfs' ? ['Disposition', c.layout] : null,
          c.type === 'jbod' ? ['Méthode', JBOD[c.jbod] + (c.jbod === 'mergerfs' ? ' · ' + c.jfs + ' · volume monté sous /srv/kstore/' + c.name : '')] : null,
          c.type === 'jbod' || (c.type === 'raid' && c.level === '0') || (c.type === 'zfs' && c.layout === 'stripe' && c.disks.length > 1) ? ['Redondance', h('b', {}, 'aucune')] : null]) },
      ],
      finish: K.finishPending((c, now) => K.change((d) => {
        if (c.type === 'lvm') {
          const pvs = c.disks;
          d.volume_groups.push({ name: c.name, pvs, thin_pool: c.thin ? { name: 'tp0', size_gib: c.tsize } : null });
        } else if (c.type === 'raid') d.raids.push({ name: c.name, level: c.level, disks: c.disks });
        else if (c.type === 'zfs') d.zpools.push({ name: c.name, layout: c.layout, disks: c.disks });
        else if (c.jbod === 'lvm') d.volume_groups.push({ name: c.name, pvs: c.disks, thin_pool: null });
        else if (c.jbod === 'zfs') d.zpools.push({ name: c.name, layout: 'stripe', disks: c.disks });
        else d.volumes.push({ name: c.name, jbod: c.disks, fs: c.jfs, quota: false, acl_master: 'posix', thin: false });
      }, { label: 'nouveau ' + (c.type === 'jbod' ? 'JBOD (' + JBOD[c.jbod] + ')' : TYPES[c.type].toLowerCase()) + ' ' + c.name, icon: 'layers', now })),
    });
  }

  function growPool(vg) {
    const cur = vg.thin_pool ? vg.thin_pool.size_gib : 0;
    const size = K.input({ type: 'number', min: cur + 1, value: cur + 10 });
    K.modal('Agrandir le pool fin de ' + vg.name, K.form(K.field('Nouvelle taille (Gio)', size, 'Taille actuelle : ' + cur + ' Gio. Le pool fin ne se réduit pas.')),
      [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Ajouter aux changements', kind: 'btn-primary', icon: 'list-checks', action: () => K.change((d) => {
        const g = d.volume_groups.find((x) => x.name === vg.name); g.thin_pool.size_gib = +size.value;
      }, { label: 'pool fin ' + vg.name + ' → ' + size.value + ' Gio', icon: 'layers' }) }], { icon: 'layers', tone: 'disks' });
  }

  function removeAgg(section, name, label) {
    return K.change((d) => { d[section] = d[section].filter((x) => x.name !== name); }, { label: 'suppression ' + label, icon: 'trash-2' });
  }

  async function smartModal(d) {
    const r = await K.get('/api/disks/smart?path=' + encodeURIComponent(d.path));
    const st = r.smart_status || {};
    K.modal('SMART · ' + d.name, h('div', {},
      r.error ? K.note(r.error, 'warn') : h('div', { class: 'btn-row' }, 'passed' in st ? K.pill(st.passed ? 'Contrôle SMART réussi' : 'Contrôle SMART en échec', st.passed ? 'ok' : 'danger') : K.pill('État global inconnu', 'warn'),
        r.temperature && r.temperature.current !== undefined ? K.pill(r.temperature.current + ' °C', 'info', 'thermometer') : null,
        r.power_on_time && r.power_on_time.hours !== undefined ? K.pill(r.power_on_time.hours + ' h de fonctionnement', 'info', 'clock') : null),
      h('div', { class: 'label-upper' }, 'Sortie smartctl -j -a'), h('pre', { class: 'pre' }, JSON.stringify(r, null, 1))),
    [{ label: 'Fermer' }], { wide: true, icon: 'activity', tone: 'disks' });
  }

  K.pages.disks = {
    title: 'Disques',
    async render(el) {
      const [disks, obsAll, desired, host, ha, jobs, maint, sante] = await Promise.all([K.get('/api/disks'), K.get('/api/observe'), K.state(), K.get('/api/host'),
        K.get('/api/ha').catch(() => null), K.get('/api/storage/jobs').catch(() => null), K.get('/api/storage/maintenance').catch(() => ({ ops: [] })),
        K.get('/api/storage/health').catch(() => null)]);
      const E = K.entretien;
      const ops = maint.ops || [];
      const ag = (ha && ha.agent) || {};
      K.haDevs = !ag.enabled ? [] : (ag.mode === 'aa' || ag.mode === 'n3')
        // la configuration se fait chez le porteur de A : il propose aussi les disques B (et C en 3 nœuds), appliqués
        // par le nœud qui sert chaque ressource
        ? (((ag.ressources || {}).kha || {}).role === 'active' ? (ag.mode === 'n3' ? ['kha', 'khb', 'khc'] : ['kha', 'khb']) : [])
          .map((r) => ['/dev/drbd/by-res/' + r + '/0', 'Disque répliqué haute disponibilité — données ' + ({ kha: 'A', khb: 'B', khc: 'C' })[r]])
        : ag.role === 'active' ? [['/dev/drbd/by-res/kha/0', 'Disque répliqué haute disponibilité']] : [];
      const obs = obsAll.storage || {};
      const admin = K.can('admin');
      const virt = host.virt && host.virt !== 'none';
      const libres = freeDisks(disks, desired);
      const total = disks.reduce((a, d) => a + (d.size || 0), 0);
      const wiz = (t) => newGroupWizard(disks, desired, t);

      el.append(K.pageHead(null, virt ? 'Machine virtuelle (' + host.virt + ') : SMART sans objet ; RAID et ZFS disponibles pour les tests.' : 'Disques physiques, groupes LVM, RAID mdadm et pools ZFS.',
        admin ? [K.btn('Nouvelle tâche planifiée', () => E.jobDialog(desired), '', {}, 'calendar-clock'), K.btn('Relire les disques', async () => { const r = await K.post('/api/disks/rescan'); K.toast('Disques relus : ' + (r.join(', ') || 'aucun'), 'ok'); K.refresh(); }, '', {}, 'refresh-cw'),
          K.btn('Nouveau groupe de disques', () => wiz(), 'btn-primary', {}, 'plus')] : null,
        { stats: [['hard-drive', String(disks.length), ' disques'], ['circle-check', String(libres.length), ' libres'], ['cylinder', K.bytes(total), ' au total'],
          ['layers', String((desired.volume_groups || []).length + (desired.raids || []).length + (desired.zpools || []).length), ' agrégats'],
          sante ? [sante.ok ? 'shield-check' : 'shield-alert', sante.ok ? 'sain' : String(sante.problems.filter((p) => p.severity !== 'info').length), sante.ok ? '' : ' problème(s)'] : null].filter(Boolean) }));
      if (sante && !sante.ok) el.append(K.note(sante.problems.filter((p) => p.severity !== 'info').map((p) => p.message).join(' · '), 'danger'));

      // ------------------------------------------------------------------ groupes agrégés : état désiré (brouillon) + réel
      const merge = (listKey, real) => {
        const items = (desired[listKey] || []).map((x) => ({ d: x, o: real[x.name], st: K.pendingOf(listKey, (y) => y.name, x) }));
        for (const x of K.deletedOf(listKey, (y) => y.name)) items.push({ d: x, o: real[x.name], st: 'deleted' });
        return items;
      };
      const vgs = merge('volume_groups', obs.vgs || {});
      for (const [n, o] of Object.entries(obs.vgs || {})) if (!vgs.some((x) => x.d.name === n)) vgs.push({ d: { name: n, pvs: (o.pvs || []).map((p) => p.id), thin_pool: null }, o, st: null, foreign: true });
      const raids = merge('raids', obs.raids || {});
      const pools = merge('zpools', obs.zpools || {});

      const usedBy = (d) => roleOf(d, obs);
      const aggStatus = (x) => x.st ? K.pendingPill(x.st) : x.foreign ? K.pill('système', 'info', 'server') : !x.o ? K.pill('à créer', 'pending') : null;

      K.master(el, {
        filters: [
          { key: 'free', label: 'Libres', icon: 'circle-check', test: (it, g) => g.key === 'disk' && usedBy(it).role === 'free' },
          { key: 'used', label: 'Utilisés', icon: 'layers', test: (it, g) => g.key === 'disk' && ['used', 'signature'].includes(usedBy(it).role) },
          { key: 'system', label: 'Système', icon: 'server', test: (it, g) => g.key === 'disk' && usedBy(it).role === 'system' }],
        groups: [
          { key: 'disk', title: 'Disques', icon: 'hard-drive', items: disks, id: (d) => d.name, cols: 3,
            empty: K.empty('hard-drive', 'Aucun disque détecté', 'Ajouter un disque à la machine puis « Relire les disques ».', null, true),
            row: (d) => { const r = usedBy(d); return { icon: d.os ? 'server' : 'hard-drive', tone: 'disks', name: d.name + (d.model ? ' · ' + d.model : ''),
              sub: K.short(d.byid) || d.path,
              cols: [['Taille', K.bytes(d.size)], ['Type', d.virtual ? 'virtuel' : d.media === 'sd' ? 'carte SD' : d.rotational ? 'HDD' : 'SSD'], ['Partitions', String((d.children || []).filter((c) => c.depth === 1).length)]],
              end: [K.pill(r.label, r.kind, r.icon)] }; } },
          { key: 'vg', title: 'Groupes LVM', icon: 'layers', items: vgs, id: (x) => x.d.name, cols: 3,
            actions: null,   // création par « Nouveau groupe de disques » (2026-12-20)
            empty: K.empty('layers', 'Aucun groupe LVM', 'Un groupe LVM réunit des disques et porte des volumes souples avec snapshots.', admin ? K.btn('Créer un groupe LVM', () => wiz('lvm'), 'btn-primary', {}, 'plus') : null, true),
            row: (x) => { const o = x.o || {}, tp = o.thin_pool; return { icon: 'layers', tone: 'disks', name: x.d.name, sub: K.plural((x.d.pvs || []).length, 'disque') + (x.d.thin_pool ? ' · pool fin ' + x.d.thin_pool.name : ''),
              deleted: x.st === 'deleted',
              cols: [['Taille', K.bytes(o.size)], ['Libre', K.bytes(o.free)], ['Pool fin', tp ? h('span', {}, K.bar(tp.data_percent), Math.round(tp.data_percent || 0) + ' %') : '—']],
              end: [aggStatus(x)] }; } },
          { key: 'raid', title: 'RAID mdadm', icon: 'copy', items: raids, id: (x) => x.d.name, cols: 3,
            actions: null,   // création par « Nouveau groupe de disques » (2026-12-20)
            empty: K.empty('copy', 'Aucun RAID', virt ? 'Prévu pour les machines physiques ; disponible en VM pour les tests.' : 'Miroir ou parité logicielle sur plusieurs disques.', null, true),
            row: (x) => { const o = x.o; return { icon: 'copy', tone: 'disks', name: x.d.name, sub: 'RAID ' + x.d.level + ' · ' + K.plural(x.d.disks.length, 'disque') + ((x.d.spares || []).length ? ' + ' + (x.d.spares || []).length + ' secours' : ''), deleted: x.st === 'deleted',
              cols: [['Taille', K.bytes(o && o.size)], ['Synchro', o ? (o.progress && o.progress.percent !== null && o.progress.percent !== undefined ? o.sync_action + ' ' + o.progress.percent + ' %' : (o.sync_action || 'idle')) : '—'], ['Niveau', 'RAID ' + x.d.level]],
              end: [aggStatus(x), o ? (String(o.degraded) === '0' ? K.pill('sain', 'ok') : K.pill('dégradé', 'danger')) : null] }; } },
          { key: 'zfs', title: 'Pools ZFS', icon: 'cylinder', items: pools, id: (x) => x.d.name, cols: 3,
            actions: null,   // création par « Nouveau groupe de disques » (2026-12-20)
            empty: K.empty('cylinder', 'Aucun pool ZFS', virt ? 'Prévu pour les machines physiques ; disponible en VM pour les tests.' : 'Sommes de contrôle, datasets et snapshots ZFS.', null, true),
            row: (x) => { const o = x.o; return { icon: 'cylinder', tone: 'disks', name: x.d.name, sub: (x.d.layout === 'stripe' && x.d.disks.length > 1 ? 'JBOD (stripe)' : x.d.layout) + ' · ' + K.plural(x.d.disks.length, 'disque')
              + ((x.d.spares || []).length ? ' + ' + x.d.spares.length + ' secours' : '') + ((x.d.cache || []).length || (x.d.log || []).length ? ' + SSD' : ''), deleted: x.st === 'deleted',
              cols: [['Taille', K.bytes(o && o.size)], ['Libre', K.bytes(o && o.free)], ['Disposition', x.d.layout]],
              end: [aggStatus(x), o ? K.pill(o.health, o.health === 'ONLINE' ? 'ok' : 'danger') : null] }; } },
          E.jobsGroup(desired, jobs, admin),
        ],
        detail: (it, g) => {
          if (g.key === 'job') return E.jobDetail(it, desired, jobs, admin);
          if (g.key === 'disk') {
            const d = it, r = usedBy(d);
            const kids = (d.children || []);
            return { icon: d.os ? 'server' : 'hard-drive', tone: 'disks', title: d.name, sub: K.short(d.byid) || d.path, status: [K.pill(r.label, r.kind, r.icon)],
              body: [
                K.dsection('Caractéristiques', 'info', K.kv([['Chemin', h('span', { class: 'mono' }, d.path)], ['Identifiant', h('span', { class: 'mono' }, K.short(d.byid))],
                  ['Taille', K.bytes(d.size)], ['Modèle', d.model], ['Numéro de série', d.serial ? h('span', { class: 'mono' }, d.serial) : null], ['WWN', d.wwn],
                  ['Type', d.virtual ? 'disque virtuel' : d.media === 'sd' ? 'carte SD / eMMC' : d.rotational ? 'HDD (rotatif)' : 'SSD' + (d.media === 'usb' ? ' (USB)' : '')], ['Transport', d.transport],
                  ['Signature', d.fstype || d.pttype || (d.empty ? 'aucune (vide)' : null)]])),
                K.dsection('Partitions et contenu', 'layers', kids.length ? kids.map((c) => h('div', { class: 'rel' }, K.icon(c.type === 'lvm' ? 'layers' : c.type === 'part' ? 'split' : 'box'),
                  h('div', { class: 'r-main' }, '└ '.repeat(Math.max(0, c.depth - 1)) + c.name, h('div', { class: 'r-sub' }, [c.type, c.fstype, K.bytes(c.size), (c.mountpoints || []).join(', ')].filter(Boolean).join(' · ')))))
                  : h('div', { class: 'muted' }, 'Aucune partition.')),
                K.dsection('SMART', 'activity', d.virtual ? K.note('Sans objet : disque virtuel (la machine est une VM).') : d.media === 'sd' ? K.note('Sans objet : carte SD / eMMC (pas de SMART).') : h('div', { class: 'muted' }, 'Lecture de l\'état SMART par smartctl.')),
                r.obj ? K.dsection('Utilisé par', 'link', K.rel(r.icon, r.label, null, r.label.startsWith('Volume ·') ? '#/volumes?sel=vol:' + encodeURIComponent(r.obj)
                  : '#/disks?sel=' + ({ LVM: 'vg', RAID: 'raid', ZFS: 'zfs' })[r.label.split(' ')[0]] + ':' + encodeURIComponent(r.obj))) : null],
              actions: [
                K.btn('SMART', () => smartModal(d), '', { disabled: !!d.virtual || d.media === 'sd', title: d.virtual ? 'sans objet en VM' : d.media === 'sd' ? 'sans objet sur carte SD' : '' }, 'activity'),
                admin && !d.os && !d.empty && d.byid ? K.btn('Effacer…', () => {
                  const nom = d.byid.split('/').pop();
                  K.confirmDanger('Effacer ' + d.name, 'Toutes les signatures (FS, partitions, LVM, RAID, ZFS) de ' + nom + ' seront effacées. Irréversible.', nom,
                    async (c, totp) => { await K.post('/api/disks/wipe', { byid: d.byid, confirm: c, totp }); K.toast('Disque effacé.', 'ok'); K.refresh(); });
                }, 'btn-danger', {}, 'trash-2') : null] };
          }
          const x = it, o = x.o || {};
          const pvs = (x.d.pvs || x.d.disks || []);
          const pvList = K.dsection(g.key === 'vg' ? 'Volumes physiques (PV)' : 'Disques membres', 'hard-drive', pvs.map((p) => {
            const real = (o.pvs || []).find((y) => y.id === p);
            return K.rel(p.startsWith('/dev/md/') ? 'copy' : 'hard-drive', h('span', { class: 'mono' }, K.short(p)),
              real && real.dev_size - (real.pe_start || 0) - real.size > 8 * 2 ** 20 ? '+' + K.bytes(real.dev_size - (real.pe_start || 0) - real.size) + ' non utilisés (agrandir après « Relire les disques »)' : null);
          }));
          const vols = (desired.volumes || []).filter((v) => (g.key === 'vg' && v.vg === x.d.name) || (g.key === 'zfs' && v.zpool === x.d.name) || (g.key === 'raid' && v.md === x.d.name));
          const volList = K.dsection('Volumes portés', 'database', vols.length ? vols.map((v) => K.rel(v.fs === 'none' ? 'box' : 'database', v.name, (v.fs === 'none' ? 'bloc (LUN)' : v.fs) + (v.size_gib ? ' · ' + v.size_gib + ' Gio' : ''), '#/volumes?sel=vol:' + encodeURIComponent(v.name)))
            : h('div', { class: 'muted' }, 'Aucun volume.'));
          const editable = admin && !x.foreign && x.st !== 'deleted';
          if (g.key === 'vg') {
            const tp = o.thin_pool;
            return { icon: 'layers', tone: 'disks', title: x.d.name, sub: x.foreign ? 'Groupe du système (hors kstore)' : 'Groupe LVM', status: [aggStatus(x)].filter(Boolean),
              body: [K.dsection('Capacité', 'gauge', K.kv([['Taille', K.bytes(o.size)], ['Libre', K.bytes(o.free)],
                ['Pool fin', tp ? h('span', {}, tp.name + ' · ' + K.bytes(tp.size)) : (x.d.thin_pool ? x.d.thin_pool.name + ' (à créer)' : 'aucun')],
                tp ? ['Données', h('span', {}, K.bar(tp.data_percent), Math.round(tp.data_percent || 0) + ' %')] : null,
                tp ? ['Métadonnées', h('span', {}, K.bar(tp.metadata_percent), Math.round(tp.metadata_percent || 0) + ' %')] : null])), pvList, volList],
              actions: editable ? [x.d.thin_pool ? K.btn('Agrandir le pool fin', () => growPool(x.d), '', {}, 'circle-arrow-up') : null,
                K.btn('Supprimer', () => removeAgg('volume_groups', x.d.name, 'groupe ' + x.d.name), 'btn-danger', {}, 'trash-2')] : null };
          }
          const kind = g.key === 'raid' ? 'md' : 'zfs';
          const sansRedondance = g.key === 'raid' ? x.d.level === '0' : false;
          const occupe = ops.some((op) => op.target === x.d.name && op.state === 'running');
          const tachesDe = (desired.storage_jobs || []).filter((j) => j.target === x.d.name);
          const jobsList = K.dsection('Tâches planifiées', 'calendar-clock', tachesDe.length ? tachesDe.map((j) => K.rel('calendar-clock', j.name, E.KINDS[j.kind], '#/disks?sel=job:' + encodeURIComponent(j.name)))
            : h('div', { class: 'muted' }, sansRedondance ? 'Vérification sans objet (aucune redondance) ; test SMART possible.' : 'Aucune : vérification ou scrub régulier conseillé.'));
          const entretien = editable && x.o ? [
            !sansRedondance ? K.btn('Remplacer un disque…', () => E.replaceWizard(kind, x.d, x.o, disks, desired), '', { disabled: occupe }, 'refresh-ccw') : null,
            !sansRedondance || g.key === 'zfs' ? K.btn('Agrandir (disques plus gros)…', () => E.expandWizard(kind, x.d, x.o, disks, desired), '', { disabled: occupe }, 'circle-arrow-up') : null,
            !sansRedondance ? K.btn(g.key === 'raid' ? 'Disques de secours…' : 'Secours et cache SSD…', () => E.auxDialog(kind, x.d, disks, desired), '', {}, 'circle-dot') : null,
            K.btn('Nouvelle tâche…', () => E.jobDialog(desired, null, { kind, name: x.d.name }), '', {}, 'calendar-clock')] : [];
          if (g.key === 'raid') {
            return { icon: 'copy', tone: 'disks', title: x.d.name, sub: 'RAID ' + x.d.level + ' mdadm', status: [aggStatus(x), x.o ? (String(o.degraded) === '0' ? K.pill('sain', 'ok') : K.pill('dégradé', 'danger')) : null].filter(Boolean),
              body: [K.dsection('État', 'activity', K.kv([['Périphérique', o.dev ? h('span', { class: 'mono' }, o.dev) : null], ['Taille', K.bytes(o.size)], ['Niveau', 'RAID ' + x.d.level],
                ['Synchronisation', o.sync_action || '—'], ['Membres', o.devices_count !== undefined ? String(o.devices_count) : String(x.d.disks.length)],
                o.progress && o.progress.mismatch_cnt ? ['Différences (mismatch_cnt)', String(o.progress.mismatch_cnt)] : null])),
              sansRedondance ? K.note('Aucune redondance : la perte d\'un disque perd tout le volume.', 'warn') : null,
              E.opsSection(x.d.name, ops, admin), E.syncSection('md', x.o), E.membersSection('md', x.d, x.o, disks), jobsList, volList],
              actions: editable ? entretien.concat([K.btn('Supprimer', () => removeAgg('raids', x.d.name, 'RAID ' + x.d.name), 'btn-danger', { disabled: occupe }, 'trash-2')]) : null };
          }
          return { icon: 'cylinder', tone: 'disks', title: x.d.name, sub: 'Pool ZFS · ' + x.d.layout, status: [aggStatus(x), x.o ? K.pill(o.health, o.health === 'ONLINE' ? 'ok' : 'danger') : null].filter(Boolean),
            body: [K.dsection('Capacité', 'gauge', K.kv([['Taille', K.bytes(o.size)], ['Alloué', K.bytes(o.alloc)], ['Libre', K.bytes(o.free)], ['Santé', o.health],
              o.dedupratio && o.dedupratio !== 1 ? ['Déduplication', '×' + o.dedupratio] : null, o.autoexpand ? ['Extension automatique', 'oui (autoexpand)'] : null,
              o.errors ? ['Erreurs de disques', String(o.errors)] : null])),
            x.d.layout === 'stripe' && x.d.disks.length > 1 ? K.note('Aucune redondance : la perte d\'un disque perd tout le pool.', 'warn') : null,
            E.opsSection(x.d.name, ops, admin), E.syncSection('zfs', x.o), E.membersSection('zfs', x.d, x.o, disks), jobsList, volList],
            actions: editable ? entretien.concat([K.btn('Supprimer', () => removeAgg('zpools', x.d.name, 'pool ZFS ' + x.d.name), 'btn-danger', { disabled: occupe }, 'trash-2')]) : null };
        },
      });
    }
  };
})();
