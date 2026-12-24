/* kstore — volumes (LVM, ZFS, RAID entier, disque entier, JBOD mergerfs) et quotas de dossiers (quotas projet ext4/XFS,
   projectquota ZFS) et par utilisateur. Liste d'objets + panneau de détail ; assistant « Nouveau volume » ; agrandissement
   à chaud ; 1.7.0 : compression / déduplication par volume (ZFS, VDO), quota / réservation ZFS, cache SSD lvmcache. */
'use strict';
(function () {
  const { h } = K;

  const supportLabel = (v) => v.vg ? 'LVM ' + v.vg + (v.thin ? ' (fin)' : '') + (v.vdo ? ' · VDO' : '') : v.zpool ? 'ZFS ' + v.zpool : v.md ? 'RAID ' + v.md
    : (v.jbod || []).length ? 'JBOD mergerfs · ' + K.plural(v.jbod.length, 'disque') : 'disque ' + K.short(v.disk);
  const COMPRESSIONS = [['inherit', 'héritée du pool (lz4)'], ['off', 'aucune'], ['lz4', 'lz4 (rapide)'], ['zstd', 'zstd (niveau 3)'], ['zstd-1', 'zstd-1'], ['zstd-9', 'zstd-9'], ['zstd-19', 'zstd-19 (maximale, lente)']];
  const NOTE_DEDUP = 'Déduplication ZFS : la table des blocs vit en mémoire vive (compter 1 à 5 Gio de RAM par Tio de données uniques) ; utile seulement si beaucoup de données identiques (VM clonées, sauvegardes). Ne se défait pas sur les données déjà écrites.';
  const NOTE_VDO = 'VDO (lvmvdo) : compression LZ4 et déduplication en ligne sous le système de fichiers. Environ 4 Gio de la place réelle servent à l\'index ; mémoire : ~0,5 Gio + 0,3 Gio par Tio de place réelle.';
  /* ratios et réglages de compression / déduplication d'un volume (réel) */
  function ratios(v, o) {
    if (!o) return null;
    if (o.vdo) return 'VDO · économie ' + (o.vdo.saving_percent !== null && o.vdo.saving_percent !== undefined ? o.vdo.saving_percent + ' %' : '—') + ' · ' + K.bytes(o.vdo.used) + ' / ' + K.bytes(o.vdo.pool_size) + ' réels';
    if (o.compressratio || o.dedupratio) return 'compression ×' + (o.compressratio || 1) + (o.dedupratio && o.dedupratio !== 1 ? ' · déduplication du pool ×' + o.dedupratio : '');
    return null;
  }
  const FS_LABEL = { ext4: 'ext4', xfs: 'XFS', zfs: 'dataset ZFS', none: 'bloc (LUN)' };
  const usedPct = (o) => (o && o.used !== undefined && (o.fs_size || o.avail !== undefined)) ? K.pct(o.used, o.fs_size || (o.used + o.avail)) : null;

  function exportsOf(name, d) {
    const host = (K.setup && K.setup.hostname) || '';
    const out = [];
    for (const e of d.nfs_exports || []) if (e.volume === name) out.push(K.rel('folder-tree', 'NFS /srv/kstore/' + name + (e.subpath ? '/' + e.subpath : ''), e.clients.map((c) => c.host).join(', '), '#/shares'));
    for (const s of d.smb_shares || []) if (s.volume === name) out.push(K.rel('folder-tree', 'SMB \\\\' + host + '\\' + s.name, s.comment || null, '#/shares'));
    for (const t of d.iscsi_targets || []) for (const l of t.luns) if (l.volume === name) out.push(K.rel('target', 'iSCSI LUN ' + l.lun, t.iqn, '#/block'));
    for (const n of d.nvme_subsystems || []) for (const x of n.namespaces) if (x.volume === name) out.push(K.rel('zap', 'NVMe/TCP ns ' + x.nsid, n.nqn, '#/block'));
    return out;
  }

  /* ------------------------------------------------------------------ assistant « Nouveau volume » */
  function newVolumeWizard(disks, desired) {
    const supports = [];
    for (const vg of desired.volume_groups || []) supports.push({ value: 'vg:' + vg.name, icon: 'layers', title: 'LVM · ' + vg.name, text: vg.thin_pool ? 'pool fin : snapshots possibles' : 'sans pool fin', kind: 'vg' });
    for (const z of desired.zpools || []) supports.push({ value: 'zpool:' + z.name, icon: 'cylinder', title: 'ZFS · ' + z.name, text: z.layout, kind: 'zpool' });
    for (const r of desired.raids || []) if (!(desired.volume_groups || []).some((vg) => vg.pvs.includes('/dev/md/' + r.name)) && !(desired.volumes || []).some((v) => v.md === r.name))
      supports.push({ value: 'md:' + r.name, icon: 'copy', title: 'RAID entier · ' + r.name, text: 'RAID ' + r.level + ', sans LVM', kind: 'md' });
    const free = K.freeDisks ? K.freeDisks(disks, desired) : [];
    for (const d of free) supports.push({ value: 'disk:' + d.byid, icon: 'hard-drive', title: 'Disque entier · ' + d.name, text: K.bytes(d.size) + ' · sans LVM', kind: 'disk' });
    if (free.length >= 2) supports.push({ value: 'jbod:', icon: 'combine', title: 'JBOD mergerfs · disques entiers', text: K.plural(free.length, 'disque') + ' libres · aucune redondance', kind: 'jbod' });
    if (!supports.length) {
      K.modal('Nouveau volume', K.empty('layers', 'Aucun support disponible', 'Créer d\'abord un groupe LVM ou un pool ZFS, ou libérer un disque entier.',
        h('a', { class: 'btn btn-primary', href: '#/disks' }, K.icon('hard-drive'), 'Aller aux disques')), [{ label: 'Fermer' }], { icon: 'database', tone: 'volumes' });
      return;
    }
    const USAGES = [
      { value: 'ext4', icon: 'folder-tree', tone: 'volumes', title: 'Partage de fichiers', text: 'ext4 · NFS/SMB, réductible hors ligne.' },
      { value: 'xfs', icon: 'archive', tone: 'volumes', title: 'Gros fichiers', text: 'XFS · sauvegardes, images ; ne se réduit jamais.' },
      { value: 'zfs', icon: 'cylinder', tone: 'volumes', title: 'Dataset ZFS', text: 'Sur un pool ZFS ; quota facultatif.' },
      { value: 'none', icon: 'box', tone: 'block', title: 'LUN bloc', text: 'Sans système de fichiers, pour iSCSI / NVMe-TCP.' }];
    const compatible = (fs, kind) => fs === 'zfs' ? kind === 'zpool' : fs === 'none' ? kind !== 'jbod' : kind !== 'zpool';
    const memTotal = K.hostMem || 0;
    K.wizard({
      title: 'Nouveau volume', icon: 'database', tone: 'volumes',
      ctx: { name: '', fs: 'ext4', sup: null, size: 20, thin: true, acl: 'posix', quota: true, comp: 'inherit', dedup: false, vdo: false, vpool: 10, zq: 'refquota', resv: 0, cache: '', cmode: 'writethrough', jdisks: [] },
      steps: [
        { title: 'Nom et usage', lead: 'À quoi servira ce volume ?', render: (c) => {
          const name = K.input({ value: c.name, spellcheck: 'false', autocomplete: 'off' });
          const ch = K.choices(USAGES.map((u) => Object.assign({}, u, { disabled: u.value === 'zfs' && !supports.some((s) => s.kind === 'zpool') })), c.fs);
          c._name = name; c._ch = ch;
          return h('div', { class: 'form' }, K.field('Nom du volume', name, 'minuscules, chiffres, tirets ; monté sous /srv/kstore/<nom>'), K.field('Usage', ch));
        }, collect: (c, back) => {
          c.name = c._name.value.trim(); c.fs = c._ch.val();
          if (back) return;
          if (!/^[a-z][a-z0-9-]*$/.test(c.name)) return 'Nom invalide (minuscules, chiffres, tirets ; commence par une lettre).';
          if ((desired.volumes || []).some((v) => v.name === c.name)) return 'Un volume porte déjà ce nom.';
        } },
        { title: 'Support', lead: 'Où créer le volume ?', render: (c) => {
          const list = supports.filter((s) => compatible(c.fs, s.kind));
          if (!list.some((s) => s.value === c.sup)) c.sup = list.length ? list[0].value : null;
          const size = K.input({ type: 'number', min: 1, value: c.size });
          const sizeF = K.field('Taille (Gio)', size, 'LVM / zvol : taille du volume ; dataset ZFS : quota (facultatif, 0 = aucun)');
          const sync = (v) => { const k = (v || '').split(':')[0]; sizeF.hidden = k === 'disk' || k === 'md' || k === 'jbod'; };
          const ch = K.choices(list.map((s) => ({ value: s.value, icon: s.icon, tone: 'disks', title: s.title, text: s.text })), c.sup, sync);
          sync(c.sup);
          c._ch = ch; c._size = size;
          return h('div', { class: 'form' }, list.length ? ch : K.empty('layers', 'Aucun support compatible', 'Cet usage demande un pool ZFS.', null, true), sizeF);
        }, collect: (c, back) => {
          c.sup = c._ch.val(); c.size = +c._size.value;
          if (back) return;
          if (!c.sup) return 'Choisir un support.';
          const k = c.sup.split(':')[0];
          if (k === 'vg' && !(c.size >= 1)) return 'Taille requise (1 Gio minimum).';
        } },
        { title: 'Options', lead: 'Les valeurs par défaut conviennent dans la plupart des cas.', render: (c) => {
          const k = (c.sup || '').split(':')[0];
          const vg = k === 'vg' ? (desired.volume_groups || []).find((x) => 'vg:' + x.name === c.sup) : null;
          const thin = K.check('Provisionnement fin', c.thin && !!(vg && vg.thin_pool) && !c.vdo, { disabled: !(vg && vg.thin_pool) }, vg && vg.thin_pool ? 'Prend la place au fil de l\'eau ; permet les snapshots.' : 'Le groupe n\'a pas de pool fin.');
          const acl = K.radios('acl', [['posix', 'Unix / NFS (POSIX)'], ['smb', 'SMB / Windows (ACL NT)']], c.acl);
          const quota = K.check('Quotas projet et utilisateur actifs', c.quota && k !== 'jbod', { disabled: k === 'jbod' }, k === 'jbod' ? 'Sans objet sur un JBOD mergerfs.' : 'Quotas de dossiers et par utilisateur ; ext4 et XFS.');
          c._thin = thin.input; c._acl = acl; c._quota = quota.input;
          const fsfile = c.fs !== 'none';
          // compression / déduplication : ZFS (propriétés) ou LVM épais (VDO)
          const comp = K.select(k === 'zpool' ? COMPRESSIONS : [['inherit', 'LZ4 (VDO)'], ['off', 'aucune']], k === 'zpool' ? c.comp : (c.comp === 'off' ? 'off' : 'inherit'));
          const dedup = K.check('Déduplication', c.dedup, {}, k === 'zpool' ? 'Blocs identiques stockés une seule fois.' : 'VDO : blocs de 4 Kio identiques stockés une seule fois.');
          const vdo = K.check('VDO (compression et déduplication sous le système de fichiers)', c.vdo, {}, 'Volume épais seulement ; la taille demandée devient la taille logique.');
          const vpool = K.input({ type: 'number', min: 6, value: c.vpool });
          const zq = K.select([['refquota', 'données du volume seulement (refquota)'], ['quota', 'données et snapshots (quota)']], c.zq);
          const resv = K.input({ type: 'number', min: 0, value: c.resv });
          const libresCache = (K.freeDisks ? K.freeDisks(disks, desired) : []);
          const cache = K.select([['', 'aucun']].concat(libresCache.map((d) => [d.byid, d.name + ' · ' + K.bytes(d.size) + (d.rotational ? '' : ' · SSD')])), c.cache);
          const cmode = K.select([['writethrough', 'écriture immédiate (writethrough, sans risque)'], ['writeback', 'écriture différée (writeback, plus rapide)']], c.cmode);
          const jbox = h('div', { class: 'checks' }, libresCache.map((d) => h('label', { class: 'check' }, h('input', { type: 'checkbox', value: d.byid, checked: c.jdisks.includes(d.byid) }),
            K.icon('hard-drive', 'ico-sm'), h('span', {}, d.name + ' (' + K.bytes(d.size) + ')'))));
          Object.assign(c, { _comp: comp, _dedup: dedup.input, _vdo: vdo.input, _vpool: vpool, _zq: zq, _resv: resv, _cache: cache, _cmode: cmode, _jbox: jbox });
          const thick = k === 'vg';
          const ramNote = memTotal ? ' Mémoire de cette machine : ' + K.bytes(memTotal) + '.' : '';
          return h('div', { class: 'form' },
            k === 'jbod' ? h('div', {}, K.field('Disques du JBOD', jbox, '2 au moins ; chacun reçoit son propre système de fichiers'),
              K.note('mergerfs réunit les disques en un seul partage de fichiers. Aucune redondance : la perte d\'un disque perd seulement les fichiers de ce disque.', 'warn')) : null,
            k === 'vg' ? thin.el : null,
            fsfile ? null : K.note('Volume bloc : il se publie ensuite comme LUN iSCSI ou namespace NVMe/TCP (page iSCSI / NVMe).'),
            k === 'zpool' ? K.advanced('Compression et déduplication', K.field('Compression', comp, 'S\'applique aux nouvelles écritures.'), dedup.el, K.note(NOTE_DEDUP + ramNote, 'warn')) : null,
            k === 'zpool' && c.fs === 'zfs' ? K.advanced('Quota et réservation', K.field('La limite compte', zq), K.field('Place garantie (Gio)', resv, '0 = aucune (refreservation)')) : null,
            thick ? K.advanced('Compression et déduplication (VDO)', vdo.el, K.field('Place réelle réservée (Gio)', vpool, '6 Gio minimum'), K.field('Compression', comp), dedup.el, K.note(NOTE_VDO, 'info')) : null,
            thick ? K.advanced('Cache SSD (lvmcache)', K.field('Disque de cache', cache, 'disque rapide vide ; ajouté au groupe ' + (vg ? vg.name : '')), K.field('Mode', cmode),
              K.note('Écriture différée : la perte du SSD perd les écritures pas encore recopiées. Le cache ne s\'applique pas à un volume VDO ou fin.', 'warn')) : null,
            fsfile ? K.advanced('Options avancées', K.field('Maître des ACL', acl, 'Un seul maître par volume : SMB/Windows (ACL NT, ext4 avec ea_inode) ou Unix/NFS (POSIX).'),
              ['ext4', 'xfs'].includes(c.fs) ? quota.el : null) : null);
        }, collect: (c, back) => {
          const k = (c.sup || '').split(':')[0];
          c.thin = c._thin.checked && !c._thin.disabled; c.acl = c._acl.val(); c.quota = c._quota.checked && !c._quota.disabled;
          c.comp = c._comp.value; c.dedup = c._dedup.checked; c.vdo = k === 'vg' && c._vdo.checked; c.vpool = +c._vpool.value;
          c.zq = c._zq.value; c.resv = +c._resv.value || 0; c.cache = k === 'vg' && !c.vdo ? c._cache.value : ''; c.cmode = c._cmode.value;
          c.jdisks = [...c._jbox.querySelectorAll('input:checked')].map((i) => i.value);
          if (back) return;
          if (k === 'jbod' && c.jdisks.length < 2) return 'JBOD : choisir au moins deux disques.';
          if (c.vdo && c.thin) return 'VDO : volume épais seulement (décocher le provisionnement fin).';
          if (c.vdo && !(c.vpool >= 6)) return 'VDO : place réelle de 6 Gio minimum.';
          if (k !== 'zpool' && !c.vdo && (c.dedup)) return 'Déduplication : volume ZFS, ou LVM avec VDO.';
          if (c.cache && c.thin) return 'Cache SSD : volume épais seulement.';
          if (k === 'zpool' && c.fs === 'zfs' && c.resv && c.size && c.resv > c.size) return 'La place garantie dépasse la limite.';
        } },
        { title: 'Récapitulatif', lead: 'Rien n\'est appliqué avant l\'aperçu du plan.', render: (c) => {
          const s = supports.find((x) => x.value === c.sup) || {};
          const k = (c.sup || '').split(':')[0];
          return K.summary([['Nom', h('b', {}, c.name)], ['Usage', (USAGES.find((u) => u.value === c.fs) || {}).title + ' · ' + FS_LABEL[c.fs]], ['Support', s.title],
            k === 'vg' || k === 'zpool' ? ['Taille', c.size ? c.size + ' Gio' + (k === 'zpool' && c.fs === 'zfs' ? ' (quota)' : '') : 'sans quota'] : ['Taille', 'disque ou RAID entier'],
            k === 'vg' ? ['Provisionnement fin', c.thin ? 'oui' : 'non'] : null,
            c.fs !== 'none' ? ['Maître des ACL', c.acl === 'smb' ? 'SMB / Windows' : 'Unix / NFS (POSIX)'] : null,
            ['ext4', 'xfs'].includes(c.fs) ? ['Quotas projet', c.quota ? 'actifs' : 'non'] : null,
            k === 'jbod' ? ['Disques', K.plural(c.jdisks.length, 'disque') + ' · aucune redondance'] : null,
            k === 'zpool' ? ['Compression', (COMPRESSIONS.find((x) => x[0] === c.comp) || [0, c.comp])[1] + (c.dedup ? ' · déduplication' : '')] : null,
            k === 'zpool' && c.fs === 'zfs' && c.size ? ['Quota', c.size + ' Gio (' + c.zq + ')' + (c.resv ? ' · ' + c.resv + ' Gio garantis' : '')] : null,
            c.vdo ? ['VDO', c.vpool + ' Gio réels · compression ' + (c.comp === 'off' ? 'non' : 'LZ4') + ' · déduplication ' + (c.dedup ? 'oui' : 'non')] : null,
            c.cache ? ['Cache SSD', K.short(c.cache) + ' · ' + c.cmode] : null,
            c.fs !== 'none' ? ['Montage', h('span', { class: 'mono' }, '/srv/kstore/' + c.name)] : null]);
        } },
      ],
      finish: K.finishPending((c, now) => K.change((d) => {
        const [k, ...rest] = c.sup.split(':'); const ref = rest.join(':');
        const v = { name: c.name, fs: c.fs, acl_master: c.acl, quota: c.quota && ['ext4', 'xfs'].includes(c.fs), thin: false };
        if (k === 'vg') { v.vg = ref; v.size_gib = c.size; v.thin = c.thin; }
        if (k === 'zpool') {
          v.zpool = ref; if (c.size) v.size_gib = c.size; if (!['zfs', 'none'].includes(v.fs)) v.fs = 'zfs';
          v.compression = c.comp; v.dedup = c.dedup;
          if (v.fs === 'zfs') { v.zfs_quota = c.zq; if (c.resv) v.reserve_gib = c.resv; }
        }
        if (k === 'vg' && c.vdo) Object.assign(v, { vdo: true, vdo_pool_gib: c.vpool, thin: false, compression: c.comp === 'off' ? 'off' : 'inherit', dedup: c.dedup });
        if (k === 'vg' && c.cache && !v.thin) Object.assign(v, { cache: c.cache, cache_mode: c.cmode });
        if (k === 'md') v.md = ref;
        if (k === 'disk') v.disk = ref;
        if (k === 'jbod') Object.assign(v, { jbod: c.jdisks, quota: false });
        d.volumes.push(v);
      }, { label: 'nouveau volume ' + c.name, icon: 'database', now })),
    });
  }

  function growVolume(v) {
    const size = K.input({ type: 'number', min: (v.size_gib || 1) + 1, value: (v.size_gib || 0) + 10 });
    K.modal('Agrandir ' + v.name, K.form(K.note('Agrandissement à chaud, sans démontage. ' + (v.fs === 'xfs' ? 'XFS ne se réduit jamais.' : v.fs === 'ext4' ? 'ext4 ne se réduit que hors ligne.' : 'Les clients bloc doivent relire la taille (rescan).'), 'warn'),
      K.field('Nouvelle taille (Gio)', size, 'Taille actuelle : ' + (v.size_gib || '—') + ' Gio')),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Ajouter aux changements', kind: 'btn-primary', icon: 'list-checks', action: () => K.change((d) => {
      const x = d.volumes.find((y) => y.name === v.name); x.size_gib = +size.value;
    }, { label: 'agrandir ' + v.name + ' → ' + size.value + ' Gio', icon: 'circle-arrow-up' }) }], { icon: 'circle-arrow-up', tone: 'volumes' });
  }

  /* compression / déduplication (ZFS ou VDO), quota et réservation (dataset ZFS) d'un volume existant */
  function propsDialog(v) {
    const zfs = !!v.zpool;
    const comp = K.select(zfs ? COMPRESSIONS : [['inherit', 'LZ4 (VDO)'], ['off', 'aucune']], v.compression || 'inherit');
    const dedup = K.check('Déduplication', !!v.dedup);
    const zq = K.select([['refquota', 'données du volume seulement (refquota)'], ['quota', 'données et snapshots (quota)']], v.zfs_quota || 'refquota');
    const size = K.input({ type: 'number', min: 0, value: v.size_gib || 0 });
    const resv = K.input({ type: 'number', min: 0, value: v.reserve_gib || 0 });
    const vpool = K.input({ type: 'number', min: v.vdo_pool_gib || 6, value: v.vdo_pool_gib || 6 });
    const dataset = zfs && v.fs === 'zfs';
    K.modal('Compression et quotas de ' + v.name, K.form(
      K.field('Compression', comp, 'S\'applique aux nouvelles écritures (les données déjà écrites restent telles quelles).'), dedup.el,
      K.note(zfs ? NOTE_DEDUP + (K.hostMem ? ' Mémoire de cette machine : ' + K.bytes(K.hostMem) + '.' : '') : NOTE_VDO, zfs ? 'warn' : 'info'),
      dataset ? K.row(K.field('Limite (Gio)', size, '0 = aucune'), K.field('La limite compte', zq)) : null,
      dataset ? K.field('Place garantie (Gio)', resv, '0 = aucune (refreservation)') : null,
      v.vdo ? K.field('Place réelle du pool VDO (Gio)', vpool, 'ne se réduit pas') : null),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Ajouter aux changements', kind: 'btn-primary', icon: 'list-checks', action: () => {
      if (dataset && +resv.value && +size.value && +resv.value > +size.value) { K.toast('La place garantie dépasse la limite.', 'error'); return true; }
      return K.change((d) => {
        const x = d.volumes.find((y) => y.name === v.name);
        x.compression = comp.value; x.dedup = dedup.input.checked;
        if (dataset) { x.size_gib = +size.value || null; x.zfs_quota = zq.value; x.reserve_gib = +resv.value || null; }
        if (v.vdo) x.vdo_pool_gib = +vpool.value;
      }, { label: 'compression / quotas de ' + v.name, icon: 'archive' });
    } }], { icon: 'archive', tone: 'volumes' });
  }

  function cacheDialog(v, disks, desired) {
    const free = K.freeDisks ? K.freeDisks(disks, desired) : [];
    const opts = [['', 'aucun (retirer le cache)']].concat((v.cache ? [[v.cache, K.short(v.cache) + ' (actuel)']] : []), free.map((d) => [d.byid, d.name + ' · ' + K.bytes(d.size) + (d.rotational ? '' : ' · SSD')]));
    const sel = K.select(opts, v.cache || '');
    const mode = K.select([['writethrough', 'écriture immédiate (writethrough, sans risque)'], ['writeback', 'écriture différée (writeback, plus rapide)']], v.cache_mode || 'writethrough');
    K.modal('Cache SSD de ' + v.name, K.form(K.field('Disque de cache', sel, 'disque rapide vide, ajouté au groupe ' + v.vg + ' et réservé à ce volume'), K.field('Mode', mode),
      K.note('Écriture différée : la perte du SSD perd les écritures pas encore recopiées. Retirer le cache vide d\'abord les blocs en attente.', 'warn')),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Ajouter aux changements', kind: 'btn-primary', icon: 'list-checks', action: () => K.change((d) => {
      const x = d.volumes.find((y) => y.name === v.name); x.cache = sel.value || null; x.cache_mode = mode.value;
    }, { label: (sel.value ? 'cache SSD de ' : 'retrait du cache de ') + v.name, icon: 'zap' }) }], { icon: 'zap', tone: 'volumes' });
  }

  function jbodAdd(v, disks, desired) {
    const free = K.freeDisks ? K.freeDisks(disks, desired) : [];
    if (!free.length) { K.toast('Aucun disque libre.', 'warn'); return; }
    const box = h('div', { class: 'checks' }, free.map((d) => h('label', { class: 'check' }, h('input', { type: 'checkbox', value: d.byid }), K.icon('hard-drive', 'ico-sm'), h('span', {}, d.name + ' (' + K.bytes(d.size) + ')'))));
    K.modal('Ajouter des disques à ' + v.name, K.form(box, K.note('Le disque est formaté (' + v.fs + ') puis ajouté à chaud au JBOD ; les nouveaux fichiers s\'y répartissent. Un disque ne se retire plus ensuite.', 'warn')),
      [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Ajouter aux changements', kind: 'btn-primary', icon: 'list-checks', action: () => {
        const sel = [...box.querySelectorAll('input:checked')].map((i) => i.value);
        if (!sel.length) { K.toast('Choisir au moins un disque.', 'error'); return true; }
        return K.change((d) => { d.volumes.find((y) => y.name === v.name).jbod.push(...sel); }, { label: 'JBOD ' + v.name + ' + ' + K.plural(sel.length, 'disque'), icon: 'circle-arrow-up' });
      } }], { icon: 'combine', tone: 'volumes' });
  }

  function growDisk(v) {
    K.modal('Étendre ' + v.name + ' à la taille du support', K.form(K.note('Après agrandissement du disque (virtuel) : les disques sont relus, puis le plan étend le système de fichiers à chaud.')),
      [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Relire puis voir le plan', kind: 'btn-primary', icon: 'refresh-cw', action: async () => {
        await K.post('/api/disks/rescan'); await K.planApply(await K.desired(), {}, { reason: 'extension ' + v.name });
      } }], { icon: 'circle-arrow-up', tone: 'volumes' });
  }

  /* ------------------------------------------------------------------ quotas de dossiers */
  function quotaDialog(desired, cur) {
    const vols = (desired.volumes || []).filter((v) => (v.quota && ['ext4', 'xfs'].includes(v.fs)) || v.fs === 'zfs');
    if (!vols.length) { K.toast('Aucun volume avec quotas actifs (option « Quotas projet » du volume ext4/XFS, ou dataset ZFS).', 'warn'); return; }
    const used = (desired.quotas || []).map((q) => q.project_id);
    const q = cur || { volume: vols[0].name, subpath: '', project_id: Math.max(1000, ...used.map((x) => x + 1)), soft_gib: 0, hard_gib: 10 };
    const vol = K.select(vols.map((v) => v.name), q.volume);
    const sub = K.input({ value: q.subpath, spellcheck: 'false' });
    const pid = K.input({ type: 'number', min: 1000, value: q.project_id, disabled: !!cur });
    const soft = K.input({ type: 'number', min: 0, value: q.soft_gib });
    const hard = K.input({ type: 'number', min: 1, value: q.hard_gib });
    const syncZ = () => { const z = (vols.find((v) => v.name === vol.value) || {}).fs === 'zfs'; soft.disabled = z; if (z) soft.value = 0; };
    vol.addEventListener('change', syncZ); syncZ();
    K.modal(cur ? 'Modifier le quota de ' + cur.subpath : 'Nouveau quota de dossier', K.form(
      K.row(K.field('Volume', vol), K.field('Dossier', sub, 'chemin relatif au volume ; créé s\'il n\'existe pas')),
      K.row(K.field('Limite (Gio)', hard), K.field('Seuil d\'alerte (Gio)', soft, '0 = aucun ; sans objet sur ZFS')),
      K.advanced('Options avancées', K.field('Identifiant de projet', pid, '1000 et plus ; attribué automatiquement'))),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Ajouter aux changements', kind: 'btn-primary', icon: 'list-checks', action: () => {
      if (!sub.value.trim()) { K.toast('Dossier requis.', 'error'); return true; }
      return K.change((d) => {
        const n = { volume: vol.value, subpath: sub.value.trim(), project_id: +pid.value, soft_gib: +soft.value, hard_gib: +hard.value };
        const i = cur ? d.quotas.findIndex((x) => x.project_id === cur.project_id) : -1;
        if (i >= 0) d.quotas[i] = n; else d.quotas.push(n);
      }, { label: (cur ? 'quota modifié ' : 'quota ') + vol.value + '/' + sub.value.trim(), icon: 'gauge' });
    } }], { icon: 'gauge', tone: 'volumes' });
  }

  /* ------------------------------------------------------------------ quotas par utilisateur */
  function userQuotaDialog(desired, cur) {
    const vols = (desired.volumes || []).filter((v) => (v.quota && ['ext4', 'xfs'].includes(v.fs)) || v.fs === 'zfs');
    if (!vols.length) { K.toast('Aucun volume avec quotas (ext4/XFS avec quotas, ou dataset ZFS).', 'warn'); return; }
    const q = cur || { volume: vols[0].name, user: '', soft_gib: 0, hard_gib: 10 };
    const vol = K.select(vols.map((v) => v.name), q.volume, { disabled: !!cur });
    const user = K.input({ value: q.user, spellcheck: 'false', disabled: !!cur, list: 'kq-users' });
    const dl = h('datalist', { id: 'kq-users' }, (desired.users || []).map((u) => h('option', { value: u.name })));
    const soft = K.input({ type: 'number', min: 0, value: q.soft_gib });
    const hard = K.input({ type: 'number', min: 1, value: q.hard_gib });
    const syncZ = () => { const z = (vols.find((v) => v.name === vol.value) || {}).fs === 'zfs'; soft.disabled = z; if (z) soft.value = 0; };
    vol.addEventListener('change', syncZ); syncZ();
    K.modal(cur ? 'Modifier le quota de ' + cur.user : 'Nouveau quota utilisateur', K.form(
      K.row(K.field('Volume', vol), K.field('Utilisateur', h('div', {}, user, dl), 'compte local ou DOMAINE\\nom (AD)')),
      K.row(K.field('Limite (Gio)', hard), K.field('Seuil d\'alerte (Gio)', soft, '0 = aucun ; sans objet sur ZFS'))),
    [{ label: 'Annuler', kind: 'btn-ghost' }, { label: 'Ajouter aux changements', kind: 'btn-primary', icon: 'list-checks', action: () => {
      if (!user.value.trim()) { K.toast('Utilisateur requis.', 'error'); return true; }
      return K.change((d) => {
        d.user_quotas = d.user_quotas || [];
        const n = { volume: vol.value, user: user.value.trim(), soft_gib: +soft.value || 0, hard_gib: +hard.value };
        const i = d.user_quotas.findIndex((x) => x.volume === n.volume && x.user.toLowerCase() === n.user.toLowerCase());
        if (i >= 0) d.user_quotas[i] = n; else d.user_quotas.push(n);
      }, { label: 'quota de ' + user.value.trim() + ' sur ' + vol.value, icon: 'user' });
    } }], { icon: 'user', tone: 'volumes' });
  }

  K.pages.volumes = {
    title: 'Volumes',
    async render(el) {
      const [disks, obsAll, desired, host, uq] = await Promise.all([K.get('/api/disks'), K.get('/api/observe'), K.state(), K.get('/api/host').catch(() => ({})),
        K.get('/api/storage/user-quotas').catch(() => [])]);
      K.hostMem = (host.mem || {}).total || 0;
      const uqid = (x) => x.volume + ':' + x.user.toLowerCase();
      const uqs = (desired.user_quotas || []).map((x) => Object.assign({}, x, { _st: K.pendingOf('user_quotas', uqid, x), _u: uq.find((y) => uqid(y) === uqid(x)) }))
        .concat(K.deletedOf('user_quotas', uqid).map((x) => Object.assign({}, x, { _st: 'deleted' })));
      const obs = obsAll.storage || {};
      const ovols = obs.volumes || {};
      const admin = K.can('admin'), op = K.can('operator');
      const snaps = obs.snapshots || [];
      const id = (v) => v.name;
      const vols = (desired.volumes || []).map((v) => Object.assign({}, v, { _st: K.pendingOf('volumes', id, v) }))
        .concat(K.deletedOf('volumes', id).map((v) => Object.assign({}, v, { _st: 'deleted' })));
      const qid = (x) => x.project_id;
      const quotas = (desired.quotas || []).map((x) => Object.assign({}, x, { _st: K.pendingOf('quotas', qid, x) }))
        .concat(K.deletedOf('quotas', qid).map((x) => Object.assign({}, x, { _st: 'deleted' })));
      let tot = 0, used = 0;
      for (const o of Object.values(ovols)) if (o.fs !== 'none' && o.used !== undefined) { tot += o.fs_size || (o.used + (o.avail || 0)); used += o.used; }
      const wiz = () => newVolumeWizard(disks, desired);

      el.append(K.pageHead(null, 'Volumes montés sous /srv/kstore/<nom>, volumes bloc pour iSCSI / NVMe, quotas de dossiers.',
        [op ? K.btn('Nouveau quota', () => quotaDialog(desired), '', {}, 'gauge') : null,
          op ? K.btn('Nouveau quota utilisateur', () => userQuotaDialog(desired), '', {}, 'user') : null,
          admin ? K.btn('Nouveau volume', wiz, 'btn-primary', {}, 'plus') : null],
        { stats: [['database', String((desired.volumes || []).length), ' volumes'], ['gauge', K.bytes(used) + ' / ' + K.bytes(tot), ' utilisés (' + K.pct(used, tot) + ' %)'],
          ['box', String((desired.volumes || []).filter((v) => v.fs === 'none').length), ' volumes bloc'], ['history', String(snaps.length), ' snapshots']] }));

      const status = (v) => {
        if (v._st) return K.pendingPill(v._st);
        const o = ovols[v.name];
        if (!o) return K.pill('à créer', 'pending');
        if (v.fs === 'none') return K.pill('bloc', 'info', 'box');
        return o.mounted ? K.pill('monté', 'ok') : K.pill('non monté', 'danger');
      };

      K.master(el, {
        filters: [
          { key: 'fs', label: 'Fichiers', icon: 'folder', test: (it, g) => g.key === 'vol' && it.fs !== 'none' },
          { key: 'bloc', label: 'Bloc', icon: 'box', test: (it, g) => g.key === 'vol' && it.fs === 'none' },
          { key: 'quota', label: 'Quotas', icon: 'gauge', test: (it, g) => g.key === 'quota' || g.key === 'uquota' }],
        groups: [
          { key: 'vol', title: 'Volumes', icon: 'database', items: vols, id, cols: 3,
            empty: K.empty('database', 'Aucun volume', 'Un volume se crée sur un groupe LVM, un pool ZFS, un RAID ou un disque entier.', admin ? K.btn('Créer un volume', wiz, 'btn-primary', {}, 'plus') : null, true),
            row: (v) => { const o = ovols[v.name]; const p = usedPct(o);
              return { icon: v.fs === 'none' ? 'box' : 'database', tone: v.fs === 'none' ? 'block' : 'volumes', name: v.name, sub: supportLabel(v) + ' · ' + FS_LABEL[v.fs], deleted: v._st === 'deleted',
                cols: [['Taille', o ? K.bytes(o.fs_size || o.size || (o.used !== undefined && o.avail !== undefined ? o.used + o.avail : null)) : (v.size_gib ? v.size_gib + ' Gio' : '—')],
                  ['Utilisé', p !== null ? h('span', {}, K.bar(p), p + ' %') : (v.fs === 'none' ? 'bloc' : '—')],
                  ['Snapshots', String(snaps.filter((s) => s.volume === v.name).length)]],
                end: [status(v)] }; } },
          { key: 'quota', title: 'Quotas de dossiers', icon: 'gauge', items: quotas, id: qid, cols: 3,
            actions: null,   // création par le bouton du haut de la page (2026-12-20)
            empty: K.empty('gauge', 'Aucun quota', 'Limiter la place d\'un dossier d\'un volume ext4/XFS dont les quotas projet sont actifs.', op ? K.btn('Créer un quota', () => quotaDialog(desired), 'btn-primary', {}, 'plus') : null, true),
            row: (x) => ({ icon: 'gauge', tone: 'volumes', name: x.volume + '/' + x.subpath, sub: 'projet ' + x.project_id, deleted: x._st === 'deleted',
              cols: [['Limite', x.hard_gib + ' Gio'], ['Alerte', x.soft_gib ? x.soft_gib + ' Gio' : '—'], ['Volume', x.volume]], end: [K.pendingPill(x._st)] }) },
          { key: 'uquota', title: 'Quotas par utilisateur', icon: 'user', items: uqs, id: uqid, cols: 3,
            empty: K.empty('user', 'Aucun quota utilisateur', 'Limiter la place d\'un utilisateur sur un volume (ext4/XFS avec quotas, ou dataset ZFS).', op ? K.btn('Créer un quota utilisateur', () => userQuotaDialog(desired), 'btn-primary', {}, 'plus') : null, true),
            row: (x) => ({ icon: 'user', tone: 'volumes', name: x.user, sub: 'volume ' + x.volume, deleted: x._st === 'deleted',
              cols: [['Limite', x.hard_gib + ' Gio'], ['Utilisé', x._u && x._u.used !== null && x._u.used !== undefined ? h('span', {}, K.bar(K.pct(x._u.used, x._u.hard)), K.bytes(x._u.used)) : '—'], ['Alerte', x.soft_gib ? x.soft_gib + ' Gio' : '—']],
              end: [K.pendingPill(x._st)] }) },
        ],
        detail: (it, g) => {
          if (g.key === 'uquota') {
            const x = it;
            return { icon: 'user', tone: 'volumes', title: x.user, sub: 'Quota utilisateur · volume ' + x.volume, status: [K.pendingPill(x._st)].filter(Boolean),
              body: [K.dsection('Quota', 'gauge', K.kv([['Utilisateur', x.user], ['Volume', x.volume], ['Limite', x.hard_gib + ' Gio'], ['Seuil d\'alerte', x.soft_gib ? x.soft_gib + ' Gio' : 'aucun'],
                ['Utilisé', x._u && x._u.used !== null && x._u.used !== undefined ? K.bytes(x._u.used) : '—']]))],
              actions: op && x._st !== 'deleted' ? [K.btn('Modifier', () => userQuotaDialog(desired, x), '', {}, 'pencil'),
                K.btn('Supprimer', () => K.change((d) => { d.user_quotas = d.user_quotas.filter((y) => uqid(y) !== uqid(x)); }, { label: 'suppression quota de ' + x.user, icon: 'trash-2' }), 'btn-danger', {}, 'trash-2')] : null };
          }
          if (g.key === 'quota') {
            const x = it;
            return { icon: 'gauge', tone: 'volumes', title: x.subpath, sub: 'Quota de dossier · volume ' + x.volume, status: [K.pendingPill(x._st)].filter(Boolean),
              body: [K.dsection('Quota', 'gauge', K.kv([['Dossier', h('span', { class: 'mono' }, '/srv/kstore/' + x.volume + '/' + x.subpath)], ['Limite', x.hard_gib + ' Gio'],
                ['Seuil d\'alerte', x.soft_gib ? x.soft_gib + ' Gio' : 'aucun'], ['Projet', String(x.project_id)]])),
                K.dsection('Volume', 'database', K.rel('database', x.volume, null, '#/volumes?sel=vol:' + encodeURIComponent(x.volume)))],
              actions: op && x._st !== 'deleted' ? [K.btn('Modifier', () => quotaDialog(desired, x), '', {}, 'pencil'),
                K.btn('Supprimer', () => K.change((d) => { d.quotas = d.quotas.filter((y) => y.project_id !== x.project_id); }, { label: 'suppression quota ' + x.volume + '/' + x.subpath, icon: 'trash-2' }), 'btn-danger', {}, 'trash-2')] : null };
          }
          const v = it, o = ovols[v.name];
          const p = usedPct(o);
          const vs = snaps.filter((s) => s.volume === v.name).sort((a, b) => (b.gmt || '').localeCompare(a.gmt || ''));
          const ex = exportsOf(v.name, desired);
          const canSnap = (v.vg && v.thin) || v.zpool;
          return { icon: v.fs === 'none' ? 'box' : 'database', tone: v.fs === 'none' ? 'block' : 'volumes', title: v.name, sub: supportLabel(v) + ' · ' + FS_LABEL[v.fs], status: [status(v)],
            body: [
              v.fs !== 'none' && p !== null ? K.dsection('Occupation', 'gauge', h('div', { class: 'cap-row' }, K.gauge(p, p + ' %', 'utilisé', { small: true, color: K.SEC_HEX.volumes }),
                K.kv([['Utilisé', K.bytes(o.used)], ['Disponible', K.bytes(o.avail)], ['Taille', K.bytes(o.fs_size || (o.used + o.avail))]]))) : null,
              K.dsection('Caractéristiques', 'info', K.kv([
                ['Support', supportLabel(v)], ['Système de fichiers', FS_LABEL[v.fs]], ['Taille demandée', v.size_gib ? v.size_gib + ' Gio' : (v.disk || v.md ? 'support entier' : '—')],
                v.vg ? ['Provisionnement', v.thin ? 'fin (thin)' + (o && o.data_percent !== null && o.data_percent !== undefined ? ' · ' + o.data_percent + ' % alloué' : '') : 'épais'] : null,
                v.fs !== 'none' ? ['Maître des ACL', v.acl_master === 'smb' ? 'SMB / Windows' : 'Unix / NFS (POSIX)'] : null,
                ['ext4', 'xfs'].includes(v.fs) ? ['Quotas projet', v.quota ? 'actifs' : 'non'] : null,
                v.fs === 'none' ? ['Périphérique', o && o.dev ? h('span', { class: 'mono' }, o.dev) : '—'] : ['Montage', h('span', {}, o && o.mounted ? K.dot('ok') : K.dot('ko'), h('span', { class: 'mono' }, '/srv/kstore/' + v.name))],
                o && o.dataset ? ['Dataset', h('span', { class: 'mono' }, o.dataset)] : null,
                v.zpool ? ['Compression', (COMPRESSIONS.find((x) => x[0] === (v.compression || 'inherit')) || [0, v.compression])[1] + (v.dedup ? ' · déduplication' : '')] : null,
                v.vdo ? ['VDO', 'compression ' + (v.compression === 'off' ? 'non' : 'LZ4') + ' · déduplication ' + (v.dedup ? 'oui' : 'non') + ' · ' + v.vdo_pool_gib + ' Gio réels'] : null,
                ratios(v, o) ? ['Gain', ratios(v, o)] : null,
                v.zpool && v.fs === 'zfs' && v.size_gib ? ['Quota ZFS', v.size_gib + ' Gio (' + (v.zfs_quota || 'refquota') + ')' + (v.reserve_gib ? ' · ' + v.reserve_gib + ' Gio garantis' : '')] : null,
                v.cache ? ['Cache SSD', h('span', {}, h('span', { class: 'mono' }, K.short(v.cache)), ' · ' + (v.cache_mode || 'writethrough') + (o && o.cache && o.cache.read_hit_percent !== null && o.cache.read_hit_percent !== undefined ? ' · ' + o.cache.read_hit_percent + ' % de lectures servies par le cache' : ''))] : null])),
              (v.jbod || []).length ? K.dsection('Disques du JBOD', 'combine', (o && o.branches ? o.branches : v.jbod.map((d) => ({ disk: d }))).map((b) => K.rel('hard-drive', h('span', { class: 'mono' }, K.short(b.disk)),
                b.mountpoint ? (b.mounted ? 'monté sur ' : 'non monté : ') + b.mountpoint : 'à créer')), K.note('Aucune redondance : la perte d\'un disque perd les fichiers de ce disque.', 'warn')) : null,
              K.dsection('Publié par', 'share-2', ex.length ? ex : h('div', { class: 'muted' }, v.fs === 'none' ? 'Aucune cible : publier ce volume dans iSCSI / NVMe.' : 'Aucun partage : publier ce volume dans Partages NFS / SMB.')),
              K.dsection('Snapshots (' + vs.length + ')', 'history', vs.length ? [vs.slice(0, 4).map((s) => K.rel('history', K.gmt(s.gmt), s.policy ? 'politique ' + s.policy : 'manuel', '#/snapshots?sel=snap:' + encodeURIComponent(s.id))),
                vs.length > 4 ? h('a', { href: '#/snapshots?f=v:' + encodeURIComponent(v.name) }, 'Voir les ' + vs.length + ' snapshots') : null]
                : h('div', { class: 'muted' }, canSnap ? 'Aucun snapshot. Créer une politique dans Snapshots.' : 'Snapshots possibles seulement sur LVM fin ou ZFS.'))],
            actions: admin && v._st !== 'deleted' ? [
              v.vg || (v.zpool && v.fs === 'none') ? K.btn('Agrandir', () => growVolume(v), '', {}, 'circle-arrow-up') : (v.disk || v.md ? K.btn('Étendre', () => growDisk(v), '', {}, 'circle-arrow-up') : null),
              v.zpool || v.vdo ? K.btn(v.zpool && v.fs === 'zfs' ? 'Compression et quota…' : 'Compression…', () => propsDialog(v), '', {}, 'archive') : null,
              v.vg && !v.thin && !v.vdo ? K.btn('Cache SSD…', () => cacheDialog(v, disks, desired), '', {}, 'zap') : null,
              (v.jbod || []).length ? K.btn('Ajouter des disques…', () => jbodAdd(v, disks, desired), '', {}, 'plus') : null,
              K.btn('Supprimer', () => K.change((d) => { d.volumes = d.volumes.filter((x) => x.name !== v.name); }, { label: 'suppression volume ' + v.name, icon: 'trash-2' }), 'btn-danger', {}, 'trash-2')] : null };
        },
      });
    }
  };
})();
