/* kstore — tableau de bord : capacité, disques et SMART, services de partage, réseau, alertes, dernières opérations,
   mises à jour, configuration. Une seule lecture : GET /api/dashboard (+ /api/drift en différé, plus lent). */
'use strict';
(function () {
  const { h } = K;

  function tile(sec, icon, title, link, body, cls) {
    const t = h('section', { class: 'tile ' + (cls || 'w-6') },
      h('div', { class: 'tile-head' }, h('span', { class: 't-ico' }, K.icon(icon)), h('h3', {}, title),
        link ? h('a', { href: link[0] }, link[1], K.icon('chevron-right', 'ico-sm')) : null),
      h('div', { class: 'tile-body' }, body));
    K.tone(t, sec, '--tc');
    return t;
  }

  function kpi(sec, icon, val, lbl, href) {
    const k = h(href ? 'a' : 'div', { class: 'kpi', href }, K.tile(icon, sec), h('div', {}, h('div', { class: 'k-val' }, val), h('div', { class: 'k-lbl' }, lbl)));
    K.tone(k, sec, '--tc');
    return k;
  }

  const ROLE = { system: ['Système', 'off'], pv: ['LVM', 'acc'], raid: ['RAID', 'acc'], zfs: ['ZFS', 'acc'], volume: ['Volume', 'acc'], free: ['Libre', 'ok'], signature: ['Signature', 'warn'] };
  const SVC_ICON = { nfs: 'folder-tree', smb: 'folder-tree', iscsi: 'target', nvmet: 'zap' };
  const SVC_SEC = { nfs: 'shares', smb: 'shares', iscsi: 'block', nvmet: 'block' };
  const ALERT_ROUTE = { volumes: 'volumes', disks: 'disks', shares: 'shares', block: 'block', network: 'network', updates: 'updates', system: 'system', directory: 'directory', agregat: 'agregat' };
  const OP_ICON = (op) => /^login|logout/.test(op) ? 'log-in' : /^apply/.test(op) ? 'play' : /snapshot/.test(op) ? 'history' : /update|kstore/.test(op) ? 'circle-arrow-up'
    : /network/.test(op) ? 'network' : /directory|ad\./.test(op) ? 'building-2' : /disk/.test(op) ? 'hard-drive' : /token|oidc|access|tls/.test(op) ? 'shield-check' : 'activity';

  function smartPill(s) {
    if (s.state === 'ok') return K.pill('SMART OK' + (s.temp_c ? ' · ' + s.temp_c + ' °C' : ''), 'ok');
    if (s.state === 'fail') return K.pill('SMART en échec', 'danger');
    if (s.state === 'na') return K.pill('SMART : sans objet', 'off', 'circle-minus');
    return K.pill('SMART inconnu', 'warn', 'circle-help');
  }

  K.pages.dashboard = {
    title: 'Tableau de bord',
    async render(el) {
      const d = await K.get('/api/dashboard');
      K.host = d.host;
      const ho = d.host, cap = d.capacity, up = d.updates;
      const dangers = d.alerts.filter((a) => a.level === 'danger').length, warns = d.alerts.filter((a) => a.level === 'warn').length;

      // ------------------------------------------------------------------ en-tête
      el.append(h('header', { class: 'hero' }, h('img', { src: '/static/logo.svg?v=' + document.body.dataset.v, alt: '' }),
        h('div', { class: 'h-txt' },
          h('nav', { class: 'crumbs', 'aria-label': 'Fil d\'Ariane' }, h('span', {}, 'kstore'), K.icon('chevron-right'), h('span', { class: 'here' }, 'Tableau de bord')),
          h('h1', {}, ho.hostname || 'kstore'),
          h('div', { class: 'h-sub' }, [ho.os, 'noyau ' + (ho.kernel || '?'), 'kstore ' + d.version, 'en service depuis ' + K.duree(ho.uptime)].join(' · '))),
        h('div', { class: 'btn-row' },
          dangers ? K.pill(K.plural(dangers, 'alerte critique', 'alertes critiques'), 'danger') : warns ? K.pill(K.plural(warns, 'avertissement'), 'warn') : K.pill('Tout fonctionne', 'ok'),
          ho.virt && ho.virt !== 'none' ? K.pill('VM ' + ho.virt, 'info', 'monitor')
            : K.pill(ho.model || 'Machine physique', 'info', ho.model ? 'cpu' : 'server'),
          (ho.temps || []).slice(0, 1).map((t) => K.pill(Math.round(t.celsius) + ' °C', t.celsius >= 85 ? 'danger' : t.celsius >= 80 ? 'warn' : 'ok', 'thermometer')))));

      // ------------------------------------------------------------------ chiffres clés
      const shares = d.services.filter((s) => s.key === 'nfs' || s.key === 'smb').reduce((a, s) => a + s.objects, 0);
      const blocks = d.services.filter((s) => s.key === 'iscsi' || s.key === 'nvmet').reduce((a, s) => a + s.objects, 0);
      const sessions = d.services.reduce((a, s) => a + (s.sessions || 0), 0);
      el.append(h('div', { class: 'kpis' },
        kpi('volumes', 'database', K.bytes(cap.used), 'utilisés sur ' + K.bytes(cap.total) + ' (' + cap.pct + ' %)', '#/volumes'),
        kpi('disks', 'hard-drive', String(d.disks.counts.total), K.plural(d.disks.counts.free, 'disque libre', 'disques libres') + ' · ' + d.disks.counts.used + ' utilisés', '#/disks'),
        kpi('shares', 'folder-tree', String(shares), K.plural(shares, 'partage') + ' NFS / SMB', '#/shares'),
        kpi('block', 'target', String(blocks), blocks > 1 ? 'cibles iSCSI / NVMe' : 'cible iSCSI / NVMe', '#/block'),
        kpi('snapshots', 'history', String(d.snapshots.count), 'snapshots · ' + K.plural(d.snapshots.policies, 'politique'), '#/snapshots'),
        kpi('network', 'activity', String(sessions), K.plural(sessions, 'session active', 'sessions actives'), '#/shares')));

      const grid = h('div', { class: 'dash' });
      el.append(h('div', { class: 'sep' }), grid);

      // ------------------------------------------------------------------ capacité
      const vols = cap.volumes.filter((v) => v.fs !== 'none').sort((a, b) => (b.pct || 0) - (a.pct || 0));
      const blocVols = cap.volumes.filter((v) => v.fs === 'none');
      grid.append(tile('volumes', 'database', 'Capacité', ['#/volumes', 'Volumes'], cap.volumes.length ? h('div', {},
        h('div', { class: 'cap-row' }, K.gauge(cap.pct, cap.pct + ' %', 'utilisé'),
          h('div', { class: 'cap-vols' }, vols.slice(0, 6).map((v) => h('div', { class: 'cap-vol' }, h('span', { class: 'nm', title: v.name }, v.name),
            K.bar(v.pct || 0), h('span', { class: 'val' }, v.pct !== null ? v.pct + ' % · ' + K.bytes(v.size) : K.bytes(v.size)))),
          vols.length > 6 ? h('div', { class: 'muted' }, '+ ' + K.plural(vols.length - 6, 'autre volume', 'autres volumes')) : null,
          blocVols.length ? h('div', { class: 'muted' }, K.icon('box', 'ico-sm'), ' ' + K.plural(blocVols.length, 'volume bloc', 'volumes bloc') + ' (LUN) : ' + K.bytes(blocVols.reduce((a, v) => a + (v.size || 0), 0))) : null)),
        d.capacity.pools.length ? h('div', { class: 'btn-row' }, h('span', { class: 'muted' }, 'Agrégats :'), d.capacity.pools.map((p) =>
          K.pill(({ lvm: 'LVM ', raid: 'RAID ', zfs: 'ZFS ' })[p.kind] + p.name + (p.thin ? ' · pool fin ' + Math.round(p.thin.data_pct) + ' %' : '') + (p.health !== 'ok' ? ' · ' + p.health : ''),
            p.health === 'ok' ? 'acc' : 'danger', 'layers'))) : null)
        : K.empty('database', 'Aucun volume', 'Créer un groupe de disques puis un volume pour commencer à stocker.', K.can('admin') ? h('a', { class: 'btn btn-primary', href: '#/volumes' }, K.icon('plus'), 'Créer un volume') : null, true), 'w-7'));

      // ------------------------------------------------------------------ santé / alertes + points de contrôle
      const net = d.network;
      const fsVols = cap.volumes.filter((v) => v.fs && v.fs !== 'none');
      const mounted = fsVols.filter((v) => v.mounted !== false).length;
      const poolsOk = cap.pools.filter((p) => p.health === 'ok').length;
      const svcNeeded = d.services.filter((s) => s.objects), svcOk = svcNeeded.filter((s) => s.active === 'active').length;
      const smartBad = d.disks.counts.smart_fail;
      const ck = (ok, txt, warn) => h('div', { class: 'check-item' }, K.icon(ok ? 'circle-check' : warn ? 'triangle-alert' : 'circle-x', ok ? 'ok' : warn ? 'warn' : 'danger'), h('span', { title: txt }, txt));
      const checks = h('div', { class: 'checklist' },
        ck(mounted === fsVols.length, mounted + '/' + fsVols.length + ' volumes montés'),
        ck(poolsOk === cap.pools.length, poolsOk + '/' + cap.pools.length + ' agrégats sains'),
        ck(svcOk === svcNeeded.length, svcOk + '/' + svcNeeded.length + ' services requis actifs'),
        ck(!smartBad, smartBad ? K.plural(smartBad, 'disque') + ' SMART en échec' : 'Aucun échec SMART'),
        ck(ho.ntp_synchronized !== false, ho.ntp_synchronized !== false ? 'Heure synchronisée' : 'Heure non synchronisée', true),
        ck(!net.pending, net.pending ? 'Essai réseau à confirmer' : 'Réseau confirmé', true));
      grid.append(tile(dangers ? 'block' : 'volumes', dangers ? 'shield-alert' : 'shield-check', 'Santé', null, h('div', {}, d.alerts.length ? h('div', { class: 'alert-list' },
        d.alerts.slice(0, 6).map((a) => h('a', { class: 'alert alert-' + a.level, href: '#/' + (ALERT_ROUTE[a.section] || 'dashboard') },
          K.icon({ danger: 'circle-x', warn: 'triangle-alert', info: 'info' }[a.level]), h('span', {}, a.text), K.icon('chevron-right', 'a-go')))) :
        null,
        checks), 'w-5'));

      // ------------------------------------------------------------------ disques et SMART
      const dl = d.disks.list;
      grid.append(tile('disks', 'hard-drive', 'Disques et SMART', ['#/disks', 'Disques'], h('div', {},
        h('div', { class: 'disk-grid' }, dl.map((x) => h('div', { class: 'disk', title: x.id },
          h('div', { class: 'd-top' }, K.icon(x.role === 'system' ? 'server' : 'hard-drive'), x.name, h('span', { class: 'muted' }, K.bytes(x.size))),
          h('div', { class: 'd-role' }, (ROLE[x.role] || [x.role])[0] + (x.object ? ' · ' + x.object : '')),
          h('div', { class: 'd-smart' }, smartPill(x.smart))))),
        dl.every((x) => x.virtual) ? h('div', { class: 'muted' }, 'Machine virtuelle : les disques virtuels n\'exposent pas de données SMART.')
          : dl.some((x) => x.media === 'sd') ? h('div', { class: 'muted' }, 'Carte SD / eMMC : pas de données SMART ; disques USB et NVMe : SMART si le boîtier le transmet.') : null), 'w-7'));

      // ------------------------------------------------------------------ services de partage
      grid.append(tile('shares', 'server-cog', 'Services de partage', ['#/shares', 'Partages'], h('div', { class: 'svc-grid' }, d.services.map((s) => {
        const on = s.active === 'active';
        return h('div', { class: 'svc' }, K.tile(SVC_ICON[s.key], SVC_SEC[s.key]), h('div', { class: 'o-main' },
          h('div', { class: 's-top' }, h('b', {}, s.label),
            on ? K.pill('actif', 'ok') : s.active === 'failed' ? K.pill('en échec', 'danger') : K.pill(s.objects ? s.active : 'arrêté', s.objects ? 'warn' : 'off')),
          h('div', { class: 's-sub' }, K.plural(s.objects, s.key === 'iscsi' ? 'cible' : s.key === 'nvmet' ? 'sous-système' : s.key === 'smb' ? 'partage' : 'export') +
            (s.sessions !== null && s.sessions !== undefined ? ' · ' + K.plural(s.sessions, 'session') : ''))));
      })), 'w-5'));

      // ------------------------------------------------------------------ réseau
      // une ligne par usage (management, stockage, réplication) : le nom de l'interface n'apparaît qu'au survol
      const USAGE = { mgmt: ['Management', 'monitor'], storage: ['Stockage', 'database'], replication: ['Réplication', 'refresh-ccw'] };
      const ifs = net.interfaces.filter((i) => i.kind !== 'loopback' && !i.master && (i.roles || []).length)
        .sort((a, b) => ['mgmt', 'storage', 'replication'].indexOf(a.roles[0]) - ['mgmt', 'storage', 'replication'].indexOf(b.roles[0]));
      const v4 = (i) => (i.addresses || []).filter((a) => !a.includes(':'));
      grid.append(tile('network', 'network', 'Réseau', ['#/network', 'Réseau'], h('div', {},
        h('div', { class: 'if-list' }, ifs.length ? ifs.slice(0, 7).map((i) => h('div', { class: 'if', title: 'Interface ' + i.name + (i.kind === 'vlan' ? ' (VLAN)' : '') },
          K.icon(USAGE[i.roles[0]][1]),
          h('span', { class: 'if-n' }, i.roles.map((r) => K.t(USAGE[r][0])).join(' + ')), h('span', { class: 'if-a', title: (i.addresses || []).join(', ') }, v4(i).join(', ') || '—'),
          i.state === 'UP' ? K.pill(i.speed_mbps ? (i.speed_mbps >= 1000 ? i.speed_mbps / 1000 + ' Gb/s' : i.speed_mbps + ' Mb/s') : 'actif', 'ok', false) : K.pill(i.state || '?', 'warn', false)))
          : h('div', { class: 'muted' }, 'Aucun réseau déclaré : rôles à définir dans la page Réseau.')),
        h('div', { class: 'btn-row' }, K.pill('passerelle ' + (net.gateway || '—'), 'off', 'route'), K.pill('DNS ' + (net.dns.join(', ') || '—'), 'off', 'globe'),
          net.firewall ? K.pill('pare-feu actif · ' + K.plural(net.firewall_rules, 'règle'), 'ok', 'brick-wall') : K.pill('pare-feu désactivé', 'warn', 'brick-wall'))), 'w-5'));

      // ------------------------------------------------------------------ dernières opérations
      grid.append(tile('system', 'scroll-text', 'Dernières opérations', ['#/audit', 'Journal d\'audit'], d.activity.length ? h('div', { class: 'feed' }, d.activity.slice(0, 7).map((a) =>
        h('div', { class: 'feed-item' }, h('span', { class: 'f-ico' }, K.icon(OP_ICON(a.op || ''))),
          h('div', { class: 'f-main' }, h('div', { class: 'f-op' }, h('span', { class: 'mono' }, a.op), a.object ? ' · ' + a.object : ''),
            h('div', { class: 'f-meta', title: K.date(a.ts) }, K.ago(a.ts) + ' · ' + a.actor)),
          K.pill(a.result, ['ok', 'done', 'applied'].includes(a.result) ? 'ok' : a.result === 'rolled_back' ? 'warn' : 'danger', false))))
        : K.empty('scroll-text', 'Aucune opération', '', null, true), 'w-7'));

      // ------------------------------------------------------------------ mises à jour
      grid.append(tile('system', 'circle-arrow-up', 'Mises à jour', ['#/updates', 'Ouvrir'], h('div', { class: 'form' },
        up.kstore_available ? h('div', { class: 'alert alert-info' }, K.icon('rocket'), h('span', {}, 'kstore ' + up.kstore_current + ' → ', h('b', {}, up.kstore_latest), ' disponible'))
          : h('div', { class: 'inline' }, K.pill('kstore ' + up.kstore_current + ' à jour', 'ok')),
        h('div', { class: 'inline' }, up.apt_count ? K.pill(K.plural(up.apt_count, 'paquet Debian') + (up.apt_security ? ' dont ' + up.apt_security + ' sécurité' : ''), up.apt_security ? 'warn' : 'info', 'package')
          : K.pill('Paquets Debian à jour', 'ok', 'package-check'), up.reboot_required ? K.pill('redémarrage requis', 'warn', 'power') : null),
        h('div', { class: 'muted' }, 'Dernière vérification : ' + (up.checked ? K.ago(up.checked) : 'jamais'))), 'w-4'));

      // ------------------------------------------------------------------ configuration (révision + écart, en différé)
      const rev = d.revision || {};
      const drift = h('div', {}, h('span', { class: 'spin' }), ' Recherche d\'écarts…');
      grid.append(tile('system', 'git-branch', 'Configuration', ['#/config', 'Révisions'], h('div', { class: 'form' },
        h('div', {}, h('div', { class: 'txt' }, rev.id ? 'Révision ' + rev.id : 'Aucune révision appliquée'),
          rev.id ? h('div', { class: 'muted' }, K.ago(rev.ts) + ' · ' + (rev.actor || '') + (rev.reason ? ' · ' + rev.reason : '')) : null), drift), 'w-4'));
      K.get('/api/drift').then((r) => {
        K.clear(drift);
        if (!r.drift) drift.append(K.pill('Machine conforme à la configuration', 'ok'));
        else {
          drift.append(K.note('Écart constaté : ' + (r.error || (r.units || []).map((u) => u.title).join(', ')), 'warn'));
          if (K.can('admin')) drift.append(K.btn('Rétablir la configuration', async () => K.planApply(await K.desired(), {}, { reason: 'rétablir (écart)' }), 'btn-sm', {}, 'rotate-ccw'));
        }
      }).catch((e) => { K.clear(drift).append(K.pill(e.detail || e.message, 'danger')); });

      // ------------------------------------------------------------------ identités
      const dir = d.directory;
      grid.append(tile('identity', 'users', 'Identités', ['#/directory', 'Annuaire'], h('div', { class: 'form' },
        dir.mode === 'ad' ? h('div', { class: 'inline' }, K.pill('Active Directory ' + dir.realm, dir.ok ? 'ok' : 'danger', 'building-2'), h('span', { class: 'muted' }, dir.workgroup))
          : h('div', { class: 'inline' }, K.pill('Comptes locaux uniquement', 'off', 'building-2')),
        h('div', { class: 'inline' }, K.pill(K.plural(d.identity.users, 'utilisateur local', 'utilisateurs locaux'), 'acc', 'user'), K.pill(K.plural(d.identity.groups, 'groupe local', 'groupes locaux'), 'acc', 'users')),
        h('div', { class: 'muted' }, 'Heure ' + (ho.ntp_synchronized ? 'synchronisée' : 'NON synchronisée') + ' · ' + (ho.timezone || ''))), 'w-4'));
    }
  };
})();
