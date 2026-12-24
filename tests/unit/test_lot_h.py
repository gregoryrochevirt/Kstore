"""Lot H (1.7.1) : identité NFS par ressource HA (bug 8), management en DHCP (bug 1), pas d'e-mail « Bascule HA »
pendant une opération demandée (V13), S3 et réplication en actif / actif (V1)."""
import json

from kstore import had, nfsinst
from kstore.agent import alertes, ha, network, shares
from kstore.schema import DesiredState

C = {'cluster': 'cl-t', 'node': 'n1', 'peer': 'n2', 'mode': 'aa', 'vip': '10.0.30.167', 'vip_b': '10.0.30.168',
     'prefix': 24, 'iface': 'ens36', 'port_drbd': 7789, 'port_drbd_b': 7790, 'disk': '/dev/disk/by-id/a',
     'disk_b': '/dev/disk/by-id/b'}

D = {'volume_groups': [{'name': 'vg-a', 'pvs': ['/dev/drbd/by-res/kha/0']},
                       {'name': 'vg-b', 'pvs': ['/dev/drbd/by-res/khb/0']},
                       {'name': 'vg-l', 'pvs': ['/dev/disk/by-id/ata-L']}],
     'volumes': [{'name': 'pa', 'vg': 'vg-a', 'size_gib': 1, 'fs': 'ext4'},
                 {'name': 'pb', 'vg': 'vg-b', 'size_gib': 1, 'fs': 'ext4'},
                 {'name': 'pl', 'vg': 'vg-l', 'size_gib': 1, 'fs': 'ext4'}],
     'nfs_exports': [{'volume': v, 'clients': [{'host': '10.0.30.0/24', 'access': 'rw'}]} for v in ('pa', 'pb', 'pl')]}


# --------------------------------------------------------------------------------------------- bug 8 : NFS
def test_identite_et_conf_instance():
    assert nfsinst.scope('cl-t', 'khb') == 'kstore-cl-t-khb'
    t = nfsinst.render_conf(8, ['3', '4.2'], 'cl-t', 'khb')
    assert 'scope=kstore-cl-t-khb\n' in t and 'threads=8\n' in t
    assert 'vers3=y' in t and 'vers4.1=n' in t and 'vers4.2=y' in t and 'vers4.0=n' in t
    assert 'host=' not in t            # l'instance écoute sur toutes ses adresses (une seule : la veth)
    assert nfsinst.adresses('kha') == ('169.254.110.1', '169.254.110.2')
    assert nfsinst.adresses('khc') == ('169.254.112.1', '169.254.112.2')


def test_redirection_nat():
    t = nfsinst.render_nat('khb', '10.0.30.168', 'ens36')
    assert 'table ip kstore-nfs-khb {' in t
    assert 'ip daddr 10.0.30.168 tcp dport { 111, 2049, 20048, 32765, 32766, 32803 } dnat to 169.254.111.2' in t
    assert 'ip daddr 10.0.30.168 udp dport { 111, 2049, 20048, 32765, 32766, 32769 } dnat to 169.254.111.2' in t
    assert 'ip saddr 169.254.111.2 oifname != "kn-khb" snat to 10.0.30.168' in t
    assert 'iifname { "ens36", "kn-khb" } drop' in t
    # « fwd », « pre », « post » sont des mots de nftables (refusés au banc 2026-12-24 21:00)
    assert 'chain fwd' not in t and 'chain kfwd {' in t
    assert nfsinst.PORTS_TCP == tuple(network.PORTS['nfs'][0]) and nfsinst.PORTS_UDP == tuple(network.PORTS['nfs'][1])


def test_pare_feu_instance():
    assert nfsinst.render_fw(None, 'ens36') == '' and nfsinst.render_fw({'enabled': False}, 'ens36') == ''
    fw = {'enabled': True, 'rules': [
        {'service': 'nfs', 'interfaces': [], 'sources': ['10.0.30.0/24', 'fd00::/8']},
        {'service': 'nfs', 'interfaces': ['ens33'], 'sources': ['10.9.9.0/24']},     # autre interface : ignorée
        {'service': 'ssh', 'interfaces': [], 'sources': []}]}
    t = nfsinst.render_fw(fw, 'ens36')
    assert 'policy drop;' in t
    assert 'ip saddr { 10.0.30.0/24 } tcp dport { 111, 2049, 20048, 32765, 32766, 32803 } accept' in t
    assert 'ip6 saddr { fd00::/8 } udp dport { 111, 2049, 20048, 32765, 32766, 32769 } accept' in t
    assert '10.9.9.0' not in t and 'dport 22' not in t
    t = nfsinst.render_fw({'enabled': True, 'rules': [{'service': 'nfs', 'interfaces': ['ens36'], 'sources': []}]},
                          'ens36')
    assert '    tcp dport { 111, 2049' in t


def test_exports_repartis_par_ressource(monkeypatch):
    monkeypatch.setattr(ha, 'conf', lambda: dict(C))
    monkeypatch.setattr(network, 'fw_courant', lambda: None)
    d = DesiredState.model_validate(D)
    inst = shares.instances_nfs(d)
    assert set(inst) == {'kha', 'khb'}
    assert '/srv/kstore/pa ' in inst['kha']['exports'] and '/srv/kstore/pb' not in inst['kha']['exports']
    assert '/srv/kstore/pb ' in inst['khb']['exports']
    assert '"vip": "10.0.30.168"' in inst['khb']['instance'] and 'kstore-cl-t-khb' in inst['khb']['conf']
    # ressource sans export (part locale d'un nœud qui ne la détient pas) : instance à arrêter
    d2 = d.model_copy(update={'nfs_exports': [e for e in d.nfs_exports if e.volume != 'pb']})
    assert shares.instances_nfs(d2)['khb']['exports'] == ''


def test_plan_nfs_hote_sans_exports_ha(monkeypatch, tmp_path):
    monkeypatch.setattr(ha, 'conf', lambda: dict(C))
    monkeypatch.setattr(network, 'fw_courant', lambda: None)
    monkeypatch.setattr(shares, 'EXPORTS', str(tmp_path / 'kstore.exports'))
    monkeypatch.setattr(shares, 'NFS_CONF', str(tmp_path / 'kstore.conf'))
    monkeypatch.setattr(nfsinst, 'ETC', str(tmp_path / 'nfs'))
    monkeypatch.setattr(shares, 'unit_props', lambda u: {'ActiveState': 'inactive'})
    d = DesiredState.model_validate(D)
    [u] = shares.plan_nfs(d)
    acts = [(s.action, s.obj) for s in u.steps]
    # l'hôte n'exporte que le volume local ; A et B ont chacune leur instance
    assert ('nfs.export.add', '/srv/kstore/pl') in acts
    assert not any(o in ('/srv/kstore/pa', '/srv/kstore/pb') for _, o in acts)
    assert ('nfs.instance.start', 'NFS kha') in acts and ('nfs.instance.start', 'NFS khb') in acts


def test_plan_nfs_sans_ha_inchange(monkeypatch, tmp_path):
    monkeypatch.setattr(ha, 'conf', lambda: None)
    monkeypatch.setattr(shares, 'EXPORTS', str(tmp_path / 'kstore.exports'))
    monkeypatch.setattr(shares, 'NFS_CONF', str(tmp_path / 'kstore.conf'))
    monkeypatch.setattr(shares, 'unit_props', lambda u: {'ActiveState': 'active'})
    d = DesiredState.model_validate(D)
    [u] = shares.plan_nfs(d)
    assert sorted(s.obj for s in u.steps if s.action == 'nfs.export.add') == \
        ['/srv/kstore/pa', '/srv/kstore/pb', '/srv/kstore/pl']
    assert not any(s.action.startswith('nfs.instance') for s in u.steps)


def test_parse_exportfs():
    t = '/srv/kstore/pa  10.0.30.0/24(sync,wdelay)\n/srv/kstore/tres-long-chemin\n\t\t10.0.0.1(rw)\n'
    assert shares._parse_exportfs(t) == {'/srv/kstore/pa': {'10.0.30.0/24'},
                                         '/srv/kstore/tres-long-chemin': {'10.0.0.1'}}


# --------------------------------------------------------------------------------------------- V13
def test_bascule_voulue_sans_evenement():
    st = {'enabled': True, 'mode': 'aa', 'ressources': {
        'kha': {'role': 'active', 'drbd': {'up': True, 'cs': 'Connected', 'disk': 'UpToDate'}}}}
    avant = {'kha': 'passive'}
    # panne réelle : aucune opération demandée notée → événement
    p, _ = alertes.problemes_ha({**st, 'volontaire_t': 0}, avant, 'n1', depuis=1000.0)
    assert [x['code'] for x in p] == ['ha_bascule']
    # opération demandée notée depuis le relevé précédent (ou juste avant) → pas d'e-mail
    for t in (1030.0, 996.0):
        p, _ = alertes.problemes_ha({**st, 'volontaire_t': t}, avant, 'n1', depuis=1000.0)
        assert p == []
    # opération ancienne (avant le relevé précédent) : la bascule d'après est une panne
    p, _ = alertes.problemes_ha({**st, 'volontaire_t': 900.0}, avant, 'n1', depuis=1000.0)
    assert [x['code'] for x in p] == ['ha_bascule']


def test_volontaire_demon():
    v = had.volontaire
    assert not v({}, {}, False, False, False, [], 100.0)
    assert v({}, {}, True, False, False, [], 100.0)                        # procédure en cours (thread)
    assert v({}, {'etapes': [1], 'fin': None}, False, False, False, [], 100.0)
    assert v({}, {'etapes': [1], 'fin': 80.0}, False, False, False, [], 100.0)      # retours juste après la fin
    assert not v({}, {'etapes': [1], 'fin': 10.0}, False, False, False, [], 100.0)
    assert v({}, {}, False, True, False, [], 100.0)                        # « Basculer vers »
    assert v({'pairs_coupes': ['n2']}, {}, False, False, False, [], 100.0)
    assert v({}, {}, False, False, False, [{'vol': True}], 100.0)            # le pair annonce une opération
    assert v({}, {}, False, False, False, [{'maint': True}], 100.0)
    assert not v({}, {}, False, False, False, [{'role': 'active'}], 100.0)


# --------------------------------------------------------------------------------------------- bug 1
def test_ip_de_attend_le_bail(monkeypatch):
    reponses = [[], [], ['192.0.2.47/24']]
    monkeypatch.setattr(ha, '_adresses', lambda i: reponses.pop(0) if reponses else ['192.0.2.47/24'])
    monkeypatch.setattr(ha.time, 'sleep', lambda s: None)
    assert ha._ip_de('ens33') == '192.0.2.47'
    monkeypatch.setattr(ha, '_adresses', lambda i: [])
    try:
        ha._ip_de('ens33', attente=0)
    except ha.PlanError as e:
        assert 'aucune adresse IPv4 sur ens33' in str(e)
    else:
        raise AssertionError('refus attendu')


def test_attendre_dhcp(monkeypatch):
    vus = [{}, {'ens33': '192.0.2.47'}]
    monkeypatch.setattr(network, '_dhcp_adresses', lambda: vus.pop(0) if vus else {'ens33': '192.0.2.47'})
    monkeypatch.setattr(network.time, 'sleep', lambda s: None)
    network._attendre_dhcp({'ens33': '192.0.2.47'})
    assert vus == []


# ------------------------------------------------------------------ bugs 10 et 11 : reprise incomplète
def _e_inc(**kw):
    """Vu de 01a : 01a détient kha (préférée) et khb (préférée de 01b) ; la reprise de khb a échoué ici."""
    e = {'node': 'kstore-ha-01a', 'peer': 'kstore-ha-01b', 'ressources': ['kha', 'khb'],
         'pref': {'kha': 'kstore-ha-01a', 'khb': 'kstore-ha-01a'},
         'moi': {'kha': {'role': 'active', 'disk': 'UpToDate', 'cs': 'Connected', 'peer_role': 'Secondary'},
                 'khb': {'role': 'active', 'disk': 'UpToDate', 'cs': 'Connected', 'peer_role': 'Secondary',
                         'incomplete': True}},
         'maint': False, 'pair_vivant': True, 'hash': 'h',
         'pair': {'maint': False, 'hash': 'h', 'res': {'kha': {'role': 'passive', 'disk': 'UpToDate'},
                                                      'khb': {'role': 'passive', 'disk': 'UpToDate'}}},
         'temoin_ok': True, 'temoin_pair': 0.5, 'temoin_depuis': 3600, 'demarre': True, 'pret': {}}
    e.update(kw)
    return e


def test_reprise_incomplete_reessai_puis_rendue():
    assert [a[:2] for a in had.regles_aa(_e_inc())['actions']] == [('reessai', 'khb')]
    # essai récent : on attend REESSAI s
    assert had.regles_aa(_e_inc(essais={'khb': 1}, essai_depuis={'khb': 5}))['actions'] == []
    assert [a[:2] for a in had.regles_aa(_e_inc(essais={'khb': 1}, essai_depuis={'khb': had.REESSAI}))['actions']] \
        == [('reessai', 'khb')]
    # après ESSAIS échecs : rendue au pair à jour et connecté
    d = had.regles_aa(_e_inc(essais={'khb': had.ESSAIS}, essai_depuis={'khb': had.REESSAI}))
    assert [a[:2] for a in d['actions']] == [('rendre', 'khb')]


def test_reprise_incomplete_jamais_rendue_a_un_pair_qui_a_echoue():
    pair = _e_inc()['pair']
    pair['echecs'] = ['khb']
    d = had.regles_aa(_e_inc(pair=pair, essais={'khb': 5}, essai_depuis={'khb': had.REESSAI}))
    assert [a[:2] for a in d['actions']] == [('reessai', 'khb')]
    # pair muet : essais seulement
    d = had.regles_aa(_e_inc(pair_vivant=False, essais={'khb': 5}, essai_depuis={'khb': had.REESSAI}))
    assert [a[:2] for a in d['actions']] == [('reessai', 'khb')]


def test_pas_de_retour_vers_un_noeud_en_echec():
    e = _e_inc(pref={'kha': 'kstore-ha-01a', 'khb': 'kstore-ha-01b'})
    e['moi']['khb']['incomplete'] = False
    assert had.retour_possible(e, 'khb')
    e['pair']['echecs'] = ['khb']
    assert not had.retour_possible(e, 'khb')


def test_incompletes_gardees_apres_redemarrage_agent(monkeypatch, tmp_path):
    f = tmp_path / 'incompletes.json'
    monkeypatch.setattr(ha, 'INCOMPLETES_F', str(f))
    s = ha._Incompletes()
    s.add('khb')
    assert ha._Incompletes().charger() == {'khb'}          # nouvel agent : liste relue
    s.discard('khb')
    assert ha._Incompletes().charger() == set()
    f.write_text(json.dumps({'boot': ha._boot_id(), 'res': ['khb', '../x', 3]}))
    assert ha._Incompletes().charger() == {'khb'}
    f.write_text(json.dumps({'boot': 'autre-demarrage', 'res': ['khb']}))     # machine redémarrée : ignorée
    assert ha._Incompletes().charger() == set()
    f.write_text('["khb"]')
    assert ha._Incompletes().charger() == set()


def test_annonce_ne_pose_pas_adresse_incomplete(monkeypatch, tmp_path):
    monkeypatch.setattr(ha, 'INCOMPLETES_F', str(tmp_path / 'i.json'))
    inc = ha._Incompletes()
    inc.add('khb')
    monkeypatch.setattr(ha, 'INCOMPLETES', inc)
    poses = []
    c = {'mode': 'aa', 'iface': 'ens36'}
    monkeypatch.setattr(ha, 'multi', lambda c=None: True)
    monkeypatch.setattr(ha, 'ressources', lambda c=None: ['kha', 'khb'])
    monkeypatch.setattr(ha, 'drbd', lambda r=None: {'role': 'Primary'})
    monkeypatch.setattr(ha, '_a_vip', lambda c, r='kha': False)
    monkeypatch.setattr(ha, 'isole_bloque', lambda r: False)
    monkeypatch.setattr(ha, '_vip', lambda on, r='kha': poses.append((on, r)))
    monkeypatch.setattr(ha, 'log', lambda m: None)
    ha._announce(c)
    assert poses == [(True, 'kha')]


def test_annonce_retire_adresse_incomplete(monkeypatch, tmp_path):
    monkeypatch.setattr(ha, 'INCOMPLETES_F', str(tmp_path / 'i.json'))
    inc = ha._Incompletes()
    inc.add('khb')
    monkeypatch.setattr(ha, 'INCOMPLETES', inc)
    faits = []
    monkeypatch.setattr(ha, 'ressources', lambda c=None: ['khb'])
    monkeypatch.setattr(ha, 'multi', lambda c=None: True)
    monkeypatch.setattr(ha, 'drbd', lambda r=None: {'role': 'Primary'})
    monkeypatch.setattr(ha, '_a_vip', lambda c, r='kha': True)
    monkeypatch.setattr(ha, 'isole_bloque', lambda r: False)
    monkeypatch.setattr(ha, '_vip', lambda on, r='kha': faits.append((on, r)))
    monkeypatch.setattr(ha, 'log', lambda m: None)
    ha._announce({'mode': 'aa', 'iface': 'ens36'})
    assert faits == [(False, 'khb')]


def test_ressource_rendue_apres_echec_prise_par_le_pair():
    """01a a rendu khb (sa préférée) après 3 échecs : 01a ne la reprend pas, 01b la prend."""
    moi = {'kha': {'role': 'active', 'disk': 'UpToDate', 'cs': 'Connected', 'peer_role': 'Secondary'},
           'khb': {'role': 'passive', 'disk': 'UpToDate', 'cs': 'Connected', 'peer_role': 'Secondary'}}
    pair = {'maint': False, 'hash': 'h', 'res': {'kha': {'role': 'passive', 'disk': 'UpToDate'},
                                                'khb': {'role': 'passive', 'disk': 'UpToDate'}}}
    ici = _e_inc(moi=moi, pair=dict(pair), echecs_ici=['khb'])
    assert had.regles_aa(ici)['actions'] == []
    # vu de 01b (non préféré) : le pair annonce son échec sur khb
    moi_b = {'kha': {'role': 'passive', 'disk': 'UpToDate', 'cs': 'Connected', 'peer_role': 'Primary'},
             'khb': {'role': 'passive', 'disk': 'UpToDate', 'cs': 'Connected', 'peer_role': 'Secondary'}}
    pair_a = {'maint': False, 'hash': 'h', 'echecs': ['khb'],
              'res': {'kha': {'role': 'active', 'disk': 'UpToDate'}, 'khb': {'role': 'passive', 'disk': 'UpToDate'}}}
    vu_b = _e_inc(node='kstore-ha-01b', peer='kstore-ha-01a', moi=moi_b, pair=pair_a)
    assert [a[:2] for a in had.regles_aa(vu_b)['actions']] == [('promote', 'khb')]
    pair_a['echecs'] = []
    assert had.regles_aa(vu_b)['actions'] == []


# ------------------------------------------------------------------ accusés « tickle » (reprise après panne)
def test_tickle_segment_somme_de_controle():
    import socket
    import struct
    from kstore import tickle
    seg = tickle.segment('198.51.100.168', '198.51.100.55', 2049, 887)
    assert len(seg) == 20
    sport, dport, seq, ack, off, flags, win = struct.unpack('!HHIIBBH', seg[:16])
    assert (sport, dport, seq, ack, off >> 4, flags) == (2049, 887, 0, 0, 5, 0x10)
    pseudo = socket.inet_aton('198.51.100.168') + socket.inet_aton('198.51.100.55') + struct.pack('!BBH', 0, 6, 20)
    assert tickle._somme(pseudo + seg) == 0          # somme de contrôle juste : le total vaut 0xffff


def test_tickle_lire_ss_et_validation():
    from kstore import tickle
    ss = ('0 0 198.51.100.168:2049 198.51.100.55:887\n'
          '0 0 198.51.100.167:2049 198.51.100.56:900\n'
          '0 0 [::ffff:198.51.100.168]:445 [::ffff:198.51.100.57]:50000\n'
          '0 0 198.51.100.168:22 198.51.100.55:40000\n')
    assert tickle.lire_ss(ss, '198.51.100.168') == [['198.51.100.55', 887, 2049], ['198.51.100.57', 50000, 445]]
    assert len(tickle.lire_ss(ss)) == 3
    assert tickle.valides([['198.51.100.55', 887, 2049], ['x', 1, 2049], ['10.0.0.1', 70000, 2049],
                           ['10.0.0.1', 5, 22], ['198.51.100.55', 887, 2049]]) == [('198.51.100.55', 887, 2049)]
