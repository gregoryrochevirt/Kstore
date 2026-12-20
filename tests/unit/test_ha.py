"""Haute disponibilité (1.4.0) : jeton d'appairage, fichier DRBD, PV répliqué, signature des battements."""
import os
import time

import pytest

from kstore import had
from kstore.agent import ha
from kstore.agent.plan import PlanError
from kstore.schema import VolumeGroup

C = {'cluster': 'cl-test', 'node': 'kstore-ha-01a', 'peer': 'kstore-ha-01b', 'local_ip': '10.0.20.31',
     'peer_ip': '10.0.20.32', 'mgmt_ip': '10.0.0.31', 'peer_mgmt': '10.0.0.32', 'vip': '10.0.30.30', 'prefix': 24,
     'port_drbd': 7789, 'port_ha': 7795, 'peer_host': 'kstore-ha-01b', 'iface': 'ens33', 'disk': '/dev/disk/by-id/wwn-0x1'}


def test_jeton_vu_du_pair(monkeypatch):
    monkeypatch.setattr(ha, 'read', lambda p, d=None: 'k' * 43 + '\n')
    j = ha.lire_jeton(ha.jeton(C))
    assert (j['node'], j['peer'], j['local_ip'], j['peer_ip'], j['peer_mgmt']) == \
        ('kstore-ha-01b', 'kstore-ha-01a', '10.0.20.32', '10.0.20.31', '10.0.0.31')
    assert j['key'] == 'k' * 43


def test_jeton_illisible():
    with pytest.raises(PlanError):
        ha.lire_jeton('pas-un-jeton')


def test_fichier_drbd():
    t = ha._res_text(C, 'secret')
    assert 'protocol C' in t and 'cram-hmac-alg sha256' in t and 'after-sb-2pri disconnect' in t
    assert 'address 10.0.20.31:7789' in t and 'address 10.0.20.32:7789' in t
    assert 'disk /dev/kha-cl-test/drbd' in t and 'minor 10' in t and 'ping-int 3' in t


def test_pv_drbd_accepte():
    VolumeGroup(name='vg-cluster', pvs=['/dev/drbd/by-res/kha/0'])
    with pytest.raises(ValueError):
        VolumeGroup(name='vg-x', pvs=['/dev/drbd10'])


def test_battement_signe_et_anti_rejeu():
    a, b = had.Signe(b'cle', 'n1'), had.Signe(b'cle', 'n2')
    m = a.emballer({'k': 'hb', 'role': 'active'})
    assert b.deballer(m, 'udp-repl')['role'] == 'active'
    assert b.deballer(m, 'udp-repl') is None                       # rejeu
    assert had.Signe(b'autre', 'n2').deballer(a.emballer({'k': 'hb'}), 'x') is None   # mauvaise clé
    assert a.deballer(a.emballer({'k': 'hb'}), 'y') is None        # son propre message


def test_battement_perime(monkeypatch):
    a, b = had.Signe(b'cle', 'n1'), had.Signe(b'cle', 'n2')
    m = a.emballer({'k': 'hb'})
    monkeypatch.setattr(time, 'time', lambda: 10 ** 10)
    assert b.deballer(m, 'udp-repl') is None


# 1.5.0 : management séparé du stockage (port dédié ou VLAN)
def _base(**kw):
    b = {'cluster': 'cl-test', 'node': 'n1', 'peer': 'n2', 'local_ip': '10.0.20.31', 'peer_ip': '10.0.20.32',
         'peer_mgmt': '10.0.0.32', 'vip': '10.0.30.30', 'prefix': 24, 'iface': 'eth1', 'mgmt_iface': 'eth0',
         'disk': '/dev/disk/by-id/wwn-0x1'}
    b.update(kw)
    return b


@pytest.fixture
def interfaces(monkeypatch):
    monkeypatch.setattr(ha.os.path, 'isdir', lambda p: p.startswith('/sys/class/net/eth'))
    monkeypatch.setattr(ha.os.path, 'exists', lambda p: True)
    monkeypatch.setattr(ha, '_adresses', lambda i: {'eth0': ['10.0.0.31/24']}.get(i, []))


def test_stockage_separe_accepte(interfaces):
    c = ha._valider(_base())
    assert (c['iface'], c['mgmt_iface']) == ('eth1', 'eth0')
    assert ha._valider(_base(iface='eth0.30'))['iface'] == 'eth0.30'       # VLAN sur la même carte


def test_stockage_meme_interface_refuse(interfaces):
    with pytest.raises(PlanError, match='autre interface'):
        ha._valider(_base(iface='eth0'))


def test_vip_dans_le_management_refusee(interfaces):
    with pytest.raises(PlanError, match='réseau de management'):
        ha._valider(_base(vip='10.0.0.30'))


def test_conf_1_4_0_sans_interface_de_management(monkeypatch):
    import json
    monkeypatch.setattr(ha, 'read', lambda p, d=None: json.dumps(C))
    assert ha.conf()['mgmt_iface'] == 'ens33'


def test_vlan_stockage_numero_invalide():
    from kstore.agent import network
    for vid in (0, 4095, 'x', None):
        with pytest.raises(PlanError, match='1 à 4094'):
            network.vlan_stockage('eth0', vid, None, 'test')


def test_config_courante_relevee(monkeypatch):
    from kstore.agent import network
    monkeypatch.setattr(network, 'read', lambda p, d=None: d)
    monkeypatch.setattr(network, 'observe', lambda: {
        'interfaces': [{'name': 'eth0', 'kind': 'ethernet', 'addresses': ['10.0.0.31/24'], 'dhcp': False, 'mtu': 1500},
                       {'name': 'eth1', 'kind': 'ethernet', 'addresses': [], 'dhcp': False, 'mtu': 9000}],
        'routes': [{'to': 'default', 'via': '10.0.0.254', 'dev': 'eth0'}], 'dns': ['10.0.0.1']})
    c = network.config_courante()
    assert c['ethernets'] == [{'name': 'eth0', 'role': 'mgmt', 'dhcp4': False, 'addresses': ['10.0.0.31/24'],
                               'gateway4': '10.0.0.254', 'dns': ['10.0.0.1'], 'mtu': 1500}]


def test_vlan_management_adresse_obligatoire(monkeypatch):
    from kstore.agent import network
    monkeypatch.setattr(network.os.path, 'isdir', lambda p: True)
    with pytest.raises(PlanError, match='adresse du nœud obligatoire'):
        network.vlan_ha('eth0', 10, None, 'mgmt', 'test')


def test_management_en_vlan_stockage_sans_vlan(interfaces, monkeypatch):
    monkeypatch.setattr(ha, '_adresses', lambda i: {'eth0.10': ['10.0.10.31/24'], 'eth0': ['10.0.0.31/24']}.get(i, []))
    c = ha._valider(_base(iface='eth0', mgmt_iface='eth0.10', vip='10.0.30.30'))
    assert (c['iface'], c['mgmt_iface']) == ('eth0', 'eth0.10')
    with pytest.raises(PlanError, match='réseau de management'):
        ha._valider(_base(iface='eth0', mgmt_iface='eth0.10', vip='10.0.10.30'))


def test_reseau_sans_cluster(monkeypatch):
    monkeypatch.setattr(ha, 'conf', lambda: None)
    with pytest.raises(PlanError, match='non configurée'):
        ha.reseau({'iface': 'eth1'}, 'test')


def test_vip_jamais_adresse_fixe(monkeypatch):
    from kstore.agent import network
    monkeypatch.setattr(network, '_vip_ha', lambda: {'10.0.0.30'})
    e = {}
    network._addr_block(e, {'addresses': ['10.0.0.31/24', '10.0.0.30/24']}, 'eth0', set())
    assert e['addresses'] == ['10.0.0.31/24']


# 2026-12-20 : OVA renommée → systemd-udevd (ProtectHostname=yes) garde l'ancien nom, lien by-res absent
def test_lien_drbd_absent_udev_relance(monkeypatch):
    cmds, present = [], {'v': False}

    def faux_run(argv, **kw):
        cmds.append(argv)
        if argv[:2] == ['udevadm', 'trigger']:
            present['v'] = True
    monkeypatch.setattr(ha, 'run', faux_run)
    monkeypatch.setattr(ha, 'log', lambda m: None)
    monkeypatch.setattr(ha.os.path, 'exists', lambda p: present['v'] if p == ha.DEV else True)
    assert ha.lien_drbd(exiger=True)
    assert ['systemctl', 'restart', 'systemd-udevd.service'] in cmds
    assert ['udevadm', 'trigger', '--action=change', '/sys/block/drbd10'] in cmds


def test_lien_drbd_toujours_absent(monkeypatch):
    monkeypatch.setattr(ha, 'run', lambda argv, **kw: None)
    monkeypatch.setattr(ha, 'log', lambda m: None)
    monkeypatch.setattr(ha.os.path, 'exists', lambda p: False)
    assert ha.lien_drbd() is False
    with pytest.raises(PlanError, match='redémarrer le nœud'):
        ha.lien_drbd(exiger=True)


def test_lien_drbd_present_rien_a_faire(monkeypatch):
    cmds = []
    monkeypatch.setattr(ha, 'run', lambda argv, **kw: cmds.append(argv))
    monkeypatch.setattr(ha.os.path, 'exists', lambda p: True)
    assert ha.lien_drbd(exiger=True)
    assert cmds == [['udevadm', 'settle']]


def test_changement_nom_relance_udev(monkeypatch):
    from kstore.agent import system
    cmds = []
    monkeypatch.setattr(system, 'run', lambda argv, **kw: cmds.append(argv))
    monkeypatch.setattr(system, 'read', lambda p, d=None: '127.0.1.1 kstore\n')
    monkeypatch.setattr(system, 'write_atomic', lambda *a, **k: None)
    monkeypatch.setattr(system.os, 'uname', lambda: type('U', (), {'nodename': 'kstore'})())
    system.host_set('kstore-ha-01a', None, None)
    assert ['systemctl', 'restart', 'systemd-udevd.service'] in cmds
    cmds.clear()
    system.host_set('kstore', None, None)           # même nom : rien à relancer
    assert ['systemctl', 'restart', 'systemd-udevd.service'] not in cmds


def test_drbd_sans_zero_copie(monkeypatch, tmp_path):
    """OOM du 2026-12-20 : DRBD doit envoyer par copie (disable_sendpage=Y), au chargement et à chaud."""
    p = tmp_path / 'disable_sendpage'
    p.write_text('N\n')
    appels = []
    monkeypatch.setattr(ha, 'DRBD_SENDPAGE', str(p))
    monkeypatch.setattr(ha, 'run', lambda argv, **kw: appels.append(argv))
    ha.module_drbd()
    assert appels == [['modprobe', 'drbd', 'disable_sendpage=1']]
    assert p.read_text().strip() == 'Y'
    conf = open(os.path.join(os.path.dirname(__file__), '..', '..', 'packaging', 'debian', 'files',
                             'kstore-drbd.conf')).read()
    assert 'options drbd disable_sendpage=1' in conf


def _promotion(monkeypatch, apply_ok=True):
    """Promotion simulée : journal ordonné des commandes système et de l'application de l'état désiré."""
    from kstore.agent import engine
    evts, vip = [], {'ici': False}

    def faux_run(argv, **kw):
        evts.append(' '.join(argv[:3]))
        if argv[:3] == ['ip', 'addr', 'add']:
            vip['ici'] = True
    monkeypatch.setattr(ha, 'run', faux_run)
    monkeypatch.setattr(ha, 'log', lambda m: None)
    monkeypatch.setattr(ha, 'enabled', lambda: True)
    monkeypatch.setattr(ha, 'conf', lambda: dict(C))
    st = {'maintenance': False, 'gen': 1, 'role': 'passive'}
    monkeypatch.setattr(ha, 'state', lambda: dict(st))

    def faux_save(**kw):
        st.update(kw)
        evts.append('état ' + kw.get('role', ''))
    monkeypatch.setattr(ha, '_save_state', faux_save)
    monkeypatch.setattr(ha, 'drbd', lambda: {'up': True, 'role': 'Secondary', 'peer_role': 'Secondary',
                                             'disk': 'UpToDate'})
    monkeypatch.setattr(ha, 'lien_drbd', lambda exiger=False: True)
    monkeypatch.setattr(ha, 'ha_vgs', lambda: {'vg-cluster'})
    monkeypatch.setattr(ha, '_a_vip', lambda c, r='kha': vip['ici'])
    monkeypatch.setattr(ha, 'status', lambda: {'role': 'active'})
    monkeypatch.setattr(engine, 'applied', lambda: 'desire')
    monkeypatch.setattr(engine, 'build_plan', lambda d, s: [])

    def faux_apply(*a, **k):
        evts.append('apply')
        ha.announce()   # le démon rafraîchit l'annonce pendant la promotion : l'IP ne doit pas être posée ici
        return {'result': 'applied'} if apply_ok else {'result': 'failed', 'error': 'cible'}
    monkeypatch.setattr(engine, 'apply', faux_apply)
    return evts


def test_promotion_ip_du_cluster_apres_les_cibles(monkeypatch):
    """2026-12-20 : l'IP du cluster n'est posée et annoncée qu'une fois partages et cibles prêts (APD ESXi de 78 s
    sinon) ; liaison à une adresse absente permise pour les cibles liées à cette IP."""
    evts = _promotion(monkeypatch)
    ha.promote(actor='test')
    assert evts.index('sysctl -q -w') < evts.index('apply') < evts.index('ip addr add') < evts.index('arping -U -c')
    assert evts.count('ip addr add') == 1 and not ha._PROMOTION.is_set()


def test_promotion_ip_meme_si_application_incomplete(monkeypatch):
    evts = _promotion(monkeypatch, apply_ok=False)
    with pytest.raises(PlanError, match='reprise du service incomplète'):
        ha.promote(actor='test')
    assert evts.index('apply') < evts.index('ip addr add') < evts.index('arping -U -c')


def test_annonce_pendant_retrogradation_ne_remet_pas_ip(monkeypatch):
    """2026-12-20 04:20 : bascule 01a → 01b, l'annonce périodique tombée pendant demote (état encore « actif », IP
    déjà rendue) remettait l'IP du cluster sur 01a : deux nœuds avec 10.0.30.164. L'annonce cède au verrou."""
    from kstore.agent import engine
    vip = {'ici': True}
    ajouts = []

    def faux_run(argv, **kw):
        if argv[:3] == ['ip', 'addr', 'add']:
            ajouts.append(argv); vip['ici'] = True
        elif argv[:3] == ['ip', 'addr', 'del']:
            vip['ici'] = False
    st = {'role': 'active', 'maintenance': False}
    monkeypatch.setattr(ha, 'run', faux_run)
    monkeypatch.setattr(ha, 'log', lambda m: None)
    monkeypatch.setattr(ha, 'enabled', lambda: True)
    monkeypatch.setattr(ha, 'conf', lambda: dict(C))
    monkeypatch.setattr(ha, 'state', lambda: dict(st))
    monkeypatch.setattr(ha, '_save_state', lambda **kw: st.update(kw))
    monkeypatch.setattr(ha, '_a_vip', lambda c, r='kha': vip['ici'])
    monkeypatch.setattr(ha, 'drbd', lambda: {'role': 'Secondary'})
    monkeypatch.setattr(ha, 'status', lambda: dict(st))
    monkeypatch.setattr(engine, 'applied', lambda: 'desire')
    # le démon annonce pendant l'arrêt des services (IP déjà rendue, état encore actif)
    monkeypatch.setattr(ha, '_arret_service', lambda a: ha.announce())
    ha.demote(actor='test')
    assert not ajouts and not vip['ici'] and st['role'] == 'passive'


def test_annonce_passif_rend_ip(monkeypatch):
    vip = {'ici': True}

    def faux_run(argv, **kw):
        if argv[:3] == ['ip', 'addr', 'del']:
            vip['ici'] = False
    monkeypatch.setattr(ha, 'run', faux_run)
    monkeypatch.setattr(ha, 'log', lambda m: None)
    monkeypatch.setattr(ha, 'conf', lambda: dict(C))
    monkeypatch.setattr(ha, 'state', lambda: {'role': 'passive', 'maintenance': False})
    monkeypatch.setattr(ha, '_a_vip', lambda c, r='kha': vip['ici'])
    ha.announce()
    assert not vip['ici']


# ------------------------------------------------------------------ actif / actif avec témoin (2026-12-20)
from kstore import witness  # noqa: E402
from kstore.schema import DesiredState  # noqa: E402

CA = dict(C, mode='aa', disk_b='/dev/disk/by-id/wwn-0x2', vip_b='10.0.30.31', port_drbd_b=7790, temoin='10.0.0.40',
          port_temoin=7796, pref_a='kstore-ha-01a')


def _e(**kw):
    """Entrée de regles_aa vue de 01a : 01a détient kha (préférée), 01b détient khb (préférée), tout est sain."""
    e = {'node': 'kstore-ha-01a', 'peer': 'kstore-ha-01b', 'ressources': ['kha', 'khb'],
         'pref': {'kha': 'kstore-ha-01a', 'khb': 'kstore-ha-01b'},
         'moi': {'kha': {'role': 'active', 'disk': 'UpToDate', 'cs': 'Connected', 'peer_role': 'Secondary'},
                 'khb': {'role': 'passive', 'disk': 'UpToDate', 'cs': 'Connected', 'peer_role': 'Primary'}},
         'maint': False, 'pair_vivant': True, 'hash': 'h',
         'pair': {'maint': False, 'hash': 'h', 'res': {'kha': {'role': 'passive', 'disk': 'UpToDate'},
                                                      'khb': {'role': 'active', 'disk': 'UpToDate'}}},
         'temoin_ok': True, 'temoin_pair': 0.5, 'temoin_depuis': 3600, 'demarre': True, 'pret': {}}
    e.update(kw)
    return e


def test_aa_regime_normal_rien_ne_bouge():
    assert had.regles_aa(_e()) == {'actions': [], 'alerte': ''}


def test_aa_pair_perdu_temoin_ok_prise():
    """Règle 1 : pair perdu (deux chemins) et le témoin confirme qu'il est muet depuis PRISE s → prise de khb."""
    moi = _e()['moi']
    moi['khb']['peer_role'] = 'Unknown'
    d = had.regles_aa(_e(pair_vivant=False, temoin_pair=had.PRISE + 1, moi=moi))
    assert [a[:2] for a in d['actions']] == [('promote_auto', 'khb')]


def test_aa_pair_perdu_mais_pas_encore_confirme_par_le_temoin():
    moi = _e()['moi']
    moi['khb']['peer_role'] = 'Unknown'
    assert had.regles_aa(_e(pair_vivant=False, temoin_pair=had.PRISE - 5, moi=moi))['actions'] == []


def test_aa_lien_coupe_les_deux_vivants_personne_ne_vole():
    """Règle 2 : lien entre les nœuds coupé, chacun vivant (le témoin voit le pair) → aucune prise."""
    moi = _e()['moi']
    moi['khb']['peer_role'] = 'Unknown'
    d = had.regles_aa(_e(pair_vivant=False, temoin_pair=0.8, moi=moi))
    assert d['actions'] == [] and 'lien coupé' in d['alerte']


def test_aa_noeud_isole_rend_tout():
    """Règle 3 : ni pair ni témoin → le nœud rend ce qu'il sert et n'ouvre rien."""
    d = had.regles_aa(_e(pair_vivant=False, temoin_ok=False))
    assert [a[:2] for a in d['actions']] == [('demote', 'kha')] and 'isolé' in d['alerte']
    moi = _e()['moi']
    moi['kha']['role'] = 'passive'
    assert had.regles_aa(_e(pair_vivant=False, temoin_ok=False, moi=moi))['actions'] == []   # n'ouvre rien


def test_aa_isole_pas_avant_le_delai_de_demarrage():
    assert had.regles_aa(_e(pair_vivant=False, temoin_ok=False, demarre=False))['actions'] == []


def test_aa_temoin_seul_tombe_rien_ne_bouge_alerte():
    """Règle 4 : seul le témoin tombe → rien ne bouge, alerte."""
    d = had.regles_aa(_e(temoin_ok=False, temoin_pair=None))
    assert d['actions'] == [] and 'témoin injoignable' in d['alerte']


def test_aa_retour_au_noeud_prefere():
    moi = _e()['moi']
    moi['khb']['role'] = 'active'            # 01a sert aussi khb (après une panne de 01b)
    pair = {'maint': False, 'hash': 'h', 'res': {'kha': {'role': 'passive', 'disk': 'UpToDate'},
                                                 'khb': {'role': 'passive', 'disk': 'UpToDate'}}}
    e = _e(moi=moi, pair=pair)
    assert had.retour_possible(e, 'khb') and not had.retour_possible(e, 'kha')
    assert had.regles_aa(dict(e, pret={'khb': had.RETOUR - 1}))['actions'] == []
    assert [a[:2] for a in had.regles_aa(dict(e, pret={'khb': had.RETOUR}))['actions']] == [('demote', 'khb')]
    pair['res']['khb']['disk'] = 'Inconsistent'          # pas avant la fin de la resynchronisation
    assert not had.retour_possible(_e(moi=moi, pair=pair), 'khb')


def test_aa_ressource_libre_prise_par_le_prefere_ou_si_maintenance():
    moi = _e()['moi']
    moi['khb'] = {'role': 'passive', 'disk': 'UpToDate', 'cs': 'Connected', 'peer_role': 'Secondary'}
    libre = {'maint': False, 'hash': 'h', 'res': {'kha': {'role': 'passive', 'disk': 'UpToDate'},
                                                  'khb': {'role': 'passive', 'disk': 'UpToDate'}}}
    assert had.regles_aa(_e(moi=moi, pair=libre))['actions'] == []          # khb : 01b (préféré) la prend
    d = had.regles_aa(_e(moi=moi, pair=dict(libre, maint=True)))            # 01b en maintenance : 01a la prend
    assert [a[:2] for a in d['actions']] == [('promote', 'khb')]
    assert had.regles_aa(_e(moi=moi, pair=dict(libre, maint=True), maint=True))['actions'] == []


def test_aa_double_detenteur_celui_promu_auto_rend():
    moi = _e()['moi']
    moi['khb'] = {'role': 'active', 'disk': 'UpToDate', 'cs': 'StandAlone', 'peer_role': 'Unknown', 'auto': True}
    d = had.regles_aa(_e(moi=moi))
    assert ('resolve', 'khb') in [a[:2] for a in d['actions']]


def test_aa_fichier_drbd_khb():
    t = ha._res_text(CA, 'secret', 'khb')
    assert 'resource khb' in t and 'minor 11' in t and 'address 10.0.20.31:7790' in t and 'disk /dev/khb-cl-test/drbd' in t


def test_aa_preference_et_jeton(monkeypatch):
    assert ha.pref(CA, 'kha') == 'kstore-ha-01a' and ha.pref(CA, 'khb') == 'kstore-ha-01b'
    monkeypatch.setattr(ha, 'read', lambda p, d=None: 'k' * 43 + '\n')
    j = ha.lire_jeton(ha.jeton(dict(CA, mgmt_ip='10.0.0.31')))
    assert (j['mode'], j['vip_b'], j['temoin'], j['pref_a']) == ('aa', '10.0.30.31', '10.0.0.40', 'kstore-ha-01a')
    vu_de_b = dict(j, node='kstore-ha-01b', peer='kstore-ha-01a')
    assert ha.pref(vu_de_b, 'kha') == 'kstore-ha-01a' and ha.pref(vu_de_b, 'khb') == 'kstore-ha-01b'


def _etat_aa():
    return DesiredState.model_validate({
        'volume_groups': [{'name': 'vg-a', 'pvs': ['/dev/drbd/by-res/kha/0']},
                          {'name': 'vg-b', 'pvs': ['/dev/drbd/by-res/khb/0']}],
        'volumes': [{'name': 'va', 'vg': 'vg-a', 'size_gib': 1, 'fs': 'xfs'},
                    {'name': 'vb', 'vg': 'vg-b', 'size_gib': 1, 'fs': 'xfs'},
                    {'name': 'lb', 'vg': 'vg-b', 'size_gib': 1, 'fs': 'none'}],
        'nfs_exports': [{'volume': 'va', 'clients': [{'host': '10.0.0.0/24'}]},
                        {'volume': 'vb', 'clients': [{'host': '10.0.0.0/24'}]}],
        'iscsi_targets': [{'iqn': 'iqn.2026-12.lab:b', 'luns': [{'lun': 0, 'volume': 'lb'}]}]})


def test_aa_part_locale_par_ressource():
    d = _etat_aa()
    a = ha.filtre(d, {'kha'}, True)
    assert [v.name for v in a.volumes] == ['va'] and [e.volume for e in a.nfs_exports] == ['va'] and not a.iscsi_targets
    b = ha.filtre(d, {'khb'}, False)
    assert [v.name for v in b.volumes] == ['vb', 'lb'] and [t.iqn for t in b.iscsi_targets] == ['iqn.2026-12.lab:b']
    assert len(ha.filtre(d, {'kha', 'khb'}, True).volumes) == 3 and not ha.filtre(d, set(), False).volumes


def test_aa_cible_a_cheval_refusee():
    brut = _etat_aa().model_dump()
    brut['volumes'].append({'name': 'la', 'vg': 'vg-a', 'size_gib': 1, 'fs': 'none'})
    brut['iscsi_targets'][0]['luns'].append({'lun': 1, 'volume': 'la'})
    with pytest.raises(PlanError):
        ha.verifier_aa(DesiredState.model_validate(brut))
    ha.verifier_aa(_etat_aa())


def test_temoin_repond_et_refuse_les_etrangers():
    t = witness.Temoin({'port': 7796, 'clusters': {'cl-test': {'key': 'cle', 'nodes': ['kstore-ha-01a', 'kstore-ha-01b']}}})
    a, b = had.Signe(b'cle', 'kstore-ha-01a'), had.Signe(b'cle', 'kstore-ha-01b')
    assert t.traiter(b.emballer({'k': 'w', 'c': 'cl-test'}), '10.0.0.32')
    rep = a.deballer(t.traiter(a.emballer({'k': 'w', 'c': 'cl-test'}), '10.0.0.31'), 'udp-temoin')
    assert rep['k'] == 'wa' and rep['vus']['kstore-ha-01b'] < 1 and 'kstore-ha-01a' in rep['vus']
    assert t.traiter(had.Signe(b'autre', 'kstore-ha-01a').emballer({'k': 'w', 'c': 'cl-test'}), 'x') is None
    assert t.traiter(had.Signe(b'cle', 'intrus').emballer({'k': 'w', 'c': 'cl-test'}), 'x') is None
    m = a.emballer({'k': 'w', 'c': 'cl-test'})
    assert t.traiter(m, 'x') and t.traiter(m, 'x') is None                    # rejeu


def test_pv_drbd_khb_accepte():
    VolumeGroup(name='vg-b', pvs=['/dev/drbd/by-res/khb/0'])
    VolumeGroup(name='vg-c', pvs=['/dev/drbd/by-res/khc/0'])     # 3 nœuds (2026-12-20)
    with pytest.raises(ValueError):
        VolumeGroup(name='vg-x', pvs=['/dev/drbd/by-res/khd/0'])


def test_aa_libre_d_apres_le_battement_mais_drbd_voit_le_pair_primary():
    """Banc 2026-12-20 06:21:54 : pair qui redémarre, battement sans ses ressources → khb paraît libre ; DRBD voit
    pourtant le pair Primary : rien n'est tenté."""
    moi = _e()['moi']   # khb : peer_role Primary
    vide = {'maint': True, 'hash': 'h', 'res': {'kha': {'role': 'passive', 'disk': 'UpToDate'},
                                                'khb': {'role': 'passive', 'disk': 'UpToDate'}}}
    assert had.regles_aa(_e(moi=moi, pair=vide))['actions'] == []


# ------------------------------------------------------------------ gel DRBD actif / actif (kstore.fence)
def test_fence_temoin_repond_apres_le_gel_reprise(monkeypatch):
    from kstore import fence
    t = [1000.0]
    monkeypatch.setenv('DRBD_RESOURCE', 'khb')
    monkeypatch.setattr(fence, 'journal', lambda m: None)
    monkeypatch.setattr(fence, 'connecte', lambda r: False)
    monkeypatch.setattr(fence.time, 'time', lambda: t[0])
    monkeypatch.setattr(fence, 'vu', lambda: t[0] - 0.1 if t[0] > 1000.5 else 999.0)
    monkeypatch.setattr(fence.time, 'sleep', lambda s: t.__setitem__(0, t[0] + s))
    assert fence.main() == 5


def test_fence_pair_reconnecte(monkeypatch):
    from kstore import fence
    monkeypatch.setenv('DRBD_RESOURCE', 'kha')
    monkeypatch.setattr(fence, 'journal', lambda m: None)
    monkeypatch.setattr(fence, 'connecte', lambda r: True)
    assert fence.main() == 4


def test_fence_isole_bloque_puis_retire_l_adresse(monkeypatch):
    from kstore import fence
    from kstore.agent import ha
    t, appels = [1000.0], []
    monkeypatch.setenv('DRBD_RESOURCE', 'khb')
    monkeypatch.setattr(fence, 'journal', lambda m: None)
    monkeypatch.setattr(fence, 'connecte', lambda r: False)
    monkeypatch.setattr(fence, 'vu', lambda: 998.0)          # dernière réponse du témoin avant le gel
    monkeypatch.setattr(fence.time, 'time', lambda: t[0])
    monkeypatch.setattr(fence.time, 'sleep', lambda s: t.__setitem__(0, t[0] + s))
    monkeypatch.setattr(ha, 'bloquer_reponses', lambda r: appels.append(('bloquer', r)))
    monkeypatch.setattr(ha, '_vip', lambda on, r: appels.append(('vip', on, r)))
    assert fence.main() == 5
    assert appels == [('bloquer', 'khb'), ('vip', False, 'khb')]     # blocage AVANT le retrait, avant le dégel
    assert t[0] >= 1008.0                                            # 10 s après la dernière réponse du témoin


# ------------------------------------------------------------------ démarrage seul, réplication coupée (2026-12-20)
def _seul(serveur, a_jour, disk='Consistent'):
    """01a démarre seul : pair muet, témoin joignable qui ne voit pas 01b ; khb (préférée 01b) libre et Consistent."""
    moi = _e()['moi']
    moi['khb'] = {'role': 'passive', 'disk': disk, 'cs': 'WFConnection', 'peer_role': 'Unknown'}
    return _e(pair_vivant=False, pair={}, temoin_pair=None, moi=moi,
              temoin_res={'khb': {'serveur': serveur, 'gen': 3, 'a_jour': a_jour}})


def test_aa_seul_dernier_serveur_reprend_sans_forcer():
    d = had.regles_aa(_seul('kstore-ha-01a', ['kstore-ha-01a']))
    assert [a[:2] for a in d['actions']] == [('promote_force', 'khb')]


def test_aa_seul_copie_a_jour_au_dernier_changement_reprend():
    d = had.regles_aa(_seul('kstore-ha-01b', ['kstore-ha-01b', 'kstore-ha-01a']))
    assert [a[:2] for a in d['actions']] == [('promote_force', 'khb')]


def test_aa_seul_copie_en_retard_attend():
    """Banc 2026-12-20 07:33 : 01a seul, dernier serveur 01b sans copie de 01a à jour → attente, message clair."""
    d = had.regles_aa(_seul('kstore-ha-01b', ['kstore-ha-01b']))
    assert d['actions'] == [] and 'attend le retour de kstore-ha-01b' in d['alerte']


def test_aa_seul_sans_memoire_du_temoin_attend():
    moi = _seul('x', [])['moi']
    assert had.regles_aa(_e(pair_vivant=False, pair={}, temoin_pair=None, moi=moi, temoin_res={}))['actions'] == []


def test_aa_battement_vide_aucune_decision():
    """Banc 2026-12-20 07:24 : pair qui redémarre, battement sans état → ses ressources ne sont pas « libres »."""
    moi = _e()['moi']
    moi['khb'].update(role='passive', peer_role='Unknown')
    assert had.regles_aa(_e(pair={'maint': False, 'hash': 'h'}, moi=moi))['actions'] == []


def test_aa_replication_coupee_management_vivant_alerte_sans_arret():
    moi = _e()['moi']
    for r in moi:
        moi[r].update(cs='WFConnection', peer_role='Unknown')
    d = had.regles_aa(_e(moi=moi, temoin_ok=False, temoin_pair=None))
    assert d['actions'] == [] and 'réplication coupée' in d['alerte'] and 'témoin injoignable' in d['alerte']


def test_temoin_retient_le_dernier_serveur(monkeypatch, tmp_path):
    monkeypatch.setattr(witness, 'MEMOIRE', str(tmp_path / 'ress.json'))
    t = witness.Temoin({'port': 7796, 'clusters': {'cl': {'key': 'k', 'nodes': ['n1', 'n2']}}})
    t.noter('cl', 'n1', {'khb': {'pdsk': 'UpToDate'}})
    assert t.ress['cl']['khb']['a_jour'] == ['n1', 'n2'] and t.ress['cl']['khb']['gen'] == 1
    t.noter('cl', 'n1', {'khb': {'pdsk': 'Outdated'}})
    assert t.ress['cl']['khb'] | {'t': 0} == {'serveur': 'n1', 'gen': 1, 'a_jour': ['n1'], 't': 0}
    t.noter('cl', 'n2', {'khb': {'pdsk': 'DUnknown'}})
    assert t.ress['cl']['khb']['gen'] == 2
    t2 = witness.Temoin({'port': 7796, 'clusters': {'cl': {'key': 'k', 'nodes': ['n1', 'n2']}}})   # redémarrage
    assert t2.ress['cl']['khb']['serveur'] == 'n2' and t2.ress['cl']['khb']['a_jour'] == ['n2']


def test_fence_pair_vu_par_le_management_reprise(monkeypatch):
    from kstore import fence
    t = [1000.0]
    monkeypatch.setenv('DRBD_RESOURCE', 'kha')
    monkeypatch.setattr(fence, 'journal', lambda m: None)
    monkeypatch.setattr(fence, 'connecte', lambda r: False)
    monkeypatch.setattr(fence, 'vu', lambda: 0.0)                       # témoin arrêté
    monkeypatch.setattr(fence, 'pair', lambda r: (t[0], 'passive'))     # le pair bat par le management
    monkeypatch.setattr(fence.time, 'time', lambda: t[0])
    monkeypatch.setattr(fence.time, 'sleep', lambda s: t.__setitem__(0, t[0] + s))
    assert fence.main() == 5 and t[0] < 1002


def test_replication_dans_le_management_refusee():
    c = {'local_ip': '10.0.0.162', 'peer_ip': '10.0.0.163'}
    with pytest.raises(PlanError, match='réseau de management'):
        ha.verif_replication(c, ['10.0.0.160/24'], ['10.0.30.160/24'])
    with pytest.raises(PlanError, match='réseau de stockage'):
        ha.verif_replication({'local_ip': '10.0.20.160', 'peer_ip': '10.0.30.9'}, ['10.0.0.160/24'], ['10.0.30.160/24'])
    ha.verif_replication({'local_ip': '10.0.20.160', 'peer_ip': '10.0.20.161'}, ['10.0.0.160/24'], ['10.0.30.160/24'])


def test_replication_ports_controles(monkeypatch):
    from kstore.agent import network
    monkeypatch.setattr(network.os.path, 'isdir', lambda p: not p.endswith('/bonding'))
    monkeypatch.setattr(network, 'config_courante', lambda: {'ethernets': [{'name': 'ens33', 'role': 'mgmt'}], 'vlans': [], 'bonds': []})
    for ifaces, adr in ((['ens35', 'ens35'], '10.0.20.1/24'), ([], '10.0.20.1/24'), (['ens35'], '10.0.20.1'),
                        (['ens33'], '10.0.20.1/24'), (['ens35;x'], '10.0.20.1/24')):
        with pytest.raises(PlanError):
            network.replication_ha(ifaces, adr, 't')


def test_plan_ignore_les_groupes_d_une_ressource_non_detenue(monkeypatch):
    """Banc 2026-12-20 07:35 : démarrage seul, prise de kha alors que vg-b (khb) restait visible → suppression de
    vg-b proposée. Les groupes d'une ressource non détenue sortent de l'observation."""
    monkeypatch.setattr(ha.os.path, 'exists', lambda p: False)
    obs = {'vgs': {'vg-a': {'pvs': [{'dev': '/dev/drbd10', 'id': '/dev/drbd/by-res/kha/0'}]},
                   'vg-b': {'pvs': [{'dev': '/dev/drbd11', 'id': '/dev/drbd/by-res/khb/0'}]},
                   'kstore-vg': {'pvs': [{'dev': '/dev/sda3', 'id': 'x'}]}},
           'volumes': {'va': {'backing': {'vg': 'vg-a'}}, 'vb': {'backing': {'vg': 'vg-b'}}},
           'snapshots': [{'volume': 'vb'}, {'volume': 'va'}], 'lv_raw': [{'vg_name': 'vg-b'}]}
    o = ha.masquer_non_detenues(obs, {'kha'})
    assert set(o['vgs']) == {'vg-a', 'kstore-vg'} and set(o['volumes']) == {'va'}
    assert o['snapshots'] == [{'volume': 'va'}] and o['lv_raw'] == []
    assert ha.masquer_non_detenues(obs, None) is obs
    # groupe invisible (DRBD Secondary) mais volume vu par son unité de montage : retiré d'après l'état désiré
    seul_vol = {'vgs': {}, 'volumes': {'vb': {'backing': {'vg': 'vg-b'}}}, 'snapshots': [], 'lv_raw': []}
    assert ha.masquer_non_detenues(seul_vol, {'kha'}, _etat_aa())['volumes'] == {}


def test_aa_split_brain_cote_non_servant_ecarte_sa_copie():
    """Banc 2026-12-20 07:58 : 01b revient après une reprise seule de 01a ; ses anciennes A ont divergé (StandAlone),
    01a sert A : 01b reprend la réplication en écartant sa copie."""
    moi = _e()['moi']
    moi['khb'].update(cs='StandAlone', peer_role='Unknown')
    d = had.regles_aa(_e(moi=moi))
    assert [a[:2] for a in d['actions']] == [('rejoin', 'khb')]
    moi['khb']['role'] = 'active'
    pair = {'maint': False, 'hash': 'h', 'res': {'kha': {'role': 'passive'}, 'khb': {'role': 'passive'}}}
    assert ('reconnect', 'khb') in [a[:2] for a in had.regles_aa(_e(moi=moi, pair=pair))['actions']]


def test_pool_zfs_sur_ressource_repliquee():
    """ZFS en HA : pool sur /dev/drbd/by-res/<r>/0, suivi par la ressource (part locale, masquage)."""
    from kstore.schema import DesiredState
    from kstore.agent import ha
    d = DesiredState.model_validate({
        'zpools': [{'name': 'zb', 'layout': 'stripe', 'disks': ['/dev/drbd/by-res/khb/0']}],
        'volumes': [{'name': 'zv', 'zpool': 'zb', 'size_gib': 1, 'fs': 'zfs'}]})
    assert ha.pools_ha(d) == ['zb'] and ha.pools_ha(d, 'kha') == []
    assert [z.name for z in ha.filtre(d, {'khb'}, False).zpools] == ['zb']
    assert ha.filtre(d, {'kha'}, True).zpools == [] and ha.filtre(d, {'kha'}, True).volumes == []
    obs = {'vgs': {}, 'zpools': {'zb': {}}, 'volumes': {'zv': {'backing': {'zpool': 'zb'}}}}
    m = ha.masquer_non_detenues(obs, {'kha'}, d)
    assert m['zpools'] == {} and 'zv' not in m['volumes']


def test_pool_zfs_repliquee_seul():
    from kstore.schema import DesiredState
    with pytest.raises(Exception):
        DesiredState.model_validate({'zpools': [{'name': 'zb', 'layout': 'mirror', 'disks': [
            '/dev/drbd/by-res/khb/0', '/dev/disk/by-id/wwn-0x1']}]})


def test_ad_cluster_nom_et_smb_conf():
    """SMB joint à AD en HA : compte machine commun au nom du cluster, pas de rotation du secret machine."""
    from kstore.schema import DesiredState
    from kstore.agent import identity, shares
    assert identity.nom_cluster('cl-test') == 'CL-TEST'
    assert identity.nom_cluster('un-nom-de-cluster-long') == 'UN-NOM-DE-CLUST'
    d = {'mode': 'ad', 'realm': 'testad.lab', 'workgroup': 'TESTAD', 'netbios': 'CL-TEST', 'ha': 'cl-test'}
    conf = shares.render_smb_conf(DesiredState(), d)
    assert 'netbios name = CL-TEST' in conf and 'machine password timeout = 0' in conf
    assert 'netbios name' not in shares.render_smb_conf(DesiredState(), dict(d, netbios=None))
    noms = identity._ha_noms({'mode': 'aa', 'vip': '10.0.30.164', 'vip_b': '10.0.30.166'}, 'CL-TEST', 'testad.lab')
    assert noms == [('cl-test.testad.lab', '10.0.30.164'), ('cl-test-b.testad.lab', '10.0.30.166')]


# ------------------------------------------------------------------------------------------------ 3 nœuds (n3)
C3 = {'mode': 'n3', 'node': 'n2', 'nodes': [{'name': 'n1'}, {'name': 'n2'}, {'name': 'n3'}]}


def test_n3_anneau():
    """A : n1 → n2, B : n2 → n3, C : n3 → n1 ; le 3e nœud de chaque ressource départage."""
    assert had.anneau(C3, 'kha') == ('n1', 'n2', 'n3')
    assert had.anneau(C3, 'khb') == ('n2', 'n3', 'n1')
    assert had.anneau(C3, 'khc') == ('n3', 'n1', 'n2')
    from kstore.agent import ha
    assert ha.ressources(C3) == ['kha', 'khb']        # n2 : copie de A, sert B
    assert ha.partenaire(C3, 'kha') == 'n1' and ha.tiers(C3, 'kha') == 'n3'
    assert ha.propre(C3) == 'khb' and ha.pref(C3, 'khb') == 'n2'


def _e3(**kw):
    """Vue de n2 pour A (servie par n1, copie sur n2, n3 départage) : n1 muet depuis PRISE s pour n3."""
    e = {'node': 'n2', 'peer': 'n1', 'ressources': ['kha'], 'pref': {'kha': 'n1'},
         'moi': {'kha': {'role': 'passive', 'disk': 'UpToDate', 'cs': 'WFConnection', 'peer_role': 'Unknown'}},
         'maint': False, 'pair_vivant': False, 'hash': 'h', 'pair': {}, 'temoin_ok': True, 'temoin_nom': 'n3',
         'temoin_pair': had.PRISE + 1, 'temoin_depuis': 3600, 'demarre': True, 'pret': {},
         'temoin_res': {'kha': {'serveur': 'n1', 'a_jour': ['n1', 'n2'], 't': 1.0}}}
    e.update(kw)
    return e


def test_n3_prise_si_memoire_a_jour():
    d = had.regles_n3(_e3())
    assert [a[:2] for a in d['actions']] == [('promote_auto', 'kha')]
    assert 'témoin' not in d['actions'][0][2] and 'n3' in d['actions'][0][2]


def test_n3_pas_de_prise_si_copie_en_retard():
    """Réplication coupée avant la panne de n1 : la mémoire ne compte plus n2 → A attend (aucune copie en retard servie)."""
    d = had.regles_n3(_e3(temoin_res={'kha': {'serveur': 'n1', 'a_jour': ['n1'], 't': 2.0}}))
    assert d['actions'] == [] and 'pas confirmée à jour' in d['alerte']


def test_n3_pas_de_prise_sans_memoire():
    assert had.regles_n3(_e3(temoin_res={}))['actions'] == []


def test_n3_isole_rend_tout():
    """Ni n1 ni n3 : minoritaire, n2 rend ce qu'il sert."""
    moi = {'kha': {'role': 'active', 'disk': 'UpToDate', 'cs': 'WFConnection', 'peer_role': 'Unknown', 'auto': True}}
    d = had.regles_n3(_e3(moi=moi, temoin_ok=False, temoin_pair=None))
    assert [a[:2] for a in d['actions']] == [('demote', 'kha')] and 'n3' in d['alerte']


def test_n3_lien_coupe_rien_ne_bouge():
    """n1 muet pour n2 mais vu par n3 : lien coupé, A reste sur n1."""
    assert had.regles_n3(_e3(temoin_pair=0.4))['actions'] == []


def test_n3_troisieme_noeud_perdu_message_de_majorite():
    """n3 (le « témoin » de A) injoignable, n1 et n2 se voient : pas de « plus aucune bascule automatique » (faux à 3)."""
    moi = {'kha': {'role': 'passive', 'disk': 'UpToDate', 'cs': 'Connected', 'peer_role': 'Primary'}}
    d = had.regles_n3(_e3(moi=moi, pair_vivant=True, temoin_ok=False, temoin_pair=None))
    assert d['actions'] == [] and 'plus aucune bascule' not in d['alerte'] and 'majorité' in d['alerte']


def test_n3_demarrage_copie_consistent_confirmee_par_la_memoire():
    """Redémarrage de tout le cluster sans n1 : copie Consistent sur n2, la mémoire (relayée par n3) la dit à jour."""
    moi = {'kha': {'role': 'passive', 'disk': 'Consistent', 'cs': 'WFConnection', 'peer_role': 'Unknown'}}
    d = had.regles_n3(_e3(moi=moi))
    assert [a[:2] for a in d['actions']] == [('promote_force', 'kha')]
    d = had.regles_n3(_e3(moi=moi, temoin_res={'kha': {'serveur': 'n1', 'a_jour': ['n1'], 't': 3.0}}))
    assert d['actions'] == []


def test_n3_fusion_memoire_plus_recente_gagne(tmp_path, monkeypatch):
    monkeypatch.setattr(had, 'MEMOIRE', str(tmp_path / 'm.json'))
    d = had.DemonN3.__new__(had.DemonN3)
    d.memoire, d.memo = {'kha': {'serveur': 'n1', 'a_jour': ['n1', 'n2'], 't': 5.0}}, ''
    import threading
    d.mverrou = threading.Lock()
    d.fusionner({'kha': {'serveur': 'n1', 'a_jour': ['n1'], 't': 4.0}})
    assert d.memoire['kha']['a_jour'] == ['n1', 'n2']
    d.fusionner({'kha': {'serveur': 'n1', 'a_jour': ['n1'], 't': 6.0}})
    assert d.memoire['kha']['a_jour'] == ['n1']


def test_n3_reseau_refuse_la_replication():
    """3 nœuds : « Modifier le réseau » ne change pas la réplication (fixée à la création, liste commune aux 3 nœuds)."""
    import pytest
    from kstore.agent import ha as agent_ha
    with pytest.raises(agent_ha.PlanError):
        agent_ha._reseau_n3({'mode': 'n3'}, {'replication': {'ifaces': ['ens35'], 'address': '10.0.21.181/24'}}, 'test')


def test_remplacer_jeton_porte_le_remplacant(monkeypatch):
    """Remplacement (2 nœuds) : le jeton rendu est vu par le remplaçant (son nom, ses adresses) et le marque comme
    remplaçant, pour qu'il rejoigne en passif et reçoive une copie complète."""
    ecrits, cmds = {}, []
    c = dict(C, mode='ap')
    monkeypatch.setattr(ha, 'conf', lambda: c)
    monkeypatch.setattr(ha, 'read', lambda p, d=None: 'k' * 43 + '\n')
    monkeypatch.setattr(ha, 'state', lambda: {'role': 'active', 'maintenance': False})
    monkeypatch.setattr(ha, 'verif_replication', lambda *a, **k: None)
    monkeypatch.setattr(ha, 'write_atomic', lambda p, t, m=0o644, **k: ecrits.__setitem__(p, t))
    monkeypatch.setattr(ha, 'run', lambda a, **k: cmds.append(a))
    monkeypatch.setattr(ha, 'log', lambda m: None)
    import kstore.agent.network as net
    monkeypatch.setattr(net, 'fw_refresh', lambda: None)
    r = ha.remplacer({'name': 'kstore-ha-01c', 'rep_ip': '10.0.20.33', 'mgmt_ip': '10.0.0.33'}, 'test')
    j = ha.lire_jeton(r['jeton'])
    assert (j['node'], j['local_ip'], j['peer_mgmt'], j['remplace']) == ('kstore-ha-01c', '10.0.20.33', '10.0.0.31', 'kstore-ha-01c')
    assert r['remplace'] == 'kstore-ha-01b' and ['drbdadm', 'adjust', 'kha'] in cmds
    assert 'address 10.0.20.33:7789' in ecrits[ha.res_file('kha')] and 'on kstore-ha-01c' in ecrits[ha.res_file('kha')]


def test_remplacer_refuse_hors_role_actif(monkeypatch):
    """Actif / passif : seul le nœud qui sert les données peut retirer l'autre (sa copie fait foi)."""
    monkeypatch.setattr(ha, 'conf', lambda: dict(C, mode='ap'))
    monkeypatch.setattr(ha, 'state', lambda: {'role': 'passive', 'maintenance': False})
    monkeypatch.setattr(ha, 'verif_replication', lambda *a, **k: None)
    with pytest.raises(PlanError):
        ha.remplacer({'name': 'kstore-ha-01c', 'rep_ip': '10.0.20.33', 'mgmt_ip': '10.0.0.33'}, 'test')
