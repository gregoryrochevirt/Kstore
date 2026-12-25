"""Intégration vCenter : rôle de jeton « vsphere », composition des datastores, garde du plan, révision, en-têtes de
cadre, origines, certificat commun en HA (kstore/vsphere.py, kstore/api/vsphere.py, kstore/agent/system.py)."""
import datetime as dt
import json

import pytest
from fastapi.testclient import TestClient

from kstore import vsphere as vs
from kstore.agent import storage, system
from kstore.api import agent, auth, main
from kstore.api import vsphere as api_vs
from kstore.schema import DesiredState

c = TestClient(main.app)

BASE = {'volume_groups': [{'name': 'vg0', 'pvs': ['/dev/disk/by-id/virtio-a'], 'thin_pool': {'name': 'tp0', 'size_gib': 100}},
                          {'name': 'vgepais', 'pvs': ['/dev/disk/by-id/virtio-b']}],
        'zpools': [{'name': 'tank', 'layout': 'stripe', 'disks': ['/dev/disk/by-id/virtio-c']}],
        'volumes': [{'name': 'partage', 'vg': 'vg0', 'size_gib': 10}],
        'nfs_exports': [{'volume': 'partage', 'clients': [{'host': '198.51.100.0/24'}]}]}


def etat(**extra) -> dict:
    d = json.loads(json.dumps(BASE))
    d.update(extra)
    return DesiredState.model_validate(d).model_dump()


def jeton(role: str, nom: str = 'essai') -> dict:
    return {'Authorization': 'Bearer ' + auth.token_create(nom, role, 1, 'tests')}


@pytest.fixture
def faux_moteur(monkeypatch):
    """Moteur simulé : état désiré en mémoire, tâches non lancées (fonction gardée pour l'exécuter à la main)."""
    m = {'desire': etat(), 'jobs': [], 'appels': []}
    monkeypatch.setattr(api_vs, '_desire', lambda: json.loads(json.dumps(m['desire'])))

    def call(op, args=None, actor='api', on_log=None, timeout=120):
        m['appels'].append((op, args))
        if op == 'ha.status':
            return {'enabled': False}
        if op == 'tls.info':
            return {'present': True, 'sha256': 'ab:cd'}
        raise agent.AgentError('non simulé : ' + op)
    monkeypatch.setattr(agent, 'call', call)

    def job(kind, actor, fn, on_done=None):
        m['jobs'].append({'kind': kind, 'actor': actor, 'fn': fn})
        return f'j{len(m["jobs"])}'
    monkeypatch.setattr(agent, 'job', job)
    return m


# ============================================================================================== portée du rôle
def test_role_vsphere_reserve_aux_jetons():
    assert auth.ROLE_VSPHERE not in auth.ROLES and auth.ROLE_VSPHERE in auth.ROLES_JETON
    u = auth.User(sub='token:x', name='jeton x', role='vsphere', source='token')
    assert not u.can('reader') and not u.can('operator') and not u.can('admin')


@pytest.mark.parametrize('methode,chemin', [
    ('get', '/api/state'), ('post', '/api/apply'), ('post', '/api/plan'), ('get', '/api/network'),
    ('post', '/api/network/try'), ('get', '/api/access'), ('post', '/api/access/tokens'), ('get', '/api/ha'),
    ('post', '/api/ha/switchover'), ('get', '/api/updates'), ('post', '/api/updates/kstore'), ('get', '/api/me'),
    ('get', '/api/snapshots'), ('get', '/api/v1/vsphere/integration'), ('put', '/api/v1/vsphere/integration'),
    ('get', '/metrics'), ('get', '/api/audit')])
def test_jeton_vsphere_refuse_hors_de_sa_portee(methode, chemin):
    r = getattr(c, methode)(chemin, headers=jeton('vsphere'), **({'json': {}} if methode in ('post', 'put') else {}))
    assert r.status_code == 403, (chemin, r.status_code, r.text)


def test_jeton_vsphere_sante_et_routes_vsphere(faux_moteur):
    assert c.get('/api/health').status_code == 200
    r = c.get('/api/v1/vsphere/capacites', headers=jeton('vsphere'))
    assert r.status_code == 200, r.text
    j = r.json()
    assert j['api'] == '1.0' and j['fonctions'] == vs.FONCTIONS and j['ha'] is False and j['tls_sha256'] == 'AB:CD'


def test_routes_vsphere_par_role(faux_moteur):
    corps = {'nom': 'ds1', 'protocole': 'nfs', 'taille_gio': 10, 'support': 'vg0', 'clients': ['10.0.0.1']}
    assert c.get('/api/v1/vsphere/capacites', headers=jeton('reader')).status_code == 200
    assert c.post('/api/v1/vsphere/datastores', json=corps, headers=jeton('reader')).status_code == 403
    assert c.post('/api/v1/vsphere/datastores', json=corps, headers=jeton('operator')).status_code == 403
    assert c.post('/api/v1/vsphere/datastores', json=corps, headers=jeton('admin')).status_code == 202
    assert c.post('/api/v1/vsphere/datastores', json=dict(corps, nom='ds2'), headers=jeton('vsphere')).status_code == 202
    assert c.get('/api/v1/vsphere/capacites').status_code == 401


def test_creation_d_un_jeton_vsphere():
    r = c.post('/api/access/tokens', json={'name': 'vcenter-plugin', 'role': 'vsphere', 'days': 30},
               headers=jeton('admin', 'admin-essai'))
    assert r.status_code == 200 and r.json()['token'].startswith('ks_')
    assert c.post('/api/access/tokens', json={'name': 'x2', 'role': 'root', 'days': 30},
                  headers=jeton('admin', 'admin-essai')).status_code == 400


# ============================================================================================== composition
def test_composition_nfs():
    n = vs.creer(etat(), {'nom': 'ds1', 'protocole': 'nfs', 'taille_gio': 50, 'support': 'vg0', 'fin': True,
                          'clients': ['10.0.0.11', '10.0.1.0/24', '10.0.0.11']}, 'kstore-01a')
    d = DesiredState.model_validate(n)
    v = next(x for x in d.volumes if x.name == 'vs-ds1')
    assert (v.vg, v.thin, v.fs, v.size_gib, v.quota) == ('vg0', True, 'xfs', 50, False)
    e = next(x for x in d.nfs_exports if x.volume == 'vs-ds1')
    assert e.subpath == '' and [(x.host, x.access, x.squash) for x in e.clients] == \
        [('10.0.0.11/32', 'rw', 'no_root_squash'), ('10.0.1.0/24', 'rw', 'no_root_squash')]
    assert not d.iscsi_targets
    from kstore.agent import shares
    ligne = next(l for l in shares.render_exports(d).splitlines() if l.startswith('/srv/kstore/vs-ds1 '))
    assert '10.0.0.11/32(rw,sync,no_subtree_check,no_root_squash,sec=sys' in ligne


def test_composition_iscsi():
    n = vs.creer(etat(), {'nom': 'lun1', 'protocole': 'iscsi', 'taille_gio': 20, 'support': 'tank',
                          'initiateurs': ['iqn.1998-01.com.vmware:esx01-1234', 'IQN.1998-01.com.vmware:esx02-5678']}, 'kstore-01a')
    d = DesiredState.model_validate(n)
    v = next(x for x in d.volumes if x.name == 'vs-lun1')
    assert (v.zpool, v.fs, v.size_gib) == ('tank', 'none', 20)
    t = d.iscsi_targets[0]
    assert t.iqn == 'iqn.2026-11.lan.kstore:kstore-01a-vs-lun1'
    assert [(l.lun, l.volume) for l in t.luns] == [(0, 'vs-lun1')]
    assert [(a.initiator, a.luns) for a in t.acls] == [('iqn.1998-01.com.vmware:esx01-1234', [0]),
                                                        ('iqn.1998-01.com.vmware:esx02-5678', [0])]
    assert not [e for e in d.nfs_exports if e.volume == 'vs-lun1']


@pytest.mark.parametrize('corps,code', [
    ({'nom': 'Ds1'}, 422), ({'nom': '-x'}, 422), ({'nom': 'a' * 29}, 422),
    ({'protocole': 'smb'}, 422), ({'taille_gio': 0}, 422), ({'taille_gio': '10'}, 422),
    ({'support': 'inconnu'}, 422), ({'support': 'vgepais', 'fin': True}, 422),
    ({'clients': ['*']}, 422), ({'clients': ['0.0.0.0/0']}, 422), ({'clients': ['esx01.lan']}, 422),
    ({'initiateurs': ['iqn.1998-01.com.vmware:x']}, 422), ({'nom': 'partage'}, None)])
def test_composition_refus(corps, code):
    base = {'nom': 'ds1', 'protocole': 'nfs', 'taille_gio': 10, 'support': 'vg0', 'clients': ['10.0.0.1']}
    base.update(corps)
    if code is None:      # « partage » → volume vs-partage : n'entre pas en conflit avec le volume « partage »
        assert any(v['name'] == 'vs-partage' for v in vs.creer(etat(), base, 'h')['volumes'])
        return
    with pytest.raises(vs.VsErreur) as e:
        vs.creer(etat(), base, 'h')
    assert e.value.code == code


def test_creation_en_double_409():
    d = vs.creer(etat(), {'nom': 'ds1', 'protocole': 'nfs', 'taille_gio': 10, 'support': 'vg0', 'clients': []}, 'h')
    with pytest.raises(vs.VsErreur) as e:
        vs.creer(d, {'nom': 'ds1', 'protocole': 'iscsi', 'taille_gio': 10, 'support': 'vg0'}, 'h')
    assert e.value.code == 409


def test_agrandir_acces_supprimer():
    d = vs.creer(etat(), {'nom': 'ds1', 'protocole': 'nfs', 'taille_gio': 10, 'support': 'vg0', 'clients': ['10.0.0.1']}, 'h')
    with pytest.raises(vs.VsErreur) as e:
        vs.agrandir(d, 'ds1', {'taille_gio': 10})
    assert e.value.code == 422
    assert next(v for v in vs.agrandir(d, 'ds1', {'taille_gio': 12})['volumes'] if v['name'] == 'vs-ds1')['size_gib'] == 12
    a = vs.acces(d, 'ds1', {'clients': ['10.0.0.2']})
    assert [x['host'] for x in next(e for e in a['nfs_exports'] if e['volume'] == 'vs-ds1')['clients']] == ['10.0.0.2/32']
    assert not [e for e in vs.acces(d, 'ds1', {'clients': []})['nfs_exports'] if e['volume'] == 'vs-ds1']
    with pytest.raises(vs.VsErreur):
        vs.acces(d, 'ds1', {'initiateurs': []})
    s = DesiredState.model_validate(vs.supprimer(d, 'ds1'))
    assert 'vs-ds1' not in {v.name for v in s.volumes} and {e.volume for e in s.nfs_exports} == {'partage'}


def test_refus_sur_objet_non_vs():
    d = etat()
    with pytest.raises(vs.VsErreur) as e:
        vs.objets(d, 'partage')        # cherche vs-partage : le volume « partage » n'est pas un datastore
    assert e.value.code == 404
    # volume vs- modifié à la main (export d'un sous-dossier, partage SMB) : plus touché par l'API
    d2 = vs.creer(d, {'nom': 'ds1', 'protocole': 'nfs', 'taille_gio': 10, 'support': 'vg0', 'clients': ['10.0.0.1']}, 'h')
    d2['nfs_exports'].append({'volume': 'vs-ds1', 'subpath': 'sous', 'clients': [{'host': '10.0.0.9', 'access': 'rw',
                                                                                'squash': 'root_squash', 'sec': 'sys'}]})
    for f in (lambda: vs.agrandir(d2, 'ds1', {'taille_gio': 20}), lambda: vs.supprimer(d2, 'ds1'),
              lambda: vs.acces(d2, 'ds1', {'clients': []})):
        with pytest.raises(vs.VsErreur) as e:
            f()
        assert e.value.code == 409
    d3 = vs.creer(d, {'nom': 'l1', 'protocole': 'iscsi', 'taille_gio': 10, 'support': 'vg0'}, 'h')
    d3['iscsi_targets'][0]['iqn'] = 'iqn.2026-11.lan.kstore:autre'
    with pytest.raises(vs.VsErreur) as e:
        vs.supprimer(d3, 'l1')
    assert e.value.code == 409


def test_route_ecriture_sur_volume_non_vs_404(faux_moteur):
    h = jeton('vsphere')
    r = c.post('/api/v1/vsphere/datastores/partage/agrandir', json={'taille_gio': 50}, headers=h)
    assert r.status_code == 404
    r = c.request('DELETE', '/api/v1/vsphere/datastores/partage', json={'confirmer': 'partage'}, headers=h)
    assert r.status_code == 404
    assert not faux_moteur['jobs']


# ============================================================================================== garde du plan
def _plan(*units, confirm=()):
    return {'hash': 'h', 'units': list(units), 'confirm': list(confirm)}


def _u(domain, title, *steps):
    return {'domain': domain, 'title': title, 'steps': [{'action': a, 'object': o} for a, o in steps]}


def test_garde_du_plan():
    ok = _plan(_u('volume', 'Volume vs-ds1', ('lv.create', 'vg0/vs-ds1')),
               _u('nfs', 'Exports NFS', ('nfs.export.add', '/srv/kstore/vs-ds1'), ('nfs.server.start', 'nfs-server')),
               _u('iscsi', 'Cibles iSCSI', ('iscsi.target.add', 'iqn.2026-11.lan.kstore:h-vs-ds1'),
                  ('iscsi.backstore.add', 'ks-vs-ds1'), ('iscsi.acl.set', 'iqn.1998-01.com.vmware:a')))
    assert vs.controler_plan(ok, 'ds1', initiateurs={'iqn.1998-01.com.vmware:a'}) == []
    for mauvais in (_u('volume', 'Volume vs-ds10', ('lv.create', 'vg0/vs-ds10')),
                    _u('volume', 'Montage partage', ('mount.enable', '/srv/kstore/partage')),
                    _u('nfs', 'Exports NFS', ('nfs.export.set', '/srv/kstore/partage')),
                    _u('nfs', 'Exports NFS', ('nfs.conf.set', '/etc/nfs.conf.d/kstore.conf')),
                    _u('iscsi', 'Cibles iSCSI', ('iscsi.target.remove', 'iqn.2026-11.lan.kstore:esx')),
                    _u('iscsi', 'Cibles iSCSI', ('iscsi.acl.remove', 'iqn.1998-01.com.vmware:b')),
                    _u('smb', 'Partages SMB', ('smb.share.add', 'x')), _u('identity', 'Groupe g', ('group.add', 'g'))):
        with pytest.raises(vs.VsErreur) as e:
            vs.controler_plan(_plan(mauvais), 'ds1', initiateurs={'iqn.1998-01.com.vmware:a'})
        assert e.value.code == 409
    sup = _plan(_u('delete-volume', 'Suppression du volume vs-ds1', ('volume.remove', 'vs-ds1')), confirm=['vs-ds1'])
    with pytest.raises(vs.VsErreur):
        vs.controler_plan(sup, 'ds1')                     # confirmation non autorisée (pas une suppression)
    assert vs.controler_plan(sup, 'ds1', {'vs-ds1'}) == ['vs-ds1']


def test_tache_applique_le_plan_controle(faux_moteur, monkeypatch):
    m = faux_moteur
    vus = []

    def call(op, args=None, actor='api', on_log=None, timeout=120):
        vus.append(op)
        if op == 'ha.status':
            return {'enabled': False}
        if op == 'plan':
            assert any(v['name'] == 'vs-ds1' for v in args['desired']['volumes'])
            return _plan(_u('volume', 'Volume vs-ds1', ('lv.create', 'vg0/vs-ds1')),
                         _u('nfs', 'Exports NFS', ('nfs.export.add', '/srv/kstore/vs-ds1')))
        if op == 'apply':
            assert args['hash'] == 'h' and args['confirm'] == []
            return {'result': 'applied'}
        raise agent.AgentError(op)
    monkeypatch.setattr(agent, 'call', call)
    monkeypatch.setattr(api_vs.db, 'add_revision', lambda *a: 7)
    r = c.post('/api/v1/vsphere/datastores', json={'nom': 'ds1', 'protocole': 'nfs', 'taille_gio': 10, 'support': 'vg0',
                                                   'clients': ['10.0.0.1']},
               headers=dict(jeton('vsphere', 'vc01'), **{'X-Kstore-Acteur': 'VSPHERE.LOCAL\\admin<script>'}))
    assert r.status_code == 202 and r.json()['job'] == 'j1' and r.json()['revision'] == vs.revision(m['desire'])
    j = m['jobs'][0]
    assert j['kind'] == 'vsphere.creer' and j['actor'].startswith('jeton vc01 (vsphere) [token:')
    assert j['actor'].endswith(' · vCenter VSPHERE.LOCAL\\adminscript')
    res = j['fn'](lambda x: None)
    assert res['revision_kstore'] == 7 and vus[-2:] == ['plan', 'apply']


# ============================================================================================== révision, confirmation
def test_if_match_412(faux_moteur):
    h = jeton('vsphere')
    corps = {'nom': 'ds1', 'protocole': 'nfs', 'taille_gio': 10, 'support': 'vg0', 'clients': ['10.0.0.1']}
    rev = c.get('/api/v1/vsphere/capacites', headers=h) and vs.revision(faux_moteur['desire'])
    r = c.post('/api/v1/vsphere/datastores', json=corps, headers=dict(h, **{'If-Match': '"perimee"'}))
    assert r.status_code == 412 and 'révision' in r.json()['detail']
    r = c.post('/api/v1/vsphere/datastores', json=corps, headers=dict(h, **{'If-Match': f'"{rev}"'}))
    assert r.status_code == 202
    # état changé entre l'acceptation et l'exécution de la tâche : refus dans la tâche
    faux_moteur['desire'] = etat(volumes=BASE['volumes'] + [{'name': 'autre', 'vg': 'vg0', 'size_gib': 1}])
    with pytest.raises(agent.AgentError):
        faux_moteur['jobs'][-1]['fn'](lambda x: None)
    assert vs.if_match('W/"abc"') == 'abc' and vs.if_match('*') is None and vs.if_match(None) is None


def test_suppression_exige_la_confirmation(faux_moteur):
    h = jeton('vsphere')
    faux_moteur['desire'] = vs.creer(etat(), {'nom': 'ds1', 'protocole': 'iscsi', 'taille_gio': 10, 'support': 'vg0'}, 'h')
    for corps in (None, {}, {'confirmer': 'ds2'}, {'confirmer': 'vs-ds1'}):
        r = c.request('DELETE', '/api/v1/vsphere/datastores/ds1', headers=h, **({'json': corps} if corps is not None else {}))
        assert r.status_code == 400, corps
    r = c.request('DELETE', '/api/v1/vsphere/datastores/ds1', headers=h, json={'confirmer': 'ds1'})
    assert r.status_code == 202
    r = c.post('/api/v1/vsphere/datastores/ds1/snapshots/GMT-x/restaurer', headers=h, json={})
    assert r.status_code == 400


def test_vue_des_taches():
    u = auth.User(sub='token:aa', name='jeton a', role='vsphere', source='token')
    j = {'id': 'x', 'kind': 'vsphere.creer', 'actor': 'jeton a (vsphere) [token:aa]', 'state': 'rolled_back',
         'log': ['l1'], 'result': {'error': 'raté'}, 'started': 0, 'ended': 1}
    assert api_vs.visible(j, u) and not api_vs.visible(dict(j, actor='jeton b (vsphere) [token:bb]'), u)
    assert not api_vs.visible(dict(j, kind='apply'), u)
    assert api_vs.visible(dict(j, actor='autre'), auth.User(sub='local:a', name='a', role='admin', source='local'))
    v = api_vs.tache_vue(j)
    assert (v['etat'], v['erreur'], v['journal']) == ('echec', 'raté', ['l1'])
    assert api_vs.tache_vue(dict(j, state='running'))['etat'] == 'en_cours'
    assert api_vs.tache_vue(dict(j, state='done', result={'revision': 'r'}))['erreur'] is None


# ============================================================================================== identifiants, vues
def test_naa_comme_esxi():
    # relevé réel (README, banc vESXi) : cluster « cl-test », LUN « lun-esx » → naa.6001405a6f44f45a9d15b52b235bbe0c
    w = vs.wwn_de('ha:cl-test', 'lun-esx')
    assert w == storage.new_wwn('lun-esx', 'ha:cl-test')
    assert vs.naa_de_wwn(w) == 'naa.6001405a6f44f45a9d15b52b235bbe0c'
    assert vs.naa_de_wwn(None) is None


def test_vue_datastore_iscsi_et_nfs():
    d = vs.creer(etat(), {'nom': 'l1', 'protocole': 'iscsi', 'taille_gio': 10, 'support': 'vg0', 'fin': True,
                          'initiateurs': ['iqn.1998-01.com.vmware:a']}, 'h')
    st = {'volumes': {'vs-l1': {'size': 10 << 30, 'thin': True, 'data_percent': 25.0}},
          'snapshots': [{'volume': 'vs-l1', 'gmt': '2026.12.24-10.00.00'}]}
    v = api_vs.datastore_vue(d, 'l1', st, {'backstores': {}}, ['10.0.0.5'], 'h')
    assert v['iscsi']['naa'] == vs.naa_de_wwn(storage.new_wwn('vs-l1', 'h'))
    assert v['iscsi']['portails'] == ['10.0.0.5:3260'] and v['iscsi']['iqn'].endswith(':h-vs-l1')
    assert v['utilise_octets'] == (10 << 30) // 4 and v['snapshots'] == 1 and v['nfs'] is None
    d = vs.creer(etat(), {'nom': 'n1', 'protocole': 'nfs', 'taille_gio': 10, 'support': 'tank', 'clients': ['10.0.0.1']}, 'h')
    v = api_vs.datastore_vue(d, 'n1', {'volumes': {}}, {}, ['10.0.0.5'], 'h')
    assert v['nfs'] == {'chemin': '/srv/kstore/vs-n1', 'serveurs': ['10.0.0.5'], 'clients': ['10.0.0.1']}


def test_adresses_et_alertes():
    net = {'config': {'ethernets': [{'name': 'ens33', 'role': 'mgmt'}, {'name': 'ens34', 'role': 'storage'}]},
           'interfaces': [{'name': 'ens33', 'addresses': ['198.51.100.10/24', 'fe80::1/64']},
                          {'name': 'ens34', 'addresses': ['10.0.0.10/24', '10.0.0.100/24']}]}
    a = api_vs.adresses(net, {})
    assert a == [{'interface': 'ens33', 'adresse': '198.51.100.10', 'role': 'mgmt'},
                 {'interface': 'ens34', 'adresse': '10.0.0.10', 'role': 'storage'},
                 {'interface': 'ens34', 'adresse': '10.0.0.100', 'role': 'storage'}]
    assert api_vs.adresses_service(a) == ['10.0.0.10', '10.0.0.100']
    ha = api_vs.adresses(net, {'enabled': True, 'vip': '10.0.0.100/24', 'iface': 'ens34'})
    assert ha[-1] == {'interface': 'ens34', 'adresse': '10.0.0.100', 'role': 'ha'} and api_vs.adresses_service(ha) == ['10.0.0.100']
    al = api_vs.alertes_de({'problems': [{'level': 'danger', 'title': 'RAID md0 dégradé', 'first': 0}]})
    assert al == [{'niveau': 'critical', 'message': 'RAID md0 dégradé', 'message_en': None, 'depuis': '1970-01-01T00:00:00Z'}]
    assert api_vs.sante_de(al) == 'erreur' and api_vs.sante_de([]) == 'ok'
    assert api_vs.snapshot_vue({'gmt': '2026.12.24-10.00.00', 'size': 5, 'id': 'vg0/x'})['date'] == '2026-12-24T10:00:00Z'


def test_adresses_mtu():
    net = {'config': {'ethernets': [{'name': 'ens34', 'role': 'storage'}]},
           'interfaces': [{'name': 'ens34', 'mtu': 9000, 'addresses': ['10.0.0.10/24', '10.0.0.100/24']}]}
    a = api_vs.adresses(net, {'enabled': True, 'vip': '10.0.0.100/24', 'iface': 'ens34'})
    assert a == [{'interface': 'ens34', 'adresse': '10.0.0.10', 'role': 'storage', 'mtu': 9000},
                 {'interface': 'ens34', 'adresse': '10.0.0.100', 'role': 'ha', 'mtu': 9000}]


def test_acteur_vcenter():
    assert vs.acteur_vcenter('VSPHERE.LOCAL\\Administrator') == 'VSPHERE.LOCAL\\Administrator'
    assert vs.acteur_vcenter('a\r\nb"; x') == 'a b x'
    assert len(vs.acteur_vcenter('é' * 300)) == 128 and vs.acteur_vcenter('<>') is None


# ============================================================================================== cadres (frame-ancestors)
def test_origines_validees():
    assert vs.valider_origines(['https://vc.exemple.lan', 'https://VC2.exemple.lan:8443/', 'https://vc.exemple.lan:443',
                                'https://[fd00::1]']) == ['https://vc.exemple.lan', 'https://vc2.exemple.lan:8443',
                                                          'https://[fd00::1]']
    for o in ('http://vc.lan', 'https://vc.lan/ui', 'https://*.lan', 'https://vc.lan?x', 'vc.lan', 'https://vc.lan:99999',
              'https://vc lan', "https://vc.lan 'unsafe-inline'", 'https://'):
        with pytest.raises(vs.VsErreur):
            vs.valider_origines([o])
    with pytest.raises(vs.VsErreur):
        vs.valider_origines('https://vc.lan')


def test_en_tetes_de_cadre(tmp_path, monkeypatch):
    f = tmp_path / 'vsphere.json'
    monkeypatch.setattr(api_vs, 'INTEGRATION', str(f))
    api_vs._integ_cache.clear()
    r = c.get('/')
    assert r.headers['x-frame-options'] == 'DENY' and "frame-ancestors 'none'" in r.headers['content-security-policy']
    f.write_text(json.dumps({'origines': ['https://vc.exemple.lan', 'https://vc2.exemple.lan:8443']}))
    api_vs._integ_cache.clear()
    for p in ('/', '/static/app.js'):
        r = c.get(p)
        assert 'x-frame-options' not in r.headers, p
        assert "frame-ancestors 'self' https://vc.exemple.lan https://vc2.exemple.lan:8443;" in \
            r.headers['content-security-policy'], p
        assert "script-src 'self'" in r.headers['content-security-policy']
    for p in ('/api/health', '/api/v1/vsphere/capacites', '/api/openapi.json'):
        r = c.get(p)
        assert r.headers['x-frame-options'] == 'DENY' and "frame-ancestors 'none'" in r.headers['content-security-policy'], p
    f.write_text(json.dumps({'origines': ['http://pas-https.lan']}))      # fichier invalide : rien d'autorisé
    api_vs._integ_cache.clear()
    assert c.get('/').headers['x-frame-options'] == 'DENY'


def test_reglage_integration_admin(tmp_path, monkeypatch):
    f = tmp_path / 'vsphere.json'
    monkeypatch.setattr(api_vs, 'INTEGRATION', str(f))
    ecrit = []

    def call(op, args=None, actor='api', on_log=None, timeout=120):
        assert op == 'vsphere.integration'
        ecrit.append(args)
        f.write_text(json.dumps(args))
        return {'origines': args['origines']}
    monkeypatch.setattr(agent, 'call', call)
    h = jeton('admin', 'admin-integ')
    assert c.put('/api/v1/vsphere/integration', json={'origines': ['https://vc/x']}, headers=h).status_code == 422
    r = c.put('/api/v1/vsphere/integration', json={'origines': ['https://VC.lan']}, headers=h)
    assert r.status_code == 200 and r.json() == {'origines': ['https://vc.lan'], 'actif': True}
    assert c.get('/api/v1/vsphere/integration', headers=h).json()['origines'] == ['https://vc.lan']
    assert c.get('/api/v1/vsphere/integration', headers=jeton('operator')).status_code == 403
    assert ecrit == [{'origines': ['https://vc.lan']}]


# ============================================================================================== certificat commun en HA
def _certificat():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'kstore-essai')])
    t = dt.datetime.now(dt.timezone.utc)
    cert = x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()) \
        .serial_number(x509.random_serial_number()).not_valid_before(t).not_valid_after(t + dt.timedelta(days=1)) \
        .sign(k, hashes.SHA256())
    return (cert.public_bytes(serialization.Encoding.PEM).decode(),
            k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode(),
            ':'.join(f'{b:02X}' for b in cert.fingerprint(hashes.SHA256())))


def test_certificat_recopie_au_pair(tmp_path, monkeypatch):
    actif, pair = tmp_path / 'actif', tmp_path / 'pair'
    actif.mkdir()
    pair.mkdir()
    cert, key, emp = _certificat()
    (actif / 'cert.pem').write_text(cert)
    (actif / 'key.pem').write_text(key)
    autre = _certificat()
    (pair / 'cert.pem').write_text(autre[0])
    (pair / 'key.pem').write_text(autre[1])
    monkeypatch.setattr(system, '_tls_perms', lambda k, c: None)
    lancees = []
    monkeypatch.setattr(system, 'run', lambda argv, **k: lancees.append(argv))
    cle = b'cle-partagee-du-cluster-0123456789abcdef'
    monkeypatch.setattr(system, 'TLS_DIR', str(actif))
    system._empreinte_cache.clear()
    assert system.tls_empreinte() == emp
    p = system.tls_paquet(cle)
    assert p['sha256'] == emp and key not in json.dumps(p) and 'PRIVATE' not in json.dumps(p)
    monkeypatch.setattr(system, 'TLS_DIR', str(pair))
    system._empreinte_cache.clear()
    with pytest.raises(system.PlanError):
        system.tls_recevoir(p, b'mauvaise-cle')               # clé du cluster différente : clé privée illisible
    assert (pair / 'cert.pem').read_text() == autre[0] and not lancees
    assert system.tls_recevoir(p, cle) is True
    assert (pair / 'cert.pem').read_text() == cert and (pair / 'key.pem').read_text() == key
    assert system.tls_empreinte() == emp
    assert lancees and lancees[0][-1] == 'kstore-api.service'
    assert system.tls_recevoir(p, cle) is False                # déjà la même empreinte : rien
    with pytest.raises(system.PlanError):
        system.tls_recevoir(dict(p, cert=autre[0]), cle)       # clé et certificat ne vont pas ensemble


def test_declenchement_de_la_recopie_du_certificat():
    from kstore import had
    had._tls_essai[0] = 0.0
    l = {'tls_sha256': 'AA'}
    assert not had.tls_a_recopier(None, l, 1000)          # pair d'une version précédente : rien
    assert not had.tls_a_recopier('AA', l, 1000)
    assert not had.tls_a_recopier('BB', {}, 1000)
    assert had.tls_a_recopier('BB', l, 1000)
    assert not had.tls_a_recopier('BB', l, 1030)          # pas plus d'une demande par minute
    assert had.tls_a_recopier('BB', l, 1061)


def test_integration_ecrite_par_le_moteur(tmp_path, monkeypatch):
    f = tmp_path / 'vsphere.json'
    monkeypatch.setattr(system, 'INTEGRATION', str(f))
    assert system.integration_lire() is None
    assert system.integration_ecrire(['https://VC.lan/']) == {'origines': ['https://vc.lan']}
    assert system.integration_lire() == {'origines': ['https://vc.lan']}
    with pytest.raises(system.PlanError):
        system.integration_ecrire(['http://vc.lan'])


def test_supports_pool_fin():
    """Groupe avec pool fin : place du pool (volumes fins) donnée à côté de l'espace libre du groupe (épais)."""
    d = {'volume_groups': [{'name': 'vsphere', 'pvs': ['/dev/drbd/by-res/kha/0'],
                            'thin_pool': {'name': 'tp0', 'size_gib': 36}}]}
    st = {'vgs': {'vsphere': {'size': 40 << 30, 'free': 4 << 30,
                              'thin_pool': {'name': 'tp0', 'size': 36 << 30, 'data_percent': 25.0}}}}
    s = api_vs.supports_de(d, st)[0]
    assert s['libre_octets'] == 4 << 30 and s['fin'] is True
    assert s['fin_total_octets'] == 36 << 30 and s['fin_libre_octets'] == 27 << 30
    assert 'fin_total_octets' not in api_vs.supports_de({'volume_groups': [{'name': 'v', 'pvs': []}]},
                                                       {'vgs': {'v': {'size': 1, 'free': 1}}})[0]


def test_nombres_lvm_decimaux_non_tronques():
    """lvs json_std rend data_percent en décimal (0.43) : il ne doit pas devenir 0 (occupation d'un LUN fin)."""
    from kstore.agent import storage
    assert storage._num(0.43) == 0.43
    assert storage._num(25.43) == 25.43
    assert storage._num('8589934592') == 8589934592 and isinstance(storage._num('8589934592'), int)
    assert storage._num('1.5') == 1.5 and storage._num('') is None and storage._num(None) is None
    assert storage._num(7) == 7
