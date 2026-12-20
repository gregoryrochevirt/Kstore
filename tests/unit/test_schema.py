import pytest
from pydantic import ValidationError

from kstore.schema import DesiredState

BYID = '/dev/disk/by-id/wwn-0x6000c29c9bd0f6429900589b2fb37db8'


def base(**kw):
    d = {'volume_groups': [{'name': 'vg-data', 'pvs': [BYID], 'thin_pool': {'name': 'tp0', 'size_gib': 40}}],
         'volumes': [{'name': 'partage', 'vg': 'vg-data', 'size_gib': 5, 'thin': True, 'fs': 'ext4'}]}
    d.update(kw)
    return d


def test_etat_vide_valide():
    s = DesiredState.model_validate({})
    assert s.format == 1 and s.volumes == []


def test_etat_complet_valide():
    s = DesiredState.model_validate(base(
        groups=[{'name': 'share-lab', 'gid': 10100}],
        users=[{'name': 'share-test', 'uid': 10101, 'groups': ['share-lab'], 'smb': True}],
        smb_shares=[{'name': 'labs', 'volume': 'partage', 'subpath': 'labs',
                     'acl': [{'principal': 'share-lab', 'kind': 'group', 'perm': 'change'}]}],
        nfs_exports=[{'volume': 'partage', 'clients': [{'host': '10.0.0.0/24', 'access': 'ro'}]}],
        snapshot_policies=[{'name': 'p15', 'volume': 'partage', 'schedule': '15min', 'keep': 4}]))
    assert s.smb_shares[0].acl[0].perm == 'change'


def test_champ_inconnu_refuse():
    with pytest.raises(ValidationError):
        DesiredState.model_validate({'inconnu': 1})


@pytest.mark.parametrize('nom', ['../etc', 'a b', 'x;rm', '', 'A' * 80])
def test_nom_de_volume_invalide(nom):
    d = base()
    d['volumes'][0]['name'] = nom
    with pytest.raises(ValidationError):
        DesiredState.model_validate(d)


def test_sous_chemin_echappe_refuse():
    with pytest.raises(ValidationError):
        DesiredState.model_validate(base(smb_shares=[{'name': 'x', 'volume': 'partage', 'subpath': '../../etc'}]))


def test_volume_inconnu_refuse():
    with pytest.raises(ValidationError):
        DesiredState.model_validate(base(smb_shares=[{'name': 'x', 'volume': 'absent'}]))


def test_uid_hors_plage_refuse():
    with pytest.raises(ValidationError):
        DesiredState.model_validate({'users': [{'name': 'u', 'uid': 65534}]})


def test_un_seul_support_par_volume():
    d = base()
    d['volumes'][0]['disk'] = BYID
    with pytest.raises(ValidationError):
        DesiredState.model_validate(d)


def test_nfs_listen_ip():
    assert DesiredState.model_validate({'nfs_globals': {'listen': '10.0.61.150'}}).nfs_globals.listen
    with pytest.raises(ValidationError):
        DesiredState.model_validate({'nfs_globals': {'listen': 'pas-une-ip;'}})
