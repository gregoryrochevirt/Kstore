from kstore.api import auth


def test_totp_vecteur_rfc6238():
    # RFC 6238 annexe B, SHA-1, secret « 12345678901234567890 », T = 59 → 94287082 (6 derniers chiffres : 287082)
    import base64
    secret = base64.b32encode(b'12345678901234567890').decode().rstrip('=')
    assert auth.totp_at(secret, 59) == '287082'
    assert auth.totp_at(secret, 1111111109) == '081804'


def test_scrypt():
    h = auth.hash_password('une phrase longue')
    assert auth.check_password('une phrase longue', h) and not auth.check_password('autre', h)


def test_role_depuis_groupes():
    cfg = {'roles': {'admin': ['dl-stockage-fc'], 'operator': ['dl-stockage-rw'], 'reader': ['dl-stockage-ro']}}
    assert auth.role_from_groups(['/dl-stockage-rw', 'dl-stockage-ro'], cfg) == 'operator'
    assert auth.role_from_groups(['DL-Stockage-FC'], cfg) == 'admin'
    assert auth.role_from_groups(['autre'], cfg) is None
