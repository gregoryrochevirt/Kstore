"""Tests de la passerelle S3 kstore-s3gw (sans réseau : l'application ASGI est appelée directement)."""

import asyncio
import base64
import calendar
import hashlib
import hmac
import json
import os
import time
import zlib
from urllib.parse import quote

import pytest

pytest.importorskip('cryptography')
from cryptography.fernet import Fernet  # noqa: E402

from kstore import s3gw  # noqa: E402

# Identifiants des exemples de la documentation AWS (sig-v4-header-based-auth, sigv4-query-string-auth,
# sigv4-streaming).
AK = 'AKIAIOSFODNN7EXAMPLE'
SK = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'
T_AWS = calendar.timegm((2013, 5, 24, 0, 0, 0))


class CleTest:
    secret = SK
    nom = 'exemple'


def ent(d):
    return {k: [v] for k, v in d.items()}


def auth_aws(methode, chemin, query, entetes, maintenant=T_AWS):
    return s3gw.authentifier(methode, chemin, s3gw.analyser_query(query), ent(entetes),
                             lambda a: CleTest if a == AK else None, maintenant)


# ---------------------------------------------------------------------------------------------------------------
# Signature V4 : exemples officiels AWS
# ---------------------------------------------------------------------------------------------------------------

def _autorisation(signes, sig):
    return (f'AWS4-HMAC-SHA256 Credential={AK}/20130524/us-east-1/s3/aws4_request,'
            f'SignedHeaders={signes},Signature={sig}')


def test_aws_get_object_range():
    sig = 'f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41'
    a = auth_aws('GET', '/test.txt', '', {
        'host': 'examplebucket.s3.amazonaws.com', 'range': 'bytes=0-9', 'x-amz-date': '20130524T000000Z',
        'x-amz-content-sha256': s3gw.SHA256_VIDE,
        'authorization': _autorisation('host;range;x-amz-content-sha256;x-amz-date', sig)})
    assert a.signature == sig


def test_aws_put_object():
    sig = '98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd'
    corps = b'Welcome to Amazon S3.'
    a = auth_aws('PUT', '/test$file.text', '', {
        'host': 'examplebucket.s3.amazonaws.com', 'date': 'Fri, 24 May 2013 00:00:00 GMT',
        'x-amz-date': '20130524T000000Z', 'x-amz-storage-class': 'REDUCED_REDUNDANCY',
        'x-amz-content-sha256': hashlib.sha256(corps).hexdigest(),
        'authorization': _autorisation('date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class', sig)})
    assert a.mode == hashlib.sha256(corps).hexdigest()


def test_aws_get_lifecycle_et_liste():
    sig = 'fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543'
    base = {'host': 'examplebucket.s3.amazonaws.com', 'x-amz-date': '20130524T000000Z',
            'x-amz-content-sha256': s3gw.SHA256_VIDE}
    auth_aws('GET', '/', 'lifecycle', dict(base, authorization=_autorisation('host;x-amz-content-sha256;x-amz-date', sig)))
    sig = '34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7'
    auth_aws('GET', '/', 'max-keys=2&prefix=J', dict(base, authorization=_autorisation('host;x-amz-content-sha256;x-amz-date', sig)))


def test_aws_mauvaise_signature_et_derive():
    base = {'host': 'examplebucket.s3.amazonaws.com', 'range': 'bytes=0-9', 'x-amz-date': '20130524T000000Z',
            'x-amz-content-sha256': s3gw.SHA256_VIDE,
            'authorization': _autorisation('host;range;x-amz-content-sha256;x-amz-date',
                                           'f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb42')}
    with pytest.raises(s3gw.S3Erreur) as e:
        auth_aws('GET', '/test.txt', '', base)
    assert e.value.code == 'SignatureDoesNotMatch'
    base['authorization'] = _autorisation('host;range;x-amz-content-sha256;x-amz-date',
                                          'f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41')
    with pytest.raises(s3gw.S3Erreur) as e:
        auth_aws('GET', '/test.txt', '', base, maintenant=T_AWS + 16 * 60)
    assert e.value.code == 'RequestTimeTooSkewed'
    with pytest.raises(s3gw.S3Erreur) as e:
        auth_aws('GET', '/test.txt', '', {'host': 'h'})
    assert e.value.code == 'AccessDenied'


PRESIGNEE = ('X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3'
             '%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host'
             '&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404')


def test_aws_presignee():
    a = auth_aws('GET', '/test.txt', PRESIGNEE, {'host': 'examplebucket.s3.amazonaws.com'}, T_AWS + 3600)
    assert a.presignee and a.mode == 'UNSIGNED-PAYLOAD'
    with pytest.raises(s3gw.S3Erreur) as e:
        auth_aws('GET', '/test.txt', PRESIGNEE, {'host': 'examplebucket.s3.amazonaws.com'}, T_AWS + 86401)
    assert e.value.code == 'AccessDenied' and 'expired' in e.value.message
    trop = PRESIGNEE.replace('X-Amz-Expires=86400', 'X-Amz-Expires=604801')
    with pytest.raises(s3gw.S3Erreur) as e:
        auth_aws('GET', '/test.txt', trop, {'host': 'examplebucket.s3.amazonaws.com'}, T_AWS)
    assert e.value.code == 'AuthorizationQueryParametersError'


CHUNK_SIGS = ('ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648',
              '0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497',
              'b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9')


def _corps_chunked_aws():
    return (b'10000;chunk-signature=' + CHUNK_SIGS[0].encode() + b'\r\n' + b'a' * 65536 + b'\r\n'
            + b'400;chunk-signature=' + CHUNK_SIGS[1].encode() + b'\r\n' + b'a' * 1024 + b'\r\n'
            + b'0;chunk-signature=' + CHUNK_SIGS[2].encode() + b'\r\n\r\n')


def _auth_chunked_aws():
    return auth_aws('PUT', '/examplebucket/chunkObject.txt', '', {
        'host': 's3.amazonaws.com', 'x-amz-date': '20130524T000000Z', 'x-amz-storage-class': 'REDUCED_REDUNDANCY',
        'content-encoding': 'aws-chunked', 'x-amz-decoded-content-length': '66560', 'content-length': '66824',
        'x-amz-content-sha256': 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD',
        'authorization': _autorisation('content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;'
                                       'x-amz-decoded-content-length;x-amz-storage-class',
                                       '4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9')})


@pytest.mark.parametrize('taille_morceau', [66824, 1, 7, 4096])
def test_aws_chunked_66560(taille_morceau):
    corps = _corps_chunked_aws()
    assert len(corps) == 66824
    a = _auth_chunked_aws()
    d = s3gw.DecodeurAwsChunked(signe=True, trailer=False, auth=a)
    sortie = b''.join(b''.join(d.nourrir(corps[i:i + taille_morceau])) for i in range(0, len(corps), taille_morceau))
    d.terminer()
    assert sortie == b'a' * 66560
    assert d.prec == CHUNK_SIGS[2]


def test_aws_chunked_signature_alteree():
    corps = _corps_chunked_aws().replace(b'a' * 1024, b'a' * 1023 + b'b')
    d = s3gw.DecodeurAwsChunked(signe=True, trailer=False, auth=_auth_chunked_aws())
    with pytest.raises(s3gw.S3Erreur) as e:
        d.nourrir(corps)
    assert e.value.code == 'SignatureDoesNotMatch'


def test_chunked_incomplet():
    d = s3gw.DecodeurAwsChunked(signe=True, trailer=False, auth=_auth_chunked_aws())
    d.nourrir(_corps_chunked_aws()[:70000 - 4000])
    with pytest.raises(s3gw.S3Erreur) as e:
        d.terminer()
    assert e.value.code == 'IncompleteBody'


# ---------------------------------------------------------------------------------------------------------------
# aws-chunked avec trailer (forme envoyée par boto3 >= 1.36)
# ---------------------------------------------------------------------------------------------------------------

def crc32_b64(d):
    return base64.b64encode(zlib.crc32(d).to_bytes(4, 'big')).decode()


def corps_trailer_non_signe(donnees, crc, taille=8192):
    c = b''
    for i in range(0, len(donnees), taille):
        m = donnees[i:i + taille]
        c += f'{len(m):x}\r\n'.encode() + m + b'\r\n'
    return c + b'0\r\n' + f'x-amz-checksum-crc32:{crc}\r\n\r\n'.encode()


def recevoir(corps, entetes, auth_mode, morceau=1000, auth=None):
    auth = auth or s3gw.Authentifie(CleTest, auth_mode, b'k' * 32, '20130524T000000Z',
                                    '20130524/us-east-1/s3/aws4_request', 'x' * 64, False)
    messages = [{'type': 'http.request', 'body': corps[i:i + morceau], 'more_body': i + morceau < len(corps)}
                for i in range(0, len(corps), morceau)] or [{'type': 'http.request', 'body': b''}]

    async def receive():
        return messages.pop(0)

    sortie = []
    r = asyncio.run(s3gw.recevoir_corps(receive, auth, ent(entetes), sortie.append))
    return r, b''.join(sortie)


def test_trailer_crc32():
    donnees = os.urandom(50000)
    corps = corps_trailer_non_signe(donnees, crc32_b64(donnees))
    h = {'x-amz-trailer': 'x-amz-checksum-crc32', 'x-amz-decoded-content-length': str(len(donnees))}
    r, sortie = recevoir(corps, h, 'STREAMING-UNSIGNED-PAYLOAD-TRAILER')
    assert sortie == donnees and r.taille == len(donnees) and r.md5 == hashlib.md5(donnees).hexdigest()
    assert r.sommes == {'crc32': crc32_b64(donnees)}
    with pytest.raises(s3gw.S3Erreur) as e:
        recevoir(corps_trailer_non_signe(donnees, crc32_b64(b'autre')), h, 'STREAMING-UNSIGNED-PAYLOAD-TRAILER')
    assert e.value.code == 'BadDigest'
    with pytest.raises(s3gw.S3Erreur) as e:   # longueur décodée annoncée fausse
        recevoir(corps, dict(h, **{'x-amz-decoded-content-length': '50001'}), 'STREAMING-UNSIGNED-PAYLOAD-TRAILER')
    assert e.value.code == 'IncompleteBody'


def test_trailer_signe():
    """STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER : morceaux et trailer signés (chaîne de signatures)."""
    k = s3gw.cle_de_signature(SK, '20130524', 'us-east-1')
    date, portee, seed = '20130524T000000Z', '20130524/us-east-1/s3/aws4_request', 'ab' * 32
    auth = s3gw.Authentifie(CleTest, 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER', k, date, portee, seed, False)
    donnees = os.urandom(3000)
    prec, corps = seed, b''
    for m in (donnees[:2048], donnees[2048:], b''):
        sts = '\n'.join(['AWS4-HMAC-SHA256-PAYLOAD', date, portee, prec, s3gw.SHA256_VIDE,
                         hashlib.sha256(m).hexdigest()])
        prec = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
        corps += f'{len(m):x};chunk-signature={prec}\r\n'.encode() + m + (b'\r\n' if m else b'')
    trailer = f'x-amz-checksum-crc32:{crc32_b64(donnees)}\n'
    sts = '\n'.join(['AWS4-HMAC-SHA256-TRAILER', date, portee, prec, hashlib.sha256(trailer.encode()).hexdigest()])
    sig_t = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    corps += trailer.replace('\n', '\r\n').encode() + f'x-amz-trailer-signature:{sig_t}\r\n\r\n'.encode()
    h = {'x-amz-trailer': 'x-amz-checksum-crc32'}
    r, sortie = recevoir(corps, h, None, morceau=333, auth=auth)
    assert sortie == donnees and r.sommes['crc32'] == crc32_b64(donnees)
    with pytest.raises(s3gw.S3Erreur) as e:
        recevoir(corps.replace(sig_t.encode(), b'0' * 64), h, None, auth=auth)
    assert e.value.code == 'SignatureDoesNotMatch'


def test_corps_sha256_et_md5():
    d = b'bonjour kstore'
    r, _ = recevoir(d, {'content-md5': base64.b64encode(hashlib.md5(d).digest()).decode()}, hashlib.sha256(d).hexdigest())
    assert r.taille == len(d)
    with pytest.raises(s3gw.S3Erreur) as e:
        recevoir(d, {}, hashlib.sha256(b'autre').hexdigest())
    assert e.value.code == 'XAmzContentSHA256Mismatch'
    with pytest.raises(s3gw.S3Erreur) as e:
        recevoir(d, {'content-md5': base64.b64encode(hashlib.md5(b'x').digest()).decode()}, 'UNSIGNED-PAYLOAD')
    assert e.value.code == 'BadDigest'
    with pytest.raises(s3gw.S3Erreur) as e:
        recevoir(d, {'x-amz-checksum-sha256': base64.b64encode(hashlib.sha256(b'x').digest()).decode()}, 'UNSIGNED-PAYLOAD')
    assert e.value.code == 'BadDigest'
    r, _ = recevoir(d, {'x-amz-checksum-crc32c': 'AAAAAA=='}, 'UNSIGNED-PAYLOAD')   # CRC32C ignoré
    assert r.sommes == {}


# ---------------------------------------------------------------------------------------------------------------
# Clés d'objet, chemins, listes, multipart
# ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('cle', ['../x', 'a/../../x', 'a//b', '/abs', 'a/./b', '.', 'a\x00b', '.kstore-s3/tmp/x',
                                 '.kstore-s3', 'x' * 1025, 'a/' + 'b' * 256])
def test_cles_refusees(cle):
    with pytest.raises(s3gw.S3Erreur):
        s3gw.valider_cle(cle)


@pytest.mark.parametrize('cle', ['a', 'a/b/c.txt', 'dossier/', 'é à/ü', 'a..b', '.cache/x', '/'.join(['x' * 200] * 5)[:1024].rstrip('/'), 'a b+c'])
def test_cles_acceptees(cle):
    s3gw.valider_cle(cle)


def test_lien_symbolique_hors_bucket(tmp_path):
    racine = tmp_path / 'b'
    racine.mkdir()
    dehors = tmp_path / 'dehors'
    dehors.mkdir()
    (dehors / 'secret.txt').write_text('non')
    os.symlink(dehors, racine / 'lien')
    os.symlink(dehors / 'secret.txt', racine / 'f')
    r = os.path.realpath(racine)
    with pytest.raises(s3gw.S3Erreur) as e:
        s3gw.ouvrir_objet(r, 'lien/secret.txt', False)
    assert e.value.code == 'NoSuchKey'
    with pytest.raises(s3gw.S3Erreur):
        s3gw.ouvrir_objet(r, 'f', False)
    with pytest.raises(s3gw.S3Erreur) as e:
        s3gw.preparer_parent(r, 'lien/nouveau.txt')
    assert e.value.code == 'AccessDenied'
    objets, cps, _, _ = s3gw.lister(r)
    assert objets == [] and cps == []


def _arbre(tmp_path, cles):
    racine = tmp_path / 'b'
    for c in cles:
        p = racine / c
        if c.endswith('/'):
            p.mkdir(parents=True, exist_ok=True)
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(c.encode())
    (racine / '.kstore-s3' / 'tmp').mkdir(parents=True, exist_ok=True)
    return os.path.realpath(racine)


def test_liste_ordre_s3_delimiteur_pagination(tmp_path):
    cles = ['a.txt', 'a/b', 'a/c/d', 'a-b', 'b', 'vide/', 'z/y/x']
    r = _arbre(tmp_path, cles)
    objets, cps, tronque, _ = s3gw.lister(r)
    assert [k for k, _ in objets] == sorted(cles) and not tronque   # ordre octets : 'a-b' < 'a.txt' < 'a/b'
    objets, cps, _, _ = s3gw.lister(r, delim='/')
    assert [k for k, _ in objets] == ['a-b', 'a.txt', 'b'] and cps == ['a/', 'vide/', 'z/']
    objets, cps, _, _ = s3gw.lister(r, prefixe='a/', delim='/')
    assert [k for k, _ in objets] == ['a/b'] and cps == ['a/c/']
    objets, cps, _, _ = s3gw.lister(r, prefixe='vide/', delim='/')
    assert [k for k, _ in objets] == ['vide/']
    vus, apres = [], ''
    while True:
        objets, cps, tronque, dernier = s3gw.lister(r, delim='/', apres=apres, max_cles=2)
        vus += [k for k, _ in objets] + cps
        if not tronque:
            break
        apres = dernier
    assert sorted(vus) == ['a-b', 'a.txt', 'a/', 'b', 'vide/', 'z/'] and len(vus) == 6
    objets, cps, _, _ = s3gw.lister(r, delim='-')
    assert cps == ['a-'] and 'a.txt' in [k for k, _ in objets]
    objets, _, _, _ = s3gw.lister(r, apres='a/b')
    assert [k for k, _ in objets] == ['a/c/d', 'b', 'vide/', 'z/y/x']


def test_etag_fichier_sans_xattr(tmp_path):
    r = _arbre(tmp_path, ['smb.bin'])
    st = os.stat(os.path.join(r, 'smb.bin'))
    _, info = s3gw.ouvrir_objet(r, 'smb.bin', False)
    assert info.etag == '"' + hashlib.md5(f'{st.st_size}-{st.st_mtime_ns}'.encode()).hexdigest() + '"'
    assert info.entetes['content-type'] == 'application/octet-stream'


def test_etag_multipart():
    p1, p2 = b'x' * 10, b'y' * 3
    m = [hashlib.md5(p1).hexdigest(), hashlib.md5(p2).hexdigest()]
    attendu = hashlib.md5(hashlib.md5(p1).digest() + hashlib.md5(p2).digest()).hexdigest()
    assert s3gw.etag_multipart(m) == f'"{attendu}-2"'


def test_plages():
    assert s3gw.analyser_plage('bytes=0-9', 100) == (0, 9)
    assert s3gw.analyser_plage('bytes=90-', 100) == (90, 99)
    assert s3gw.analyser_plage('bytes=-10', 100) == (90, 99)
    assert s3gw.analyser_plage('bytes=50-500', 100) == (50, 99)
    assert s3gw.analyser_plage('bytes=9-1', 100) is None
    assert s3gw.analyser_plage('octets=1-2', 100) is None
    with pytest.raises(s3gw.S3Erreur) as e:
        s3gw.analyser_plage('bytes=100-', 100)
    assert e.value.statut == 416


def test_nouvelle_cle_et_chiffrement():
    akid, secret = s3gw.nouvelle_cle()
    assert len(akid) == 20 and akid.startswith('KS') and akid.isalnum() and akid.upper() == akid
    assert len(secret) == 40 and '=' not in secret
    master = Fernet.generate_key()
    assert s3gw.dechiffrer_secret(master, s3gw.chiffrer_secret(master, secret)) == secret


def test_purge(tmp_path):
    r = _arbre(tmp_path, ['x'])
    mpu = os.path.join(r, '.kstore-s3', 'mpu')
    os.makedirs(os.path.join(mpu, 'A' * 20))
    os.makedirs(os.path.join(mpu, 'B' * 20))
    with open(os.path.join(mpu, 'A' * 20, 'info.json'), 'w') as f:
        json.dump({'key': 'k', 't': time.time() - 8 * 86400}, f)
    with open(os.path.join(mpu, 'B' * 20, 'info.json'), 'w') as f:
        json.dump({'key': 'k', 't': time.time()}, f)
    assert s3gw.purger({'b': r}) == 1
    assert os.listdir(mpu) == ['B' * 20]


# ---------------------------------------------------------------------------------------------------------------
# Bout en bout : application ASGI appelée en mémoire
# ---------------------------------------------------------------------------------------------------------------

RW, RO = 'KSRWTEST000000000001', 'KSROTEST000000000002'
SEC_RW, SEC_RO = 'secret-rw-' + 'x' * 30, 'secret-ro-' + 'y' * 30


def signer(methode, chemin, query, entetes, corps, akid, secret, t=None, region='us-east-1', mode=None):
    """Petit signataire SigV4 indépendant du module (forme utilisée par les SDK)."""
    t = time.time() if t is None else t
    date_amz = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(t))
    h = {k.lower(): v for k, v in entetes.items()}
    h.setdefault('host', 'localhost:9000')
    h['x-amz-date'] = date_amz
    h['x-amz-content-sha256'] = mode or hashlib.sha256(corps).hexdigest()
    signes = sorted(h)
    paires = []
    for m in query.split('&') if query else []:
        k, _, v = m.partition('=')
        paires.append((quote(k, safe=''), quote(v, safe='')))
    cq = '&'.join(f'{k}={v}' for k, v in sorted(paires))
    canon = '\n'.join([methode, quote(chemin, safe='/'), cq] + [f'{k}:{" ".join(h[k].split())}' for k in signes]) \
        + '\n\n' + ';'.join(signes) + '\n' + h['x-amz-content-sha256']
    portee = f'{date_amz[:8]}/{region}/s3/aws4_request'
    sts = '\n'.join(['AWS4-HMAC-SHA256', date_amz, portee, hashlib.sha256(canon.encode()).hexdigest()])
    k = ('AWS4' + secret).encode()
    for m in (date_amz[:8], region, 's3', 'aws4_request'):
        k = hmac.new(k, m.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    h['authorization'] = f'AWS4-HMAC-SHA256 Credential={akid}/{portee},SignedHeaders={";".join(signes)},Signature={sig}'
    return h


class Reponse:
    def __init__(self, statut, entetes, corps):
        self.statut, self.entetes, self.corps = statut, entetes, corps

    def code(self):
        import re
        m = re.search(rb'<Code>([^<]+)</Code>', self.corps)
        return m.group(1).decode() if m else None


def appel(gw, methode, chemin, query='', corps=b'', entetes=None, akid=RW, secret=SEC_RW, signe=True, **kw):
    """``query`` est donnée décodée (k=v&k2=v2), comme le chemin."""
    entetes = dict(entetes or {})
    if signe:
        entetes = signer(methode, chemin, query, entetes, corps, akid, secret, **kw)
    if (corps or methode in ('PUT', 'POST')) and 'content-length' not in entetes:
        entetes['content-length'] = str(len(corps))
    qs = '&'.join(f'{quote(k, safe="")}={quote(v, safe="")}' for k, _, v in
                  (m.partition('=') for m in query.split('&') if m)) if query else ''
    scope = {'type': 'http', 'method': methode, 'path': chemin, 'raw_path': quote(chemin, safe='/').encode(),
             'query_string': qs.encode(), 'headers': [(k.encode(), v.encode('latin-1')) for k, v in entetes.items()],
             'client': ('127.0.0.1', 1234)}
    messages = [{'type': 'http.request', 'body': corps, 'more_body': False}]
    sortie = []

    async def receive():
        if messages:
            return messages.pop(0)
        await asyncio.sleep(3600)

    async def send(msg):
        sortie.append(msg)

    asyncio.run(gw(scope, receive, send))
    debut = sortie[0]
    h = {k.decode(): v.decode('latin-1') for k, v in debut['headers']}
    return Reponse(debut['status'], h, b''.join(m.get('body', b'') for m in sortie[1:]))


@pytest.fixture
def gw(tmp_path):
    master = Fernet.generate_key()
    for b in ('donnees', 'autre', 'interdit'):
        (tmp_path / 'vol' / b).mkdir(parents=True)
    conf = {'address': '127.0.0.1', 'port': 9000, 'region': 'us-east-1',
            'buckets': {b: {'path': str(tmp_path / 'vol' / b)} for b in ('donnees', 'autre', 'interdit', 'absent')},
            'keys': {RW: {'name': 'rw', 'secret_enc': s3gw.chiffrer_secret(master, SEC_RW),
                          'buckets': ['donnees', 'autre', 'absent'], 'access': 'rw'},
                     RO: {'name': 'ro', 'secret_enc': s3gw.chiffrer_secret(master, SEC_RO),
                          'buckets': ['*'], 'access': 'ro'}}}
    del conf['buckets']['absent']
    conf['buckets']['absent'] = {'path': str(tmp_path / 'vol' / 'nexistepas')}
    chemin = tmp_path / 'config.json'
    chemin.write_text(json.dumps(conf))
    journal = []
    g = s3gw.Passerelle(str(chemin), master, journal=journal.append)
    g.racine_vol = tmp_path / 'vol'
    g.lignes = journal
    return g


def test_e2e_put_get_head_delete(gw):
    d = os.urandom(3 * 1024 * 1024 + 17)
    r = appel(gw, 'PUT', '/donnees/dossier/sous/objet.bin', corps=d,
              entetes={'content-type': 'image/png', 'x-amz-meta-auteur': 'alice', 'cache-control': 'no-cache'})
    assert r.statut == 200, r.corps
    assert r.entetes['etag'] == f'"{hashlib.md5(d).hexdigest()}"'
    assert (gw.racine_vol / 'donnees' / 'dossier' / 'sous' / 'objet.bin').read_bytes() == d
    r = appel(gw, 'GET', '/donnees/dossier/sous/objet.bin')
    assert r.statut == 200 and r.corps == d and r.entetes['content-type'] == 'image/png'
    assert r.entetes['x-amz-meta-auteur'] == 'alice' and r.entetes['cache-control'] == 'no-cache'
    assert r.entetes['accept-ranges'] == 'bytes' and r.entetes['content-length'] == str(len(d))
    r = appel(gw, 'GET', '/donnees/dossier/sous/objet.bin', entetes={'range': 'bytes=10-19'})
    assert r.statut == 206 and r.corps == d[10:20]
    assert r.entetes['content-range'] == f'bytes 10-19/{len(d)}'
    etag = r.entetes['etag']
    r = appel(gw, 'HEAD', '/donnees/dossier/sous/objet.bin', entetes={'if-none-match': etag})
    assert r.statut == 304
    r = appel(gw, 'GET', '/donnees/dossier/sous/objet.bin', entetes={'if-match': '"autre"'})
    assert r.statut == 412
    r = appel(gw, 'HEAD', '/donnees/dossier/sous/objet.bin')
    assert r.statut == 200 and r.corps == b'' and r.entetes['content-length'] == str(len(d))
    r = appel(gw, 'DELETE', '/donnees/dossier/sous/objet.bin')
    assert r.statut == 204
    assert os.listdir(gw.racine_vol / 'donnees') == ['.kstore-s3']    # parents vides supprimés
    r = appel(gw, 'DELETE', '/donnees/dossier/sous/objet.bin')
    assert r.statut == 204
    r = appel(gw, 'GET', '/donnees/dossier/sous/objet.bin')
    assert r.statut == 404 and r.code() == 'NoSuchKey'
    assert any(' PUT donnees dossier/sous/objet.bin 200 rw ' in ligne for ligne in gw.lignes)
    assert not any(SEC_RW in ligne for ligne in gw.lignes)


def test_e2e_sha256_faux_rien_ecrit(gw):
    h = signer('PUT', '/donnees/x', '', {}, b'abc', RW, SEC_RW)
    h['content-length'] = '3'
    r = appel(gw, 'PUT', '/donnees/x', corps=b'abd', entetes=h, signe=False)
    assert r.statut == 400 and r.code() == 'XAmzContentSHA256Mismatch'
    assert not (gw.racine_vol / 'donnees' / 'x').exists()
    assert os.listdir(gw.racine_vol / 'donnees' / '.kstore-s3' / 'tmp') == []


def test_e2e_trailer_boto(gw):
    d = os.urandom(100000)
    corps = corps_trailer_non_signe(d, crc32_b64(d), 65536)
    h = {'content-encoding': 'aws-chunked', 'x-amz-trailer': 'x-amz-checksum-crc32',
         'x-amz-decoded-content-length': str(len(d)), 'content-length': str(len(corps))}
    r = appel(gw, 'PUT', '/donnees/t.bin', corps=corps, entetes=h, mode='STREAMING-UNSIGNED-PAYLOAD-TRAILER')
    assert r.statut == 200, r.corps
    assert r.entetes['x-amz-checksum-crc32'] == crc32_b64(d)
    assert (gw.racine_vol / 'donnees' / 't.bin').read_bytes() == d


def test_e2e_droits(gw):
    assert appel(gw, 'PUT', '/donnees/x', corps=b'1', akid=RO, secret=SEC_RO).code() == 'AccessDenied'
    assert appel(gw, 'GET', '/interdit/x').code() == 'AccessDenied'
    assert appel(gw, 'GET', '/donnees/x', secret='faux').code() == 'SignatureDoesNotMatch'
    assert appel(gw, 'GET', '/donnees/x', akid='KSINCONNU00000000000').code() == 'InvalidAccessKeyId'
    assert appel(gw, 'GET', '/donnees/x', signe=False).code() == 'AccessDenied'
    assert appel(gw, 'GET', '/donnees/x', t=time.time() - 3600).code() == 'RequestTimeTooSkewed'
    assert appel(gw, 'DELETE', '/donnees').code() == 'AccessDenied'
    assert appel(gw, 'PUT', '/inconnu').code() == 'AccessDenied'
    assert appel(gw, 'PUT', '/donnees').statut == 200
    assert appel(gw, 'GET', '/absent').code() == 'NoSuchBucket'
    assert appel(gw, 'GET', '/ab').code() == 'InvalidBucketName'
    assert appel(gw, 'GET', '/donnees/../x').statut == 400
    assert appel(gw, 'GET', '/donnees/.kstore-s3/tmp/x').statut == 400
    assert appel(gw, 'GET', '/donnees', 'acl').statut == 501
    assert appel(gw, 'GET', '/donnees', 'object-lock').code() == 'ObjectLockConfigurationNotFoundError'
    assert appel(gw, 'GET', '/donnees/x', region='eu-west-3').code() == 'NoSuchKey'   # région du client acceptée
    r = appel(gw, 'GET', '/')
    assert b'<Name>donnees</Name>' in r.corps and b'interdit' not in r.corps
    r = appel(gw, 'GET', '/', akid=RO, secret=SEC_RO)
    assert b'<Name>interdit</Name>' in r.corps
    r = appel(gw, 'GET', '/donnees', 'location')
    assert r.statut == 200 and b'<LocationConstraint' in r.corps
    assert appel(gw, 'GET', '/donnees', 'versioning').corps.endswith(b'<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>')
    assert appel(gw, 'HEAD', '/donnees').entetes['x-amz-bucket-region'] == 'us-east-1'


def test_e2e_hote_virtuel_et_listes(gw):
    for k in ('photos/2024/a.jpg', 'photos/2024/b.jpg', 'photos/2025/c.jpg', 'docs/x y+z.txt', 'racine.txt'):
        assert appel(gw, 'PUT', '/donnees/' + k, corps=k.encode()).statut == 200
    assert appel(gw, 'PUT', '/donnees/vide/', corps=b'').statut == 200
    assert (gw.racine_vol / 'donnees' / 'vide').is_dir()
    h = {'host': 'donnees.s3.kstore.lan'}
    r = appel(gw, 'GET', '/', 'list-type=2&delimiter=/&encoding-type=url', entetes=h)
    assert r.statut == 200, r.corps
    assert b'<Key>racine.txt</Key>' in r.corps
    assert b'<CommonPrefixes><Prefix>docs/</Prefix></CommonPrefixes>' in r.corps
    assert b'<Prefix>vide/</Prefix>' in r.corps and b'.kstore-s3' not in r.corps
    r = appel(gw, 'GET', '/donnees', 'prefix=docs/&encoding-type=url')
    assert b'<Key>docs/x%20y%2Bz.txt</Key>' in r.corps
    cles, jeton = [], None
    while True:
        q = 'list-type=2&prefix=photos/&max-keys=2' + (f'&continuation-token={jeton}' if jeton else '')
        r = appel(gw, 'GET', '/donnees', q)
        import re
        cles += re.findall(rb'<Key>([^<]+)</Key>', r.corps)
        m = re.search(rb'<NextContinuationToken>([^<]+)<', r.corps)
        if not m:
            assert b'<IsTruncated>false</IsTruncated>' in r.corps
            break
        jeton = m.group(1).decode()
    assert cles == [b'photos/2024/a.jpg', b'photos/2024/b.jpg', b'photos/2025/c.jpg']
    r = appel(gw, 'GET', '/donnees', 'marker=photos/2024/a.jpg&max-keys=1')
    assert b'<Key>photos/2024/b.jpg</Key>' in r.corps and b'<NextMarker>photos/2024/b.jpg</NextMarker>' in r.corps


def test_e2e_copie_et_delete_objects(gw):
    appel(gw, 'PUT', '/donnees/src.txt', corps=b'contenu', entetes={'content-type': 'text/plain', 'x-amz-meta-a': '1'})
    r = appel(gw, 'PUT', '/autre/dst.txt', entetes={'x-amz-copy-source': '/donnees/src.txt'})
    assert r.statut == 200 and b'<CopyObjectResult' in r.corps
    r = appel(gw, 'GET', '/autre/dst.txt')
    assert r.corps == b'contenu' and r.entetes['content-type'] == 'text/plain' and r.entetes['x-amz-meta-a'] == '1'
    r = appel(gw, 'PUT', '/autre/dst2.txt', entetes={'x-amz-copy-source': 'donnees/src.txt',
                                                     'x-amz-metadata-directive': 'REPLACE', 'content-type': 'text/x'})
    assert r.statut == 200
    r = appel(gw, 'HEAD', '/autre/dst2.txt')
    assert r.entetes['content-type'] == 'text/x' and 'x-amz-meta-a' not in r.entetes
    assert appel(gw, 'PUT', '/donnees/src.txt', entetes={'x-amz-copy-source': '/donnees/src.txt'}).code() == 'InvalidRequest'
    assert appel(gw, 'PUT', '/donnees/c', entetes={'x-amz-copy-source': '/interdit/x'}).code() == 'AccessDenied'
    corps = (b'<?xml version="1.0" encoding="UTF-8"?><Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
             b'<Object><Key>dst.txt</Key></Object><Object><Key>absent</Key></Object>'
             b'<Object><Key>../x</Key></Object></Delete>')
    r = appel(gw, 'POST', '/autre', 'delete', corps=corps,
              entetes={'content-md5': base64.b64encode(hashlib.md5(corps).digest()).decode()})
    assert r.statut == 200, r.corps
    assert b'<Deleted><Key>dst.txt</Key></Deleted>' in r.corps and b'<Deleted><Key>absent</Key></Deleted>' in r.corps
    assert b'<Error><Key>../x</Key><Code>InvalidArgument</Code>' in r.corps
    assert not (gw.racine_vol / 'autre' / 'dst.txt').exists()
    r = appel(gw, 'POST', '/autre', 'delete', corps=corps.replace(b'<Object>', b'<Quiet>true</Quiet><Object>', 1))
    assert b'<Deleted>' not in r.corps


def test_e2e_multipart(gw):
    import re
    r = appel(gw, 'POST', '/donnees/gros/fichier.bin', 'uploads', entetes={'content-type': 'application/x-test'})
    assert r.statut == 200, r.corps
    uid = re.search(rb'<UploadId>([^<]+)</UploadId>', r.corps).group(1).decode()
    parts = [os.urandom(5 * 1024 * 1024), os.urandom(5 * 1024 * 1024), os.urandom(1234)]
    etags = []
    for i, p in enumerate(parts, 1):
        r = appel(gw, 'PUT', '/donnees/gros/fichier.bin', f'partNumber={i}&uploadId={uid}', corps=p)
        assert r.statut == 200, r.corps
        etags.append(r.entetes['etag'])
    r = appel(gw, 'GET', '/donnees/gros/fichier.bin', f'uploadId={uid}')
    assert r.corps.count(b'<Part>') == 3
    r = appel(gw, 'GET', '/donnees', 'uploads')
    assert uid.encode() in r.corps

    def xml(liste):
        return ('<CompleteMultipartUpload>' + ''.join(f'<Part><PartNumber>{n}</PartNumber><ETag>{e}</ETag></Part>'
                                                      for n, e in liste) + '</CompleteMultipartUpload>').encode()

    r = appel(gw, 'POST', '/donnees/gros/fichier.bin', f'uploadId={uid}', corps=xml([(2, etags[1]), (1, etags[0])]))
    assert r.code() == 'InvalidPartOrder'
    r = appel(gw, 'POST', '/donnees/gros/fichier.bin', f'uploadId={uid}', corps=xml([(1, '"0000"')]))
    assert r.code() == 'InvalidPart'
    r = appel(gw, 'POST', '/donnees/gros/fichier.bin', f'uploadId={uid}',
              corps=xml([(1, etags[0]), (2, etags[1]), (3, etags[2])]))
    assert r.statut == 200, r.corps
    attendu = s3gw.etag_multipart([hashlib.md5(p).hexdigest() for p in parts])
    assert f'<ETag>{attendu}</ETag>'.replace('"', '&quot;').encode() in r.corps
    r = appel(gw, 'GET', '/donnees/gros/fichier.bin')
    assert r.corps == b''.join(parts) and r.entetes['etag'] == attendu
    assert r.entetes['content-type'] == 'application/x-test'
    assert os.listdir(gw.racine_vol / 'donnees' / '.kstore-s3' / 'mpu') == []
    # abandon
    uid2 = re.search(rb'<UploadId>([^<]+)</UploadId>', appel(gw, 'POST', '/donnees/y', 'uploads').corps).group(1).decode()
    assert appel(gw, 'DELETE', '/donnees/y', f'uploadId={uid2}').statut == 204
    assert appel(gw, 'PUT', '/donnees/y', f'partNumber=1&uploadId={uid2}', corps=b'z').code() == 'NoSuchUpload'
    # UploadPartCopy
    uid3 = re.search(rb'<UploadId>([^<]+)</UploadId>', appel(gw, 'POST', '/donnees/z', 'uploads').corps).group(1).decode()
    r = appel(gw, 'PUT', '/donnees/z', f'partNumber=1&uploadId={uid3}',
              entetes={'x-amz-copy-source': '/donnees/gros/fichier.bin', 'x-amz-copy-source-range': 'bytes=0-99'})
    assert r.statut == 200 and b'<CopyPartResult' in r.corps
    e = re.search(rb'<ETag>([^<]+)</ETag>', r.corps).group(1).decode().replace('&quot;', '"')
    r = appel(gw, 'POST', '/donnees/z', f'uploadId={uid3}', corps=xml([(1, e)]))
    assert r.statut == 200
    assert appel(gw, 'GET', '/donnees/z').corps == parts[0][:100]


def test_e2e_presignee(gw):
    t = time.time()
    appel(gw, 'PUT', '/donnees/p.txt', corps=b'presigne')
    date_amz = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(t))
    portee = f'{date_amz[:8]}/us-east-1/s3/aws4_request'
    q = [('X-Amz-Algorithm', 'AWS4-HMAC-SHA256'), ('X-Amz-Credential', f'{RW}/{portee}'),
         ('X-Amz-Date', date_amz), ('X-Amz-Expires', '60'), ('X-Amz-SignedHeaders', 'host')]
    canon = '\n'.join(['GET', '/donnees/p.txt', s3gw.query_canonique(q), 'host:localhost:9000', '', 'host',
                       'UNSIGNED-PAYLOAD'])
    k = s3gw.cle_de_signature(SEC_RW, date_amz[:8], 'us-east-1')
    sig = hmac.new(k, s3gw.chaine_a_signer(date_amz, portee, canon).encode(), hashlib.sha256).hexdigest()
    query = '&'.join(f'{a}={b}' for a, b in q) + f'&X-Amz-Signature={sig}'
    r = appel(gw, 'GET', '/donnees/p.txt', query, entetes={'host': 'localhost:9000'}, signe=False)
    assert r.statut == 200 and r.corps == b'presigne'
    r = appel(gw, 'GET', '/donnees/p.txt', query.replace('X-Amz-Expires=60', 'X-Amz-Expires=61'),
              entetes={'host': 'localhost:9000'}, signe=False)
    assert r.code() == 'SignatureDoesNotMatch'


def test_relecture_config(gw, tmp_path):
    assert appel(gw, 'GET', '/interdit', akid=RW).code() == 'AccessDenied'
    chemin = tmp_path / 'config.json'
    conf = json.loads(chemin.read_text())
    conf['keys'][RW]['buckets'] = ['*']
    chemin.write_text(json.dumps(conf))
    os.utime(chemin, ns=(time.time_ns() + 10**9, time.time_ns() + 10**9))
    gw._vu = 0
    assert appel(gw, 'GET', '/interdit').statut == 200


def test_e2e_operation_longue_espaces(gw, monkeypatch):
    """Copie lente : 200 immédiat, espaces d'attente puis le XML (ou une <Error> dans le corps 200)."""
    monkeypatch.setattr(s3gw, 'LONGUE_ATTENTE', 0.05)
    monkeypatch.setattr(s3gw, 'LONGUE_ESPACE', 0.05)
    appel(gw, 'PUT', '/donnees/lent.txt', corps=b'lent')
    vraie = s3gw.copier_donnees

    def lente(*a, **k):
        time.sleep(0.3)
        return vraie(*a, **k)

    monkeypatch.setattr(s3gw, 'copier_donnees', lente)
    r = appel(gw, 'PUT', '/autre/lent.txt', entetes={'x-amz-copy-source': '/donnees/lent.txt'})
    assert r.statut == 200 and b' <CopyObjectResult' in r.corps and 'content-length' not in r.entetes
    assert appel(gw, 'GET', '/autre/lent.txt').corps == b'lent'

    def echec(*a, **k):
        time.sleep(0.2)
        raise s3gw.S3Erreur('InternalError', 'disque plein')

    monkeypatch.setattr(s3gw, 'copier_donnees', echec)
    r = appel(gw, 'PUT', '/autre/lent2.txt', entetes={'x-amz-copy-source': '/donnees/lent.txt'})
    assert r.statut == 200 and r.code() == 'InternalError'
    assert not (gw.racine_vol / 'autre' / 'lent2.txt').exists()
