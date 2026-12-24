"""kstore-s3gw : passerelle S3 compatible de kstore (AGPL-3.0-or-later).

Pourquoi une passerelle maison : Debian 13 n'empaquette aucun serveur S3 hormis radosgw, dont le mode autonome
« dbstore » relit corrompu un objet multipart de 300 Mo et plafonne à 17 Mo/s. Ici, un bucket est un dossier d'un
volume kstore et un objet est un fichier ordinaire, visible aussi par NFS/SMB.

Lancement : ``python3 -m kstore.s3gw`` (service systemd, utilisateur ``kstore-s3`` sans privilège).
- Configuration : ``$KSTORE_S3_CONF`` (défaut ``/etc/kstore/s3/config.json``), écrite par le moteur root et relue à
  chaud quand son mtime change (contrôle au plus une fois par seconde). ``address``/``port`` et les fichiers TLS ne
  sont lus qu'au démarrage (changement = redémarrage du service).
- Secrets : dossier ``$CREDENTIALS_DIRECTORY`` (``LoadCredential`` systemd) ou ``$KSTORE_S3_CREDS`` (tests) avec
  ``master`` (clé Fernet qui chiffre les secrets des clés d'accès), ``tls-cert`` et ``tls-key`` (absents = HTTP).

Format de la configuration::

    {"address": "0.0.0.0", "port": 9000, "region": "us-east-1",
     "buckets": {"sauvegardes": {"path": "/srv/kstore/vol1/s3/sauvegardes"}},
     "keys": {"KS...": {"name": "veeam", "secret_enc": "<jeton Fernet>", "buckets": ["sauvegardes"], "access": "rw"}}}

Fonctions destinées au moteur root : ``nouvelle_cle()`` et ``chiffrer_secret(master, secret)``.

Choix documentés :
- Région : la signature est vérifiée avec la région que le client a signée (portée de la signature), quelle
  qu'elle soit ; la région ne protège rien (le secret est le même) et accepter celle du client évite les échecs des
  clients réglés sur ``us-east-1`` par défaut. ``GetBucketLocation`` et ``x-amz-bucket-region`` renvoient la région
  de la configuration.
- CreateBucket sur un bucket configuré et autorisé : 200 (comportement historique de us-east-1). Un 409
  ``BucketAlreadyOwnedByYou`` fait échouer ``aws s3 mb`` (code retour 1) et ``boto3.create_bucket`` (exception) ;
  200 ne casse aucun client. Bucket non configuré ou non autorisé : 403 AccessDenied. DeleteBucket : 403 toujours.
- Sommes de contrôle ``x-amz-checksum-*`` (en-tête ou trailer) : CRC32 (zlib), SHA1 et SHA256 vérifiés ; CRC32C et
  CRC64NVME ignorés (absents de la bibliothèque standard), l'objet est quand même accepté.
- Les buckets ne sont jamais créés par la passerelle : un dossier absent (volume non monté) = NoSuchBucket.
- Pas de versioning, pas d'object lock, pas d'ACL/politique/cycle de vie : les lectures de ces configurations
  rendent « non configuré » (404 du code S3 attendu), leurs écritures 501 NotImplemented.
"""

from __future__ import annotations

import asyncio
import base64
import calendar
import concurrent.futures
import email.utils
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import stat
import string
import sys
import tempfile
import time
import traceback
import xml.etree.ElementTree as ET
import zlib
from urllib.parse import quote, unquote
from xml.sax.saxutils import escape

NS = 'http://s3.amazonaws.com/doc/2006-03-01/'
XML_DECL = '<?xml version="1.0" encoding="UTF-8"?>\n'
BLOC = 1 << 20                    # taille des blocs lus / écrits (1 Mio)
XATTR = 'user.kstore.s3'          # attribut étendu des métadonnées d'objet
INTERNE = '.kstore-s3'            # dossier interne de chaque bucket (tmp/, mpu/), masqué des listes
CONF_DEFAUT = '/etc/kstore/s3/config.json'
DERIVE_MAX = 15 * 60              # dérive d'horloge tolérée (s)
EXPIRES_MAX = 7 * 24 * 3600       # durée maximale d'une URL présignée (s)
MPU_DUREE = 7 * 24 * 3600         # uploads multipart abandonnés purgés après 7 jours
TMP_DUREE = 24 * 3600             # fichiers temporaires orphelins purgés après 24 h
PURGE_PERIODE = 3600
LONGUE_ATTENTE = 3.0               # au-delà, la réponse 200 part et des espaces la maintiennent (s)
LONGUE_ESPACE = 5.0
CORPS_XML_MAX = 16 << 20          # corps XML (DeleteObjects, CompleteMultipartUpload) : 16 Mio au plus
META_MAX = 2048                   # x-amz-meta-* : 2 Ko au plus, comme S3
PART_MAX = 10000
CLE_MAX = 1024
SHA256_VIDE = hashlib.sha256(b'').hexdigest()
ETAG_VIDE = '"d41d8cd98f00b204e9800998ecf8427e"'
TYPE_DEFAUT = 'application/octet-stream'
ENTETES_META = ('cache-control', 'content-disposition', 'content-encoding', 'content-language', 'expires')
STREAMING = ('STREAMING-AWS4-HMAC-SHA256-PAYLOAD', 'STREAMING-UNSIGNED-PAYLOAD-TRAILER',
             'STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER')
RE_BUCKET = re.compile(r'^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$')
RE_HEX64 = re.compile(r'^[0-9a-f]{64}$')
RE_UPLOAD = re.compile(r'^[A-Za-z0-9_-]{16,64}$')
RE_REGION = re.compile(r'^[a-z0-9-]{1,32}$')
RE_AKID = re.compile(r'^[A-Za-z0-9]{3,128}$')
# Sous-ressources qui changent la nature d'une requête (le reste de la query est ignoré pour le routage).
SOUS_RESSOURCES = {'acl', 'policy', 'policyStatus', 'lifecycle', 'cors', 'tagging', 'website', 'logging',
                   'notification', 'replication', 'encryption', 'object-lock', 'retention', 'legal-hold',
                   'accelerate', 'requestPayment', 'analytics', 'metrics', 'inventory', 'intelligent-tiering',
                   'ownershipControls', 'publicAccessBlock', 'versions', 'restore', 'select', 'torrent',
                   'attributes', 'versioning', 'location', 'uploads', 'delete', 'uploadId', 'partNumber'}
# Configurations de bucket jamais définies ici : lecture = « non configuré » avec le code S3 que les clients attendent.
NON_CONFIGURE = {
    'object-lock': ('ObjectLockConfigurationNotFoundError', 'Object Lock configuration does not exist for this bucket'),
    'policy': ('NoSuchBucketPolicy', 'The bucket policy does not exist'),
    'tagging': ('NoSuchTagSet', 'The TagSet does not exist'),
    'cors': ('NoSuchCORSConfiguration', 'The CORS configuration does not exist'),
    'lifecycle': ('NoSuchLifecycleConfiguration', 'The lifecycle configuration does not exist'),
    'encryption': ('ServerSideEncryptionConfigurationNotFoundError', 'The server side encryption configuration was not found'),
    'website': ('NoSuchWebsiteConfiguration', 'The specified bucket does not have a website configuration'),
    'replication': ('ReplicationConfigurationNotFoundError', 'The replication configuration was not found'),
}

STATUTS = {
    'AccessDenied': 403, 'InvalidAccessKeyId': 403, 'SignatureDoesNotMatch': 403, 'RequestTimeTooSkewed': 403,
    'InvalidToken': 400, 'AuthorizationHeaderMalformed': 400, 'AuthorizationQueryParametersError': 400,
    'NoSuchBucket': 404, 'NoSuchKey': 404, 'NoSuchUpload': 404, 'InvalidPart': 400, 'InvalidPartOrder': 400,
    'MalformedXML': 400, 'InvalidArgument': 400, 'InvalidRequest': 400, 'InvalidBucketName': 400,
    'KeyTooLongError': 400, 'BadDigest': 400, 'InvalidDigest': 400, 'XAmzContentSHA256Mismatch': 400,
    'IncompleteBody': 400, 'MissingContentLength': 411, 'PreconditionFailed': 412, 'InvalidRange': 416,
    'InvalidPartNumber': 416, 'NotImplemented': 501, 'InternalError': 500, 'MethodNotAllowed': 405,
    'EntityTooLarge': 400, 'MaxMessageLengthExceeded': 400, 'MetadataTooLarge': 400, 'ServiceUnavailable': 503,
    'NoSuchVersion': 404,
}
STATUTS.update({code: 404 for code, _ in NON_CONFIGURE.values()})


class S3Erreur(Exception):
    """Erreur renvoyée au client sous forme XML S3."""

    def __init__(self, code: str, message: str, statut: int | None = None, entetes=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.statut = statut or STATUTS.get(code, 400)
        self.entetes = entetes or []


class Deconnecte(Exception):
    """Le client a fermé la connexion pendant la requête."""


# ----------------------------------------------------------------------------------------------------------------
# Clés d'accès et secrets (fonctions importées par le moteur root)
# ----------------------------------------------------------------------------------------------------------------

def nouvelle_cle() -> tuple[str, str]:
    """Nouvelle paire (access key id, secret) : id de 20 caractères [A-Z0-9] commençant par KS, secret de
    40 caractères base64url sans « = »."""
    alphabet = string.ascii_uppercase + string.digits
    akid = 'KS' + ''.join(secrets.choice(alphabet) for _ in range(18))
    return akid, secrets.token_urlsafe(30)   # 30 octets -> 40 caractères, sans bourrage


def chiffrer_secret(master: bytes, secret: str) -> str:
    """Jeton Fernet du secret (champ ``secret_enc`` de la configuration)."""
    from cryptography.fernet import Fernet
    return Fernet(master).encrypt(secret.encode()).decode()


def dechiffrer_secret(master: bytes, jeton: str) -> str:
    from cryptography.fernet import Fernet
    return Fernet(master).decrypt(jeton.encode()).decode()


def dossier_secrets() -> str | None:
    return os.environ.get('KSTORE_S3_CREDS') or os.environ.get('CREDENTIALS_DIRECTORY')


def lire_master(dossier: str) -> bytes:
    with open(os.path.join(dossier, 'master'), 'rb') as f:
        return f.read().strip()


# ----------------------------------------------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------------------------------------------

def nom_bucket_valide(nom: str) -> bool:
    if not RE_BUCKET.match(nom) or '..' in nom or '.-' in nom or '-.' in nom:
        return False
    try:
        ipaddress.IPv4Address(nom)
        return False
    except ValueError:
        return True


class Cle:
    __slots__ = ('akid', 'nom', 'secret', 'buckets', 'ecriture')

    def __init__(self, akid, nom, secret, buckets, ecriture):
        self.akid = akid
        self.nom = nom
        self.secret = secret
        self.buckets = buckets          # None = tous ("*")
        self.ecriture = ecriture

    def voit(self, bucket: str) -> bool:
        return self.buckets is None or bucket in self.buckets

    def __repr__(self):                 # jamais le secret
        return f'Cle({self.akid!r}, {self.nom!r})'


class Config:
    def __init__(self, donnees: dict, master: bytes, journal=None):
        self.adresse = str(donnees.get('address') or '0.0.0.0')
        self.port = int(donnees.get('port') or 9000)
        self.region = str(donnees.get('region') or 'us-east-1')
        self.buckets: dict[str, str] = {}
        for nom, b in (donnees.get('buckets') or {}).items():
            chemin = (b or {}).get('path') if isinstance(b, dict) else None
            if not nom_bucket_valide(nom) or not isinstance(chemin, str) or not os.path.isabs(chemin):
                _journal_err(journal, f'bucket ignoré (nom ou chemin invalide) : {nom!r}')
                continue
            self.buckets[nom] = os.path.normpath(chemin)
        self.cles: dict[str, Cle] = {}
        fernet = None
        for akid, k in (donnees.get('keys') or {}).items():
            try:
                if not RE_AKID.match(akid) or not isinstance(k, dict):
                    raise ValueError('identifiant invalide')
                if fernet is None:
                    from cryptography.fernet import Fernet
                    fernet = Fernet(master)
                secret = fernet.decrypt(str(k['secret_enc']).encode()).decode()
                lb = k.get('buckets') or []
                buckets = None if '*' in lb else frozenset(str(x) for x in lb)
                self.cles[akid] = Cle(akid, str(k.get('name') or akid), secret, buckets, k.get('access') == 'rw')
            except Exception as e:           # jeton illisible, champ manquant : la clé est ignorée, pas le reste
                _journal_err(journal, f'clé {akid!r} ignorée : {type(e).__name__}')


def _journal_err(journal, texte):
    (journal or _ecrire_journal)(f'kstore-s3gw: {texte}')


def _ecrire_journal(ligne: str):
    try:
        sys.stdout.write(ligne + '\n')
        sys.stdout.flush()
    except (OSError, ValueError):
        pass


# ----------------------------------------------------------------------------------------------------------------
# Signature V4
# ----------------------------------------------------------------------------------------------------------------

def _hmac(cle: bytes, msg: str) -> bytes:
    return hmac.new(cle, msg.encode('utf-8'), hashlib.sha256).digest()


def cle_de_signature(secret: str, date: str, region: str, service: str = 's3') -> bytes:
    k = _hmac(('AWS4' + secret).encode('utf-8'), date)
    k = _hmac(k, region)
    k = _hmac(k, service)
    return _hmac(k, 'aws4_request')


def analyser_query(qs: str) -> list[tuple[str, str]]:
    """Paires (clé, valeur) décodées de la query brute (« + » gardé tel quel, comme les SDK AWS l'encodent)."""
    paires = []
    for morceau in qs.split('&'):
        if not morceau:
            continue
        k, _, v = morceau.partition('=')
        paires.append((unquote(k), unquote(v)))
    return paires


def uri_canonique(chemin: str) -> str:
    """Chemin décodé -> URI canonique S3 (encodée une seule fois, « / » conservés)."""
    return quote(chemin, safe='/') or '/'


def query_canonique(paires, exclure=()) -> str:
    enc = sorted((quote(k, safe=''), quote(v, safe='')) for k, v in paires if k not in exclure)
    return '&'.join(f'{k}={v}' for k, v in enc)


def _valeur_canonique(valeurs: list[str]) -> str:
    return ','.join(' '.join(v.split()) for v in valeurs)


def requete_canonique(methode, chemin, paires, entetes, signes, hachage, exclure=()) -> str:
    lignes = [methode, uri_canonique(chemin), query_canonique(paires, exclure)]
    for h in signes:
        lignes.append(f'{h}:{_valeur_canonique(entetes.get(h, []))}')
    return '\n'.join(lignes) + '\n\n' + ';'.join(signes) + '\n' + hachage


def chaine_a_signer(date_amz: str, portee: str, canonique: str) -> str:
    return '\n'.join(['AWS4-HMAC-SHA256', date_amz, portee, hashlib.sha256(canonique.encode('utf-8')).hexdigest()])


def _date_amz(valeur: str) -> float:
    try:
        return float(calendar.timegm(time.strptime(valeur, '%Y%m%dT%H%M%SZ')))
    except (ValueError, TypeError):
        raise S3Erreur('AccessDenied', 'AWS authentication requires a valid Date or x-amz-date header')


class Authentifie:
    """Résultat d'une authentification réussie."""
    __slots__ = ('cle', 'mode', 'cle_sig', 'date_amz', 'portee', 'signature', 'presignee')

    def __init__(self, cle, mode, cle_sig, date_amz, portee, signature, presignee):
        self.cle = cle
        self.mode = mode                # hachage annoncé : 64 hex, UNSIGNED-PAYLOAD ou STREAMING-*
        self.cle_sig = cle_sig
        self.date_amz = date_amz
        self.portee = portee
        self.signature = signature
        self.presignee = presignee


def _premier(entetes, nom):
    v = entetes.get(nom)
    return v[0] if v else None


def authentifier(methode: str, chemin: str, paires, entetes: dict, trouver_cle, maintenant: float) -> Authentifie:
    """Vérifie une requête signée SigV4 (en-tête Authorization ou URL présignée).

    ``chemin`` est le chemin décodé, ``paires`` la query décodée, ``entetes`` un dict nom minuscule -> liste de
    valeurs, ``trouver_cle(akid)`` rend un objet ayant ``.secret`` ou None."""
    autorisation = _premier(entetes, 'authorization')
    q = {}
    for k, v in paires:
        q.setdefault(k, v)
    if _premier(entetes, 'x-amz-security-token') is not None or 'X-Amz-Security-Token' in q:
        raise S3Erreur('InvalidToken', 'Session tokens (STS) are not supported by this server')
    if autorisation is not None:
        if not autorisation.startswith('AWS4-HMAC-SHA256 '):
            if autorisation.startswith('AWS '):
                raise S3Erreur('InvalidRequest', 'Signature Version 2 is not supported, use AWS4-HMAC-SHA256')
            raise S3Erreur('AuthorizationHeaderMalformed', 'Unsupported authorization algorithm')
        champs = {}
        for morceau in autorisation[len('AWS4-HMAC-SHA256 '):].split(','):
            k, _, v = morceau.strip().partition('=')
            champs[k] = v
        try:
            credential, signes_txt, signature = champs['Credential'], champs['SignedHeaders'], champs['Signature']
        except KeyError:
            raise S3Erreur('AuthorizationHeaderMalformed', 'The authorization header is malformed')
        date_amz = _premier(entetes, 'x-amz-date')
        nom_date = 'x-amz-date'
        if date_amz is None:
            d = _premier(entetes, 'date')
            if d is None:
                raise S3Erreur('AccessDenied', 'AWS authentication requires a valid Date or x-amz-date header')
            try:
                date_amz = time.strftime('%Y%m%dT%H%M%SZ', email.utils.parsedate_to_datetime(d).utctimetuple())
            except (TypeError, ValueError):
                raise S3Erreur('AccessDenied', 'AWS authentication requires a valid Date or x-amz-date header')
            nom_date = 'date'
        mode = _premier(entetes, 'x-amz-content-sha256')
        if mode is None:
            raise S3Erreur('InvalidRequest', 'Missing required header for this request: x-amz-content-sha256')
        exclure = ()
        presignee = False
        obligatoires = ('host', 'x-amz-content-sha256', nom_date)
    elif 'X-Amz-Signature' in q or 'X-Amz-Algorithm' in q:
        if q.get('X-Amz-Algorithm') != 'AWS4-HMAC-SHA256':
            raise S3Erreur('AuthorizationQueryParametersError', 'X-Amz-Algorithm only supports "AWS4-HMAC-SHA256"')
        try:
            credential, signes_txt, signature = q['X-Amz-Credential'], q['X-Amz-SignedHeaders'], q['X-Amz-Signature']
            date_amz, expires_txt = q['X-Amz-Date'], q['X-Amz-Expires']
        except KeyError as e:
            raise S3Erreur('AuthorizationQueryParametersError', f'Query-string authentication requires {e.args[0]}')
        if not expires_txt.isdigit() or not 0 < int(expires_txt) <= EXPIRES_MAX:
            raise S3Erreur('AuthorizationQueryParametersError',
                           'X-Amz-Expires must be between 1 and 604800 seconds')
        mode = q.get('X-Amz-Content-Sha256') or 'UNSIGNED-PAYLOAD'
        exclure = ('X-Amz-Signature',)
        presignee = True
        obligatoires = ('host',)
    elif 'Signature' in q and 'AWSAccessKeyId' in q:
        raise S3Erreur('InvalidRequest', 'Signature Version 2 is not supported, use AWS4-HMAC-SHA256')
    else:
        raise S3Erreur('AccessDenied', 'Anonymous access is not allowed')

    morceaux = credential.split('/')
    if len(morceaux) != 5 or morceaux[3] != 's3' or morceaux[4] != 'aws4_request':
        raise S3Erreur('AuthorizationHeaderMalformed', 'The credential scope is malformed (expected s3/aws4_request)')
    akid, date_portee, region = morceaux[0], morceaux[1], morceaux[2]
    if not RE_REGION.match(region):
        raise S3Erreur('AuthorizationHeaderMalformed', 'The region in the credential scope is invalid')
    if date_portee != date_amz[:8]:
        raise S3Erreur('AuthorizationHeaderMalformed', 'The credential date does not match the request date')
    t = _date_amz(date_amz)
    if presignee:
        if t - maintenant > DERIVE_MAX:
            raise S3Erreur('AccessDenied', 'Request is not valid yet')
        if maintenant > t + int(expires_txt):
            raise S3Erreur('AccessDenied', 'Request has expired')
    elif abs(maintenant - t) > DERIVE_MAX:
        raise S3Erreur('RequestTimeTooSkewed', 'The difference between the request time and the server time is too large')
    signes = signes_txt.split(';')
    if signes != sorted(signes) or any(h != h.lower() or not h for h in signes):
        raise S3Erreur('AuthorizationHeaderMalformed', 'SignedHeaders must be lowercase and sorted')
    for h in obligatoires:
        if h not in signes:
            raise S3Erreur('AccessDenied', f'The header {h} must be signed')
    for h in signes:
        if h not in entetes:
            raise S3Erreur('AccessDenied', f'The signed header {h} is missing')
    if not (RE_HEX64.match(mode) or mode == 'UNSIGNED-PAYLOAD' or (mode in STREAMING and not presignee)):
        raise S3Erreur('InvalidArgument', 'x-amz-content-sha256 must be UNSIGNED-PAYLOAD, a SHA256 or a STREAMING mode')
    cle = trouver_cle(akid)
    if cle is None:
        raise S3Erreur('InvalidAccessKeyId', 'The AWS Access Key Id you provided does not exist in our records')
    portee = f'{date_portee}/{region}/s3/aws4_request'
    canonique = requete_canonique(methode, chemin, paires, entetes, signes, mode, exclure)
    k = cle_de_signature(cle.secret, date_portee, region)
    attendue = hmac.new(k, chaine_a_signer(date_amz, portee, canonique).encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(attendue, signature.lower()):
        raise S3Erreur('SignatureDoesNotMatch',
                       'The request signature we calculated does not match the signature you provided')
    return Authentifie(cle, mode, k, date_amz, portee, attendue, presignee)


# ----------------------------------------------------------------------------------------------------------------
# Corps des requêtes : aws-chunked, hachages, sommes de contrôle
# ----------------------------------------------------------------------------------------------------------------

class DecodeurAwsChunked:
    """Décodeur incrémental du codage aws-chunked (signé ou non, avec ou sans trailer)."""

    LIGNE_MAX = 8192

    def __init__(self, signe: bool, trailer: bool, auth: Authentifie | None = None):
        self.signe = signe
        self.trailer = trailer
        self.auth = auth
        self.prec = auth.signature if auth else ''
        self.etat = 'entete'
        self.tampon = bytearray()
        self.reste = 0
        self.sig_annoncee = ''
        self.h_morceau = None
        self.trailers: dict[str, str] = {}
        self._trailer_canonique = []
        self._sig_trailer = None
        self.total = 0

    def _verifier(self, type_sts: str, hachage: str, annoncee: str):
        sts = '\n'.join([type_sts, self.auth.date_amz, self.auth.portee, self.prec]
                        + ([SHA256_VIDE] if type_sts.endswith('PAYLOAD') else []) + [hachage])
        sig = hmac.new(self.auth.cle_sig, sts.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, annoncee):
            raise S3Erreur('SignatureDoesNotMatch', 'The chunk signature does not match')
        self.prec = sig

    def _ligne(self, ligne: bytes):
        if not ligne.endswith(b'\r\n'):
            raise S3Erreur('IncompleteBody', 'Malformed aws-chunked encoding (CRLF expected)')
        texte = ligne[:-2]
        if self.etat == 'crlf':
            if texte:
                raise S3Erreur('IncompleteBody', 'Malformed aws-chunked encoding (chunk longer than announced)')
            if self.signe:
                self._verifier('AWS4-HMAC-SHA256-PAYLOAD', self.h_morceau.hexdigest(), self.sig_annoncee)
            self.etat = 'entete'
        elif self.etat == 'entete':
            try:
                t = texte.decode('ascii')
            except UnicodeDecodeError:
                raise S3Erreur('IncompleteBody', 'Malformed aws-chunked header')
            taille_hex, _, ext = t.partition(';')
            if not re.fullmatch(r'[0-9a-fA-F]{1,16}', taille_hex):
                raise S3Erreur('IncompleteBody', 'Malformed aws-chunked size')
            taille = int(taille_hex, 16)
            if self.signe:
                k, _, v = ext.partition('=')
                if k.strip() != 'chunk-signature' or not RE_HEX64.match(v.strip()):
                    raise S3Erreur('SignatureDoesNotMatch', 'Missing or malformed chunk-signature')
                self.sig_annoncee = v.strip()
            if taille:
                self.reste = taille
                self.h_morceau = hashlib.sha256() if self.signe else None
                self.etat = 'donnees'
            else:
                if self.signe:
                    self._verifier('AWS4-HMAC-SHA256-PAYLOAD', SHA256_VIDE, self.sig_annoncee)
                self.etat = 'trailer'
        elif self.etat == 'trailer':
            if not texte:
                self._fin_trailers()
                self.etat = 'fini'
                return
            try:
                t = texte.decode('latin-1')
            except UnicodeDecodeError:
                raise S3Erreur('IncompleteBody', 'Malformed trailer')
            nom, sep, valeur = t.partition(':')
            nom = nom.strip().lower()
            if not sep or not nom or not self.trailer:
                raise S3Erreur('IncompleteBody', 'Unexpected data after the last chunk')
            if nom == 'x-amz-trailer-signature':
                self._sig_trailer = valeur.strip()
            else:
                self.trailers[nom] = valeur.strip()
                self._trailer_canonique.append(f'{nom}:{valeur.strip()}\n')

    def _fin_trailers(self):
        if self.signe and self.trailer:
            if not self._sig_trailer or not RE_HEX64.match(self._sig_trailer):
                raise S3Erreur('SignatureDoesNotMatch', 'Missing trailer signature')
            h = hashlib.sha256(''.join(self._trailer_canonique).encode('latin-1')).hexdigest()
            self._verifier('AWS4-HMAC-SHA256-TRAILER', h, self._sig_trailer)

    def nourrir(self, data: bytes) -> list[bytes]:
        sortie = []
        i, n = 0, len(data)
        mv = memoryview(data)
        while i < n:
            if self.etat == 'donnees':
                k = min(self.reste, n - i)
                piece = mv[i:i + k]
                if self.h_morceau is not None:
                    self.h_morceau.update(piece)
                sortie.append(bytes(piece))
                i += k
                self.reste -= k
                self.total += k
                if not self.reste:
                    self.etat = 'crlf'
            elif self.etat == 'fini':
                if bytes(mv[i:]).strip():
                    raise S3Erreur('IncompleteBody', 'Unexpected data after the aws-chunked body')
                break
            else:
                j = data.find(b'\n', i)
                if j < 0:
                    self.tampon += mv[i:]
                    if len(self.tampon) > self.LIGNE_MAX:
                        raise S3Erreur('IncompleteBody', 'aws-chunked line too long')
                    break
                ligne = bytes(self.tampon) + bytes(mv[i:j + 1])
                self.tampon.clear()
                i = j + 1
                if len(ligne) > self.LIGNE_MAX:
                    raise S3Erreur('IncompleteBody', 'aws-chunked line too long')
                self._ligne(ligne)
        return sortie

    def terminer(self) -> dict:
        if self.etat == 'trailer' and not self.tampon:
            # fin de flux sans la ligne vide finale : tolérée (certains clients l'omettent)
            self._fin_trailers()
            self.etat = 'fini'
        if self.etat != 'fini':
            raise S3Erreur('IncompleteBody', 'The aws-chunked body ended prematurely')
        return self.trailers


class Hacheurs:
    """MD5 (ETag) toujours ; SHA256 / SHA1 / CRC32 seulement si une vérification les demande."""

    def __init__(self, sha256=False, sha1=False, crc32=False):
        self.md5 = hashlib.md5()
        self.sha256 = hashlib.sha256() if sha256 else None
        self.sha1 = hashlib.sha1() if sha1 else None
        self.crc32 = 0 if crc32 else None
        self.taille = 0

    def maj(self, d: bytes):
        self.md5.update(d)
        if self.sha256 is not None:
            self.sha256.update(d)
        if self.sha1 is not None:
            self.sha1.update(d)
        if self.crc32 is not None:
            self.crc32 = zlib.crc32(d, self.crc32)
        self.taille += len(d)

    def somme(self, algo: str) -> str | None:
        if algo == 'crc32' and self.crc32 is not None:
            return base64.b64encode(self.crc32.to_bytes(4, 'big')).decode()
        if algo == 'sha1' and self.sha1 is not None:
            return base64.b64encode(self.sha1.digest()).decode()
        if algo == 'sha256' and self.sha256 is not None:
            return base64.b64encode(self.sha256.digest()).decode()
        return None


ALGOS_VERIFIES = ('crc32', 'sha1', 'sha256')
ALGOS_IGNORES = ('crc32c', 'crc64nvme')


class CorpsRecu:
    __slots__ = ('taille', 'md5', 'sommes')

    def __init__(self, taille, md5, sommes):
        self.taille = taille
        self.md5 = md5                  # hex
        self.sommes = sommes            # {algo: base64} vérifiées (renvoyées au client)


def ecrire_tout(fd: int, data: bytes):
    mv = memoryview(data)
    while mv:
        n = os.write(fd, mv)
        mv = mv[n:]


async def recevoir_corps(receive, auth: Authentifie, entetes: dict, ecrire=None, limite: int | None = None,
                         attendu: int | None = None) -> CorpsRecu:
    """Lit tout le corps, le décode (aws-chunked), le passe par blocs de 1 Mio à ``ecrire`` (fonction bloquante,
    appelée dans un thread) et vérifie à la fin hachage SHA256, Content-MD5 et sommes x-amz-checksum-*. Une
    erreur levée ici signifie que rien ne doit être validé côté disque."""
    mode = auth.mode
    sommes_entete = {a: _premier(entetes, f'x-amz-checksum-{a}') for a in ALGOS_VERIFIES}
    trailers_annonces = [t.strip().lower() for t in (_premier(entetes, 'x-amz-trailer') or '').split(',') if t.strip()]
    algos = {a for a, v in sommes_entete.items() if v}
    algos |= {t[len('x-amz-checksum-'):] for t in trailers_annonces if t.startswith('x-amz-checksum-')}
    h = Hacheurs(sha256=bool(RE_HEX64.match(mode)) or 'sha256' in algos, sha1='sha1' in algos,
                 crc32='crc32' in algos)
    decodeur = None
    if mode in STREAMING:
        decodeur = DecodeurAwsChunked(signe=mode.startswith('STREAMING-AWS4'), trailer=mode.endswith('TRAILER'),
                                      auth=auth)
        dl = _premier(entetes, 'x-amz-decoded-content-length')
        if dl is not None:
            if not dl.isdigit():
                raise S3Erreur('InvalidArgument', 'Invalid x-amz-decoded-content-length')
            attendu = int(dl)
    if attendu is not None and limite is not None and attendu > limite:
        raise S3Erreur('EntityTooLarge' if limite > CORPS_XML_MAX else 'MaxMessageLengthExceeded',
                       'Your proposed upload exceeds the maximum allowed size')

    def traiter(bloc):
        h.maj(bloc)
        if ecrire is not None:
            ecrire(bloc)

    # Pipeline : la réception continue pendant que les blocs précédents sont hachés et écrits dans un thread
    # (sinon uvicorn suspend la lecture du socket à chaque écriture). File bornée : 4 Mio en attente au plus.
    file: asyncio.Queue = asyncio.Queue(maxsize=4)

    async def consommer():
        while True:
            bloc = await file.get()
            if bloc is None:
                return
            await asyncio.to_thread(traiter, bloc)

    consommateur = asyncio.ensure_future(consommer())

    async def pousser(bloc):
        if consommateur.done():
            consommateur.result()           # remonte l'erreur d'écriture
            raise S3Erreur('InternalError', 'Write pipeline stopped')
        attente = asyncio.ensure_future(file.put(bloc))
        await asyncio.wait({attente, consommateur}, return_when=asyncio.FIRST_COMPLETED)
        if not attente.done():
            attente.cancel()
            consommateur.result()
            raise S3Erreur('InternalError', 'Write pipeline stopped')

    tampon = bytearray()
    recu = 0
    try:
        while True:
            msg = await receive()
            if msg['type'] == 'http.disconnect':
                raise Deconnecte()
            corps = msg.get('body', b'')
            if corps:
                pieces = decodeur.nourrir(corps) if decodeur else (corps,)
                for p in pieces:
                    tampon += p
                    recu += len(p)
                if limite is not None and recu > limite:
                    raise S3Erreur('EntityTooLarge' if limite > CORPS_XML_MAX else 'MaxMessageLengthExceeded',
                                   'Your proposed upload exceeds the maximum allowed size')
                if len(tampon) >= BLOC:
                    await pousser(bytes(tampon))
                    tampon.clear()
            if not msg.get('more_body', False):
                break
        if tampon:
            await pousser(bytes(tampon))
        await pousser(None)
        await consommateur
    finally:
        if not consommateur.done():
            # erreur côté réception : vider la file puis attendre la fin du bloc en cours d'écriture
            # (le descripteur ne doit pas être fermé par l'appelant pendant qu'un thread écrit dedans)
            while not file.empty():
                file.get_nowait()
            file.put_nowait(None)
            try:
                await consommateur
            except Exception:
                pass
    trailers = decodeur.terminer() if decodeur else {}
    if attendu is not None and h.taille != attendu:
        raise S3Erreur('IncompleteBody', 'You did not provide the number of bytes specified by the Content-Length')
    if RE_HEX64.match(mode) and not hmac.compare_digest(h.sha256.hexdigest(), mode):
        raise S3Erreur('XAmzContentSHA256Mismatch',
                       "The provided 'x-amz-content-sha256' header does not match what was computed.")
    md5_annonce = _premier(entetes, 'content-md5')
    if md5_annonce is not None:
        try:
            md5_bin = base64.b64decode(md5_annonce.strip(), validate=True)
        except ValueError:
            md5_bin = b''
        if len(md5_bin) != 16:
            raise S3Erreur('InvalidDigest', 'The Content-MD5 you specified was invalid')
        if not hmac.compare_digest(md5_bin, h.md5.digest()):
            raise S3Erreur('BadDigest', 'The Content-MD5 you specified did not match what we received')
    for t in trailers_annonces:
        if t not in trailers:
            raise S3Erreur('IncompleteBody', f'The trailer {t} was announced but not sent')
    verifiees = {}
    for algo in ALGOS_VERIFIES:
        attendue = sommes_entete.get(algo) or trailers.get(f'x-amz-checksum-{algo}')
        if not attendue:
            continue
        calculee = h.somme(algo)
        if calculee is None or not hmac.compare_digest(calculee, attendue.strip()):
            raise S3Erreur('BadDigest', f'The {algo.upper()} you specified did not match the calculated checksum')
        verifiees[algo] = calculee
    return CorpsRecu(h.taille, h.md5.hexdigest(), verifiees)


# ----------------------------------------------------------------------------------------------------------------
# Système de fichiers : clés, chemins, métadonnées
# ----------------------------------------------------------------------------------------------------------------

def valider_cle(cle: str) -> None:
    """Refuse toute clé qui pourrait sortir du bucket ou viser le dossier interne."""
    try:
        b = cle.encode('utf-8')
    except UnicodeEncodeError:
        raise S3Erreur('InvalidArgument', 'The object key is not valid UTF-8')
    if not cle:
        raise S3Erreur('InvalidArgument', 'Empty object key')
    if len(b) > CLE_MAX:
        raise S3Erreur('KeyTooLongError', 'Your key is too long')
    if '\x00' in cle:
        raise S3Erreur('InvalidArgument', 'The object key contains a NUL character')
    if cle.startswith('/'):
        raise S3Erreur('InvalidArgument', 'Absolute object keys are not allowed')
    segments = cle.split('/')
    if cle.endswith('/'):
        segments = segments[:-1]
    for s in segments:
        if s in ('', '.', '..'):
            raise S3Erreur('InvalidArgument', 'Object key segments ".", ".." and empty segments are not allowed')
        if len(s.encode('utf-8')) > 255:
            raise S3Erreur('KeyTooLongError', 'A segment of the key exceeds 255 bytes')
    if segments[0] == INTERNE:
        raise S3Erreur('InvalidArgument', f'Keys under {INTERNE}/ are reserved')


def dans(racine: str, chemin: str) -> bool:
    return chemin == racine or chemin.startswith(racine.rstrip('/') + '/')


def _visible(racine: str, reel: str) -> bool:
    """Chemin réel dans le bucket, hors racine elle-même et hors dossier interne."""
    return dans(racine, reel) and reel != racine and not dans(os.path.join(racine, INTERNE), reel)


def chemin_lecture(racine: str, cle: str) -> str:
    reel = os.path.realpath(os.path.join(racine, cle.rstrip('/')))
    if not _visible(racine, reel):
        raise S3Erreur('NoSuchKey', 'The specified key does not exist.')
    return reel


def dossier_interne(racine: str, *sous: str) -> str:
    """Crée (si besoin) et rend un sous-dossier interne, en refusant tout lien symbolique (posé par SMB/NFS)."""
    p = racine
    for s in (INTERNE,) + sous:
        p = os.path.join(p, s)
        try:
            os.mkdir(p, 0o700)
        except FileExistsError:
            pass
        st = os.lstat(p)
        if not stat.S_ISDIR(st.st_mode):
            raise S3Erreur('InternalError', f'{INTERNE} is not a directory in this bucket')
    return p


def _umask() -> int:
    masque = os.umask(0)
    os.umask(masque)
    return masque


# Droits des objets créés : ceux d'un fichier ordinaire selon l'umask du service (UMask= de l'unité systemd).
MODE_FICHIER = 0o666 & ~_umask()
MODE_DOSSIER = 0o777 & ~_umask()


def preparer_parent(racine: str, cle: str) -> str:
    """Crée les dossiers intermédiaires de la clé et rend le chemin final (non résolu pour le dernier segment).
    Chaque segment existant est contrôlé : un lien symbolique qui sort du bucket est refusé."""
    segments = cle.rstrip('/').split('/')
    courant = racine
    for s in segments[:-1]:
        p = os.path.join(courant, s)
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            try:
                os.mkdir(p, MODE_DOSSIER)
            except FileExistsError:
                pass
            st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode):
            reel = os.path.realpath(p)
            if not _visible(racine, reel):
                raise S3Erreur('AccessDenied', 'The key goes through a link outside of the bucket')
            p = reel
            st = os.stat(p)
        if not stat.S_ISDIR(st.st_mode):
            raise S3Erreur('InvalidArgument', 'The key conflicts with an existing object (a file is in the path)')
        courant = p
    return os.path.join(courant, segments[-1])


def lire_meta(chemin_ou_fd) -> dict | None:
    try:
        m = json.loads(os.getxattr(chemin_ou_fd, XATTR))
        return m if isinstance(m, dict) else None
    except (OSError, ValueError):
        return None


def poser_meta(fd: int, meta: dict) -> bool:
    try:
        os.setxattr(fd, XATTR, json.dumps(meta, separators=(',', ':')).encode())
        return True
    except OSError:                 # système de fichiers sans xattr, valeur trop grande : on continue sans
        return False


def etag_calcule(taille: int, mtime_ns: int) -> str:
    return '"' + hashlib.md5(f'{taille}-{mtime_ns}'.encode()).hexdigest() + '"'


class InfoObjet:
    __slots__ = ('taille', 'mtime_ns', 'etag', 'entetes', 'dossier')

    def __init__(self, taille, mtime_ns, etag, entetes, dossier=False):
        self.taille = taille
        self.mtime_ns = mtime_ns
        self.etag = etag
        self.entetes = entetes          # content-type, cache-control..., x-amz-meta-*
        self.dossier = dossier

    @property
    def mtime(self) -> float:
        return self.mtime_ns / 1e9


def info_depuis_stat(st, meta: dict | None) -> InfoObjet:
    if meta and meta.get('taille') == st.st_size and meta.get('mtime_ns') == st.st_mtime_ns and meta.get('etag'):
        etag = meta['etag']
    else:                           # fichier déposé ou modifié par SMB/NFS
        etag = etag_calcule(st.st_size, st.st_mtime_ns)
    entetes = dict((meta or {}).get('entetes') or {})
    entetes.setdefault('content-type', TYPE_DEFAUT)
    return InfoObjet(st.st_size, st.st_mtime_ns, etag, entetes)


def ouvrir_objet(racine: str, cle: str, avec_fd: bool):
    """(fd ou None, InfoObjet) d'une clé ; NoSuchKey si absente. Une clé finissant par « / » désigne un dossier."""
    reel = chemin_lecture(racine, cle)
    if cle.endswith('/'):
        try:
            st = os.stat(reel)
        except OSError:
            raise S3Erreur('NoSuchKey', 'The specified key does not exist.')
        if not stat.S_ISDIR(st.st_mode):
            raise S3Erreur('NoSuchKey', 'The specified key does not exist.')
        return None, InfoObjet(0, st.st_mtime_ns, ETAG_VIDE, {'content-type': TYPE_DEFAUT}, dossier=True)
    try:
        fd = os.open(reel, os.O_RDONLY | os.O_CLOEXEC)
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError, PermissionError):
        raise S3Erreur('NoSuchKey', 'The specified key does not exist.')
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise S3Erreur('NoSuchKey', 'The specified key does not exist.')
        info = info_depuis_stat(st, lire_meta(fd))
    except BaseException:
        os.close(fd)
        raise
    if not avec_fd:
        os.close(fd)
        fd = None
    return fd, info


def fsync_dossier(chemin: str):
    try:
        fd = os.open(chemin, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def fichier_temporaire(racine: str, prefixe: str = 'put-') -> tuple[int, str]:
    return tempfile.mkstemp(prefix=prefixe, dir=dossier_interne(racine, 'tmp'))


def finaliser_temporaire(fd: int, meta_entetes: dict | None, etag: str) -> InfoObjet:
    """fsync, droits, xattr (etag + taille + mtime pour détecter une modification ultérieure par SMB/NFS)."""
    os.fsync(fd)
    os.fchmod(fd, MODE_FICHIER)
    st = os.fstat(fd)
    entetes = dict(meta_entetes or {})
    entetes.setdefault('content-type', TYPE_DEFAUT)
    poser_meta(fd, {'etag': etag, 'taille': st.st_size, 'mtime_ns': st.st_mtime_ns, 'entetes': entetes})
    return InfoObjet(st.st_size, st.st_mtime_ns, etag, entetes)


def installer(racine: str, cle: str, tmp: str):
    """Place le temporaire sous la clé par os.replace (atomique)."""
    final = preparer_parent(racine, cle)
    try:
        os.replace(tmp, final)
    except (IsADirectoryError, NotADirectoryError, OSError) as e:
        if isinstance(e, (IsADirectoryError, NotADirectoryError)) or e.errno in (21, 20, 39):
            raise S3Erreur('InvalidArgument', 'The key conflicts with an existing directory')
        raise
    fsync_dossier(os.path.dirname(final))


def creer_dossier_cle(racine: str, cle: str):
    final = preparer_parent(racine, cle)
    try:
        os.mkdir(final, MODE_DOSSIER)
    except FileExistsError:
        st = os.lstat(final)
        if not stat.S_ISDIR(st.st_mode) and not (stat.S_ISLNK(st.st_mode) and os.path.isdir(final)):
            raise S3Erreur('InvalidArgument', 'The key conflicts with an existing object')


def nettoyer_parents(racine: str, dossier: str):
    """Supprime les dossiers parents devenus vides, jusqu'à la racine du bucket exclue."""
    d = dossier
    while d != racine and dans(racine, d):
        try:
            os.rmdir(d)
        except OSError:
            return
        d = os.path.dirname(d)


def supprimer_objet(racine: str, cle: str):
    """Supprime l'objet (le lien lui-même s'il s'agit d'un lien) ; absent = sans effet."""
    base = cle.rstrip('/')
    parent = os.path.realpath(os.path.dirname(os.path.join(racine, base)))
    if not dans(racine, parent) or dans(os.path.join(racine, INTERNE), parent):
        return
    final = os.path.join(parent, os.path.basename(base))
    try:
        st = os.lstat(final)
    except OSError:
        return
    if cle.endswith('/'):
        if not stat.S_ISDIR(st.st_mode):
            return
        try:
            os.rmdir(final)
        except OSError:
            return                  # dossier non vide : ses objets restent, comme dans S3
    else:
        if stat.S_ISDIR(st.st_mode):
            return
        os.unlink(final)
    nettoyer_parents(racine, parent)


def copier_donnees(src: int, dst: int, debut: int, longueur: int, h: Hacheurs | None = None):
    """Copie ``longueur`` octets de ``src`` (à partir de ``debut``) vers ``dst`` (position courante)."""
    if h is None:
        pos_dst = os.lseek(dst, 0, os.SEEK_CUR)
        reste, off = longueur, debut
        try:
            while reste:
                n = os.copy_file_range(src, dst, min(reste, 1 << 30), off, pos_dst)
                if n <= 0:
                    break
                reste -= n
                off += n
                pos_dst += n
            if not reste:
                os.lseek(dst, pos_dst, os.SEEK_SET)
                return
        except OSError:
            pass
        # repli lecture / écriture (systèmes de fichiers sans copy_file_range entre ces deux fichiers)
        os.lseek(dst, pos_dst, os.SEEK_SET)
        debut, longueur = off, reste
    off, reste = debut, longueur
    while reste:
        d = os.pread(src, min(BLOC, reste), off)
        if not d:
            raise S3Erreur('InternalError', 'The source object is shorter than expected')
        if h is not None:
            h.maj(d)
        ecrire_tout(dst, d)
        off += len(d)
        reste -= len(d)


# ----------------------------------------------------------------------------------------------------------------
# Listes
# ----------------------------------------------------------------------------------------------------------------

def _dossier_vide(chemin: str) -> bool:
    try:
        with os.scandir(chemin) as it:
            for _ in it:
                return False
    except OSError:
        return False
    return True


def marcher(racine: str, prefixe: str, delim: str, apres: str):
    """Parcourt le bucket dans l'ordre S3 (octets UTF-8) en élaguant selon le préfixe et le marqueur.
    Rend des tuples ('k', clé, chemin) ou ('cp', préfixe commun, None) (raccourci du délimiteur « / »).
    Un dossier vide apparaît comme la clé « dossier/ ». Les liens vers des dossiers ne sont pas suivis."""
    interne = os.path.join(racine, INTERNE)

    def _marcher(dossier, prefixe_cle):
        try:
            with os.scandir(dossier) as it:
                entrees = list(it)
        except OSError:
            return
        items = []
        for e in entrees:
            nom = e.name
            if not prefixe_cle and nom == INTERNE:
                continue
            try:
                nom.encode('utf-8')
            except UnicodeEncodeError:
                continue            # nom non UTF-8 (déposé par NFS) : non représentable en S3
            try:
                if e.is_symlink():
                    reel = os.path.realpath(e.path)
                    if not dans(racine, reel) or dans(interne, reel) or not os.path.isfile(reel):
                        continue
                    est_dossier = False
                elif e.is_dir(follow_symlinks=False):
                    est_dossier = True
                elif e.is_file(follow_symlinks=False):
                    est_dossier = False
                else:
                    continue
            except OSError:
                continue
            items.append((prefixe_cle + nom + ('/' if est_dossier else ''), est_dossier, e.path))
        items.sort(key=lambda t: t[0])
        for cle, est_dossier, chemin in items:
            if est_dossier:
                if not (cle.startswith(prefixe) or prefixe.startswith(cle)):
                    continue
                if apres and cle < apres and not apres.startswith(cle):
                    continue        # tout le sous-arbre est avant le marqueur
                if delim == '/' and cle.startswith(prefixe) and len(cle) > len(prefixe):
                    yield ('cp', cle, None)
                    continue
                if _dossier_vide(chemin):
                    if cle.startswith(prefixe):
                        yield ('k', cle, chemin)
                    continue
                yield from _marcher(chemin, cle)
            else:
                if cle.startswith(prefixe) and not (apres and cle <= apres):
                    yield ('k', cle, chemin)

    yield from _marcher(racine, '')


def info_liste(chemin: str, cle: str) -> InfoObjet | None:
    try:
        st = os.stat(chemin)
    except OSError:
        return None
    if cle.endswith('/'):
        return InfoObjet(0, st.st_mtime_ns, ETAG_VIDE, {}, dossier=True)
    if not stat.S_ISREG(st.st_mode):
        return None
    return info_depuis_stat(st, lire_meta(chemin))


def lister(racine: str, prefixe: str = '', delim: str = '', apres: str = '', max_cles: int = 1000):
    """(objets [(clé, InfoObjet)], préfixes communs [str], tronqué, dernier élément rendu)."""
    objets, cps = [], []
    dernier = None
    tronque = False
    if max_cles <= 0:
        return objets, cps, False, None
    for typ, cle, chemin in marcher(racine, prefixe, delim, apres):
        if typ == 'k' and delim:
            reste = cle[len(prefixe):]
            i = reste.find(delim)
            if i >= 0:
                typ, cle = 'cp', prefixe + reste[:i + len(delim)]
        if apres and cle <= apres:
            continue
        if typ == 'cp' and cle == dernier:
            continue
        if typ == 'k':
            info = info_liste(chemin, cle)
            if info is None:
                continue
        if len(objets) + len(cps) >= max_cles:
            tronque = True
            break
        if typ == 'cp':
            cps.append(cle)
        else:
            objets.append((cle, info))
        dernier = cle
    return objets, cps, tronque, dernier


# ----------------------------------------------------------------------------------------------------------------
# Multipart
# ----------------------------------------------------------------------------------------------------------------

def dossier_mpu(racine: str, upload_id: str) -> str:
    if not RE_UPLOAD.match(upload_id or ''):
        raise S3Erreur('NoSuchUpload', 'The specified upload does not exist.')
    d = os.path.join(dossier_interne(racine, 'mpu'), upload_id)
    try:
        st = os.lstat(d)
    except OSError:
        raise S3Erreur('NoSuchUpload', 'The specified upload does not exist.')
    if not stat.S_ISDIR(st.st_mode):
        raise S3Erreur('NoSuchUpload', 'The specified upload does not exist.')
    return d


def lire_json(chemin: str):
    try:
        with open(chemin, 'rb') as f:
            return json.loads(f.read())
    except (OSError, ValueError):
        return None


def ecrire_json_atomique(dossier: str, nom: str, donnees):
    fd, tmp = tempfile.mkstemp(prefix='.j-', dir=dossier)
    try:
        ecrire_tout(fd, json.dumps(donnees, separators=(',', ':')).encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, os.path.join(dossier, nom))


def info_upload(racine: str, upload_id: str, cle: str | None):
    d = dossier_mpu(racine, upload_id)
    info = lire_json(os.path.join(d, 'info.json'))
    if not isinstance(info, dict) or (cle is not None and info.get('key') != cle):
        raise S3Erreur('NoSuchUpload', 'The specified upload does not exist.')
    return d, info


def parties_upload(d: str) -> dict[int, dict]:
    parties = {}
    try:
        noms = os.listdir(d)
    except OSError:
        return parties
    for nom in noms:
        m = re.fullmatch(r'(\d{5})\.json', nom)
        if m:
            p = lire_json(os.path.join(d, nom))
            if isinstance(p, dict) and p.get('fichier'):
                parties[int(m.group(1))] = p
    return parties


def etag_multipart(md5_hex: list[str]) -> str:
    return '"' + hashlib.md5(b''.join(bytes.fromhex(m) for m in md5_hex)).hexdigest() + f'-{len(md5_hex)}"'


def normaliser_etag(e: str) -> str:
    e = e.strip()
    if e.startswith('W/'):
        e = e[2:]
    return e.strip('"')


def purger(buckets: dict[str, str], maintenant: float | None = None) -> int:
    """Purge les uploads multipart de plus de 7 jours et les temporaires orphelins de plus de 24 h."""
    maintenant = time.time() if maintenant is None else maintenant
    n = 0
    for chemin in buckets.values():
        racine = os.path.realpath(chemin)
        base = os.path.join(racine, INTERNE)
        try:
            if not stat.S_ISDIR(os.lstat(base).st_mode):
                continue
        except OSError:
            continue
        mpu = os.path.join(base, 'mpu')
        try:
            if stat.S_ISDIR(os.lstat(mpu).st_mode):
                for nom in os.listdir(mpu):
                    d = os.path.join(mpu, nom)
                    try:
                        st = os.lstat(d)
                    except OSError:
                        continue
                    if not stat.S_ISDIR(st.st_mode):
                        continue
                    info = lire_json(os.path.join(d, 'info.json'))
                    t = info.get('t') if isinstance(info, dict) else None
                    if not isinstance(t, (int, float)):
                        t = st.st_mtime
                    if maintenant - t > MPU_DUREE:
                        shutil.rmtree(d, ignore_errors=True)
                        n += 1
        except OSError:
            pass
        tmp = os.path.join(base, 'tmp')
        try:
            if stat.S_ISDIR(os.lstat(tmp).st_mode):
                for nom in os.listdir(tmp):
                    p = os.path.join(tmp, nom)
                    try:
                        st = os.lstat(p)
                        if stat.S_ISREG(st.st_mode) and maintenant - st.st_mtime > TMP_DUREE:
                            os.unlink(p)
                            n += 1
                    except OSError:
                        pass
        except OSError:
            pass
    return n


# ----------------------------------------------------------------------------------------------------------------
# XML, dates, conditions, plages
# ----------------------------------------------------------------------------------------------------------------

def x(v) -> str:
    return escape(str(v), {'"': '&quot;'})


def date_iso(ts: float) -> str:
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(ts)) + '.%03dZ' % int((ts % 1) * 1000)


def date_http(ts: float) -> str:
    return email.utils.formatdate(ts, usegmt=True)


def xml_erreur(code: str, message: str, ressource: str, rid: str) -> bytes:
    return (XML_DECL + f'<Error><Code>{x(code)}</Code><Message>{x(message)}</Message>'
            f'<Resource>{x(ressource)}</Resource><RequestId>{x(rid)}</RequestId></Error>').encode()


def _date_http(v: str | None):
    if not v:
        return None
    try:
        d = email.utils.parsedate_to_datetime(v)
        return d.timestamp()
    except (TypeError, ValueError, IndexError):
        return None


def _etag_correspond(liste: str, etag: str) -> bool:
    cible = normaliser_etag(etag)
    for e in liste.split(','):
        e = e.strip()
        if e == '*' or normaliser_etag(e) == cible:
            return True
    return False


def evaluer_conditions(get, etag: str, mtime: float, prefixe: str = '', sans_304: bool = False):
    """Rend 304 si la réponse doit être « non modifié », lève PreconditionFailed (412), sinon None.
    ``get(nom)`` rend la valeur d'un en-tête ; ``prefixe`` = 'x-amz-copy-source-' pour CopyObject."""
    sec = int(mtime)
    im = get(prefixe + 'if-match')
    inm = get(prefixe + 'if-none-match')
    ims = _date_http(get(prefixe + 'if-modified-since'))
    ius = _date_http(get(prefixe + 'if-unmodified-since'))
    echec = S3Erreur('PreconditionFailed', 'At least one of the pre-conditions you specified did not hold')
    if im is not None:
        if not _etag_correspond(im, etag):
            raise echec
    elif ius is not None and sec > ius:
        raise echec
    if inm is not None:
        if _etag_correspond(inm, etag):
            if sans_304:
                raise echec
            return 304
    elif ims is not None and sec <= ims:
        if sans_304:
            raise echec
        return 304
    return None


def analyser_plage(valeur: str | None, taille: int):
    """(début, fin incluse) d'un Range simple, None si absent ou ignorable ; InvalidRange si insatisfaisable."""
    if not valeur:
        return None
    m = re.fullmatch(r'\s*bytes\s*=\s*(\d*)\s*-\s*(\d*)\s*', valeur)
    if not m or (m.group(1) == '' and m.group(2) == ''):
        return None
    hors = S3Erreur('InvalidRange', 'The requested range is not satisfiable',
                    entetes=[('content-range', f'bytes */{taille}')])
    if m.group(1) == '':
        n = int(m.group(2))
        if n == 0 or taille == 0:
            raise hors
        return max(0, taille - n), taille - 1
    debut = int(m.group(1))
    fin = int(m.group(2)) if m.group(2) else taille - 1
    if m.group(2) and fin < debut:
        return None
    if debut >= taille:
        raise hors
    return debut, min(fin, taille - 1)


def analyser_xml(corps: bytes) -> ET.Element:
    if b'<!DOCTYPE' in corps or b'<!ENTITY' in corps:
        raise S3Erreur('MalformedXML', 'DTDs are not allowed')
    try:
        racine = ET.fromstring(corps)
    except ET.ParseError:
        raise S3Erreur('MalformedXML', 'The XML you provided was not well-formed or did not validate')
    for el in racine.iter():
        if isinstance(el.tag, str) and '}' in el.tag:
            el.tag = el.tag.split('}', 1)[1]
    return racine


# ----------------------------------------------------------------------------------------------------------------
# Application ASGI
# ----------------------------------------------------------------------------------------------------------------

class Requete:
    __slots__ = ('methode', 'chemin', 'paires', 'q', 'ent', 'bucket', 'cle', 'rid', 'debut', 'auth', 'statut',
                 'octets', 'client', 'vhost')

    def h(self, nom: str, defaut=None):
        v = self.ent.get(nom)
        return v[0] if v else defaut


class Passerelle:
    """Application ASGI de la passerelle (une instance = une configuration)."""

    def __init__(self, chemin_conf: str, master: bytes, journal=None, horloge=time.time):
        self.chemin_conf = chemin_conf
        self.master = master
        self.journal = journal or _ecrire_journal
        self.horloge = horloge
        self._sig = None
        self._vu = 0.0
        self._purge = None
        self.conf = self._charger()

    # -- configuration ----------------------------------------------------------------------------------------
    def _charger(self) -> Config:
        st = os.stat(self.chemin_conf)
        with open(self.chemin_conf, 'rb') as f:
            donnees = json.loads(f.read())
        conf = Config(donnees, self.master, self.journal)
        self._sig = (st.st_mtime_ns, st.st_size, st.st_ino)
        return conf

    def config(self) -> Config:
        maintenant = time.monotonic()
        if maintenant - self._vu >= 1.0:
            self._vu = maintenant
            try:
                st = os.stat(self.chemin_conf)
                if (st.st_mtime_ns, st.st_size, st.st_ino) != self._sig:
                    self.conf = self._charger()
                    self.journal('kstore-s3gw: configuration relue '
                                 f'({len(self.conf.buckets)} bucket(s), {len(self.conf.cles)} clé(s))')
            except (OSError, ValueError) as e:
                self.journal(f'kstore-s3gw: configuration illisible, ancienne gardée : {type(e).__name__}')
        return self.conf

    # -- point d'entrée ASGI ----------------------------------------------------------------------------------
    async def __call__(self, scope, receive, send):
        if scope['type'] == 'lifespan':
            return await self._cycle_de_vie(receive, send)
        if scope['type'] != 'http':
            return
        req = Requete()
        req.debut = time.monotonic()
        req.rid = secrets.token_hex(8).upper()
        req.statut = 0
        req.octets = 0
        req.auth = None
        req.bucket = None
        req.cle = None
        req.vhost = False
        req.client = (scope.get('client') or ('-',))[0]
        req.methode = scope['method']

        async def envoyer(msg):
            if msg['type'] == 'http.response.start':
                req.statut = msg['status']
            elif req.methode == 'GET':
                req.octets += len(msg.get('body', b''))
            await send(msg)

        try:
            try:
                brut = scope.get('raw_path') or scope['path'].encode('utf-8')
                req.chemin = unquote(brut.decode('latin-1'), errors='strict')
                req.paires = analyser_query(scope.get('query_string', b'').decode('latin-1'))
            except UnicodeDecodeError:
                raise S3Erreur('InvalidArgument', 'The URI is not valid UTF-8')
            req.q = {}
            for k, v in req.paires:
                req.q.setdefault(k, v)
            req.ent = {}
            for k, v in scope['headers']:
                req.ent.setdefault(k.decode('latin-1').lower(), []).append(v.decode('latin-1'))
            conf = self.config()
            self._adresser(req, conf)
            req.auth = authentifier(req.methode, req.chemin, req.paires, req.ent, conf.cles.get, self.horloge())
            await self._router(req, conf, receive, envoyer)
        except S3Erreur as e:
            await self._erreur(req, envoyer, e)
        except Deconnecte:
            req.statut = req.statut or 499
        except Exception:
            traceback.print_exc(file=sys.stderr)
            if not req.statut:
                await self._erreur(req, envoyer, S3Erreur('InternalError', 'We encountered an internal error. Please try again.'))
        finally:
            self._journaliser(req)

    async def _cycle_de_vie(self, receive, send):
        while True:
            msg = await receive()
            if msg['type'] == 'lifespan.startup':
                loop = asyncio.get_running_loop()
                loop.set_default_executor(concurrent.futures.ThreadPoolExecutor(64, 'kstore-s3gw'))
                self._purge = asyncio.ensure_future(self._boucle_purge())
                await send({'type': 'lifespan.startup.complete'})
            elif msg['type'] == 'lifespan.shutdown':
                if self._purge:
                    self._purge.cancel()
                await send({'type': 'lifespan.shutdown.complete'})
                return

    async def _boucle_purge(self):
        while True:
            try:
                n = await asyncio.to_thread(purger, dict(self.config().buckets))
                if n:
                    self.journal(f'kstore-s3gw: purge : {n} upload(s) / temporaire(s) supprimé(s)')
            except Exception as e:
                self.journal(f'kstore-s3gw: purge en échec : {type(e).__name__}: {e}')
            await asyncio.sleep(PURGE_PERIODE)

    def _journaliser(self, req: Requete):
        cle = req.cle or '-'
        if len(cle) > 80:
            cle = cle[:77] + '...'
        cle = ''.join(c if c.isprintable() and c != ' ' else '?' for c in cle)
        nom = req.auth.cle.nom if req.auth else '-'
        ms = int((time.monotonic() - req.debut) * 1000)
        self.journal(f'{req.client} {req.methode} {req.bucket or "-"} {cle} {req.statut} {nom} '
                     f'{req.octets}o {ms}ms')

    # -- réponses ---------------------------------------------------------------------------------------------
    def _base(self, req: Requete) -> list:
        return [(b'x-amz-request-id', req.rid.encode()), (b'x-amz-id-2', req.rid.encode())]

    async def _repondre(self, req, send, statut: int, entetes=(), corps: bytes = b'', type_contenu=None):
        h = self._base(req)
        if type_contenu:
            h.append((b'content-type', type_contenu.encode()))
        for k, v in entetes:
            h.append((k.encode('latin-1') if isinstance(k, str) else k,
                      v.encode('latin-1', 'replace') if isinstance(v, str) else v))
        if not any(k == b'content-length' for k, _ in h):
            h.append((b'content-length', str(len(corps)).encode()))
        await send({'type': 'http.response.start', 'status': statut, 'headers': h})
        await send({'type': 'http.response.body', 'body': b'' if req.methode == 'HEAD' else corps})

    async def _xml(self, req, send, contenu: str, statut: int = 200, entetes=()):
        await self._repondre(req, send, statut, entetes, (XML_DECL + contenu).encode(), 'application/xml')

    async def _erreur(self, req, send, e: S3Erreur):
        ressource = '/' + (req.bucket or '') + ('/' + req.cle if req.cle else '') if getattr(req, 'chemin', None) else '/'
        corps = b'' if req.methode == 'HEAD' else xml_erreur(e.code, e.message, ressource, req.rid)
        try:
            await self._repondre(req, send, e.statut, e.entetes, corps, 'application/xml')
        except Exception:
            pass

    # -- adressage et droits ----------------------------------------------------------------------------------
    def _adresser(self, req: Requete, conf: Config):
        hote = (req.h('host') or '').strip().lower()
        if hote.startswith('['):
            hote = ''
        else:
            hote = hote.rsplit(':', 1)[0] if ':' in hote else hote
        bucket_vh = None
        if hote:
            try:
                ipaddress.ip_address(hote)
            except ValueError:
                for nom in conf.buckets:
                    if hote.startswith(nom + '.') and (bucket_vh is None or len(nom) > len(bucket_vh)):
                        bucket_vh = nom
        chemin = req.chemin
        if not chemin.startswith('/'):
            raise S3Erreur('InvalidRequest', 'Invalid request path')
        if bucket_vh:
            req.vhost = True
            req.bucket = bucket_vh
            req.cle = chemin[1:] or None
        else:
            reste = chemin[1:]
            if not reste:
                return
            bucket, _, cle = reste.partition('/')
            req.bucket = bucket
            req.cle = cle or None
        if not nom_bucket_valide(req.bucket):
            raise S3Erreur('InvalidBucketName', 'The specified bucket is not valid.')
        if req.cle is not None:
            valider_cle(req.cle)

    def _racine(self, conf: Config, bucket: str) -> str:
        racine = os.path.realpath(conf.buckets[bucket])
        if not os.path.isdir(racine):
            self.journal(f'kstore-s3gw: dossier du bucket {bucket} absent ({racine}) : volume non monté ?')
            raise S3Erreur('NoSuchBucket', 'The specified bucket does not exist')
        return racine

    def _autoriser(self, req: Requete, conf: Config, bucket: str, ecriture: bool) -> str:
        if bucket not in conf.buckets:
            if not req.auth.cle.voit(bucket) and req.auth.cle.buckets is not None:
                raise S3Erreur('AccessDenied', 'Access Denied')
            raise S3Erreur('NoSuchBucket', 'The specified bucket does not exist')
        if not req.auth.cle.voit(bucket) or (ecriture and not req.auth.cle.ecriture):
            raise S3Erreur('AccessDenied', 'Access Denied')
        return self._racine(conf, bucket)

    # -- routage ----------------------------------------------------------------------------------------------
    async def _router(self, req: Requete, conf: Config, receive, send):
        m, q = req.methode, req.q
        if req.bucket is None:
            if m == 'GET':
                return await self.lister_buckets(req, conf, send)
            raise S3Erreur('MethodNotAllowed', 'The specified method is not allowed against this resource.', 405)
        sous = SOUS_RESSOURCES.intersection(q)
        if req.cle is None:
            if m == 'GET':
                if 'location' in sous:
                    return await self.localisation(req, conf, send)
                if 'versioning' in sous:
                    return await self.versioning(req, conf, send)
                if 'uploads' in sous:
                    return await self.lister_uploads(req, conf, send)
                for s in sous:
                    if s in NON_CONFIGURE:
                        self._autoriser(req, conf, req.bucket, False)
                        raise S3Erreur(*NON_CONFIGURE[s])
                if sous:
                    raise S3Erreur('NotImplemented', 'A header or query you provided implies functionality that is not implemented')
                if q.get('list-type') == '2':
                    return await self.lister_objets(req, conf, send, v2=True)
                return await self.lister_objets(req, conf, send, v2=False)
            if m == 'HEAD' and not sous:
                return await self.head_bucket(req, conf, send)
            if m == 'PUT' and not sous:
                return await self.creer_bucket(req, conf, receive, send)
            if m == 'DELETE' and not sous:
                raise S3Erreur('AccessDenied', 'Buckets are managed by the kstore interface')
            if m == 'POST' and sous == {'delete'}:
                return await self.supprimer_objets(req, conf, receive, send)
            raise S3Erreur('NotImplemented', 'A header or query you provided implies functionality that is not implemented')
        # objet
        if m in ('GET', 'HEAD'):
            if m == 'GET' and sous == {'uploadId'}:
                return await self.lister_parties(req, conf, send)
            if sous - {'partNumber'}:
                raise S3Erreur('NotImplemented', 'A header or query you provided implies functionality that is not implemented')
            return await self.get_objet(req, conf, receive, send)
        if m == 'PUT':
            if sous == {'partNumber', 'uploadId'}:
                if req.h('x-amz-copy-source'):
                    return await self.copier_partie(req, conf, send)
                return await self.envoyer_partie(req, conf, receive, send)
            if sous:
                raise S3Erreur('NotImplemented', 'A header or query you provided implies functionality that is not implemented')
            if req.h('x-amz-copy-source'):
                return await self.copier_objet(req, conf, send)
            return await self.put_objet(req, conf, receive, send)
        if m == 'POST':
            if sous == {'uploads'}:
                return await self.creer_upload(req, conf, receive, send)
            if sous == {'uploadId'}:
                return await self.terminer_upload(req, conf, receive, send)
            raise S3Erreur('NotImplemented', 'A header or query you provided implies functionality that is not implemented')
        if m == 'DELETE':
            if sous == {'uploadId'}:
                return await self.abandonner_upload(req, conf, send)
            if sous:
                raise S3Erreur('NotImplemented', 'A header or query you provided implies functionality that is not implemented')
            return await self.supprimer(req, conf, send)
        raise S3Erreur('MethodNotAllowed', 'The specified method is not allowed against this resource.', 405)

    # -- utilitaires de requête -------------------------------------------------------------------------------
    async def _petit_corps(self, req, receive, limite=CORPS_XML_MAX) -> bytes:
        morceaux = []
        await recevoir_corps(receive, req.auth, req.ent, morceaux.append, limite)
        return b''.join(morceaux)

    def _proprietaire(self, req) -> str:
        n = x(req.auth.cle.nom)
        return f'<ID>{n}</ID><DisplayName>{n}</DisplayName>'

    def _meta_requete(self, req) -> dict:
        m = {}
        ct = req.h('content-type')
        m['content-type'] = ct if ct else TYPE_DEFAUT
        for nom in ENTETES_META:
            v = req.h(nom)
            if v is None:
                continue
            if nom == 'content-encoding':
                v = ','.join(t.strip() for t in v.split(',') if t.strip() and t.strip().lower() != 'aws-chunked')
                if not v:
                    continue
            m[nom] = v
        taille = 0
        for nom, valeurs in req.ent.items():
            if nom.startswith('x-amz-meta-'):
                m[nom] = ','.join(valeurs)
                taille += len(nom) - len('x-amz-meta-') + len(m[nom])
        if taille > META_MAX:
            raise S3Erreur('MetadataTooLarge', 'Your metadata headers exceed the maximum allowed metadata size')
        return m

    def _entetes_objet(self, info: InfoObjet) -> list:
        h = [('etag', info.etag), ('last-modified', date_http(info.mtime)), ('accept-ranges', 'bytes')]
        for k, v in info.entetes.items():
            if k != 'content-type':
                h.append((k, v))
        return h

    # -- buckets ----------------------------------------------------------------------------------------------
    async def lister_buckets(self, req, conf, send):
        cle = req.auth.cle
        lignes = []
        for nom in sorted(conf.buckets):
            if not cle.voit(nom):
                continue
            try:
                st = await asyncio.to_thread(os.stat, conf.buckets[nom])
            except OSError:
                continue
            lignes.append(f'<Bucket><Name>{x(nom)}</Name><CreationDate>{date_iso(st.st_ctime)}</CreationDate></Bucket>')
        await self._xml(req, send, f'<ListAllMyBucketsResult xmlns="{NS}"><Owner>{self._proprietaire(req)}</Owner>'
                                   f'<Buckets>{"".join(lignes)}</Buckets></ListAllMyBucketsResult>')

    async def head_bucket(self, req, conf, send):
        self._autoriser(req, conf, req.bucket, False)
        await self._repondre(req, send, 200, [('x-amz-bucket-region', conf.region)])

    async def localisation(self, req, conf, send):
        self._autoriser(req, conf, req.bucket, False)
        r = '' if conf.region == 'us-east-1' else x(conf.region)
        await self._xml(req, send, f'<LocationConstraint xmlns="{NS}">{r}</LocationConstraint>')

    async def versioning(self, req, conf, send):
        self._autoriser(req, conf, req.bucket, False)
        await self._xml(req, send, f'<VersioningConfiguration xmlns="{NS}"/>')

    async def creer_bucket(self, req, conf, receive, send):
        if req.bucket not in conf.buckets or not req.auth.cle.voit(req.bucket):
            raise S3Erreur('AccessDenied', 'Buckets are created in the kstore interface')
        self._racine(conf, req.bucket)
        await self._petit_corps(req, receive, 1 << 20)
        await self._repondre(req, send, 200, [('location', '/' + req.bucket)])

    async def lister_objets(self, req, conf, send, v2: bool):
        racine = self._autoriser(req, conf, req.bucket, False)
        q = req.q
        prefixe = q.get('prefix', '')
        delim = q.get('delimiter', '')
        enc = q.get('encoding-type')
        if enc not in (None, 'url'):
            raise S3Erreur('InvalidArgument', 'Invalid Encoding Method specified in Request')
        mk = q.get('max-keys', '1000')
        if not mk.isdigit():
            raise S3Erreur('InvalidArgument', 'max-keys must be an integer between 0 and 2147483647')
        max_cles = min(int(mk), 1000)
        if v2:
            jeton = q.get('continuation-token')
            if jeton is not None:
                try:
                    apres = base64.urlsafe_b64decode(jeton + '=' * (-len(jeton) % 4)).decode('utf-8')
                    if not apres.startswith('k:'):
                        raise ValueError
                    apres = apres[2:]
                except ValueError:
                    raise S3Erreur('InvalidArgument', 'The continuation token provided is incorrect')
            else:
                apres = q.get('start-after', '')
        else:
            apres = q.get('marker', '')
        objets, cps, tronque, dernier = await asyncio.to_thread(lister, racine, prefixe, delim, apres, max_cles)

        def e(v):
            return x(quote(v, safe='/') if enc == 'url' else v)

        avec_proprio = (not v2) or q.get('fetch-owner') == 'true'
        proprio = f'<Owner>{self._proprietaire(req)}</Owner>' if avec_proprio else ''
        corps = [f'<Name>{x(req.bucket)}</Name><Prefix>{e(prefixe)}</Prefix>']
        if v2:
            if 'continuation-token' in q:
                corps.append(f'<ContinuationToken>{x(q["continuation-token"])}</ContinuationToken>')
            if 'start-after' in q:
                corps.append(f'<StartAfter>{e(q["start-after"])}</StartAfter>')
            if tronque:
                jeton = base64.urlsafe_b64encode(('k:' + dernier).encode()).decode().rstrip('=')
                corps.append(f'<NextContinuationToken>{jeton}</NextContinuationToken>')
            corps.append(f'<KeyCount>{len(objets) + len(cps)}</KeyCount>')
        else:
            corps.append(f'<Marker>{e(apres)}</Marker>')
            if tronque:
                corps.append(f'<NextMarker>{e(dernier)}</NextMarker>')
        corps.append(f'<MaxKeys>{max_cles}</MaxKeys>')
        if delim:
            corps.append(f'<Delimiter>{e(delim)}</Delimiter>')
        if enc:
            corps.append('<EncodingType>url</EncodingType>')
        corps.append(f'<IsTruncated>{"true" if tronque else "false"}</IsTruncated>')
        for cle, info in objets:
            corps.append(f'<Contents><Key>{e(cle)}</Key><LastModified>{date_iso(info.mtime)}</LastModified>'
                         f'<ETag>{x(info.etag)}</ETag><Size>{info.taille}</Size>{proprio}'
                         '<StorageClass>STANDARD</StorageClass></Contents>')
        for cp in cps:
            corps.append(f'<CommonPrefixes><Prefix>{e(cp)}</Prefix></CommonPrefixes>')
        await self._xml(req, send, f'<ListBucketResult xmlns="{NS}">{"".join(corps)}</ListBucketResult>')

    # -- lecture d'objet --------------------------------------------------------------------------------------
    async def get_objet(self, req, conf, receive, send):
        racine = self._autoriser(req, conf, req.bucket, False)
        tete = req.methode == 'HEAD'
        fd, info = await asyncio.to_thread(ouvrir_objet, racine, req.cle, not tete)
        try:
            pn = req.q.get('partNumber')
            if pn is not None and pn != '1':
                raise S3Erreur('InvalidPartNumber', 'The requested partnumber is not satisfiable')
            r = evaluer_conditions(req.h, info.etag, info.mtime)
            if r == 304:
                return await self._repondre(req, send, 304, [('etag', info.etag),
                                                             ('last-modified', date_http(info.mtime))])
            plage = analyser_plage(req.h('range'), info.taille) if not info.dossier else None
            entetes = self._entetes_objet(info)
            type_contenu = info.entetes.get('content-type', TYPE_DEFAUT)
            for param, nom in (('response-content-type', None), ('response-content-language', 'content-language'),
                               ('response-expires', 'expires'), ('response-cache-control', 'cache-control'),
                               ('response-content-disposition', 'content-disposition'),
                               ('response-content-encoding', 'content-encoding')):
                v = req.q.get(param)
                if v is None:
                    continue
                if nom is None:
                    type_contenu = v
                else:
                    entetes = [(k, w) for k, w in entetes if k != nom] + [(nom, v)]
            entetes.append(('content-type', type_contenu))
            if pn == '1':
                entetes.append(('x-amz-mp-parts-count', '1'))
            if plage:
                debut, fin = plage
                statut = 206
                entetes.append(('content-range', f'bytes {debut}-{fin}/{info.taille}'))
            else:
                debut, fin = 0, info.taille - 1
                statut = 200
            longueur = fin - debut + 1
            entetes.append(('content-length', str(longueur)))
            h = self._base(req) + [(k.encode('latin-1'), v.encode('latin-1', 'replace')) for k, v in entetes]
            await send({'type': 'http.response.start', 'status': statut, 'headers': h})
            if tete or fd is None or longueur <= 0:
                await send({'type': 'http.response.body', 'body': b''})
                return
            coupe = asyncio.Event()

            async def guetter():            # détecte la déconnexion du client pour arrêter la lecture
                while True:
                    msg = await receive()
                    if msg['type'] == 'http.disconnect':
                        coupe.set()
                        return

            guetteur = asyncio.ensure_future(guetter())
            try:
                off, reste = debut, longueur
                while reste and not coupe.is_set():
                    d = await asyncio.to_thread(os.pread, fd, min(BLOC, reste), off)
                    if not d:
                        break           # fichier raccourci entre-temps (SMB/NFS) : on s'arrête
                    off += len(d)
                    reste -= len(d)
                    await send({'type': 'http.response.body', 'body': d, 'more_body': bool(reste)})
                if reste and not coupe.is_set():
                    await send({'type': 'http.response.body', 'body': b''})
            finally:
                guetteur.cancel()
        finally:
            if fd is not None:
                os.close(fd)

    # -- écriture d'objet -------------------------------------------------------------------------------------
    def _exiger_longueur(self, req):
        if req.h('content-length') is None and 'chunked' not in (req.h('transfer-encoding') or '').lower():
            raise S3Erreur('MissingContentLength', 'You must provide the Content-Length HTTP header.')

    async def _recevoir_dans_temporaire(self, req, receive, racine, dossier=None, prefixe='put-'):
        """Reçoit le corps dans un temporaire ; rend (fd, chemin, CorpsRecu). Supprime le temporaire en cas d'erreur."""
        if dossier is None:
            fd, tmp = await asyncio.to_thread(fichier_temporaire, racine, prefixe)
        else:
            fd, tmp = await asyncio.to_thread(tempfile.mkstemp, '', prefixe, dossier)
        try:
            cl = req.h('content-length')
            attendu = int(cl) if cl and cl.isdigit() and req.auth.mode not in STREAMING else None
            recu = await recevoir_corps(receive, req.auth, req.ent, lambda b: ecrire_tout(fd, b), None, attendu)
        except BaseException:
            os.close(fd)
            await asyncio.to_thread(_supprimer_silencieux, tmp)
            raise
        return fd, tmp, recu

    def _entetes_sommes(self, recu: CorpsRecu) -> list:
        return [(f'x-amz-checksum-{a}', v) for a, v in recu.sommes.items()]

    async def put_objet(self, req, conf, receive, send):
        racine = self._autoriser(req, conf, req.bucket, True)
        self._exiger_longueur(req)
        meta = self._meta_requete(req)
        if req.cle.endswith('/'):
            morceaux = []
            recu = await recevoir_corps(receive, req.auth, req.ent, morceaux.append, 0)
            await asyncio.to_thread(creer_dossier_cle, racine, req.cle)
            return await self._repondre(req, send, 200, [('etag', ETAG_VIDE)] + self._entetes_sommes(recu))
        fd, tmp, recu = await self._recevoir_dans_temporaire(req, receive, racine)
        req.octets = recu.taille
        etag = f'"{recu.md5}"'

        def valider():
            try:
                finaliser_temporaire(fd, meta, etag)
            finally:
                os.close(fd)
            try:
                self._conditions_ecriture(req, racine)
                installer(racine, req.cle, tmp)
            except BaseException:
                _supprimer_silencieux(tmp)
                raise

        await asyncio.to_thread(valider)
        await self._repondre(req, send, 200, [('etag', etag)] + self._entetes_sommes(recu))

    def _conditions_ecriture(self, req, racine):
        """If-None-Match: * / If-Match sur PutObject et CompleteMultipartUpload (écritures conditionnelles S3)."""
        inm, im = req.h('if-none-match'), req.h('if-match')
        if inm is None and im is None:
            return
        try:
            _, info = ouvrir_objet(racine, req.cle, False)
        except S3Erreur:
            info = None
        if inm is not None and info is not None and _etag_correspond(inm, info.etag):
            raise S3Erreur('PreconditionFailed', 'At least one of the pre-conditions you specified did not hold')
        if im is not None and (info is None or not _etag_correspond(im, info.etag)):
            if info is None:
                raise S3Erreur('NoSuchKey', 'The specified key does not exist.')
            raise S3Erreur('PreconditionFailed', 'At least one of the pre-conditions you specified did not hold')

    def _source_copie(self, req, conf):
        src = req.h('x-amz-copy-source') or ''
        src, _, version = unquote(src).partition('?')
        if version and version not in ('versionId=null',):
            raise S3Erreur('NoSuchVersion', 'The specified version does not exist.')
        src = src.lstrip('/')
        bucket, _, cle = src.partition('/')
        if not nom_bucket_valide(bucket) or not cle:
            raise S3Erreur('InvalidArgument', 'Copy Source must mention the source bucket and key: sourcebucket/sourcekey')
        valider_cle(cle)
        racine = self._autoriser(req, conf, bucket, False)
        return bucket, cle, racine

    async def _operation_longue(self, req, send, fonction, statut=200):
        """Lance ``fonction`` (bloquante) ; si elle dépasse 3 s, la réponse 200 part tout de suite et des espaces
        sont envoyés toutes les 5 s (comme S3 pour CompleteMultipartUpload / CopyObject), puis le XML final (ou une
        <Error> dans un corps 200, que les SDK savent lire pour ces opérations)."""
        tache = asyncio.ensure_future(asyncio.to_thread(fonction))
        try:
            xml = await asyncio.wait_for(asyncio.shield(tache), LONGUE_ATTENTE)
        except TimeoutError:
            pass
        else:
            return await self._xml(req, send, xml, statut)
        h = self._base(req) + [(b'content-type', b'application/xml')]
        await send({'type': 'http.response.start', 'status': 200, 'headers': h})
        await send({'type': 'http.response.body', 'body': XML_DECL.encode(), 'more_body': True})
        while True:
            try:
                xml = await asyncio.wait_for(asyncio.shield(tache), LONGUE_ESPACE)
                corps = xml.encode()
                break
            except TimeoutError:
                await send({'type': 'http.response.body', 'body': b' ', 'more_body': True})
            except S3Erreur as e:
                corps = xml_erreur(e.code, e.message, f'/{req.bucket}/{req.cle}', req.rid)[len(XML_DECL):]
                self.journal(f'kstore-s3gw: {req.rid} échec après réponse 200 : {e.code} {e.message}')
                break
        await send({'type': 'http.response.body', 'body': corps})

    async def copier_objet(self, req, conf, send):
        racine = self._autoriser(req, conf, req.bucket, True)
        sb, sk, sracine = self._source_copie(req, conf)
        directive = (req.h('x-amz-metadata-directive') or 'COPY').upper()
        if directive not in ('COPY', 'REPLACE'):
            raise S3Erreur('InvalidArgument', 'Unknown metadata directive.')
        meme = sb == req.bucket and sk == req.cle
        if meme and directive == 'COPY':
            raise S3Erreur('InvalidRequest', 'This copy request is illegal because it is trying to copy an object to '
                                             'itself without changing the object\'s metadata.')
        meta_rempl = self._meta_requete(req) if directive == 'REPLACE' else None

        def copier():
            fd_src, info = ouvrir_objet(sracine, sk, True)
            try:
                evaluer_conditions(req.h, info.etag, info.mtime, 'x-amz-copy-source-', sans_304=True)
                meta = meta_rempl if meta_rempl is not None else info.entetes
                if info.dossier:
                    creer_dossier_cle(racine, req.cle.rstrip('/') + '/')
                    return (f'<CopyObjectResult xmlns="{NS}"><LastModified>{date_iso(info.mtime)}</LastModified>'
                            f'<ETag>{x(ETAG_VIDE)}</ETag></CopyObjectResult>')
                fd, tmp = fichier_temporaire(racine, 'copie-')
                try:
                    try:
                        copier_donnees(fd_src, fd, 0, info.taille)
                        fin = finaliser_temporaire(fd, meta, info.etag)
                    finally:
                        os.close(fd)
                    installer(racine, req.cle, tmp)
                except BaseException:
                    _supprimer_silencieux(tmp)
                    raise
                return (f'<CopyObjectResult xmlns="{NS}"><LastModified>{date_iso(fin.mtime)}</LastModified>'
                        f'<ETag>{x(fin.etag)}</ETag></CopyObjectResult>')
            finally:
                if fd_src is not None:
                    os.close(fd_src)

        await self._operation_longue(req, send, copier)

    async def supprimer(self, req, conf, send):
        racine = self._autoriser(req, conf, req.bucket, True)
        await asyncio.to_thread(supprimer_objet, racine, req.cle)
        await self._repondre(req, send, 204)

    async def supprimer_objets(self, req, conf, receive, send):
        racine = self._autoriser(req, conf, req.bucket, True)
        corps = await self._petit_corps(req, receive)
        doc = analyser_xml(corps)
        if doc.tag != 'Delete':
            raise S3Erreur('MalformedXML', 'The XML you provided was not well-formed or did not validate')
        calme = (doc.findtext('Quiet') or '').strip().lower() == 'true'
        objets = doc.findall('Object')
        if not objets or len(objets) > 1000:
            raise S3Erreur('MalformedXML', 'The XML you provided was not well-formed or did not validate')
        cles = []
        for o in objets:
            k = o.findtext('Key')
            if k is None:
                raise S3Erreur('MalformedXML', 'The XML you provided was not well-formed or did not validate')
            cles.append((k, o.findtext('VersionId')))

        def tout_supprimer():
            res = []
            for k, version in cles:
                try:
                    if version not in (None, 'null'):
                        raise S3Erreur('NoSuchVersion', 'The specified version does not exist.')
                    valider_cle(k)
                    supprimer_objet(racine, k)
                    if not calme:
                        res.append(f'<Deleted><Key>{x(k)}</Key></Deleted>')
                except S3Erreur as e:
                    res.append(f'<Error><Key>{x(k)}</Key><Code>{x(e.code)}</Code><Message>{x(e.message)}</Message></Error>')
                except OSError as e:
                    res.append(f'<Error><Key>{x(k)}</Key><Code>InternalError</Code><Message>{x(e.strerror)}</Message></Error>')
            return res

        res = await asyncio.to_thread(tout_supprimer)
        await self._xml(req, send, f'<DeleteResult xmlns="{NS}">{"".join(res)}</DeleteResult>')

    # -- multipart --------------------------------------------------------------------------------------------
    def _numero_partie(self, req) -> int:
        pn = req.q.get('partNumber', '')
        if not pn.isdigit() or not 1 <= int(pn) <= PART_MAX:
            raise S3Erreur('InvalidArgument', 'Part number must be an integer between 1 and 10000, inclusive')
        return int(pn)

    async def creer_upload(self, req, conf, receive, send):
        racine = self._autoriser(req, conf, req.bucket, True)
        meta = self._meta_requete(req)
        await self._petit_corps(req, receive, 1 << 20)
        uid = secrets.token_urlsafe(32)
        algo = req.h('x-amz-checksum-algorithm')

        def creer():
            d = os.path.join(dossier_interne(racine, 'mpu'), uid)
            os.mkdir(d, 0o700)
            ecrire_json_atomique(d, 'info.json', {'key': req.cle, 't': time.time(), 'meta': meta,
                                                  'proprietaire': req.auth.cle.nom})

        await asyncio.to_thread(creer)
        entetes = [('x-amz-checksum-algorithm', algo)] if algo else []
        await self._xml(req, send, f'<InitiateMultipartUploadResult xmlns="{NS}"><Bucket>{x(req.bucket)}</Bucket>'
                                   f'<Key>{x(req.cle)}</Key><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>',
                        entetes=entetes)

    async def envoyer_partie(self, req, conf, receive, send):
        racine = self._autoriser(req, conf, req.bucket, True)
        self._exiger_longueur(req)
        n = self._numero_partie(req)
        d, _ = await asyncio.to_thread(info_upload, racine, req.q['uploadId'], req.cle)
        fd, tmp, recu = await self._recevoir_dans_temporaire(req, receive, racine, d, f'{n:05d}.')
        req.octets = recu.taille
        etag = f'"{recu.md5}"'

        def valider():
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            self._enregistrer_partie(d, n, tmp, etag, recu.md5, recu.taille)

        try:
            await asyncio.to_thread(valider)
        except BaseException:
            await asyncio.to_thread(_supprimer_silencieux, tmp)
            raise
        await self._repondre(req, send, 200, [('etag', etag)] + self._entetes_sommes(recu))

    @staticmethod
    def _enregistrer_partie(d, n, tmp, etag, md5, taille):
        """La partie vaut par son descripteur NNNNN.json (remplacé atomiquement) ; l'ancien fichier est supprimé."""
        ancien = lire_json(os.path.join(d, f'{n:05d}.json'))
        ecrire_json_atomique(d, f'{n:05d}.json', {'etag': etag, 'md5': md5, 'taille': taille,
                                                  'fichier': os.path.basename(tmp), 't': time.time()})
        if isinstance(ancien, dict) and ancien.get('fichier') and ancien['fichier'] != os.path.basename(tmp):
            _supprimer_silencieux(os.path.join(d, os.path.basename(ancien['fichier'])))

    async def copier_partie(self, req, conf, send):
        racine = self._autoriser(req, conf, req.bucket, True)
        n = self._numero_partie(req)
        d, _ = await asyncio.to_thread(info_upload, racine, req.q['uploadId'], req.cle)
        sb, sk, sracine = self._source_copie(req, conf)

        def copier():
            fd_src, info = ouvrir_objet(sracine, sk, True)
            try:
                evaluer_conditions(req.h, info.etag, info.mtime, 'x-amz-copy-source-', sans_304=True)
                plage = req.h('x-amz-copy-source-range')
                if plage:
                    m = re.fullmatch(r'bytes=(\d+)-(\d+)', plage.strip())
                    if not m or int(m.group(2)) < int(m.group(1)) or int(m.group(2)) >= info.taille:
                        raise S3Erreur('InvalidArgument', 'The x-amz-copy-source-range value must be of the form '
                                                          'bytes=first-last where first and last are the zero-based '
                                                          'offsets of the first and last bytes to copy')
                    debut, longueur = int(m.group(1)), int(m.group(2)) - int(m.group(1)) + 1
                else:
                    debut, longueur = 0, info.taille
                fd, tmp = tempfile.mkstemp('', f'{n:05d}.', d)
                try:
                    h = Hacheurs()
                    try:
                        if fd_src is not None:
                            copier_donnees(fd_src, fd, debut, longueur, h)
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                    md5 = h.md5.hexdigest()
                    self._enregistrer_partie(d, n, tmp, f'"{md5}"', md5, h.taille)
                except BaseException:
                    _supprimer_silencieux(tmp)
                    raise
                return (f'<CopyPartResult xmlns="{NS}"><LastModified>{date_iso(time.time())}</LastModified>'
                        f'<ETag>{x(chr(34) + md5 + chr(34))}</ETag></CopyPartResult>')
            finally:
                if fd_src is not None:
                    os.close(fd_src)

        await self._operation_longue(req, send, copier)

    async def terminer_upload(self, req, conf, receive, send):
        racine = self._autoriser(req, conf, req.bucket, True)
        uid = req.q['uploadId']
        d, info = await asyncio.to_thread(info_upload, racine, uid, req.cle)
        doc = analyser_xml(await self._petit_corps(req, receive))
        if doc.tag != 'CompleteMultipartUpload':
            raise S3Erreur('MalformedXML', 'The XML you provided was not well-formed or did not validate')
        demandees = []
        for p in doc.findall('Part'):
            num, etag = (p.findtext('PartNumber') or '').strip(), p.findtext('ETag')
            if not num.isdigit() or etag is None:
                raise S3Erreur('MalformedXML', 'The XML you provided was not well-formed or did not validate')
            demandees.append((int(num), normaliser_etag(etag)))
        if not demandees:
            raise S3Erreur('MalformedXML', 'You must specify at least one part')
        parties = await asyncio.to_thread(parties_upload, d)
        prec = 0
        for num, etag in demandees:
            if num <= prec:
                raise S3Erreur('InvalidPartOrder', 'The list of parts was not in ascending order. '
                                                   'The parts list must be specified in order by part number.')
            prec = num
            p = parties.get(num)
            if p is None or normaliser_etag(p['etag']) != etag:
                raise S3Erreur('InvalidPart', 'One or more of the specified parts could not be found. The part '
                                              'might not have been uploaded, or the specified entity tag might not '
                                              "have matched the part's entity tag.")
        choisies = [parties[num] for num, _ in demandees]
        etag_final = etag_multipart([p['md5'] for p in choisies])
        meta = info.get('meta') or {}
        lieu = f'/{req.bucket}/{quote(req.cle, safe="/")}'

        def assembler():
            fd, tmp = fichier_temporaire(racine, 'mpu-')
            try:
                try:
                    for p in choisies:
                        chemin = os.path.join(d, os.path.basename(p['fichier']))
                        src = os.open(chemin, os.O_RDONLY | os.O_CLOEXEC)
                        try:
                            if os.fstat(src).st_size != p['taille']:
                                raise S3Erreur('InvalidPart', 'A part has an unexpected size')
                            copier_donnees(src, fd, 0, p['taille'])
                        finally:
                            os.close(src)
                    finaliser_temporaire(fd, meta, etag_final)
                finally:
                    os.close(fd)
                self._conditions_ecriture(req, racine)
                installer(racine, req.cle, tmp)
            except BaseException:
                _supprimer_silencieux(tmp)
                raise
            shutil.rmtree(d, ignore_errors=True)
            return (f'<CompleteMultipartUploadResult xmlns="{NS}"><Location>{x(lieu)}</Location>'
                    f'<Bucket>{x(req.bucket)}</Bucket><Key>{x(req.cle)}</Key><ETag>{x(etag_final)}</ETag>'
                    '</CompleteMultipartUploadResult>')

        await self._operation_longue(req, send, assembler)

    async def abandonner_upload(self, req, conf, send):
        racine = self._autoriser(req, conf, req.bucket, True)

        def abandonner():
            d, _ = info_upload(racine, req.q['uploadId'], req.cle)
            shutil.rmtree(d, ignore_errors=True)

        await asyncio.to_thread(abandonner)
        await self._repondre(req, send, 204)

    async def lister_parties(self, req, conf, send):
        racine = self._autoriser(req, conf, req.bucket, False)
        uid = req.q['uploadId']
        d, info = await asyncio.to_thread(info_upload, racine, uid, req.cle)
        parties = await asyncio.to_thread(parties_upload, d)
        mp, marqueur = req.q.get('max-parts', '1000'), req.q.get('part-number-marker', '0')
        if not mp.isdigit() or not marqueur.isdigit():
            raise S3Erreur('InvalidArgument', 'max-parts and part-number-marker must be integers')
        max_parts = min(int(mp), 1000)
        nums = [n for n in sorted(parties) if n > int(marqueur)]
        page, tronque = nums[:max_parts], len(nums) > max_parts
        lignes = [f'<Part><PartNumber>{n}</PartNumber><LastModified>{date_iso(parties[n].get("t", 0))}</LastModified>'
                  f'<ETag>{x(parties[n]["etag"])}</ETag><Size>{parties[n]["taille"]}</Size></Part>' for n in page]
        p = x(info.get('proprietaire') or req.auth.cle.nom)
        suivant = f'<NextPartNumberMarker>{page[-1]}</NextPartNumberMarker>' if page else ''
        await self._xml(req, send, f'<ListPartsResult xmlns="{NS}"><Bucket>{x(req.bucket)}</Bucket>'
                                   f'<Key>{x(req.cle)}</Key><UploadId>{x(uid)}</UploadId>'
                                   f'<Initiator><ID>{p}</ID><DisplayName>{p}</DisplayName></Initiator>'
                                   f'<Owner><ID>{p}</ID><DisplayName>{p}</DisplayName></Owner>'
                                   f'<StorageClass>STANDARD</StorageClass>'
                                   f'<PartNumberMarker>{int(marqueur)}</PartNumberMarker>{suivant}'
                                   f'<MaxParts>{max_parts}</MaxParts>'
                                   f'<IsTruncated>{"true" if tronque else "false"}</IsTruncated>'
                                   f'{"".join(lignes)}</ListPartsResult>')

    async def lister_uploads(self, req, conf, send):
        racine = self._autoriser(req, conf, req.bucket, False)
        q = req.q
        prefixe = q.get('prefix', '')
        km, um = q.get('key-marker', ''), q.get('upload-id-marker', '')
        mu = q.get('max-uploads', '1000')
        if not mu.isdigit():
            raise S3Erreur('InvalidArgument', 'max-uploads must be an integer')
        max_up = min(int(mu), 1000)

        def tous():
            base = dossier_interne(racine, 'mpu')
            res = []
            for uid in os.listdir(base):
                if not RE_UPLOAD.match(uid):
                    continue
                info = lire_json(os.path.join(base, uid, 'info.json'))
                if isinstance(info, dict) and isinstance(info.get('key'), str) and info['key'].startswith(prefixe):
                    res.append((info['key'], info.get('t', 0), uid, info))
            res.sort()
            return res

        tout = await asyncio.to_thread(tous)
        if km:
            tout = [u for u in tout if u[0] > km or (u[0] == km and um and u[2] != um and
                                                     (u[1], u[2]) > _rang(tout, km, um))]
        page, tronque = tout[:max_up], len(tout) > max_up
        lignes = []
        for cle, t, uid, info in page:
            p = x(info.get('proprietaire') or '')
            lignes.append(f'<Upload><Key>{x(cle)}</Key><UploadId>{uid}</UploadId>'
                          f'<Initiator><ID>{p}</ID><DisplayName>{p}</DisplayName></Initiator>'
                          f'<Owner><ID>{p}</ID><DisplayName>{p}</DisplayName></Owner>'
                          f'<StorageClass>STANDARD</StorageClass><Initiated>{date_iso(t)}</Initiated></Upload>')
        suite = ''
        if tronque and page:
            suite = f'<NextKeyMarker>{x(page[-1][0])}</NextKeyMarker><NextUploadIdMarker>{page[-1][2]}</NextUploadIdMarker>'
        await self._xml(req, send, f'<ListMultipartUploadsResult xmlns="{NS}"><Bucket>{x(req.bucket)}</Bucket>'
                                   f'<KeyMarker>{x(km)}</KeyMarker><UploadIdMarker>{x(um)}</UploadIdMarker>{suite}'
                                   f'<Prefix>{x(prefixe)}</Prefix><MaxUploads>{max_up}</MaxUploads>'
                                   f'<IsTruncated>{"true" if tronque else "false"}</IsTruncated>'
                                   f'{"".join(lignes)}</ListMultipartUploadsResult>')


def _rang(tout, km, um):
    for cle, t, uid, _ in tout:
        if cle == km and uid == um:
            return (t, uid)
    return (float('inf'), '')


def _supprimer_silencieux(chemin: str):
    try:
        os.unlink(chemin)
    except OSError:
        pass


# ----------------------------------------------------------------------------------------------------------------
# Lancement
# ----------------------------------------------------------------------------------------------------------------

_INSTANCE: Passerelle | None = None


def _instance() -> Passerelle:
    global _INSTANCE
    if _INSTANCE is None:
        d = dossier_secrets()
        if not d:
            raise SystemExit('kstore-s3gw: ni CREDENTIALS_DIRECTORY ni KSTORE_S3_CREDS (clé « master » introuvable)')
        _INSTANCE = Passerelle(os.environ.get('KSTORE_S3_CONF', CONF_DEFAUT), lire_master(d))
    return _INSTANCE


async def app(scope, receive, send):
    """Application ASGI brute (instance créée depuis l'environnement au premier appel)."""
    await _instance()(scope, receive, send)


def _moteur_http() -> str:
    """httptools (analyseur C, plus rapide) seulement s'il est récent : Debian 13 fournit python3-httptools 0.1.1,
    trop ancien pour uvicorn 0.32 qui le choisirait pourtant en mode « auto ». Sinon h11 (pur Python)."""
    try:
        import httptools
        if tuple(int(p) for p in httptools.__version__.split('.')[:2]) >= (0, 6):
            return 'httptools'
    except Exception:
        pass
    return 'h11'


def main():
    import uvicorn
    pas = _instance()
    conf = pas.conf
    d = dossier_secrets()
    tls = {}
    cert, cle = os.path.join(d, 'tls-cert'), os.path.join(d, 'tls-key')
    if os.path.isfile(cert) and os.path.isfile(cle):
        tls = {'ssl_certfile': cert, 'ssl_keyfile': cle}
    pas.journal(f'kstore-s3gw: écoute sur {conf.adresse}:{conf.port} ({"HTTPS" if tls else "HTTP"}), '
                f'{len(conf.buckets)} bucket(s), {len(conf.cles)} clé(s)')
    uvicorn.run(app, host=conf.adresse, port=conf.port, server_header=False, proxy_headers=False,
                log_level='warning', access_log=False, timeout_keep_alive=75, lifespan='on', http=_moteur_http(),
                **tls)


if __name__ == '__main__':
    main()
