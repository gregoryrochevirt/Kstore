"""Corbeille SMB : dossier personnel préparé à la connexion (« root preexec » des partages avec corbeille).

Appel par smbd, en root, à chaque connexion à un partage avec corbeille :
    /usr/libexec/kstore/corbeille-prep '<chemin du partage>' '%D' '%U' '%u'
(Samba remplace dans ses substitutions les caractères ' " ` ; $ % et les fins de ligne par « _ » : les apostrophes
suffisent à protéger l'appel du shell.)

Pourquoi (lot M, 1.7.1, constaté sur un kstore joint à testad.lab) :
- `.corbeille` est en 1777 pour que vfs_recycle (qui agit sous l'identité de l'utilisateur) puisse y créer le dossier
  de chacun. N'importe quel utilisateur pouvait donc créer à l'avance le dossier d'un autre : les fichiers supprimés
  par la victime étaient alors soit déplacés dans un dossier tenu par l'intrus (lisibles par lui), soit — dossier non
  inscriptible — **effacés définitivement en silence** (vfs_recycle efface le fichier quand le déplacement échoue).
- Même effet quand deux comptes différents ont le même nom court (compte local et compte du domaine, ou deux
  domaines) : d'où, en mode AD, un dossier « DOMAINE.nom » (`recycle:repository = .corbeille/%D.%U`, globales de
  smb.conf).
Ici, avant toute opération de l'utilisateur : son dossier est créé à son nom (0700) s'il n'existe pas ; un dossier
qui ne lui appartient pas (ou un lien) est écarté (renommé `.ecarte-<nom>-<date>`, contenu gardé, purgé comme le reste
de la corbeille) puis recréé. Le nom est calculé comme la substitution de Samba (`%D` en majuscules, `%U` en
minuscules, déjà appliqués à l'appel). Aucun échec ne bloque la connexion (« root preexec close » n'est pas posé) :
au pire vfs_recycle crée lui-même le dossier, comme avant.
"""
from __future__ import annotations

import json
import os
import pwd
import stat
import sys
import syslog
import time

DIRECTORY = '/etc/kstore/directory.json'
RECYCLE_DIR = '.corbeille'


def mode_ad(path: str = DIRECTORY) -> bool:
    try:
        with open(path) as f:
            return json.load(f).get('mode') == 'ad'
    except (OSError, ValueError, AttributeError):
        return False


def nom_dossier(domaine: str, smbnom: str, ad: bool) -> str:
    """Nom du dossier de l'utilisateur dans .corbeille : identique à la substitution de recycle:repository."""
    n = f'{domaine}.{smbnom}' if ad else smbnom
    if not n or n in ('.', '..') or '/' in n or '\x00' in n or len(n.encode()) > 255 or n.startswith('.ecarte-'):
        raise ValueError(f'nom de dossier de corbeille invalide : {n!r}')
    return n


def preparer(partage: str, nom: str, uid: int, gid: int, now: float | None = None) -> str:
    """Crée / vérifie <partage>/.corbeille/<nom> (propriétaire uid, 0700). Renvoie « créé », « ok », « écarté »."""
    racine = os.path.join(partage, RECYCLE_DIR)
    st = os.lstat(racine)          # créé par kstore à l'application (root, 1777) ; absent ou lien : rien à faire
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f'{racine} : pas un dossier')
    fd = os.open(racine, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        etat = 'créé'
        try:
            s = os.lstat(nom, dir_fd=fd)
        except FileNotFoundError:
            s = None
        if s is not None:
            if stat.S_ISDIR(s.st_mode) and s.st_uid == uid:
                if s.st_mode & 0o077:
                    os.chmod(nom, 0o700, dir_fd=fd)
                return 'ok'
            ecart = f'.ecarte-{nom}-{time.strftime("%Y%m%d-%H%M%S", time.localtime(now))}'[:255]
            os.rename(nom, ecart, src_dir_fd=fd, dst_dir_fd=fd)
            etat = 'écarté'
            syslog.syslog(syslog.LOG_WARNING, f'corbeille {racine}/{nom} : propriétaire {s.st_uid} au lieu de {uid}, '
                                              f'écarté en {ecart} et recréé')
        os.mkdir(nom, 0o700, dir_fd=fd)
        os.chown(nom, uid, gid, dir_fd=fd, follow_symlinks=False)
        os.chmod(nom, 0o700, dir_fd=fd)
        return etat
    finally:
        os.close(fd)


def main(argv: list[str]) -> int:
    syslog.openlog('kstore-corbeille')
    if len(argv) != 4:
        syslog.syslog(syslog.LOG_ERR, f'usage : corbeille-prep <partage> <%D> <%U> <%u> ({len(argv)} arguments)')
        return 2
    partage, domaine, smbnom, unixnom = argv
    try:
        if not os.path.isabs(partage):
            raise ValueError(f'chemin relatif : {partage!r}')
        pw = pwd.getpwnam(unixnom)
        if pw.pw_uid == 0:
            raise ValueError('root : rien à préparer')
        preparer(partage, nom_dossier(domaine, smbnom, mode_ad()), pw.pw_uid, pw.pw_gid)
    except (OSError, KeyError, ValueError) as e:
        syslog.syslog(syslog.LOG_ERR, f'corbeille {partage} ({unixnom}) : {e}')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
