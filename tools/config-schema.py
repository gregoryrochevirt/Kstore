#!/usr/bin/env python3
"""Génère le schéma JSON publié du fichier de configuration kstore depuis kstore/configfile.py (pydantic).

Usage : python3 tools/config-schema.py            écrit docs/kstore-config.schema.json et la copie embarquée par
                                                  l'appli autonome (tools/kstore-config/schema/kstore-config.schema.json)
        python3 tools/config-schema.py --check    code retour 1 si l'un des deux fichiers n'est pas à jour
"""
import json
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RACINE))
from kstore import configfile  # noqa: E402

CIBLES = [RACINE / 'docs' / 'kstore-config.schema.json',
          RACINE / 'tools' / 'kstore-config' / 'schema' / 'kstore-config.schema.json']


def main():
    texte = json.dumps(configfile.json_schema(), indent=1, ensure_ascii=False, sort_keys=False) + '\n'
    if '--check' in sys.argv:
        vieux = [str(p) for p in CIBLES if not p.exists() or p.read_text(encoding='utf-8') != texte]
        if vieux:
            print('schéma à régénérer (python3 tools/config-schema.py) : ' + ', '.join(vieux))
            return 1
        print('schéma à jour')
        return 0
    for p in CIBLES:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(texte, encoding='utf-8')
        print(p)
    return 0


if __name__ == '__main__':
    sys.exit(main())
