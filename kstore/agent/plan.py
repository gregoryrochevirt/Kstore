"""Unités de plan : ce qui sera fait (affichage) et comment le faire / le défaire / le vérifier."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Callable

# rang d'exécution : créations d'abord (identités, stockage, partages), destructions et irréversibles en fin
ORDRE = {'identity': 10, 'raid': 20, 'zpool': 21, 'vg': 30, 'volume': 40, 'quota': 50, 'snapshot': 55, 'job': 56,
         'nfs': 60, 'smb': 61, 'iscsi': 62, 'nvme': 63, 's3': 64, 'repl': 66, 'service': 70, 'syslog': 72,
         'alertes': 74,
         'grow': 80, 'delete-share': 85, 'delete-volume': 90, 'delete-vg': 91, 'delete-pool': 92,
         'delete-identity': 95}


@dataclass
class Step:
    action: str
    obj: str
    before: str = '—'
    after: str = '—'

    def as_dict(self):
        return {'action': self.action, 'object': self.obj, 'before': self.before, 'after': self.after}


@dataclass
class Unit:
    domain: str                     # clé d'ORDRE
    title: str
    steps: list[Step]
    do: Callable[[], None]
    undo: Callable[[], None] | None = None   # None = irréversible
    verify: Callable[[], None] | None = None
    impact: str = ''
    confirm: list[str] = field(default_factory=list)   # noms à saisir (opérations destructives)

    @property
    def reversible(self) -> bool:
        return self.undo is not None

    def as_dict(self):
        return {'domain': self.domain, 'title': self.title, 'steps': [s.as_dict() for s in self.steps],
                'reversible': self.reversible, 'impact': self.impact, 'confirm': self.confirm}


def sort_units(units: list[Unit]) -> list[Unit]:
    # stable : l'ordre de génération est conservé dans un même domaine
    return sorted(units, key=lambda u: (ORDRE[u.domain], 0))


def plan_hash(units: list[Unit]) -> str:
    raw = json.dumps([u.as_dict() for u in units], sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()


class PlanError(ValueError):
    """Le plan ne peut pas être construit (ex. disque non vide, objet encore utilisé)."""
