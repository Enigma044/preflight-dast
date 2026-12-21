"""The identity-test personas, handed out in turn.

The identity checks change an account's password, e-mail or sessions, so they never use the ordinary test
accounts that every other check signs in with. They take a disposable persona from this pool instead and
give back what they changed. A persona whose change could not be given back is set aside for the rest of
the run, so a later check never starts from a state it did not expect.

The lockout check leaves its persona locked on a build that locks accounts, so it draws from its own share
of the pool and never from the one the other identity checks use.
"""

from __future__ import annotations

import threading
from collections.abc import Iterable

from preflight.safety.vault import Persona

from .client import Inconclusive

LOCKOUT_SHARE = 20  # personas kept for the lockout check (each locked one is unusable for its window)


class PersonaPool:
    def __init__(self, personas: Iterable[Persona] = ()):
        personas = list(personas)
        self.attacker = next((p for p in personas if p.name == "attacker"), None)
        victims = [p for p in personas if p.spare_email]
        split = len(victims) - LOCKOUT_SHARE if len(victims) > 2 * LOCKOUT_SHARE else len(victims) // 2
        self._shares = {"general": victims[:split], "lockout": victims[split:]}
        self._turn = {"general": 0, "lockout": 0}
        self.set_aside: set[str] = set()
        self._lock = threading.Lock()

    def take(self, share: str = "general") -> Persona:
        """The next usable persona of ``share``, or Inconclusive when there is none."""
        pool = self._shares[share]
        with self._lock:
            for _ in range(len(pool)):
                p = pool[self._turn[share] % len(pool)]
                self._turn[share] += 1
                if p.name not in self.set_aside:
                    return p
        raise Inconclusive(f"no identity-test persona left ({share}): the credentials file needs 'personas:'")

    def need_attacker(self) -> Persona:
        if self.attacker is None:
            raise Inconclusive("no attacker persona: the credentials file needs 'personas: attacker'")
        return self.attacker

    def set_aside_persona(self, p: Persona) -> None:
        with self._lock:
            self.set_aside.add(p.name)
