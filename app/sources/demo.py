"""Fonte fittizia: dati inventati, utile per demo e test offline."""
from __future__ import annotations

from .base import Person, Target


class DemoSource:
    name = "demo"
    label = "Demo (dati fittizi)"

    def search(self, target: Target) -> list[Person]:
        data = [
            ("Mario", "Rossi", "CEO"),
            ("Giulia", "Bianchi", "CTO"),
            ("Luca", "D'Angelo", "Security Engineer"),
            ("Chiara", "Müller", "HR Manager"),
            ("José", "Núñez", "Sales"),
        ]
        people = [Person(f, l, r, source=self.name, confidence=1.0) for f, l, r in data]
        # due email "pubbliche" fittizie: in demo il formato first.last viene dedotto automaticamente
        for i in (0, 1):
            p = people[i]
            people[i] = Person(p.first, p.last, p.role, p.source, p.url, p.confidence,
                               f"{p.first.lower()}.{p.last.lower()}@{target.domain}")
        return people
