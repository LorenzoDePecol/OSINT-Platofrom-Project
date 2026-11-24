"""Interfaccia comune per le fonti di enumerazione dipendenti."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True)
class Person:
    first: str
    last: str
    role: str = ""
    source: str = ""
    url: str = ""
    confidence: float = 0.5

    @property
    def full_name(self) -> str:
        return f"{self.first} {self.last}".strip()


@dataclass
class Target:
    company: str
    domain: str
    options: dict = field(default_factory=dict)


class Source(Protocol):
    """Ogni fonte implementa `name`, `label` e `search`."""

    name: str
    label: str

    def search(self, target: Target) -> list[Person]: ...
