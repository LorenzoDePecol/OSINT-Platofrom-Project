"""Interfaccia comune per le fonti di enumerazione dipendenti."""
from __future__ import annotations

from collections.abc import Callable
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
    email: str = ""  # email pubblica collegata a questa persona (utile per dedurre il formato)
    reasons: tuple[str, ...] = ()  # perche' la confidenza e' quella (compilato dalla deduplicazione, vedi scoring.py)

    @property
    def full_name(self) -> str:
        return f"{self.first} {self.last}".strip()


SEVERITIES = ("high", "medium", "low", "info")  # dalla piu' grave


@dataclass(frozen=True)
class Finding:
    """Informazione sull'organizzazione che non e' una persona (posta, domini simili, sottodomini, tecnologie...).

    `severity` indica quanto l'informazione aiuta un attaccante: high / medium / low / info.
    `data` contiene i valori grezzi (record DNS, versioni...) per l'export JSON.
    """
    kind: str
    title: str
    detail: str = ""
    severity: str = "info"
    url: str = ""
    data: dict = field(default_factory=dict)


class SourceError(RuntimeError):
    """Errore di una fonte (rete, quota, configurazione). Il messaggio non contiene mai chiavi API."""


class Cancelled(Exception):
    """Sollevata da `Target.check_cancel()` quando l'utente annulla il job."""


def _never() -> bool:
    return False


def _ignore(_: str) -> None:
    return None


@dataclass
class Target:
    company: str
    domain: str
    options: dict = field(default_factory=dict)
    website: str = ""
    github_org: str = ""
    # forniti dal job: annullamento cooperativo e avanzamento testuale ("query 2/3")
    cancelled: Callable[[], bool] = _never
    progress: Callable[[str], None] = _ignore
    findings: list[Finding] = field(default_factory=list)  # riempita dalle fonti con add_finding()

    def add_finding(self, kind: str, title: str, detail: str = "", severity: str = "info", url: str = "",
                    **data) -> None:
        if severity not in SEVERITIES:
            raise ValueError(f"gravita' sconosciuta: {severity}")
        self.findings.append(Finding(kind, title, detail, severity, url, data))

    def check_cancel(self) -> None:
        """Da chiamare tra una richiesta e l'altra: interrompe la fonte se il job e' stato annullato."""
        if self.cancelled():
            raise Cancelled()


class Source(Protocol):
    """Ogni fonte implementa `name`, `label` e `search`."""

    name: str
    label: str

    def search(self, target: Target) -> list[Person]: ...
