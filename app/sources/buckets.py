"""Fonte "storage cloud": bucket S3, Google Cloud Storage e account Azure Blob con nomi legati all'azienda.

ATTIVA: contatta gli endpoint pubblici dei provider (non i server dell'azienda) e i provider registrano queste
richieste. Si provano nomi plausibili (`acme`, `acme-backup`, `acme-dev`...) con una GET sulla radice del
bucket: si leggono solo codice HTTP e, se il bucket e' pubblico, il *numero* di oggetti nella prima pagina
dell'elenco. **Non si scarica nessun oggetto e non si salvano i nomi dei file.**
Un bucket con quel nome puo' appartenere a terzi: i risultati dicono "esiste" o "elencabile pubblicamente",
non di chi e'. Limite: OSINT_BUCKETS_MAX nomi (default 40) x 2 provider, 8 richieste in parallelo.
"""
from __future__ import annotations

import os
import re
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from . import http
from .base import Person, SourceError, Target
from .github import org_candidates
from .typosquat import lookup

SUFFIXES = ("", "-backup", "-backups", "-dev", "-prod", "-staging", "-files", "-assets", "-data", "-public",
            "-media", "-docs", "-uploads", "-logs")
_VALID = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_AZURE = re.compile(r"^[a-z0-9]{3,24}$")


def candidates(company: str, domain: str, limit: int) -> list[str]:
    bases = [b.lower() for b in org_candidates(company, domain)]
    names = [b + s for s in SUFFIXES for b in bases]
    return [n for n in dict.fromkeys(names) if _VALID.match(n)][:limit]


def classify_s3(status: int, text: str) -> str | None:
    """'public' (elencabile), 'private' (esiste), None (non esiste o non interpretabile)."""
    if status == 200 and "<ListBucketResult" in text:
        return "public"
    if status in (301, 307, 403):
        return "private"
    return None


def classify_gcs(status: int, text: str) -> str | None:
    if status == 200 and ("<ListBucketResult" in text or '"kind": "storage#objects"' in text):
        return "public"
    if status == 403:
        return "private"
    return None


class BucketsSource:
    name = "buckets"
    label = "Storage cloud con nomi legati all'azienda (S3, Google Cloud, Azure)"

    def __init__(self, get: Callable = http.get, resolver: Callable[[str, str], list[str] | None] = lookup,
                 sleep: Callable[[float], None] = time.sleep):
        self._get, self._lookup, self._sleep = get, resolver, sleep

    def _check(self, name: str) -> list[tuple[str, str, str]]:
        """[(provider, stato, nome)] per un nome candidato."""
        out = []
        for provider, url, classify in (
                ("Amazon S3", f"https://{name}.s3.amazonaws.com/?max-keys=5", classify_s3),
                ("Google Cloud Storage", f"https://storage.googleapis.com/{name}?max-keys=5", classify_gcs)):
            try:
                resp = self._get(url)
            except SourceError:
                continue
            state = classify(resp.status_code, resp.text if resp.status_code == 200 else "")
            if state:
                out.append((provider, state, name))
        if _AZURE.match(name) and self._lookup(f"{name}.blob.core.windows.net", "A"):
            out.append(("Azure Blob Storage", "private", name))  # esiste l'account; i contenitori non si provano
        return out

    def search(self, target: Target) -> list[Person]:
        names = candidates(target.company, target.domain, int(os.environ.get("OSINT_BUCKETS_MAX", "40")))
        target.progress(f"{len(names)} nomi da provare")
        target.check_cancel()
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = [r for res in pool.map(self._check, names) for r in res]
        for provider, state, name in sorted(results, key=lambda r: (r[1] != "public", r[0], r[2])):
            if state == "public":
                target.add_finding("cloud_bucket", f"{provider}: bucket '{name}' elencabile da chiunque",
                                   "L'elenco degli oggetti e' pubblico. Se il bucket e' dell'azienda va chiuso "
                                   "subito (blocco dell'accesso pubblico) e va verificato cosa contiene.", "high",
                                   provider=provider, bucket=name, public=True)
            else:
                target.add_finding("cloud_bucket", f"{provider}: esiste '{name}' (accesso negato)",
                                   "Esiste ma non e' pubblico. Verificare che sia dell'azienda e non di terzi "
                                   "(rischio di scambio di nome).", "info", provider=provider, bucket=name,
                                   public=False)
        target.progress(f"{len(results)} risorse trovate")
        return []
