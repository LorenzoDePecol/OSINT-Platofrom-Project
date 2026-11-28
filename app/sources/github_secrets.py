"""Fonte "segreti nel codice": file sensibili su GitHub che citano il dominio dell'azienda.

Passiva: usa la ricerca di codice dell'API ufficiale di GitHub (richiede il token, vedi Impostazioni) con query
come `"dominio" filename:.env`. **Non legge il contenuto dei file**: registra repository, percorso e URL.
Un risultato non e' una prova di fuga: puo' essere un repository di terzi che cita il dominio; il dettaglio
dice se il proprietario coincide con l'organizzazione GitHub del profilo. La ricerca di codice e' limitata a
circa 10 richieste al minuto: pausa tra le query. Variabile: OSINT_GHSECRETS_MAX_QUERIES (default 6).
"""
from __future__ import annotations

import os
import re
import time
from collections.abc import Callable

from .. import apikeys
from . import http
from .base import Person, SourceError, Target
from .github import API, org_candidates

HIGH_FILES = (".env", "id_rsa", "id_dsa", ".pem", ".ppk", "credentials", "secrets", ".htpasswd", "wp-config.php",
              ".npmrc", ".pgpass", "kubeconfig")
MEDIUM_FILES = (".yml", ".yaml", ".conf", ".cfg", ".ini", ".properties", "config.json", "settings.py", ".tfvars")
QUERIES = (
    '"{d}" filename:.env', '"{d}" extension:pem', '"{d}" filename:credentials', '"{d}" filename:wp-config.php',
    '"{d}" password extension:yml', '"{d}" filename:.npmrc',
)


def raw_url(html_url: str) -> str:
    """https://github.com/o/r/blob/<ref>/<path> -> https://raw.githubusercontent.com/o/r/<ref>/<path>."""
    m = re.match(r"^https://github\.com/([^/]+/[^/]+)/blob/(.+)$", html_url)
    return f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}" if m else html_url


def severity_for(path: str) -> str:
    low = path.lower()
    if any(low.endswith(f) or f in low.rsplit("/", 1)[-1] for f in HIGH_FILES):
        return "high"
    if any(low.endswith(f) for f in MEDIUM_FILES):
        return "medium"
    return "low"


class GithubSecretsSource:
    name = "github_secrets"
    label = "GitHub: file sensibili che citano il dominio (ricerca di codice)"

    def __init__(self, get: Callable = http.get, token: str | None = None,
                 sleep: Callable[[float], None] = time.sleep):
        self._get, self._token, self._sleep = get, token, sleep

    def search(self, target: Target) -> list[Person]:
        token = self._token if self._token is not None else apikeys.get("github")
        if not token:
            raise SourceError("Serve il token GitHub (Impostazioni): la ricerca di codice non e' anonima")
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                   "Authorization": f"Bearer {token}"}
        owners = {o.lower() for o in ([target.github_org] if target.github_org else [])
                  + org_candidates(target.company, target.domain)}
        queries = [q.format(d=target.domain) for q in QUERIES][:int(os.environ.get("OSINT_GHSECRETS_MAX_QUERIES", "6"))]
        seen: dict[str, dict] = {}
        for i, q in enumerate(queries):
            target.check_cancel()
            if i:
                self._sleep(7)  # limite della ricerca di codice
            target.progress(f"query {i + 1}/{len(queries)}")
            resp = self._get(f"{API}/search/code", params={"q": q, "per_page": 10}, headers=headers)
            if resp.status_code in (401, 403, 429):
                raise SourceError(f"GitHub ha rifiutato la ricerca (HTTP {resp.status_code}): token non valido "
                                  "o limite di richieste raggiunto")
            if resp.status_code == 422:
                continue  # query non accettata (es. organizzazione inesistente)
            if resp.status_code >= 400:
                raise SourceError(f"GitHub ha risposto HTTP {resp.status_code}")
            for item in resp.json().get("items", []):
                url = item.get("html_url", "")
                if url and url not in seen:
                    seen[url] = item
        for url, item in seen.items():
            repo = (item.get("repository") or {}).get("full_name", "?")
            path = item.get("path", "")
            mine = repo.split("/")[0].lower() in owners
            target.add_finding("code_secret", f"{repo}: {path}",
                               ("Repository dell'organizzazione" if mine else "Repository di terzi che cita il dominio")
                               + "; file non letto: aprirlo per verificare se contiene credenziali.",
                               severity_for(path) if mine else min_sev(severity_for(path)), url=url,
                               repo=repo, path=path, own_repo=mine)
            target.add_file(raw_url(url), f"{repo}: {path}", "code", severity_for(path) if mine else
                            min_sev(severity_for(path)))
        target.progress(f"{len(seen)} file segnalati")
        return []


def min_sev(sev: str) -> str:
    """Un repository di terzi pesa meno: la gravita' scende di un livello."""
    return {"high": "medium", "medium": "low"}.get(sev, sev)
