"""Fonte GitHub: membri pubblici dell'organizzazione e autori dei commit (API REST ufficiale).

- Membri: `GET /orgs/{org}/public_members` e poi `GET /users/{login}` per il nome completo.
- Commit: repository pubblici dell'org piu' recenti, autori con email del dominio aziendale
  (gli indirizzi `noreply` di GitHub e quelli di altri domini vengono scartati).
  Queste email sono pubbliche e servono anche a dedurre il formato degli indirizzi (task 4).

L'organizzazione si indica nel profilo; se manca si prova a dedurla dal dominio/nome azienda e la si accetta
solo se il sito o l'email dell'org rimandano al dominio del profilo.

Limiti: senza token ~60 richieste/ora (token facoltativo da Impostazioni o `GITHUB_TOKEN`).
Variabili d'ambiente: OSINT_GITHUB_MAX_MEMBERS (default 30, 100 con token), OSINT_GITHUB_MAX_REPOS (default 5).
"""
from __future__ import annotations

import os
import re
from collections.abc import Callable

from .. import apikeys
from ..names import split_name
from . import http
from .base import Person, SourceError, Target
from .dorks import company_key

API = "https://api.github.com"
_LOGIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")


def email_in_domain(email: str, domain: str) -> bool:
    email = email.lower().strip()
    host = email.rpartition("@")[2]
    return bool(host) and (host == domain or host.endswith("." + domain))


def org_candidates(company: str, domain: str) -> list[str]:
    key = company_key(company)
    label = domain.split(".")[0]
    out = [label, key.replace(" ", ""), key.replace(" ", "-")]
    return [c for c in dict.fromkeys(out) if c and _LOGIN.match(c)]


class GithubSource:
    name = "github"
    label = "GitHub (membri pubblici e autori dei commit)"

    def __init__(self, get: Callable = http.get, token: str | None = None):
        self._get = get
        self._token = token

    # ---- HTTP ---------------------------------------------------------------------------------
    def _headers(self) -> dict:
        h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        token = self._token if self._token is not None else apikeys.get("github")
        if token:
            h["Authorization"] = f"Bearer {token}"
        return h

    def _api(self, path: str, params: dict | None = None, *, missing_ok: bool = False):
        resp = self._get(f"{API}{path}", params=params, headers=self._headers())
        code = resp.status_code
        if code == 404 and missing_ok:
            return None
        if code in (403, 429) and resp.headers.get("X-RateLimit-Remaining") == "0":
            raise SourceError("Limite di richieste GitHub esaurito: aggiungi un token in Impostazioni o riprova piu' tardi")
        if code == 401:
            raise SourceError("Token GitHub rifiutato (HTTP 401): controllalo in Impostazioni")
        if code == 404:
            raise SourceError(f"GitHub: risorsa non trovata ({path.split('?')[0]})")
        if code >= 400:
            raise SourceError(f"GitHub ha risposto HTTP {code}")
        try:
            return resp.json()
        except ValueError:
            raise SourceError("Risposta GitHub non valida") from None

    # ---- logica -------------------------------------------------------------------------------
    def find_org(self, target: Target) -> str:
        if target.github_org:
            return target.github_org
        for cand in org_candidates(target.company, target.domain):
            target.check_cancel()
            org = self._api(f"/orgs/{cand}", missing_ok=True)
            if not org:
                continue
            blog = (org.get("blog") or "").lower()
            if target.domain in blog or email_in_domain(org.get("email") or "", target.domain):
                return org["login"]
        raise SourceError("Organizzazione GitHub non trovata: indicala nel profilo azienda")

    def search(self, target: Target) -> list[Person]:
        has_token = "Authorization" in self._headers()
        max_members = int(os.environ.get("OSINT_GITHUB_MAX_MEMBERS", "100" if has_token else "30"))
        max_repos = int(os.environ.get("OSINT_GITHUB_MAX_REPOS", "5"))
        org = self.find_org(target)
        found: dict[str, Person] = {}

        target.progress(f"org {org}: membri pubblici")
        members = self._api(f"/orgs/{org}/public_members", {"per_page": min(max_members, 100)}) or []
        for i, m in enumerate(members[:max_members], 1):
            target.check_cancel()
            target.progress(f"org {org}: profilo {i}/{min(len(members), max_members)}")
            user = self._api(f"/users/{m['login']}", missing_ok=True) or {}
            name = split_name(user.get("name") or "")
            if not name:
                continue
            email = user.get("email") or ""
            p = Person(name[0], name[1], role="", source=self.name, url=user.get("html_url", ""),
                       confidence=0.6, email=email if email_in_domain(email, target.domain) else "")
            found[p.full_name.lower()] = p

        target.check_cancel()
        repos = self._api(f"/orgs/{org}/repos", {"type": "public", "sort": "pushed", "per_page": max_repos}) or []
        for i, repo in enumerate(repos[:max_repos], 1):
            target.check_cancel()
            target.progress(f"org {org}: commit repo {i}/{min(len(repos), max_repos)}")
            commits = self._api(f"/repos/{org}/{repo['name']}/commits", {"per_page": 100},
                                missing_ok=True) or []
            for c in commits if isinstance(commits, list) else []:
                author = (c.get("commit") or {}).get("author") or {}
                email = author.get("email") or ""
                name = split_name(author.get("name") or "")
                if not name or not email_in_domain(email, target.domain):
                    continue
                key = f"{name[0]} {name[1]}".lower()
                prev = found.get(key)
                found[key] = Person(name[0], name[1], role=prev.role if prev else "", source=self.name,
                                    url=prev.url if prev else repo.get("html_url", ""),
                                    confidence=0.7, email=email.lower())
        return list(found.values())
