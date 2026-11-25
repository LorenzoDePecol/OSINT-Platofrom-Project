"""Validazione email, dalla verifica piu' economica alla piu' invasiva.

1. Sintassi (regex).
2. Record MX del dominio (dnspython): senza MX il dominio non riceve posta.
3. Probe SMTP: si apre UNA connessione verso l'MX e si chiede `RCPT TO` per ogni indirizzo SENZA inviare
   alcun messaggio (la sessione termina con QUIT prima di DATA).
   - Catch-all: prima si prova un indirizzo casuale; se viene accettato il server accetta tutto e i risultati
     positivi diventano `catch-all` (incerti).
   - Esiti: valid / invalid / catch-all / unverifiable (porta 25 filtrata, greylisting 4xx, blocchi 554...).
   - Limiti e cautele: la porta 25 in uscita e' spesso bloccata da ISP e reti universitarie; probe ripetuti
     possono far finire l'IP in blacklist. Per questo il probe e' opt-in, limitato (OSINT_SMTP_MAX, default 50
     indirizzi) e rallentato (OSINT_SMTP_DELAY, default 1 s tra un RCPT e l'altro).
   - Domini riservati (RFC 2606: .example, .test, .invalid, .localhost): il probe e' SIMULATO, cosi' la demo con
     un'azienda fittizia mostra tutto il flusso senza contattare nessun server.
Variabili: OSINT_SMTP_HELO (nome annunciato, default FQDN della macchina), OSINT_SMTP_FROM (default mittente
nullo `<>`), OSINT_SMTP_TIMEOUT (default 10 s).
"""
from __future__ import annotations

import os
import re
import secrets
import smtplib
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass

import dns.exception
import dns.resolver

_SYNTAX = re.compile(r"^[a-z0-9._%+-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$")
RESERVED_TLDS = (".example", ".test", ".invalid", ".localhost")
STATUSES = ("valid", "invalid", "catch-all", "unverifiable")
RSET_EVERY = 20  # alcuni server limitano i destinatari per transazione


def valid_syntax(email: str) -> bool:
    return bool(_SYNTAX.match(email.lower()))


def has_mx(domain: str, timeout: float = 5.0) -> bool:
    if is_reserved(domain):
        return True  # simulato: vedi probe SMTP
    try:
        dns.resolver.resolve(domain, "MX", lifetime=timeout)
        return True
    except (dns.exception.DNSException, OSError):
        return False


def is_reserved(domain: str) -> bool:
    d = domain.lower().rstrip(".")
    return any(d.endswith(t) or d == t[1:] for t in RESERVED_TLDS)


def mx_hosts(domain: str, timeout: float = 5.0) -> list[str]:
    """Host MX in ordine di preferenza ([] se nessuno)."""
    try:
        answers = dns.resolver.resolve(domain, "MX", lifetime=timeout)
    except (dns.exception.DNSException, OSError):
        return []
    recs = sorted(answers, key=lambda r: r.preference)
    return [str(r.exchange).rstrip(".") for r in recs if str(r.exchange) not in (".", "")]


@dataclass(frozen=True)
class ProbeResult:
    status: str  # uno di STATUSES
    detail: str


class DemoSmtp:
    """Server SMTP simulato per i domini riservati: accetta solo indirizzi `nome.cognome`, rifiuta il resto."""

    def __init__(self, host: str, port: int = 25, timeout: float | None = None, local_hostname: str | None = None):
        self.host = host

    def ehlo_or_helo_if_needed(self) -> None:
        return None

    def mail(self, sender: str) -> tuple[int, bytes]:
        return 250, b"2.1.0 Ok (simulato)"

    def rcpt(self, addr: str) -> tuple[int, bytes]:
        local = addr.partition("@")[0]
        if re.fullmatch(r"[a-z]+\.[a-z]+", local):
            return 250, b"2.1.5 Ok (simulato)"
        return 550, b"5.1.1 User unknown (simulato)"

    def rset(self) -> None:
        return None

    def quit(self) -> None:
        return None


def classify(code: int, message: bytes | str, catch_all: bool) -> ProbeResult:
    msg = message.decode(errors="replace") if isinstance(message, bytes) else str(message)
    msg = f"{code} {msg}".strip()[:200]
    if code in (250, 251):
        return ProbeResult("catch-all" if catch_all else "valid", msg)
    if code in (550, 551, 553):
        return ProbeResult("invalid", msg)
    if 400 <= code < 500:
        return ProbeResult("unverifiable", f"risposta temporanea (greylisting/limite): {msg}")
    return ProbeResult("unverifiable", msg)


def smtp_probe(
    domain: str,
    addresses: list[str],
    *,
    smtp_factory: Callable | None = None,
    resolve_mx: Callable[[str], list[str]] = mx_hosts,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, ProbeResult]:
    """Verifica `addresses` (tutti dello stesso dominio) con RCPT TO. Non invia mai messaggi."""
    if not addresses:
        return {}
    delay = float(os.environ.get("OSINT_SMTP_DELAY", "1"))
    timeout = float(os.environ.get("OSINT_SMTP_TIMEOUT", "10"))
    helo = os.environ.get("OSINT_SMTP_HELO") or socket.getfqdn()
    sender = os.environ.get("OSINT_SMTP_FROM", "")
    retries = max(0, int(os.environ.get("OSINT_SMTP_RETRY", "1")))  # ritentativi sugli esiti 4xx (greylisting)
    retry_delay = float(os.environ.get("OSINT_SMTP_RETRY_DELAY", "5"))

    def every(status: str, detail: str) -> dict[str, ProbeResult]:
        return {a: ProbeResult(status, detail) for a in addresses}

    if is_reserved(domain) and smtp_factory is None:
        smtp_factory, hosts, delay = DemoSmtp, ["mx.demo.invalid"], 0.0  # simulato: nessuna pausa
    else:
        smtp_factory = smtp_factory or smtplib.SMTP
        hosts = resolve_mx(domain)
    if not hosts:
        return every("unverifiable", "nessun record MX: il dominio non riceve posta")

    # Failover tra gli MX in ordine di preferenza: se un host non si raggiunge o rifiuta il MAIL FROM si prova
    # il successivo (spesso l'MX secondario ha una verifica diversa). Si ferma al primo host che apre la sessione.
    reached = False
    detail = "porta 25 non raggiungibile (spesso bloccata da ISP o dalla rete)"
    for host in hosts[:3]:
        try:
            smtp = smtp_factory(host, 25, timeout=timeout, local_hostname=helo)
        except (OSError, smtplib.SMTPException):
            continue
        reached = True
        try:
            smtp.ehlo_or_helo_if_needed()
            code, _ = smtp.mail(sender)
            if code >= 400:
                detail = f"MAIL FROM rifiutato ({code})"
                continue  # prova l'MX successivo
            return _probe_rcpts(smtp, domain, addresses, sender, catch_probe=True,
                                delay=delay, sleep=sleep, retries=retries, retry_delay=retry_delay)
        except (OSError, smtplib.SMTPException) as e:
            detail = f"connessione interrotta dal server ({type(e).__name__})"
            continue  # l'MX ha chiuso durante l'handshake: prova il successivo
        finally:
            try:
                smtp.quit()
            except (OSError, smtplib.SMTPException):
                pass
    return every("unverifiable", detail if reached else
                 "porta 25 non raggiungibile (spesso bloccata da ISP o dalla rete)")


def _probe_rcpts(
    smtp,
    domain: str,
    addresses: list[str],
    sender: str,
    *,
    catch_probe: bool,
    delay: float,
    sleep: Callable[[float], None],
    retries: int,
    retry_delay: float,
) -> dict[str, ProbeResult]:
    """Esegue i RCPT TO su una sessione gia' aperta (MAIL FROM accettato). Rileva il catch-all, verifica ogni
    indirizzo e **ritenta** quelli con risposta temporanea 4xx (greylisting) fino a `retries` volte: molti server
    restituiscono un 451 alla prima richiesta e l'esito definitivo solo poco dopo, cosi' meno indirizzi restano
    'non verificabili'."""
    results: dict[str, ProbeResult] = {}
    temp: list[str] = []  # indirizzi con esito temporaneo 4xx da ritentare
    catch_all = False
    try:
        if catch_probe:
            code, _ = smtp.rcpt(f"osint-check-{secrets.token_hex(6)}@{domain}")
            catch_all = code in (250, 251)
        for i, addr in enumerate(addresses):
            if i:
                sleep(delay)
                if i % RSET_EVERY == 0:
                    smtp.rset()
                    smtp.mail(sender)
            code, msg = smtp.rcpt(addr)
            results[addr] = classify(code, msg, catch_all)
            if 400 <= code < 500:
                temp.append(addr)
        for _ in range(retries):
            if not temp:
                break
            sleep(retry_delay)
            smtp.rset()
            smtp.mail(sender)
            still: list[str] = []
            for j, addr in enumerate(temp):
                if j:
                    sleep(delay)
                code, msg = smtp.rcpt(addr)
                results[addr] = classify(code, msg, catch_all)
                if 400 <= code < 500:
                    still.append(addr)
            temp = still
    except (OSError, smtplib.SMTPException) as e:
        detail = f"connessione interrotta dal server ({type(e).__name__})"
        results.update({a: ProbeResult("unverifiable", detail) for a in addresses if a not in results})
    return results
