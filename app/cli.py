"""Interfaccia a riga di comando (Kali / Linux / macOS / Windows), in stile Sherlock.

    ./osint scan acme.it --auth "contratto 2026/14"       # ricerca, risultati nel terminale
    ./osint scan acme.it --auth "..." --preset tutte -o acme.txt --json acme.json
    ./osint sources                                        # fonti disponibili
    ./osint jobs                                           # ricerche gia' fatte
    ./osint show 12                                        # risultati di una ricerca passata
    ./osint web                                            # avvia l'interfaccia web (http://127.0.0.1:8000)

Usa la stessa pipeline dell'interfaccia web (fonti, deduplica, punteggio, analisi, registro delle attivita',
conservazione dei dati): ogni ricerca diventa un job nel database locale e si apre anche dal browser.
L'autorizzazione scritta e' obbligatoria come nell'interfaccia web (--auth con il riferimento).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from pathlib import Path

PRESETS = {"passive": "Solo passive", "tutte": "Tutte", "all": "Tutte", "nokeys": "Senza chiavi",
           "senza-chiavi": "Senza chiavi", "demo": "Demo"}
SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


# ---- colori (ANSI, nessuna dipendenza) ------------------------------------------------------------------------

class Style:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def _c(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def green(self, t): return self._c("1;32", t)   # noqa: E704
    def red(self, t): return self._c("1;31", t)     # noqa: E704
    def yellow(self, t): return self._c("1;33", t)  # noqa: E704
    def cyan(self, t): return self._c("36", t)      # noqa: E704
    def dim(self, t): return self._c("2", t)        # noqa: E704
    def bold(self, t): return self._c("1", t)       # noqa: E704


def use_color(flag_no_color: bool, stream=sys.stdout) -> bool:
    if flag_no_color or os.environ.get("NO_COLOR"):
        return False
    if os.name == "nt":
        os.system("")  # abilita le sequenze ANSI nel terminale di Windows
    return hasattr(stream, "isatty") and stream.isatty()


BANNER = r"""
   ___  ____ ___ _   _ _____   ____  _       _    __
  / _ \/ ___|_ _| \ | |_   _| |  _ \| | __ _| |_ / _| ___  _ __ _ __ ___
 | | | \___ \| ||  \| | | |   | |_) | |/ _` | __| |_ / _ \| '__| '_ ` _ \
 | |_| |___) | || |\  | | |   |  __/| | (_| | |_|  _| (_) | |  | | | | | |
  \___/|____/___|_| \_| |_|   |_|   |_|\__,_|\__|_|  \___/|_|  |_| |_| |_|
            progetto didattico - solo uso autorizzato
"""


# ---- selezione delle fonti --------------------------------------------------------------------------------

def choose_sources(domain: str, sources: str | None, preset: str) -> list[str]:
    from . import sourcesets
    from .sources import REGISTRY

    if sources:
        names = [s.strip() for s in sources.split(",") if s.strip()]
        unknown = [n for n in names if n not in REGISTRY]
        if unknown:
            raise SystemExit(f"Fonti sconosciute: {', '.join(unknown)} (vedi: osint sources)")
        return names
    wanted = PRESETS.get(preset.lower())
    if not wanted:
        raise SystemExit(f"Preset sconosciuto: {preset} (passive, tutte, nokeys, demo)")
    for p in sourcesets.builtin_presets(domain):
        if p["name"] == wanted:
            return p["sources"]
    raise SystemExit(f"Il preset {preset} non e' disponibile per {domain}")


def ensure_company(domain: str, name: str, website: str, auth: str):
    """Profilo per il dominio: lo crea, oppure aggiorna l'autorizzazione con il riferimento indicato."""
    from . import audit, companies

    domain = companies.normalize_domain(domain)
    found = next((c for c in companies.list_companies() if c["domain"] == domain), None)
    if found is None:
        cid = companies.create_company(name or domain, domain, website, "creato da riga di comando",
                                       authorized=True, auth_note=auth)
        company = companies.get_company(cid)
        audit.log("company_created", company, f"da riga di comando; autorizzazione confermata ({auth})")
        return company
    if not found["authorized"] or found["auth_note"] != auth or (website and found["website"] != website):
        companies.update_company(found["id"], name or found["name"], domain, website or found["website"],
                                 found["notes"], True, auth, found["github_org"], found["email_pattern"]
                                 if found["email_pattern_source"] == "manual" else "")
        audit.log("company_updated", companies.get_company(found["id"]),
                  f"da riga di comando; autorizzazione confermata ({auth})")
    return companies.get_company(found["id"])


# ---- esecuzione con avanzamento ---------------------------------------------------------------------------

def run_with_progress(job_id: int, st: Style, verbose: bool, out=None) -> None:
    """Esegue il job in un thread e stampa lo stato di ogni fonte quando cambia. Ctrl+C annulla il job."""
    from . import jobs
    from .sources import REGISTRY

    out = out or sys.stdout  # letto adesso: chi reindirizza l'output (tee, test) deve vedere l'avanzamento
    worker = threading.Thread(target=jobs.run_job, args=(job_id,), daemon=True)
    worker.start()
    seen: dict[str, tuple] = {}
    try:
        while True:
            alive = worker.is_alive()
            for s in jobs.job_sources(job_id):
                state = (s["status"], s["note"] if verbose else "", s["error"])
                if seen.get(s["source"]) == state:
                    continue
                seen[s["source"]] = state
                label = REGISTRY[s["source"]].label if s["source"] in REGISTRY else s["source"]
                print_source(s, label, st, out)
            if not alive:
                break
            time.sleep(0.4)
    except KeyboardInterrupt:
        print(st.yellow("\n[!] Annullamento richiesto: attendo la chiusura delle fonti..."), file=out)
        jobs.request_cancel(job_id)
        worker.join(timeout=15)


def print_source(s, label: str, st: Style, out=None) -> None:
    out = out or sys.stdout
    status = s["status"]
    if status == "running":
        note = f" {st.dim(s['note'])}" if s["note"] else ""
        print(f"{st.cyan('[*]')} {label}: in corso{note}", file=out)
    elif status == "done":
        extra = f" {st.dim('(' + s['note'] + ')')}" if s["note"] else ""
        print(f"{st.green('[+]')} {label}: {s['found']} persone{extra}", file=out)
    elif status == "failed":
        print(f"{st.red('[-]')} {label}: {s['error'] or 'non riuscita'}", file=out)
    elif status in ("cancelled", "skipped"):
        print(f"{st.yellow('[!]')} {label}: {'annullata' if status == 'cancelled' else 'saltata'}", file=out)


# ---- stampa dei risultati -----------------------------------------------------------------------------------

def collect(job_id: int) -> dict:
    from . import companies, files, jobs

    job = jobs.get_job(job_id)
    if job is None:
        raise SystemExit(f"Job {job_id} non trovato")
    company = companies.get_company(job["company_id"])
    people = sorted(jobs.job_people(job_id), key=lambda p: -p["confidence"])
    findings = sorted(jobs.job_findings(job_id), key=lambda f: SEV_ORDER.get(f["severity"], 3))
    return {"job": job, "company": company, "people": people, "findings": findings,
            "files": files.list_files(job_id)}


def render(data: dict, st: Style, min_conf: float = 0.0, show_info: bool = True) -> list[str]:
    """Righe del riepilogo (senza colori se st e' disattivato): servono sia al terminale sia al file -o."""
    lines: list[str] = []
    people = [p for p in data["people"] if p["confidence"] >= min_conf]
    hidden = len(data["people"]) - len(people)
    lines.append("")
    lines.append(st.bold(f"=== Persone ({len(people)}" + (f", {hidden} sotto il {round(min_conf * 100)}%" if hidden
                                                            else "") + ") ==="))
    width = max([len(f"{p['first']} {p['last']}") for p in people] + [10])
    for p in people:
        conf = round(p["confidence"] * 100)
        mark = st.green("[+]") if conf >= 80 else st.yellow("[+]") if conf >= 55 else st.dim("[?]")
        name = f"{p['first']} {p['last']}".ljust(width)
        role = (p["role"] or "-")[:38].ljust(38)
        extra = f"  {p['email']}" if p["email"] else ""
        lines.append(f"{mark} {name}  {role}  {str(conf).rjust(3)}%  {p['url'] or p['source']}{extra}")
    if not people:
        lines.append(st.dim("    nessuna persona trovata"))

    findings = [f for f in data["findings"] if show_info or f["severity"] != "info"]
    if findings:
        lines.append("")
        lines.append(st.bold(f"=== Organizzazione ({len(findings)}) ==="))
        for f in findings:
            sev = f["severity"]
            tag = {"high": st.red("[!] ALTA "), "medium": st.yellow("[!] MEDIA"), "low": st.cyan("[~] BASSA"),
                   "info": st.dim("[i] info ")}.get(sev, "[i]")
            detail = f"  {st.dim(f['detail'][:110])}" if f["detail"] else ""
            lines.append(f"{tag} {f['title']}{detail}")

    if data["files"]:
        lines.append("")
        lines.append(st.bold(f"=== File ({len(data['files'])}) ==="))
        for f in data["files"]:
            lines.append(f"{st.cyan('[f]')} {f['title'] or f['url']}  {st.dim(f['url'])}")
    return lines


def summary_line(data: dict, st: Style) -> str:
    job = data["job"]
    sev = {k: sum(1 for f in data["findings"] if f["severity"] == k) for k in ("high", "medium")}
    return (f"{st.bold('[*]')} Job #{job['id']} {job['status']}: {len(data['people'])} persone, "
            f"{sev['high']} problemi gravi, {sev['medium']} medi. Nel browser: osint web, poi /jobs/{job['id']}")


def export_files(data: dict, txt: str | None, js: str | None, csv: str | None, st_plain: Style) -> list[str]:
    from . import audit, export

    company, job_id, written = dict(data["company"]), data["job"]["id"], []
    if txt:
        Path(txt).write_text("\n".join(render(data, st_plain)) + "\n" + summary_line(data, st_plain) + "\n",
                             encoding="utf-8")
        written.append(txt)
    people = export.job_data(job_id)
    if js:
        Path(js).write_text(export.to_json(company, people, f"job {job_id}",
                                           export.findings_data("id = ?", (job_id,)),
                                           export.files_data("id = ?", (job_id,))), encoding="utf-8")
        written.append(js)
    if csv:
        Path(csv).write_text("﻿" + export.to_csv(company, people), encoding="utf-8")
        written.append(csv)
    if written:  # i dati personali escono dallo strumento: si registra, come nell'interfaccia web
        audit.log("export", company, f"job {job_id}, da riga di comando: {', '.join(Path(w).suffix for w in written)}")
    return written


# ---- comandi --------------------------------------------------------------------------------------------------

def cmd_scan(args, st: Style) -> int:
    from . import audit, jobs

    if not args.auth or len(args.auth.strip()) < 3:
        print(st.red("[-] Serve l'autorizzazione scritta dell'azienda: --auth \"riferimento\" "
                     "(es. numero di contratto o email di autorizzazione)."), file=sys.stderr)
        print("    Uso consentito solo su aziende proprie, fittizie o con autorizzazione scritta.", file=sys.stderr)
        return 2
    if args.searxng:
        os.environ["OSINT_SEARXNG_URL"] = args.searxng
    names = choose_sources(args.domain, args.sources, args.preset)
    company = ensure_company(args.domain, args.company or "", args.website or "", args.auth.strip())
    if not args.quiet:
        print(st.cyan(BANNER))
    print(f"{st.bold('[*]')} Obiettivo: {company['name']} ({company['domain']})  "
          f"{st.dim('autorizzazione: ' + company['auth_note'])}")
    print(f"{st.bold('[*]')} Fonti ({len(names)}): {', '.join(names)}")
    job_id = jobs.create_job(company["id"], names)
    audit.log("job_started", company, f"job {job_id} da riga di comando; fonti: {', '.join(names)}; "
                                      f"autorizzazione confermata ({company['auth_note']})")
    run_with_progress(job_id, st, args.verbose)
    data = collect(job_id)
    for line in render(data, st, args.min_confidence, not args.no_info):
        print(line)
    print()
    print(summary_line(data, st))
    for path in export_files(data, args.output, args.json, args.csv, Style(False)):
        print(f"{st.bold('[*]')} Salvato: {path}")
    return 0 if data["job"]["status"] == "done" else 1


def cmd_show(args, st: Style) -> int:
    data = collect(args.job_id)
    print(f"{st.bold('[*]')} {data['company']['name']} ({data['company']['domain']}) - job #{args.job_id}, "
          f"fonti: {data['job']['sources']}")
    for line in render(data, st, args.min_confidence, not args.no_info):
        print(line)
    print()
    print(summary_line(data, st))
    for path in export_files(data, args.output, args.json, args.csv, Style(False)):
        print(f"{st.bold('[*]')} Salvato: {path}")
    return 0


def cmd_jobs(args, st: Style) -> int:
    from . import companies, jobs

    rows = []
    for c in companies.list_companies():
        if args.domain and c["domain"] != companies.normalize_domain(args.domain):
            continue
        for j in jobs.list_jobs(c["id"]):
            rows.append((j["id"], c["domain"], j["status"], j["found"], j["created_at"], j["sources"]))
    if not rows:
        print(st.dim("Nessuna ricerca salvata."))
    for r in sorted(rows, reverse=True):
        print(f"#{str(r[0]).ljust(4)} {r[1].ljust(28)} {r[2].ljust(9)} {str(r[3]).rjust(4)} persone  "
              f"{r[4]}  {st.dim(r[5])}")
    return 0


def cmd_sources(args, st: Style) -> int:
    from . import sourcesets

    domain = args.domain or "esempio.it"
    groups = dict(sourcesets.GROUPS)
    for s in sourcesets.available(domain):
        state = st.red(f"  ({s['missing']})") if s["missing"] else ""
        print(f"{s['name'].ljust(15)} {st.dim(groups[s['group']].split(':')[0].ljust(8))} {s['label']}{state}")
    print()
    print("Preset: " + ", ".join(f"{p['name']} ({len(p['sources'])})" for p in sourcesets.builtin_presets(domain)))
    return 0


def cmd_web(args, st: Style) -> int:
    import uvicorn

    print(f"{st.bold('[*]')} Interfaccia web su http://{args.host}:{args.port}  (Ctrl+C per fermare)")
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(st.yellow("[!] In ascolto oltre localhost: l'app non ha autenticazione, chiunque in rete puo' usarla."))
    uvicorn.run("app.main:app", host=args.host, port=args.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="osint", description="OSINT Platform - enumerazione dipendenti ed esposizione "
                                "di un'azienda da fonti pubbliche (solo con autorizzazione).")
    p.add_argument("--no-color", action="store_true", help="niente colori (anche con NO_COLOR=1)")
    sub = p.add_subparsers(dest="command", required=True)

    def outputs(sp):
        sp.add_argument("-o", "--output", metavar="FILE.txt", help="salva il riepilogo in un file di testo")
        sp.add_argument("--json", metavar="FILE.json", help="esporta tutto in JSON (persone, informazioni, file)")
        sp.add_argument("--csv", metavar="FILE.csv", help="esporta persone ed email in CSV")
        sp.add_argument("--min-confidence", type=float, default=0.0, metavar="0-1",
                        help="mostra solo le persone con confidenza almeno pari (es. 0.55)")
        sp.add_argument("--no-info", action="store_true", help="nasconde le informazioni di sola gravita' info")

    sc = sub.add_parser("scan", help="nuova ricerca su un dominio")
    sc.add_argument("domain", help="dominio dell'azienda, es. acme.it")
    sc.add_argument("--auth", required=False, metavar="RIF",
                    help="riferimento dell'autorizzazione scritta (obbligatorio)")
    sc.add_argument("-c", "--company", metavar="NOME", help="nome dell'azienda (default: il dominio)")
    sc.add_argument("-w", "--website", metavar="URL", help="sito, se diverso da https://dominio")
    sc.add_argument("-s", "--sources", metavar="A,B", help="fonti separate da virgola (vedi: osint sources)")
    sc.add_argument("-p", "--preset", default="passive", help="passive (default), tutte, nokeys, demo")
    sc.add_argument("--searxng", metavar="URL", help="istanza SearXNG per i dork, es. http://127.0.0.1:8888")
    sc.add_argument("-v", "--verbose", action="store_true", help="mostra l'avanzamento dettagliato delle fonti")
    sc.add_argument("-q", "--quiet", action="store_true", help="senza banner")
    outputs(sc)
    sc.set_defaults(func=cmd_scan)

    sh = sub.add_parser("show", help="risultati di una ricerca gia' fatta")
    sh.add_argument("job_id", type=int)
    outputs(sh)
    sh.set_defaults(func=cmd_show)

    jb = sub.add_parser("jobs", help="elenco delle ricerche salvate")
    jb.add_argument("domain", nargs="?")
    jb.set_defaults(func=cmd_jobs)

    so = sub.add_parser("sources", help="fonti e preset disponibili")
    so.add_argument("domain", nargs="?", help="per vedere disponibilita' e preset di un dominio")
    so.set_defaults(func=cmd_sources)

    wb = sub.add_parser("web", help="avvia l'interfaccia web")
    wb.add_argument("--host", default="127.0.0.1")
    wb.add_argument("--port", type=int, default=8000)
    wb.set_defaults(func=cmd_web)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    st = Style(use_color(args.no_color))
    try:
        from . import jobs

        jobs.recover_interrupted()  # ricerche lasciate a meta' da un'interruzione precedente
        return args.func(args, st)
    except PermissionError as e:
        print(st.red(f"[-] {e}"), file=sys.stderr)
        return 2
    except (ValueError, json.JSONDecodeError) as e:
        print(st.red(f"[-] {e}"), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
