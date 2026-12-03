from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from html import escape
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlencode, urlparse

from fastapi import BackgroundTasks, FastAPI, Form, HTTPException, Request
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import (
    apikeys,
    audit,
    companies,
    compare,
    emailgen,
    emails,
    engines,
    export,
    files,
    jobs,
    ner,
    overview,
    report,
    retention,
    scoring,
    settings,
    sourcesets,
    validator,
)
from .sources import REGISTRY

BASE = Path(__file__).parent


PURGE_EVERY = 3600  # secondi tra una pulizia automatica e l'altra (oltre ad avvio e fine di ogni job)


async def _purge_loop() -> None:
    while True:
        await asyncio.sleep(PURGE_EVERY)
        await asyncio.to_thread(retention.purge, "periodica")


@asynccontextmanager
async def lifespan(_: FastAPI):
    jobs.recover_interrupted()  # job rimasti attivi dopo un riavvio
    emails.recover_interrupted()  # verifiche SMTP rimaste a meta'
    retention.purge("avvio")  # soglie di conservazione (GDPR)
    task = asyncio.create_task(_purge_loop())
    yield
    task.cancel()


app = FastAPI(title="OSINT Platform", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")
templates.env.filters["conf_level"] = scoring.level
# stati al femminile: nell'interfaccia si parla di "ricerca" e di "fonte"
UI_STATUS = {"pending": "in attesa", "running": "in corso", "done": "completata",
             "failed": "non riuscita", "cancelled": "annullata", "skipped": "saltata"}
VIEW_SECTION = {"persone": "people", "email": "people", "org": "exposure", "file": "exposure"}


def _company_or_404(company_id: int):
    c = companies.get_company(company_id)
    if c is None:
        raise HTTPException(404, "Profilo azienda non trovato")
    return c


def _error(msg: str, status: int = 400) -> HTMLResponse:
    return HTMLResponse(f"<p class='err'>{escape(msg)}</p>", status_code=status)


def _engine_label(engine_id: str) -> str:
    spec = engines.SPEC_BY_ID.get(engine_id)
    return spec.label if spec else engines.Ddg.label


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/sw.js", include_in_schema=False)
def service_worker():
    return FileResponse(BASE / "static" / "sw.js", media_type="application/javascript")


# ---- profili azienda -------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    return templates.TemplateResponse(request, "home.html", {
        "totals": overview.totals(), "recent": overview.all_jobs(limit=5), "status_label": UI_STATUS})


@app.get("/companies", response_class=HTMLResponse)
def company_list(request: Request):
    return templates.TemplateResponse(request, "companies.html", {
        "companies": companies.list_companies(), "stats": overview.company_stats(),
        "msg": request.query_params.get("msg", "")})


# dichiarata prima di /companies/{company_id}
@app.get("/companies/new", response_class=HTMLResponse)
def new_company(request: Request):
    return templates.TemplateResponse(request, "company_new.html", {"patterns": list(emailgen.PATTERNS)})


@app.post("/companies", response_class=HTMLResponse)
def create_company(
    name: str = Form(...),
    domain: str = Form(...),
    website: str = Form(""),
    notes: str = Form(""),
    authorized: str = Form(None),
    auth_note: str = Form(""),
    github_org: str = Form(""),
    email_pattern: str = Form(""),
):
    try:
        cid = companies.create_company(name, domain, website, notes, bool(authorized), auth_note,
                                       github_org, email_pattern)
    except companies.ProfileError as e:
        return _error(str(e))
    audit.log("company_created", companies.get_company(cid), _auth_detail(bool(authorized), auth_note))
    # HX-Redirect: htmx porta l'utente alla nuova ricerca (o al profilo, se manca l'autorizzazione)
    return HTMLResponse("", headers={"HX-Redirect": f"/companies/{cid}"})


@app.get("/companies/{company_id}", response_class=HTMLResponse)
def company_detail(request: Request, company_id: int):
    c = _company_or_404(company_id)
    history = jobs.list_jobs(company_id)
    return templates.TemplateResponse(
        request, "company.html",
        {"c": c, "patterns": list(emailgen.PATTERNS), "msg": request.query_params.get("msg", ""),
         "jobs": [{**dict(j), "kind": overview.search_kind(j["sources"])} for j in history],
         "status_label": UI_STATUS},
    )


@app.get("/companies/{company_id}/search", response_class=HTMLResponse)
def new_search(request: Request, company_id: int):
    c = _company_or_404(company_id)
    history = jobs.list_jobs(company_id)
    presets = sourcesets.builtin_presets(c["domain"])
    return templates.TemplateResponse(
        request, "search.html",
        {"c": c, "engine_label": _engine_label(engines.active_engine_id()),
         "groups": sourcesets.GROUPS, "sources": sourcesets.available(c["domain"]),
         "presets": {p["name"]: p["sources"] for p in presets}, "user_presets": sourcesets.user_presets(),
         "selected": sourcesets.initial_selection(c["domain"], history[0]["sources"] if history else None)},
    )


@app.post("/companies/{company_id}/edit", response_class=HTMLResponse)
def edit_company(
    company_id: int,
    name: str = Form(...),
    domain: str = Form(...),
    website: str = Form(""),
    notes: str = Form(""),
    authorized: str = Form(None),
    auth_note: str = Form(""),
    github_org: str = Form(""),
    email_pattern: str = Form(""),
):
    before = _company_or_404(company_id)
    try:
        companies.update_company(company_id, name, domain, website, notes, bool(authorized), auth_note,
                                 github_org, email_pattern)
    except companies.ProfileError as e:
        return _error(str(e))
    if bool(before["authorized"]) != bool(authorized) or before["auth_note"] != auth_note.strip():
        audit.log("company_updated", companies.get_company(company_id),
                  _auth_detail(bool(authorized), auth_note))
    return HTMLResponse("", headers={"HX-Redirect": f"/companies/{company_id}"})


@app.post("/companies/{company_id}/delete")
def delete_company(company_id: int, force: bool = Form(False)):
    _company_or_404(company_id)
    try:
        retention.delete_company(company_id, force=force)
    except retention.RetentionError as e:
        return _error(str(e), 409)
    return RedirectResponse("/companies", status_code=303)


def _done(url: str, deleted: int, skipped: int) -> RedirectResponse:
    msg = f"Eliminati: {deleted}" + (f". Non eliminati (job in corso, annullali prima): {skipped}" if skipped else "")
    return RedirectResponse(f"{url}?{urlencode({'msg': msg})}", status_code=303)


@app.post("/companies/delete")
def delete_companies(company_ids: list[int] = Form(default=[]), force: bool = Form(False)):
    """Eliminazione multipla dalla dashboard. Con `force` anche i profili con job in corso (vengono annullati)."""
    deleted = skipped = 0
    for cid in company_ids:
        try:
            deleted += retention.delete_company(cid, force=force)
        except retention.RetentionError:
            skipped += 1
    return _done("/companies", deleted, skipped)


@app.post("/companies/{company_id}/jobs/delete")
def delete_jobs(company_id: int, job_ids: list[int] = Form(default=[]), force: bool = Form(False)):
    """Eliminazione multipla dallo storico di un profilo; solo job di quel profilo."""
    _company_or_404(company_id)
    own = {j["id"] for j in jobs.list_jobs(company_id)}
    deleted = skipped = 0
    for jid in job_ids:
        if jid not in own:
            continue
        try:
            deleted += retention.delete_job(jid, force=force)
        except retention.RetentionError:
            skipped += 1
    return _done(f"/companies/{company_id}", deleted, skipped)


@app.post("/companies/{company_id}/data/delete")
def delete_company_data(company_id: int):
    """Elimina job, persone ed email del profilo; il profilo resta."""
    _company_or_404(company_id)
    try:
        retention.delete_company_data(company_id)
    except retention.RetentionError as e:
        return _error(str(e), 409)
    return RedirectResponse(f"/companies/{company_id}", status_code=303)


def _auth_detail(authorized: bool, note: str) -> str:
    note = note.strip()
    return f"autorizzazione {'confermata' if authorized else 'NON confermata'}" + (f" ({note})" if note else "")


# ---- sezioni del menù --------------------------------------------------------------------------

@app.get("/searches", response_class=HTMLResponse)
def search_list(request: Request):
    return templates.TemplateResponse(request, "searches.html", {
        "jobs": overview.all_jobs(), "status_label": UI_STATUS, "msg": request.query_params.get("msg", "")})


@app.get("/searches/new", response_class=HTMLResponse)
def choose_company(request: Request):
    return templates.TemplateResponse(request, "search_choose.html", {"companies": companies.list_companies()})


@app.post("/searches/delete")
def delete_searches(job_ids: list[int] = Form(default=[]), force: bool = Form(False)):
    deleted = skipped = 0
    for jid in job_ids:
        if jobs.get_job(jid) is None:
            continue
        try:
            deleted += retention.delete_job(jid, force=force)
        except retention.RetentionError:
            skipped += 1
    return _done("/searches", deleted, skipped)


def _latest_results(request: Request, section: str, view: str):
    job_id = overview.latest_job_with(section)
    if job_id is None:
        return templates.TemplateResponse(request, "no_results.html", {"section": section})
    return RedirectResponse(f"/jobs/{job_id}?view={view}", status_code=303)


@app.get("/people", response_class=HTMLResponse)
def people_section(request: Request):
    return _latest_results(request, "people", "persone")


@app.get("/exposure", response_class=HTMLResponse)
def exposure_section(request: Request):
    return _latest_results(request, "exposure", "org")


@app.get("/reports", response_class=HTMLResponse)
def report_list(request: Request):
    return templates.TemplateResponse(request, "reports.html", {
        "companies": companies.list_companies(), "stats": overview.company_stats()})


# ---- job di ricerca ---------------------------------------------------------

def _job_or_404(job_id: int):
    j = jobs.get_job(job_id)
    if j is None:
        raise HTTPException(404, "Job non trovato")
    return j


def _compare_param(request: Request) -> int | None:
    """Ricerca scelta per il confronto, letta dalla pagina aperta (anche per i frammenti richiesti da htmx)."""
    url = request.headers.get("HX-Current-URL") or str(request.url)
    value = parse_qs(urlparse(url).query).get("compare", [""])[0]
    return int(value) if value.isdigit() else None


def _reason(request: Request) -> str:
    """Motivo scritto nella finestra di htmx (hx-prompt)."""
    value = request.headers.get("HX-Prompt", "")
    return unquote(value) if request.headers.get("HX-Prompt-URI-AutoEncoded") == "true" else value


def _job_context(job, compare_with: int | None = None) -> dict:
    company = companies.get_company(job["company_id"])
    return {
        "job": job,
        "c": company,
        "diff": None if job["status"] in jobs.ACTIVE else compare.build(job, compare_with),
        "default_formats": [company["email_pattern"]] if company and company["email_pattern"] else
                           list(emailgen.PATTERNS)[:2],
        "people": jobs.job_people(job["id"]),
        "findings": jobs.job_findings(job["id"]),
        "files": files.list_files(job["id"]),
        "file_msg": "",
        "max_mb": round(files.max_file_bytes() / 1048576),
        "severity_label": jobs.SEVERITY_LABEL,
        "finding_kind": jobs.FINDING_KIND,
        "file_kinds": jobs.FILE_KINDS,
        "job_sources": jobs.job_sources(job["id"]),
        "source_label": {n: sourcesets.title(n) for n in REGISTRY},
        "advice": report.RECOMMENDATIONS,
        "active": job["status"] in jobs.ACTIVE,
        "status_label": UI_STATUS,
        "patterns": list(emailgen.PATTERNS),
    }


def _sse(event: str, data: str) -> str:
    """Un messaggio Server-Sent Events; i dati su piu' righe vanno prefissati riga per riga."""
    lines = "\n".join(f"data: {line}" for line in data.splitlines() or [""])
    return f"event: {event}\n{lines}\n\n"


@app.post("/companies/{company_id}/jobs", response_class=HTMLResponse)
def create_job(company_id: int, background: BackgroundTasks, sources: list[str] = Form(default=[])):
    c = _company_or_404(company_id)
    if "demo" in sources and not sourcesets.demo_allowed(c["domain"]):
        return _error("La fonte demo (dati inventati) e' disponibile solo per i domini fittizi (.example, .test)")
    try:
        job_id = jobs.create_job(company_id, sources)
    except PermissionError as e:
        return _error(str(e), 403)
    except jobs.JobError as e:
        return _error(str(e))
    audit.log("job_started", c, f"job {job_id}; fonti: {', '.join(dict.fromkeys(sources))}; "
                                + _auth_detail(bool(c["authorized"]), c["auth_note"]))
    background.add_task(jobs.run_job, job_id)
    return HTMLResponse("", headers={"HX-Redirect": f"/jobs/{job_id}"})


# ---- preset delle fonti ----------------------------------------------------------------------

@app.post("/source-presets", response_class=HTMLResponse)
def save_source_preset(preset_name: str = Form(""), sources: list[str] = Form(default=[])):
    try:
        sourcesets.save_preset(preset_name, sources)
    except sourcesets.PresetError as e:
        return _error(str(e))
    return _refresh()


@app.post("/source-presets/delete", response_class=HTMLResponse)
def delete_source_preset(preset_name: str = Form(...)):
    if not sourcesets.delete_preset(preset_name):
        raise HTTPException(404, "Preset non trovato")
    return _refresh()


@app.get("/jobs/{job_id}", response_class=HTMLResponse)
def job_detail(request: Request, job_id: int, view: str = ""):
    job = _job_or_404(job_id)
    ctx = _job_context(job, _compare_param(request))
    view = view if view in VIEW_SECTION else ""
    ctx.update(view=view, section=VIEW_SECTION.get(view, "searches"), all_jobs=overview.all_jobs())
    ctx.update(emails=emails.job_emails(job_id), msg="", checking=emails.checking(job_id),
               state_label=emails.STATE_LABEL, smtp_label=emails.SMTP_LABEL, smtp_max=emails.smtp_max(),
               reliability=emails.reliability(job_id), grav_checking=emails.grav_checking(job_id),
               grav_max=emails.gravatar_max(),
               reserved=validator.is_reserved(ctx["c"]["domain"]))
    return templates.TemplateResponse(request, "job.html", ctx)


@app.get("/jobs/{job_id}/body", response_class=HTMLResponse)
def job_body(request: Request, job_id: int):
    """Frammento della pagina del job (usato anche come ripiego se il browser non supporta SSE)."""
    return templates.TemplateResponse(request, "_job_body.html", _job_context(_job_or_404(job_id)))


@app.get("/jobs/{job_id}/events")
async def job_events(request: Request, job_id: int):
    """Progresso in tempo reale: invia il frammento `_job_body.html` a ogni cambiamento, poi `end`."""
    _job_or_404(job_id)
    body = templates.get_template("_job_body.html")

    def render() -> tuple[tuple, str | None, bool]:
        job = jobs.get_job(job_id)
        if job is None:
            return (), None, True
        return jobs.snapshot(job_id), body.render(_job_context(job)), job["status"] not in jobs.ACTIVE

    async def stream():
        last = None
        while not await request.is_disconnected():
            sig, html, finished = await asyncio.to_thread(render)
            if html is not None and sig != last:
                last = sig
                yield _sse("body", html)
            if finished:
                yield _sse("end", "")
                return
            await asyncio.sleep(0.5)

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ---- informazioni e persone escluse dal report -------------------------------------------------

@app.post("/findings/{finding_id}/exclude", response_class=HTMLResponse)
def exclude_finding(request: Request, finding_id: int, excluded: bool = Form(...)):
    f = jobs.get_finding(finding_id)
    if f is None:
        raise HTTPException(404, "Informazione non trovata")
    jobs.set_finding_excluded(finding_id, excluded, _reason(request))
    job = _job_or_404(f["job_id"])
    # nel registro solo il tipo: titolo, dettaglio e motivo possono contenere dati personali
    audit.log("finding_excluded" if excluded else "finding_included", companies.get_company(job["company_id"]),
              f"job {job['id']}, tipo {f['kind']}")
    ctx = _job_context(job, _compare_param(request))
    ctx["f"] = jobs.get_finding(finding_id)
    return templates.TemplateResponse(request, "_finding.html", ctx)


@app.post("/people/{person_id}/exclude", response_class=HTMLResponse)
def exclude_person(request: Request, person_id: int, excluded: bool = Form(...)):
    person = jobs.get_person(person_id)
    if person is None:
        raise HTTPException(404, "Persona non trovata")
    job = _job_or_404(person["job_id"])
    if job["status"] in jobs.ACTIVE:
        return _error("Attendi la fine della ricerca", 409)
    jobs.set_person_excluded(person_id, excluded, _reason(request))
    audit.log("person_excluded" if excluded else "person_included", companies.get_company(job["company_id"]),
              f"job {job['id']}")
    ctx = _job_context(job, _compare_param(request))
    ctx["p"] = jobs.get_person(person_id)
    return templates.TemplateResponse(request, "_person_row.html", ctx)


# ---- file trovati: scarico su richiesta e anteprima sicura ------------------------------------------------

def _file_or_404(file_id: int):
    row = files.get_file(file_id)
    if row is None:
        raise HTTPException(404, "File non trovato")
    return row


def _files_fragment(request: Request, job_id: int, msg: str = "") -> HTMLResponse:
    job = _job_or_404(job_id)
    ctx = _job_context(job, _compare_param(request))
    ctx["file_msg"] = msg
    return templates.TemplateResponse(request, "_files.html", ctx)


@app.post("/files/{file_id}/fetch", response_class=HTMLResponse)
def fetch_file(request: Request, file_id: int):
    """Scarica UN file, su richiesta esplicita dell'utente."""
    row = _file_or_404(file_id)
    try:
        files.fetch(file_id)
        msg = ""
    except files.FileError as e:
        msg = str(e)
    return _files_fragment(request, row["job_id"], msg)


@app.post("/jobs/{job_id}/files/fetch", response_class=HTMLResponse)
def fetch_job_files(request: Request, job_id: int, file_ids: list[int] = Form(default=[])):
    """Scarica i file selezionati (al massimo 20 alla volta), uno dopo l'altro."""
    _job_or_404(job_id)
    own = {f["id"]: f for f in files.list_files(job_id)}
    ok, failed = 0, 0
    for fid in file_ids[:20]:
        if fid not in own or own[fid]["status"] == "downloaded":
            continue
        try:
            files.fetch(fid)
            ok += 1
        except files.FileError:
            failed += 1
    msg = f"Scaricati: {ok}" + (f". Non scaricati: {failed} (vedi il motivo nella riga)" if failed else "")
    if len(file_ids) > 20:
        msg += ". Selezione limitata a 20 file per volta"
    return _files_fragment(request, job_id, msg)


@app.post("/files/{file_id}/delete", response_class=HTMLResponse)
def delete_file_copy(request: Request, file_id: int):
    row = _file_or_404(file_id)
    files.delete_file(file_id)
    return _files_fragment(request, row["job_id"], "Copia locale eliminata")


@app.get("/files/{file_id}", response_class=HTMLResponse)
def view_file(request: Request, file_id: int):
    row = _file_or_404(file_id)
    job = _job_or_404(row["job_id"])
    return templates.TemplateResponse(request, "file.html", {
        "f": row, "job": job, "c": companies.get_company(job["company_id"]), "name": files.display_name(row),
        "p": files.preview(row), "severity_label": jobs.SEVERITY_LABEL})


_FILE_HEADERS = {"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
                 "Content-Security-Policy": "default-src 'none'; sandbox"}


@app.get("/files/{file_id}/raw")
def raw_file(file_id: int):
    """Solo immagini riconosciute dai primi byte (PNG, JPEG, GIF, WebP); mai HTML ne' SVG."""
    row = _file_or_404(file_id)
    path = files.path_for(row["job_id"], file_id)
    if row["status"] != "downloaded" or not files.is_image(row["kind"]) or not path.exists():
        raise HTTPException(404, "Nessuna immagine da mostrare")
    return FileResponse(path, media_type=files.IMAGE_TYPES[row["kind"]], headers=_FILE_HEADERS,
                        content_disposition_type="inline")


@app.get("/files/{file_id}/download")
def download_file(file_id: int):
    """Salva sul PC: sempre come download generico, mai interpretato dal browser."""
    row = _file_or_404(file_id)
    path = files.path_for(row["job_id"], file_id)
    if row["status"] != "downloaded" or not path.exists():
        raise HTTPException(404, "File non scaricato")
    job = _job_or_404(row["job_id"])
    audit.log("file_saved", companies.get_company(job["company_id"]),
              f"job {row['job_id']}, file {file_id}, {row['size']} byte")
    return FileResponse(path, media_type="application/octet-stream", filename=files.display_name(row),
                        headers=_FILE_HEADERS)


@app.post("/jobs/{job_id}/cancel")
def cancel_job(job_id: int):
    _job_or_404(job_id)
    jobs.request_cancel(job_id)
    return RedirectResponse(f"/jobs/{job_id}", status_code=303)


@app.post("/jobs/{job_id}/delete")
def delete_job(job_id: int, force: bool = Form(False)):
    job = _job_or_404(job_id)
    try:
        retention.delete_job(job_id, force=force)
    except retention.RetentionError as e:
        return _error(str(e), 409)
    return RedirectResponse(f"/companies/{job['company_id']}", status_code=303)


@app.post("/jobs/{job_id}/rerun")
def rerun_job(job_id: int, background: BackgroundTasks):
    _job_or_404(job_id)
    try:
        new_id = jobs.rerun(job_id)
    except PermissionError as e:
        raise HTTPException(403, str(e)) from e
    except jobs.JobError as e:
        raise HTTPException(400, str(e)) from e
    background.add_task(jobs.run_job, new_id)
    return RedirectResponse(f"/jobs/{new_id}", status_code=303)


# ---- email candidate (task C) e verifica SMTP (task 6) -------------------------------------------

def _emails_fragment(request: Request, job, msg: str = "", status_code: int = 200) -> HTMLResponse:
    company = companies.get_company(job["company_id"])
    return templates.TemplateResponse(request, "_emails.html", {
        "job": job, "c": company, "emails": emails.job_emails(job["id"]), "msg": msg,
        "checking": emails.checking(job["id"]), "state_label": emails.STATE_LABEL,
        "smtp_label": emails.SMTP_LABEL, "smtp_max": emails.smtp_max(),
        "reliability": emails.reliability(job["id"]), "grav_checking": emails.grav_checking(job["id"]),
        "grav_max": emails.gravatar_max(),
        "reserved": validator.is_reserved(company["domain"]) if company else False,
    }, status_code=status_code)


@app.get("/jobs/{job_id}/emails", response_class=HTMLResponse)
def job_emails(request: Request, job_id: int):
    return _emails_fragment(request, _job_or_404(job_id))


@app.post("/jobs/{job_id}/emails", response_class=HTMLResponse)
def generate_emails(
    request: Request,
    job_id: int,
    person_ids: list[int] = Form(default=[]),
    formats: list[str] = Form(default=[]),
    check_mx: str = Form(None),
    variants: str = Form(None),
):
    job = _job_or_404(job_id)
    if job["status"] in jobs.ACTIVE:
        return _error("Attendi la fine del job")
    try:
        n = emails.generate_for_job(job_id, person_ids, formats, bool(check_mx), bool(variants))
    except emails.EmailError as e:
        return _error(str(e))
    audit.log("emails_generated", companies.get_company(job["company_id"]),
              f"job {job_id}: {n} email, formati {', '.join(formats) or '-'}" + (", con varianti" if variants else ""))
    return _emails_fragment(request, job, f"{n} nuove email candidate.")


@app.post("/emails/{email_id}/state", response_class=HTMLResponse)
def email_state(request: Request, email_id: int, state: str = Form(...)):
    e = emails.get_email(email_id)
    if e is None:
        raise HTTPException(404, "Email non trovata")
    try:
        emails.set_state(email_id, state)
    except emails.EmailError as err:
        return _error(str(err))
    return _emails_fragment(request, jobs.get_job(e["job_id"]))


@app.post("/jobs/{job_id}/emails/verify", response_class=HTMLResponse)
def verify_emails(request: Request, job_id: int, background: BackgroundTasks):
    """Probe SMTP (opt-in): RCPT TO senza inviare messaggi, in background."""
    job = _job_or_404(job_id)
    company = companies.get_company(job["company_id"])
    if not company or not company["authorized"]:
        return _error("Il profilo non risulta autorizzato", 403)
    try:
        ids = emails.start_smtp_check(job_id)
    except emails.EmailError as e:
        return _error(str(e))
    audit.log("smtp_probe", company, f"job {job_id}: {len(ids)} indirizzi")
    background.add_task(emails.run_smtp_check, job_id, ids)
    return _emails_fragment(request, job, f"Verifica SMTP avviata su {len(ids)} indirizzi.")


@app.post("/jobs/{job_id}/emails/gravatar", response_class=HTMLResponse)
def gravatar_emails(request: Request, job_id: int, background: BackgroundTasks):
    """Segnale passivo Gravatar (opt-in): una richiesta a Gravatar per indirizzo, in background."""
    job = _job_or_404(job_id)
    company = companies.get_company(job["company_id"])
    try:
        ids = emails.start_gravatar_check(job_id)
    except emails.EmailError as e:
        return _error(str(e))
    audit.log("gravatar_check", company, f"job {job_id}: {len(ids)} indirizzi")
    background.add_task(emails.run_gravatar_check, job_id, ids)
    return _emails_fragment(request, job, f"Controllo Gravatar avviato su {len(ids)} indirizzi.")


# ---- export (task 8) ---------------------------------------------------------------------------

def _export(company, people, fmt: str, name: str, scope: str, findings: list[dict] | None = None,
            files: list[dict] | None = None) -> Response:
    if fmt in ("json", "csv"):  # l'esportazione porta i dati personali fuori dallo strumento: si registra
        audit.log("export", company, f"{scope}, {fmt}, {len(people)} persone")
    if fmt == "json":
        body, media = export.to_json(company, people, scope, findings, files), "application/json"
    elif fmt == "csv":
        body, media = "\ufeff" + export.to_csv(company, people), "text/csv; charset=utf-8"  # BOM per Excel
    else:
        raise HTTPException(404, "Formato non supportato")
    return Response(body, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="{name}.{fmt}"'})


@app.get("/jobs/{job_id}/export.{fmt}")
def export_job(job_id: int, fmt: str, all: bool = False):  # ?all=1 include le email scartate
    c = companies.get_company(_job_or_404(job_id)["company_id"])
    people = export.job_data(job_id, include_discarded=all)
    return _export(dict(c), people, fmt, f"osint-{c['domain']}-job{job_id}", f"job {job_id}",
                   export.findings_data("id = ?", (job_id,), all), export.files_data("id = ?", (job_id,)))


def _report(request: Request, company_id: int, job_id: int | None, nomi: bool) -> HTMLResponse:
    r = report.build(company_id, job_id, include_names=nomi)
    if r is None:
        raise HTTPException(404, "Profilo azienda non trovato")
    audit.log("export", r["company"], f"report ({r['scope']})" + (", con elenco nominativo" if nomi else ""))
    return templates.TemplateResponse(request, "report.html", {"r": r})


@app.get("/companies/{company_id}/report", response_class=HTMLResponse)
def company_report(request: Request, company_id: int, nomi: bool = False):
    return _report(request, company_id, None, nomi)


@app.get("/jobs/{job_id}/report", response_class=HTMLResponse)
def job_report(request: Request, job_id: int, nomi: bool = False):
    job = _job_or_404(job_id)
    return _report(request, job["company_id"], job_id, nomi)


@app.get("/companies/{company_id}/export.{fmt}")
def export_company(company_id: int, fmt: str, all: bool = False):
    c = _company_or_404(company_id)
    people = export.company_data(company_id, include_discarded=all)
    return _export(dict(c), people, fmt, f"osint-{c['domain']}", "profilo completo",
                   export.findings_data("company_id = ?", (company_id,), all),
                   export.files_data("company_id = ?", (company_id,)))


# ---- impostazioni: motori di ricerca API --------------------------------------------------------

def _refresh() -> HTMLResponse:
    return HTMLResponse("", headers={"HX-Refresh": "true"})


def _spec_or_404(engine_id: str) -> engines.EngineSpec:
    spec = engines.SPEC_BY_ID.get(engine_id)
    if spec is None:
        raise HTTPException(404, "Motore sconosciuto")
    return spec


@app.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request):
    cards = []
    for spec in engines.SPECS:
        creds = engines.credentials(spec)
        cards.append({
            "spec": spec,
            "configured": all(creds.values()),
            # i segreti non vengono MAI rimandati al browser: si indica solo se sono presenti
            "fields": [{"f": f, "is_set": bool(creds[f.name]), "value": "" if f.secret else creds[f.name]}
                       for f in spec.fields],
        })
    keys = [{"k": k, "origin": apikeys.origin(k.id)} for k in apikeys.KEYS]
    return templates.TemplateResponse(request, "settings.html", {
        "cards": cards, "active": engines.active_engine_id(), "ddg_label": engines.Ddg.label,
        "keys": keys, "cache_size": engines.cache_size(), "cache_hours": engines.cache_hours(),
        "ner_status": ner.status(),
        "thresholds": retention.THRESHOLDS, "retention": retention.current(), "purge_preview": retention.preview()})


@app.post("/settings/retention", response_class=HTMLResponse)
async def save_retention(request: Request):
    form = await request.form()
    try:
        retention.save({k: str(v) for k, v in form.items()})
    except retention.RetentionError as e:
        return _error(str(e))
    return _refresh()


@app.post("/settings/retention/purge", response_class=HTMLResponse)
def purge_now():
    n = retention.purge("manuale")
    return HTMLResponse(f"<p class='ok'>Cancellati {n['jobs']} job ({n['people']} persone), {n['cache']} risultati"
                        f" in cache, {n['audit']} righe di registro.</p>")


@app.get("/audit", response_class=HTMLResponse)
def audit_page(request: Request, company_id: int | None = None):
    return templates.TemplateResponse(request, "audit.html", {
        "entries": audit.entries(500, company_id), "labels": audit.ACTIONS,
        "audit_days": retention.value("retention.audit_days"), "company_id": company_id})


@app.post("/settings/cache/clear", response_class=HTMLResponse)
def clear_search_cache():
    n = engines.clear_cache()
    return HTMLResponse(f"<p class='ok'>Cache svuotata ({n} ricerche).</p>")


def _apikey_or_404(key_id: str) -> apikeys.ApiKey:
    k = apikeys.KEY_BY_ID.get(key_id)
    if k is None:
        raise HTTPException(404, "Chiave sconosciuta")
    return k


@app.post("/settings/apikey/{key_id}", response_class=HTMLResponse)
def save_apikey(key_id: str, value: str = Form("")):
    _apikey_or_404(key_id)
    value = value.strip()
    if len(value) > 500:
        return _error("Valore troppo lungo")
    if value:  # vuoto = mantieni il valore esistente
        apikeys.save(key_id, value)
    return _refresh()


@app.post("/settings/apikey/{key_id}/delete", response_class=HTMLResponse)
def delete_apikey(key_id: str):
    _apikey_or_404(key_id)
    apikeys.remove(key_id)
    return _refresh()


@app.post("/settings/engine/{engine_id}", response_class=HTMLResponse)
async def save_engine(request: Request, engine_id: str):
    spec = _spec_or_404(engine_id)
    form = await request.form()
    for f in spec.fields:
        value = str(form.get(f.name, "")).strip()
        if len(value) > 500:
            return _error(f"{f.label}: valore troppo lungo")
        if value:  # vuoto = mantieni il valore esistente
            settings.set_value(engines.setting_key(spec.id, f.name), value)
    return _refresh()


@app.post("/settings/engine/{engine_id}/delete", response_class=HTMLResponse)
def delete_engine(engine_id: str):
    spec = _spec_or_404(engine_id)
    settings.delete_prefix(f"engine.{spec.id}.")
    if settings.get("dork.engine") == spec.id:
        settings.delete("dork.engine")
    return _refresh()


@app.post("/settings/engine/{engine_id}/test", response_class=HTMLResponse)
def test_engine(engine_id: str):
    """Una sola ricerca innocua per verificare chiave e quota (consuma 1 richiesta del piano)."""
    if engine_id != "ddg":
        _spec_or_404(engine_id)
    try:
        hits = engines.build(engine_id).search("OSINT open source intelligence")
    except engines.EngineError as e:
        return _error(str(e), 400)
    return HTMLResponse(f"<p class='ok'>Connessione riuscita: {len(hits)} risultati.</p>")


@app.post("/settings/active", response_class=HTMLResponse)
def set_active_engine(engine: str = Form(...)):
    if engine != "ddg" and (engine not in engines.SPEC_BY_ID
                            or not engines.is_configured(engines.SPEC_BY_ID[engine])):
        return _error("Seleziona un motore configurato")
    settings.set_value("dork.engine", engine)
    return _refresh()
