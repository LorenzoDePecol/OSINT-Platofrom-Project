from __future__ import annotations

from contextlib import asynccontextmanager
from html import escape
from pathlib import Path

from fastapi import BackgroundTasks, FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import companies, emailgen, jobs, validator
from .sources import REGISTRY

BASE = Path(__file__).parent


@asynccontextmanager
async def lifespan(_: FastAPI):
    jobs.recover_interrupted()  # job rimasti attivi dopo un riavvio
    yield


app = FastAPI(title="OSINT Platform", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")


def _company_or_404(company_id: int):
    c = companies.get_company(company_id)
    if c is None:
        raise HTTPException(404, "Profilo azienda non trovato")
    return c


def _error(msg: str, status: int = 400) -> HTMLResponse:
    return HTMLResponse(f"<p class='err'>{escape(msg)}</p>", status_code=status)


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/sw.js", include_in_schema=False)
def service_worker():
    return FileResponse(BASE / "static" / "sw.js", media_type="application/javascript")


# ---- profili azienda -------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return templates.TemplateResponse(request, "companies.html",
                                      {"companies": companies.list_companies()})


@app.post("/companies", response_class=HTMLResponse)
def create_company(
    name: str = Form(...),
    domain: str = Form(...),
    website: str = Form(""),
    notes: str = Form(""),
    authorized: str = Form(None),
    auth_note: str = Form(""),
):
    try:
        cid = companies.create_company(name, domain, website, notes, bool(authorized), auth_note)
    except companies.ProfileError as e:
        return _error(str(e))
    # HX-Redirect: htmx porta l'utente alla pagina del profilo appena creato
    return HTMLResponse("", headers={"HX-Redirect": f"/companies/{cid}"})


@app.get("/companies/{company_id}", response_class=HTMLResponse)
def company_detail(request: Request, company_id: int):
    return templates.TemplateResponse(
        request, "company.html",
        {"c": _company_or_404(company_id), "sources": REGISTRY.values(),
         "jobs": jobs.list_jobs(company_id), "status_label": jobs.STATUS_LABEL},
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
):
    _company_or_404(company_id)
    try:
        companies.update_company(company_id, name, domain, website, notes, bool(authorized), auth_note)
    except companies.ProfileError as e:
        return _error(str(e))
    return HTMLResponse("", headers={"HX-Redirect": f"/companies/{company_id}"})


@app.post("/companies/{company_id}/delete")
def delete_company(company_id: int):
    _company_or_404(company_id)
    companies.delete_company(company_id)
    return RedirectResponse("/", status_code=303)


# ---- job di ricerca ---------------------------------------------------------

def _job_or_404(job_id: int):
    j = jobs.get_job(job_id)
    if j is None:
        raise HTTPException(404, "Job non trovato")
    return j


def _job_context(job) -> dict:
    return {
        "job": job,
        "c": companies.get_company(job["company_id"]),
        "people": jobs.job_people(job["id"]),
        "active": job["status"] in jobs.ACTIVE,
        "status_label": jobs.STATUS_LABEL,
        "patterns": list(emailgen.PATTERNS),
    }


@app.post("/companies/{company_id}/jobs", response_class=HTMLResponse)
def create_job(company_id: int, background: BackgroundTasks, sources: list[str] = Form(default=[])):
    _company_or_404(company_id)
    try:
        job_id = jobs.create_job(company_id, sources)
    except PermissionError as e:
        return _error(str(e), 403)
    except jobs.JobError as e:
        return _error(str(e))
    background.add_task(jobs.run_job, job_id)
    return HTMLResponse("", headers={"HX-Redirect": f"/jobs/{job_id}"})


@app.get("/jobs/{job_id}", response_class=HTMLResponse)
def job_detail(request: Request, job_id: int):
    return templates.TemplateResponse(request, "job.html", _job_context(_job_or_404(job_id)))


@app.get("/jobs/{job_id}/body", response_class=HTMLResponse)
def job_body(request: Request, job_id: int):
    """Frammento aggiornato dal polling htmx finche' il job e' attivo."""
    return templates.TemplateResponse(request, "_job_body.html", _job_context(_job_or_404(job_id)))


@app.post("/jobs/{job_id}/cancel")
def cancel_job(job_id: int):
    _job_or_404(job_id)
    jobs.request_cancel(job_id)
    return RedirectResponse(f"/jobs/{job_id}", status_code=303)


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


@app.post("/emails", response_class=HTMLResponse)
def emails(
    request: Request,
    domain: str = Form(...),
    names: list[str] = Form(default=[]),  # "Nome|Cognome"
    formats: list[str] = Form(default=[]),
    check_mx: str = Form(None),
):
    mx = validator.has_mx(domain) if check_mx else None
    rows = []
    for n in names:
        first, _, last = n.partition("|")
        for fmt, addr in emailgen.generate(first, last, domain, formats or None).items():
            rows.append({"name": f"{first} {last}", "format": fmt, "email": addr,
                         "syntax": validator.valid_syntax(addr)})
    return templates.TemplateResponse(request, "_emails.html", {"rows": rows, "mx": mx, "domain": domain})
