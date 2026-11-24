from __future__ import annotations

from html import escape
from pathlib import Path

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import companies, emailgen, validator
from .sources import REGISTRY, Target, run_sources

BASE = Path(__file__).parent
app = FastAPI(title="OSINT Platform")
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
         "patterns": list(emailgen.PATTERNS)},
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


# ---- ricerca (verra' sostituita dai job persistenti: vedi docs/ROADMAP.md) -----

@app.post("/companies/{company_id}/search", response_class=HTMLResponse)
def search(request: Request, company_id: int, sources: list[str] = Form(default=[])):
    c = _company_or_404(company_id)
    if not c["authorized"]:
        return _error("Il profilo non risulta autorizzato: modifica il profilo e conferma l'autorizzazione.", 403)
    people = run_sources(sources, Target(c["name"], c["domain"]))
    return templates.TemplateResponse(
        request, "_people.html",
        {"people": people, "domain": c["domain"], "patterns": list(emailgen.PATTERNS)},
    )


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
