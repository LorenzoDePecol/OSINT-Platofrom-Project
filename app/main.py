from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Form, Request
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import emailgen, validator
from .sources import REGISTRY, Target, run_sources

BASE = Path(__file__).parent
app = FastAPI(title="OSINT Platform")
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return templates.TemplateResponse(
        request, "index.html", {"sources": REGISTRY.values(), "patterns": list(emailgen.PATTERNS)}
    )


@app.post("/search", response_class=HTMLResponse)
def search(
    request: Request,
    company: str = Form(...),
    domain: str = Form(...),
    authorized: str = Form(None),
    sources: list[str] = Form(default=[]),
):
    if not authorized:
        return HTMLResponse("<p class='err'>Conferma di avere l'autorizzazione.</p>", status_code=400)
    people = run_sources(sources, Target(company, domain))
    return templates.TemplateResponse(
        request, "_people.html", {"people": people, "domain": domain, "patterns": list(emailgen.PATTERNS)}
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


@app.get("/sw.js", include_in_schema=False)
def service_worker():
    return FileResponse(BASE / "static" / "sw.js", media_type="application/javascript")
