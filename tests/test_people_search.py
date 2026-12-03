"""Barra di ricerca delle persone: elementi nella pagina del job e logica JS (eseguita con Node, se presente)."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import companies, jobs
from app.main import app
from app.sources import REGISTRY, Person

client = TestClient(app)
APP_JS = Path(__file__).parent.parent / "app" / "static" / "app.js"
NODE = shutil.which("node")


class Staff:
    name, label = "staff_test", "Fonte di prova"

    def search(self, target):
        return [Person("Mario", "Rossi", "CFO", url="https://x.example/m"), Person("Nicolò", "Verdi", "Sviluppatore")]


def test_job_page_has_search_box_outside_the_live_container(monkeypatch):
    monkeypatch.setitem(REGISTRY, "staff_test", Staff())
    cid = companies.create_company("Acme", "acme.example", authorized=True)
    jid = jobs.create_job(cid, ["staff_test"])
    jobs.run_job(jid)
    page = client.get(f"/jobs/{jid}").text
    assert 'id="people-search"' in page and 'type="search"' in page
    box_at, live_at = page.index('id="people-search-box"'), page.index('id="job-body"')
    assert box_at < live_at  # fuori dal contenitore che viene sostituito dagli eventi del server
    assert 'class="people"' in page and "Mario" in page
    assert "osint-static-v8" in client.get("/sw.js").text  # la cache dei file statici viene rinnovata


def test_select_all_only_touches_visible_rows():
    html = (Path(__file__).parent.parent / "app" / "templates" / "_people.html").read_text(encoding="utf-8")
    assert "closest('tr').hidden" in html


HARNESS = r"""
const fs = require("fs"), vm = require("vm");
function cell(text) { return { textContent: text }; }
function row(...texts) { return { hidden: false, cells: texts.map(cell), querySelector: (s) => s === "td" ? {} : null }; }
const rows = [row("", "Mario Rossi", "CFO", "Finanza", "website", ""), row("", "Nicolò Verdi", "Sviluppatore", "IT", "github", "n.verdi@acme.it"),
              { hidden: false, cells: [], querySelector: () => null }];   // riga di intestazione: nessuna td
const els = { "people-search-box": { hidden: true }, "people-search": { value: "" }, "people-search-count": { textContent: "" } };
const ctx = { console, String, document: { addEventListener() {}, getElementById: (id) => els[id] || null,
  querySelectorAll: (s) => s.includes("table.people") ? rows : [] }, window: {} };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[2], "utf8") + "\nthis.api = {normalizeText, matchesQuery, applyPeopleFilter};", ctx);
const out = {};
function run(q) { els["people-search"].value = q; ctx.api.applyPeopleFilter();
  return { hidden: rows.map((r) => r.hidden), count: els["people-search-count"].textContent, box: els["people-search-box"].hidden }; }
out.empty = run("");
out.name = run("rossi");
out.accent = run("nicolo");
out.multi = run("verdi github");
out.multiMiss = run("verdi website");
out.email = run("N.VERDI@acme");
out.none = run("zzz");
out.cleared = run("");
out.norm = [ctx.api.normalizeText("Nicolò ÀÈ"), ctx.api.matchesQuery("Mario Rossi CFO", "  cfo   mario ")];
console.log(JSON.stringify(out));
"""


@pytest.mark.skipif(NODE is None, reason="Node non installato")
def test_filter_logic_in_node(tmp_path):
    script = tmp_path / "harness.js"
    script.write_text(HARNESS, encoding="utf-8")
    res = subprocess.run([NODE, str(script), str(APP_JS)], check=False, capture_output=True, text=True,
                         timeout=30)
    assert res.returncode == 0, res.stderr
    out = json.loads(res.stdout)
    assert out["empty"] == {"hidden": [False, False, False], "count": "2 persone", "box": False}
    assert out["name"]["hidden"] == [False, True, False] and out["name"]["count"].startswith("1 di 2 persone")
    assert out["accent"]["hidden"] == [True, False, False]                    # "nicolo" trova "Nicolò"
    assert out["multi"]["hidden"] == [True, False, False]                     # tutte le parole, in qualsiasi colonna
    assert out["multiMiss"]["hidden"] == [True, True, False]
    assert out["email"]["hidden"] == [True, False, False]                     # maiuscole ignorate, cerca anche l'email
    assert out["none"]["hidden"] == [True, True, False] and out["none"]["count"].startswith("0 di 2")
    assert out["cleared"]["hidden"] == [False, False, False] and out["cleared"]["count"] == "2 persone"
    assert out["norm"] == ["nicolo ae", True]
