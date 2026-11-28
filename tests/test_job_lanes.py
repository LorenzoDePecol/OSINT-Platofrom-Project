"""Esecuzione dei job in corsie parallele: pianificazione, tempi, ordine dei risultati, errori, annullamento."""
import threading
import time
from typing import ClassVar

import pytest

from app import companies, jobs, retention, sourcesets
from app.sources import REGISTRY, Person


@pytest.fixture
def company():
    return companies.create_company("Acme", "acme.example", authorized=True)


class Fake:
    """Fonte finta: dorme `delay` secondi, registra inizio e fine, restituisce le persone indicate."""
    log: ClassVar[list] = []

    def __init__(self, name, delay=0.0, people=(), error=None):
        self.name, self.label, self.delay, self.people, self.error = name, name, delay, people, error

    def search(self, target):
        Fake.log.append((self.name, "start", time.monotonic()))
        time.sleep(self.delay)
        Fake.log.append((self.name, "end", time.monotonic()))
        if self.error:
            raise RuntimeError(self.error)
        return list(self.people)


@pytest.fixture(autouse=True)
def clean_log():
    Fake.log = []


def install(monkeypatch, *fakes):
    for f in fakes:
        monkeypatch.setitem(REGISTRY, f.name, f)
    return [f.name for f in fakes]


def interval(name):
    t = {kind: ts for n, kind, ts in Fake.log if n == name}
    return t["start"], t["end"]


# ---- pianificazione ---------------------------------------------------------------------------------------

def test_lane_plan_groups_shared_resources_and_keeps_order():
    names = ["dorks", "website", "public_emails", "rdap", "documents", "filedorks", "demo", "nuova"]
    assert jobs.lane_plan(names, 6) == [["dorks", "public_emails", "filedorks"], ["website", "documents"],
                                        ["rdap"], ["demo", "nuova"]]
    assert jobs.lane_plan(names, 1) == [names]          # sequenziale: un'unica corsia, ordine dell'utente
    assert jobs.lane_plan([], 6) == []


def test_every_real_source_has_a_lane():
    missing = [n for n in REGISTRY if n not in sourcesets.LANES and n != "demo" and not n.endswith("_test")]
    assert missing == []      # una fonte nuova va assegnata a una corsia (altrimenti finisce in "other")


def test_lane_workers_env(monkeypatch):
    assert jobs.lane_workers() == 6
    monkeypatch.setenv("OSINT_JOB_LANES", "1")
    assert jobs.lane_workers() == 1
    monkeypatch.setenv("OSINT_JOB_LANES", "boh")
    assert jobs.lane_workers() == 6
    monkeypatch.setenv("OSINT_JOB_LANES", "0")
    assert jobs.lane_workers() == 1


# ---- tempi ------------------------------------------------------------------------------------------------

def test_different_lanes_run_in_parallel_and_same_lane_in_sequence(company, monkeypatch):
    names = install(monkeypatch, Fake("dorks", 0.4), Fake("public_emails", 0.4), Fake("website", 0.4),
                    Fake("rdap", 0.4))
    jid = jobs.create_job(company, names)
    t0 = time.monotonic()
    jobs.run_job(jid)
    total = time.monotonic() - t0
    assert jobs.get_job(jid)["status"] == "done"
    # corsie: search (dorks -> public_emails, 0.8 s), site (website), dns (rdap): totale ~0.8 s, non 1.6 s
    assert total < 1.4
    _d_start, d_end = interval("dorks")
    p_start, _ = interval("public_emails")
    assert p_start >= d_end                                  # stessa corsia: mai insieme
    assert interval("website")[0] < d_end and interval("rdap")[0] < d_end   # corsie diverse: insieme


def test_lanes_env_1_is_fully_sequential(company, monkeypatch):
    monkeypatch.setenv("OSINT_JOB_LANES", "1")
    names = install(monkeypatch, Fake("website", 0.15), Fake("rdap", 0.15), Fake("dorks", 0.15))
    jid = jobs.create_job(company, names)
    jobs.run_job(jid)
    order = [n for n, kind, _ in sorted(Fake.log, key=lambda x: x[2]) if kind == "start"]
    assert order == ["website", "rdap", "dorks"]
    ends = {n: interval(n)[1] for n in names}
    assert interval("rdap")[0] >= ends["website"] and interval("dorks")[0] >= ends["rdap"]


# ---- risultati --------------------------------------------------------------------------------------------

def test_results_merge_in_source_order_not_completion_order(company, monkeypatch):
    slow_first = Fake("dorks", 0.4, [Person("Mario", "Rossi", "CTO", confidence=0.6)])
    fast_second = Fake("rdap", 0.0, [Person("Rossi", "Mario", "", confidence=0.5), Person("Anna", "Verdi")])
    jid = jobs.create_job(company, install(monkeypatch, slow_first, fast_second))
    jobs.run_job(jid)
    people = {f"{p['first']} {p['last']}": p for p in jobs.job_people(jid)}
    assert set(people) == {"Mario Rossi", "Anna Verdi"}      # "Rossi Mario" fuso con "Mario Rossi"
    assert people["Mario Rossi"]["source"] == "dorks,rdap"   # ordine delle fonti, anche se rdap ha finito prima
    assert people["Mario Rossi"]["role"] == "CTO"
    assert jobs.get_job(jid)["found"] == 2


def test_one_failing_lane_does_not_stop_the_others_and_errors_are_ordered(company, monkeypatch):
    names = install(monkeypatch, Fake("dorks", 0.2, error="rete"), Fake("website", 0.0, [Person("A", "B")]),
                    Fake("rdap", 0.0, error="dns"))
    jid = jobs.create_job(company, names)
    jobs.run_job(jid)
    j = jobs.get_job(jid)
    assert j["status"] == "done" and j["found"] == 1
    assert j["error"] == "dorks: RuntimeError: rete; rdap: RuntimeError: dns"   # ordine delle fonti
    assert {s["source"]: s["status"] for s in jobs.job_sources(jid)} == {
        "dorks": "failed", "website": "done", "rdap": "failed"}


def test_all_lanes_failing_marks_failed(company, monkeypatch):
    names = install(monkeypatch, Fake("dorks", error="x"), Fake("website", error="y"))
    jid = jobs.create_job(company, names)
    jobs.run_job(jid)
    assert jobs.get_job(jid)["status"] == "failed"


def test_failure_inside_a_lane_lets_the_next_source_of_that_lane_run(company, monkeypatch):
    names = install(monkeypatch, Fake("dorks", error="x"), Fake("public_emails", 0.0, [Person("A", "B")]))
    jid = jobs.create_job(company, names)
    jobs.run_job(jid)
    assert [s["status"] for s in jobs.job_sources(jid)] == ["failed", "done"] and jobs.get_job(jid)["found"] == 1


# ---- annullamento e eliminazione --------------------------------------------------------------------------

def test_cancel_stops_every_lane(company, monkeypatch):
    release = threading.Event()

    class Blocked(Fake):
        def search(self, target):
            release.wait(5)
            return []

    names = install(monkeypatch, Blocked("dorks"), Blocked("website"), Fake("public_emails", 0.0, [Person("A", "B")]),
                    Blocked("rdap"))
    jid = jobs.create_job(company, names)
    runner = threading.Thread(target=jobs.run_job, args=(jid,))
    runner.start()
    time.sleep(0.4)
    t0 = time.monotonic()
    jobs.request_cancel(jid)
    runner.join(5)
    release.set()
    assert not runner.is_alive() and time.monotonic() - t0 < 2
    j = jobs.get_job(jid)
    assert j["status"] == "cancelled" and jobs.job_people(jid) == []
    statuses = {s["source"]: s["status"] for s in jobs.job_sources(jid)}
    assert statuses["public_emails"] == "skipped"            # in coda dietro dorks, nella stessa corsia
    assert {statuses[n] for n in ("dorks", "website", "rdap")} == {"cancelled"}


def test_deleting_a_running_job_does_not_crash_the_lanes(company, monkeypatch):
    names = install(monkeypatch, Fake("dorks", 0.3, [Person("A", "B")]), Fake("website", 0.3, [Person("C", "D")]))
    jid = jobs.create_job(company, names)
    errors = []
    runner = threading.Thread(target=lambda: _safe(jobs.run_job, jid, errors))
    runner.start()
    time.sleep(0.1)
    assert retention.delete_job(jid, force=True)
    runner.join(5)
    assert not runner.is_alive() and errors == []
    assert jobs.get_job(jid) is None


def _safe(fn, arg, errors):
    try:
        fn(arg)
    except Exception as e:  # noqa: BLE001
        errors.append(e)


def test_pattern_hint_comes_from_the_first_source_that_has_one(company, monkeypatch):
    class Hint(Fake):
        def search(self, target):
            target.options["pattern_hint"] = self.name
            return []

    names = install(monkeypatch, Hint("dorks"), Hint("website"))
    jid = jobs.create_job(company, names)
    seen = []
    monkeypatch.setattr(jobs, "infer_email_pattern", lambda job_id, cid, hint=None: seen.append(hint) or "")
    jobs.run_job(jid)
    assert seen == ["dorks"]
