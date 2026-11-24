import pytest

from app import companies, jobs
from app.sources import REGISTRY, Person


@pytest.fixture
def company():
    return companies.create_company("Acme", "acme.example", authorized=True)


class Boom:
    name, label = "boom", "Boom"

    def search(self, target):
        raise RuntimeError("rete assente")


def test_create_validates(company):
    with pytest.raises(jobs.JobError):
        jobs.create_job(company, [])
    with pytest.raises(jobs.JobError):
        jobs.create_job(company, ["inesistente"])
    unauth = companies.create_company("B", "b.example")
    with pytest.raises(PermissionError):
        jobs.create_job(unauth, ["demo"])
    with pytest.raises(jobs.JobError):
        jobs.create_job(999, ["demo"])


def test_run_stores_people(company):
    jid = jobs.create_job(company, ["demo", "demo"])
    assert jobs.get_job(jid)["sources"] == "demo"  # duplicati rimossi
    jobs.run_job(jid)
    j = jobs.get_job(jid)
    assert j["status"] == "done" and j["found"] == 5 and j["finished_at"]
    assert len(jobs.job_people(jid)) == 5


def test_failing_source_does_not_stop_others(company, monkeypatch):
    monkeypatch.setitem(REGISTRY, "boom", Boom())
    jid = jobs.create_job(company, ["boom", "demo"])
    jobs.run_job(jid)
    j = jobs.get_job(jid)
    assert j["status"] == "done" and "boom: RuntimeError" in j["error"] and j["found"] == 5


def test_all_sources_failing_marks_failed(company, monkeypatch):
    monkeypatch.setitem(REGISTRY, "boom", Boom())
    jid = jobs.create_job(company, ["boom"])
    jobs.run_job(jid)
    assert jobs.get_job(jid)["status"] == "failed"


def test_cancel_pending_then_run_is_noop(company):
    jid = jobs.create_job(company, ["demo"])
    assert jobs.request_cancel(jid) is True
    jobs.run_job(jid)
    assert jobs.get_job(jid)["status"] == "cancelled" and jobs.job_people(jid) == []
    assert jobs.request_cancel(jid) is False  # gia' terminato


def test_cancel_while_running_stops_between_sources(company, monkeypatch):
    class Slow:
        name, label = "slow", "Slow"

        def search(self, target):
            jobs.request_cancel(jid)  # l'utente annulla mentre la prima fonte lavora
            return [Person("A", "B", source="slow")]

    monkeypatch.setitem(REGISTRY, "slow", Slow())
    jid = jobs.create_job(company, ["slow", "demo"])
    jobs.run_job(jid)
    j = jobs.get_job(jid)
    assert j["status"] == "cancelled" and j["found"] == 1  # demo non e' partita


def test_rerun_and_history(company):
    jid = jobs.create_job(company, ["demo"])
    jobs.run_job(jid)
    new = jobs.rerun(jid)
    assert new != jid and jobs.get_job(new)["status"] == "pending"
    assert [j["id"] for j in jobs.list_jobs(company)] == [new, jid]


def test_recover_interrupted(company):
    jid = jobs.create_job(company, ["demo"])
    assert jobs.recover_interrupted() == 1
    assert jobs.get_job(jid)["status"] == "failed"


def test_delete_company_cascades(company):
    jid = jobs.create_job(company, ["demo"])
    jobs.run_job(jid)
    companies.delete_company(company)
    assert jobs.get_job(jid) is None


def test_people_are_deduplicated_across_sources(company, monkeypatch):
    class Other:
        name, label = "other", "Other"

        def search(self, target):
            return [Person("Rossi", "Mario", "CEO", confidence=0.5), Person("Nuovo", "Collega")]

    monkeypatch.setitem(REGISTRY, "other", Other())
    jid = jobs.create_job(company, ["demo", "other"])
    jobs.run_job(jid)
    people = {f"{p['first']} {p['last']}": p for p in jobs.job_people(jid)}
    assert jobs.get_job(jid)["found"] == 6 and len(people) == 6     # 5 demo + 1 nuovo
    assert people["Mario Rossi"]["source"] == "demo,other"          # source vuota -> nome della fonte
    assert people["Mario Rossi"]["confidence"] == 0.97  # tetto: nessuna fonte pubblica da' certezza


def test_per_source_progress(company, monkeypatch):
    class Noisy:
        name, label = "noisy", "Noisy"

        def search(self, target):
            target.progress("query 1/2")
            return [Person("Uno", "Due")]

    monkeypatch.setitem(REGISTRY, "noisy", Noisy())
    monkeypatch.setitem(REGISTRY, "boom", Boom())
    jid = jobs.create_job(company, ["noisy", "boom", "demo"])
    assert [s["status"] for s in jobs.job_sources(jid)] == ["pending"] * 3
    jobs.run_job(jid)
    src = {s["source"]: s for s in jobs.job_sources(jid)}
    assert src["noisy"]["status"] == "done" and src["noisy"]["found"] == 1
    assert src["noisy"]["note"] == "query 1/2" and src["noisy"]["finished_at"]
    assert src["boom"]["status"] == "failed" and "rete assente" in src["boom"]["error"]
    assert src["demo"]["found"] == 5


def test_cancel_during_blocked_source(company, monkeypatch):
    """Una fonte bloccata (es. richiesta lunga) non impedisce l'annullamento immediato del job."""
    import threading
    import time

    release = threading.Event()

    class Stuck:
        name, label = "stuck", "Stuck"

        def search(self, target):
            release.wait(5)
            return [Person("Tardivo", "Risultato")]

    monkeypatch.setitem(REGISTRY, "stuck", Stuck())
    jid = jobs.create_job(company, ["stuck", "demo"])
    runner = threading.Thread(target=jobs.run_job, args=(jid,))
    runner.start()
    time.sleep(0.3)
    t0 = time.monotonic()
    jobs.request_cancel(jid)
    runner.join(3)
    assert not runner.is_alive() and time.monotonic() - t0 < 1.5
    release.set()
    j = jobs.get_job(jid)
    assert j["status"] == "cancelled" and jobs.job_people(jid) == []   # risultato tardivo scartato
    assert [s["status"] for s in jobs.job_sources(jid)] == ["cancelled", "skipped"]


def test_cooperative_cancel_inside_source(company, monkeypatch):
    class Polite:
        name, label = "polite", "Polite"

        def search(self, target):
            jobs.request_cancel(jid)
            target.check_cancel()  # la fonte controlla tra una richiesta e l'altra
            raise AssertionError("non dovrebbe arrivare qui")

    monkeypatch.setitem(REGISTRY, "polite", Polite())
    jid = jobs.create_job(company, ["polite"])
    jobs.run_job(jid)
    assert jobs.get_job(jid)["status"] == "cancelled" and jobs.get_job(jid)["error"] == ""


def test_cancel_pending_skips_sources(company):
    jid = jobs.create_job(company, ["demo"])
    jobs.request_cancel(jid)
    assert jobs.job_sources(jid)[0]["status"] == "skipped"
