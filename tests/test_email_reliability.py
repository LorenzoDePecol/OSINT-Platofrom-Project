"""Corroborazione: affidabilita' per indirizzo (emails.reliability) e segnale passivo Gravatar."""
from app import companies, emailgen, emails, jobs
from app.db import connect


def _demo_job_with_public_email():
    cid = companies.create_company("Acme", "acme.example", authorized=True)
    jid = jobs.create_job(cid, ["demo"])
    jobs.run_job(jid)
    pid = jobs.job_people(jid)[0]["id"]
    with connect() as c:
        row = c.execute("SELECT first, last FROM job_people WHERE id=?", (pid,)).fetchone()
    # dai alla persona un'email pubblica in formato first.last: fa da ancora per la deduzione del formato
    addr = emailgen.generate(row["first"], row["last"], "acme.example", ["first.last"])["first.last"]
    with connect() as c:
        c.execute("UPDATE job_people SET email=? WHERE id=?", (addr, pid))
    emails.generate_for_job(jid, [pid], ["first.last", "flast"], True)
    return jid, addr


def test_reliability_rewards_found_public_and_inferred_format():
    jid, addr = _demo_job_with_public_email()
    rows = {e["address"]: e for e in emails.job_emails(jid)}
    rel = emails.reliability(jid)

    # l'indirizzo trovato pubblico (e rigenerato) e' ad alta affidabilita'
    public_id = rows[addr]["id"]
    assert rel[public_id].level == "alta" and rel[public_id].confidence >= 0.85

    # un indirizzo con formato diverso (flast), non pubblico e senza SMTP, resta basso
    flast = next(e for a, e in rows.items() if e["pattern"] == "flast")
    assert rel[flast["id"]].level == "bassa"


def test_gravatar_check_sets_column_and_boosts_reliability():
    jid, _ = _demo_job_with_public_email()
    flast = next(e for e in emails.job_emails(jid) if e["pattern"] == "flast")

    ids = emails.start_gravatar_check(jid)
    assert flast["id"] in ids and emails.grav_checking(jid)

    # tutti hanno un avatar: la colonna passa a 1 e l'affidabilita' sale
    emails.run_gravatar_check(jid, ids, check=lambda a: True)
    assert not emails.grav_checking(jid)
    updated = {e["id"]: e for e in emails.job_emails(jid)}
    assert updated[flast["id"]]["gravatar"] == 1
    assert emails.reliability(jid)[flast["id"]].confidence >= 0.7


def test_gravatar_check_survives_errors_and_recovers():
    jid, _ = _demo_job_with_public_email()
    ids = emails.start_gravatar_check(jid)

    def boom(addr):
        raise RuntimeError("rete giu'")

    emails.run_gravatar_check(jid, ids, check=boom)
    # nessun indirizzo resta 'in verifica' anche se il controllo esplode
    assert not emails.grav_checking(jid)
    assert all(e["gravatar"] == 0 for e in emails.job_emails(jid) if e["id"] in ids)

    # e un check interrotto da un riavvio (gravatar == -1) viene recuperato all'avvio
    with connect() as c:
        c.execute("UPDATE emails SET gravatar=-1")
    assert emails.recover_interrupted() >= 1 and not emails.grav_checking(jid)
