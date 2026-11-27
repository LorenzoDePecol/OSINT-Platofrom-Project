import smtplib

from app import validator
from app.validator import DemoSmtp, classify, is_reserved, smtp_probe


class FakeSmtp:
    """Server SMTP finto: risposte per indirizzo, registra i comandi."""

    def __init__(self, accept=(), catch_all=False, greylist=(), fail_connect=False, drop_after=None):
        self.accept, self.catch_all, self.greylist = set(accept), catch_all, set(greylist)
        self.fail_connect, self.drop_after = fail_connect, drop_after
        self.commands = []

    def __call__(self, host, port=25, timeout=None, local_hostname=None):
        if self.fail_connect:
            raise OSError("connection refused")
        self.commands.append(("connect", host))
        return self

    def ehlo_or_helo_if_needed(self):
        self.commands.append(("ehlo",))

    def mail(self, sender):
        self.commands.append(("mail", sender))
        return 250, b"ok"

    def rcpt(self, addr):
        self.commands.append(("rcpt", addr))
        if self.drop_after is not None and sum(c[0] == "rcpt" for c in self.commands) > self.drop_after:
            raise smtplib.SMTPServerDisconnected("bye")
        if addr in self.greylist:
            return 451, b"try later"
        if self.catch_all or addr in self.accept:
            return 250, b"ok"
        return 550, b"no such user"

    def rset(self):
        self.commands.append(("rset",))

    def quit(self):
        self.commands.append(("quit",))


MX = lambda d: ["mx1.acme.it", "mx2.acme.it"]
NOSLEEP = {"sleep": lambda s: None}


def test_probe_classifies_and_never_sends_data():
    srv = FakeSmtp(accept={"a@acme.it"}, greylist={"g@acme.it"})
    res = smtp_probe("acme.it", ["a@acme.it", "b@acme.it", "g@acme.it"], smtp_factory=srv, resolve_mx=MX, **NOSLEEP)
    assert {a: r.status for a, r in res.items()} == {
        "a@acme.it": "valid", "b@acme.it": "invalid", "g@acme.it": "unverifiable"}
    assert "greylisting" in res["g@acme.it"].detail
    cmds = [c[0] for c in srv.commands]
    assert cmds[0] == "connect" and cmds[-1] == "quit" and "data" not in cmds
    assert srv.commands[2] == ("mail", "")                        # mittente nullo <>
    assert srv.commands[3][1].startswith("osint-check-")         # test catch-all prima di tutto


def test_catch_all_marks_results_uncertain():
    res = smtp_probe("acme.it", ["x@acme.it"], smtp_factory=FakeSmtp(catch_all=True), resolve_mx=MX, **NOSLEEP)
    assert res["x@acme.it"].status == "catch-all"


def test_unreachable_and_no_mx():
    res = smtp_probe("acme.it", ["x@acme.it"], smtp_factory=FakeSmtp(fail_connect=True), resolve_mx=MX, **NOSLEEP)
    assert res["x@acme.it"].status == "unverifiable" and "porta 25" in res["x@acme.it"].detail
    res = smtp_probe("acme.it", ["x@acme.it"], smtp_factory=FakeSmtp(), resolve_mx=lambda d: [], **NOSLEEP)
    assert "MX" in res["x@acme.it"].detail
    assert smtp_probe("acme.it", [], resolve_mx=MX) == {}


def test_disconnect_midway_keeps_partial_results():
    srv = FakeSmtp(accept={"a@acme.it"}, drop_after=2)  # 1 rcpt di prova + 1 indirizzo
    res = smtp_probe("acme.it", ["a@acme.it", "b@acme.it"], smtp_factory=srv, resolve_mx=MX, **NOSLEEP)
    assert res["a@acme.it"].status == "valid" and res["b@acme.it"].status == "unverifiable"


def test_rate_limit_and_rset(monkeypatch):
    monkeypatch.setenv("OSINT_SMTP_DELAY", "0.7")
    pauses, srv = [], FakeSmtp()
    addrs = [f"u{i}@acme.it" for i in range(validator.RSET_EVERY + 1)]
    smtp_probe("acme.it", addrs, smtp_factory=srv, resolve_mx=MX, sleep=pauses.append)
    assert pauses == [0.7] * validator.RSET_EVERY and ("rset",) in srv.commands


def test_reserved_domains_are_simulated():
    assert is_reserved("acme.example") and is_reserved("x.test") and not is_reserved("example.com")
    res = smtp_probe("acme.example", ["mario.rossi@acme.example", "mrossi@acme.example"], **NOSLEEP)
    assert res["mario.rossi@acme.example"].status == "valid" and "simulato" in res["mario.rossi@acme.example"].detail
    assert res["mrossi@acme.example"].status == "invalid"
    assert DemoSmtp("h").rcpt("osint-check-abc@acme.example")[0] == 550   # la demo non e' catch-all


def test_classify():
    assert classify(251, b"forwarded", False).status == "valid"
    assert classify(553, "bad", False).status == "invalid"
    assert classify(554, "policy", False).status == "unverifiable"


class GreylistOnceSmtp(FakeSmtp):
    """Server che greylista (451) la PRIMA volta che vede un indirizzo, poi risponde come un server normale."""

    def __init__(self, accept=(), **kw):
        super().__init__(accept=accept, **kw)
        self._seen: set[str] = set()

    def rcpt(self, addr):
        self.commands.append(("rcpt", addr))
        if addr.startswith("osint-check-"):
            return (250, b"ok") if self.catch_all else (550, b"no")
        if addr not in self._seen:
            self._seen.add(addr)
            return 451, b"greylisted, try again later"
        return (250, b"ok") if addr in self.accept else (550, b"no such user")


def test_greylisting_retry_resolves(monkeypatch):
    # al primo giro 451 (unverifiable), dopo il ritentativo l'esito definitivo: valid / invalid
    srv = GreylistOnceSmtp(accept={"a@acme.it"})
    res = smtp_probe("acme.it", ["a@acme.it", "b@acme.it"], smtp_factory=srv, resolve_mx=MX, **NOSLEEP)
    assert res["a@acme.it"].status == "valid" and res["b@acme.it"].status == "invalid"


def test_greylisting_retry_disabled_stays_unverifiable(monkeypatch):
    monkeypatch.setenv("OSINT_SMTP_RETRY", "0")
    srv = GreylistOnceSmtp(accept={"a@acme.it"})
    res = smtp_probe("acme.it", ["a@acme.it"], smtp_factory=srv, resolve_mx=MX, **NOSLEEP)
    assert res["a@acme.it"].status == "unverifiable" and "greylisting" in res["a@acme.it"].detail


def test_mail_from_rejected_fails_over_to_next_mx():
    class RejectMailThenConnect:
        """Primo MX: rifiuta MAIL FROM. Secondo MX: funziona e accetta a@acme.it."""

        def __init__(self):
            self.hosts_tried = []

        def __call__(self, host, port=25, timeout=None, local_hostname=None):
            self.hosts_tried.append(host)
            self._host = host
            return self

        def ehlo_or_helo_if_needed(self):
            pass

        def mail(self, sender):
            return (550, b"blocked") if self._host == "mx1.acme.it" else (250, b"ok")

        def rcpt(self, addr):
            if addr.startswith("osint-check-"):
                return 550, b"no"
            return (250, b"ok") if addr == "a@acme.it" else (550, b"no")

        def rset(self):
            pass

        def quit(self):
            pass

    srv = RejectMailThenConnect()
    res = smtp_probe("acme.it", ["a@acme.it"], smtp_factory=srv, resolve_mx=MX, **NOSLEEP)
    assert res["a@acme.it"].status == "valid"
    assert srv.hosts_tried == ["mx1.acme.it", "mx2.acme.it"]  # ha provato il secondo MX


def test_run_smtp_check_never_leaves_checking():
    from app import companies, emails, jobs

    cid = companies.create_company("Acme", "acme.example", authorized=True)
    jid = jobs.create_job(cid, ["demo"])
    jobs.run_job(jid)
    pid = jobs.job_people(jid)[0]["id"]
    emails.generate_for_job(jid, [pid], ["first.last"], False)
    ids = emails.start_smtp_check(jid)
    assert emails.checking(jid)

    def broken(domain, addresses):
        raise RuntimeError("boom")

    emails.run_smtp_check(jid, ids, probe=broken)
    assert not emails.checking(jid) and emails.job_emails(jid)[0]["smtp"] == "unverifiable"
    emails.start_smtp_check(jid)
    assert emails.recover_interrupted() >= 1 and not emails.checking(jid)
