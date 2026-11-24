import pytest

from app.sources import REGISTRY, Target
from app.sources.base import Cancelled, SourceError
from app.sources.github import GithubSource, email_in_domain, org_candidates


class Resp:
    def __init__(self, data=None, status=200, headers=None):
        self._data, self.status_code, self.headers = data, status, headers or {}

    def json(self):
        return self._data


def fake_api(routes: dict):
    """requests.get simulato: path -> Resp (404 se assente). Registra le chiamate."""
    calls = []

    def get(url, params=None, headers=None, **_):
        path = url.removeprefix("https://api.github.com")
        calls.append((path, headers))
        return routes.get(path, Resp(status=404))

    get.calls = calls
    return get


ROUTES = {
    "/orgs/acme/public_members": Resp([{"login": "mrossi"}, {"login": "bot"}, {"login": "gb"}]),
    "/users/mrossi": Resp({"name": "Mario Rossi", "email": "mario.rossi@acme.example",
                           "html_url": "https://github.com/mrossi"}),
    "/users/bot": Resp({"name": "acme-bot", "email": None}),
    "/users/gb": Resp({"name": "Giulia Bianchi", "email": "giulia@gmail.com", "html_url": "https://github.com/gb"}),
    "/orgs/acme/repos": Resp([{"name": "web", "html_url": "https://github.com/acme/web"}]),
    "/repos/acme/web/commits": Resp([
        {"commit": {"author": {"name": "Luca Verdi", "email": "l.verdi@acme.example"}}},
        {"commit": {"author": {"name": "Esterno Tizio", "email": "tizio@altro.it"}}},
        {"commit": {"author": {"name": "Giulia Bianchi", "email": "12+gb@users.noreply.github.com"}}},
    ]),
}


def test_helpers():
    assert email_in_domain("A@Mail.Acme.example", "acme.example")
    assert not email_in_domain("a@notacme.example", "acme.example")
    assert org_candidates("Acme S.r.l.", "acme-group.example")[:2] == ["acme-group", "acme"]


def test_members_and_commit_authors():
    get = fake_api(ROUTES)
    people = GithubSource(get=get, token="").search(Target("Acme", "acme.example", github_org="acme"))
    by = {p.full_name: p for p in people}
    assert set(by) == {"Mario Rossi", "Giulia Bianchi", "Luca Verdi"}  # niente bot ne' esterni
    assert by["Mario Rossi"].email == "mario.rossi@acme.example"
    assert by["Giulia Bianchi"].email == ""          # email personale: non collegata al dominio
    assert by["Luca Verdi"].email == "l.verdi@acme.example" and by["Luca Verdi"].confidence == 0.7
    assert all("Authorization" not in h for _, h in get.calls)


def test_token_is_sent_as_header():
    get = fake_api(ROUTES)
    GithubSource(get=get, token="ghp_x").search(Target("Acme", "acme.example", github_org="acme"))
    assert get.calls[0][1]["Authorization"] == "Bearer ghp_x"


def test_org_discovery_requires_domain_match():
    routes = {"/orgs/acme": Resp({"login": "acme", "blog": "https://www.acme.example"})}
    assert GithubSource(get=fake_api(routes), token="").find_org(Target("Acme", "acme.example")) == "acme"
    routes = {"/orgs/acme": Resp({"login": "acme", "blog": "https://omonimo.example"})}
    with pytest.raises(SourceError, match="indicala nel profilo"):
        GithubSource(get=fake_api(routes), token="").find_org(Target("Acme", "acme.example"))


def test_rate_limit_and_bad_token():
    limited = {"/orgs/acme/public_members": Resp(status=403, headers={"X-RateLimit-Remaining": "0"})}
    with pytest.raises(SourceError, match="Limite"):
        GithubSource(get=fake_api(limited), token="").search(Target("A", "acme.example", github_org="acme"))
    bad = {"/orgs/acme/public_members": Resp(status=401)}
    with pytest.raises(SourceError, match="401"):
        GithubSource(get=fake_api(bad), token="x").search(Target("A", "acme.example", github_org="acme"))


def test_cancel_stops_between_requests():
    t = Target("Acme", "acme.example", github_org="acme", cancelled=lambda: True)
    with pytest.raises(Cancelled):
        GithubSource(get=fake_api(ROUTES), token="").search(t)


def test_registered():
    assert "github" in REGISTRY
