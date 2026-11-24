import pytest

from app import companies as co


@pytest.mark.parametrize("raw,expected", [
    ("Acme.Example", "acme.example"),
    ("https://www.acme.example/chi-siamo", "acme.example"),
    ("  sub.acme.example  ", "sub.acme.example"),
])
def test_normalize_domain(raw, expected):
    assert co.normalize_domain(raw) == expected


@pytest.mark.parametrize("raw", ["", "acme", "a b.it", "http://", "-x-.it"])
def test_normalize_domain_invalid(raw):
    with pytest.raises(co.ProfileError):
        co.normalize_domain(raw)


def test_website_default_and_scheme():
    assert co.normalize_website("", "acme.example") == "https://acme.example"
    assert co.normalize_website("acme.example/x", "acme.example") == "https://acme.example/x"
    with pytest.raises(co.ProfileError):
        co.normalize_website("javascript://x", "acme.example")


def test_crud_roundtrip():
    cid = co.create_company("Acme", "acme.example", notes="n", authorized=True, auth_note="fittizia")
    c = co.get_company(cid)
    assert c["authorized"] == 1 and c["website"] == "https://acme.example"
    assert co.update_company(cid, "Acme X", "acme.example") is True
    assert co.get_company(cid)["authorized"] == 0
    assert [r["name"] for r in co.list_companies()] == ["Acme X"]
    assert co.delete_company(cid) is True and co.get_company(cid) is None


def test_github_org_and_email_pattern():
    from app import companies as co

    cid = co.create_company("Acme", "acme.example", github_org="https://github.com/Acme-Lab/",
                            email_pattern="flast")
    c = co.get_company(cid)
    assert c["github_org"] == "Acme-Lab" and (c["email_pattern"], c["email_pattern_source"]) == ("flast", "manual")
    assert co.save_inferred_pattern(cid, "first.last") is False  # la scelta manuale vince
    co.update_company(cid, "Acme", "acme.example")                # torna ad automatico
    assert co.get_company(cid)["email_pattern"] == ""
    assert co.save_inferred_pattern(cid, "first.last") is True
    co.update_company(cid, "Acme", "acme.example")                # il dedotto resta
    assert co.get_company(cid)["email_pattern"] == "first.last"
    for bad in ({"github_org": "a/b c"}, {"email_pattern": "boh"}):
        with pytest.raises(co.ProfileError):
            co.create_company("X", "x.example", **bad)
