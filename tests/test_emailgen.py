from app.emailgen import generate, normalize


def test_normalize():
    assert normalize("D'Angelo") == "dangelo"
    assert normalize("Müller") == "muller"
    assert normalize("José Núñez") == "josenunez"


def test_generate_all():
    r = generate("Mario", "Rossi", "Acme.example")
    assert r["first.last"] == "mario.rossi@acme.example"
    assert r["flast"] == "mrossi@acme.example"
    assert r["firstl"] == "marior@acme.example"


def test_generate_subset_and_empty():
    assert list(generate("A", "B", "x.it", ["first"])) == ["first"]
    assert generate("", "Rossi", "x.it") == {}
