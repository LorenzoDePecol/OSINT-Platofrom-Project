from app.emailscore import EmailEvidence, score


def test_invalid_smtp_is_decisive():
    s = score(EmailEvidence(syntax_ok=True, mx=True, smtp="invalid", pattern="first.last"))
    assert s.confidence == 0.0 and s.level == "bassa" and "rifiuta" in s.reasons[0]


def test_smtp_valid_is_strong():
    s = score(EmailEvidence(syntax_ok=True, mx=True, smtp="valid", pattern="first.last"))
    assert s.confidence == 0.9 and s.level == "alta"


def test_found_public_is_strong():
    s = score(EmailEvidence(syntax_ok=True, mx=True, pattern="public", found_public=True))
    assert s.confidence == 0.85 and s.level == "alta"


def test_matches_inferred_format():
    s = score(EmailEvidence(syntax_ok=True, mx=True, pattern="first.last", inferred_pattern="first.last"))
    assert s.confidence == 0.6 and s.level == "media"
    # formato diverso da quello dedotto: nessun bonus
    s2 = score(EmailEvidence(syntax_ok=True, mx=True, pattern="flast", inferred_pattern="first.last"))
    assert s2.confidence == 0.15  # resta solo la base sintassi+MX


def test_gravatar_signal():
    s = score(EmailEvidence(syntax_ok=True, mx=True, pattern="first.last", gravatar=True))
    assert s.confidence == 0.7 and s.level == "media"


def test_independent_signals_combine_noisy_or():
    # SMTP valid (0.90) + trovato pubblico (0.85): 1 - 0.10*0.15 = 0.985 -> tetto 0.97
    s = score(EmailEvidence(syntax_ok=True, mx=True, smtp="valid", pattern="public", found_public=True))
    assert s.confidence == 0.97 and s.level == "alta"
    assert len(s.reasons) == 2


def test_catch_all_adds_note_without_confidence():
    s = score(EmailEvidence(syntax_ok=True, mx=True, smtp="catch-all", pattern="first.last",
                            inferred_pattern="first.last"))
    assert s.confidence == 0.6  # conta solo il formato dedotto
    assert any("catch-all" in r for r in s.reasons)


def test_base_and_empty():
    assert score(EmailEvidence(syntax_ok=True, mx=True)).confidence == 0.15
    nothing = score(EmailEvidence(syntax_ok=True, mx=None))
    assert nothing.confidence == 0.0 and "nessuna prova" in nothing.reasons[0]
