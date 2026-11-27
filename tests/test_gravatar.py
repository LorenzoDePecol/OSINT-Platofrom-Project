from app.sources import gravatar
from app.sources.base import SourceError


class Resp:
    def __init__(self, status):
        self.status_code = status


def test_email_hash_is_md5_of_normalized_address():
    # valore canonico di esempio di Gravatar per MD5("test@example.com")
    assert gravatar.email_hash("  TEST@Example.com ") == "55502f40dc8b7c769880b10874abc9d0"


def test_exists_maps_status_codes():
    assert gravatar.exists("a@acme.it", get=lambda url: Resp(200)) is True
    assert gravatar.exists("a@acme.it", get=lambda url: Resp(404)) is False
    assert gravatar.exists("a@acme.it", get=lambda url: Resp(500)) is None


def test_exists_uses_d_404_and_hash():
    seen = {}

    def get(url):
        seen["url"] = url
        return Resp(404)

    gravatar.exists("mario.rossi@acme.it", get=get)
    assert gravatar.email_hash("mario.rossi@acme.it") in seen["url"] and "d=404" in seen["url"]


def test_network_error_is_unknown_not_a_verdict():
    def boom(url):
        raise SourceError("rete giu'")
    assert gravatar.exists("a@acme.it", get=boom) is None
