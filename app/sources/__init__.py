from .archive import CommonCrawlSource, WaybackSource
from .base import Cancelled, Finding, Person, Source, SourceError, Target
from .demo import DemoSource
from .dns_mail import DnsMailSource
from .documents import DocumentsSource
from .dorks import DorkSource
from .github import GithubSource
from .hunter import HunterSource
from .public_emails import PublicEmailsSource
from .subdomains import SubdomainsSource
from .typosquat import TyposquatSource
from .website import WebsiteSource

# Per aggiungere una fonte: creare un modulo in app/sources/ e registrarla qui.
REGISTRY: dict[str, Source] = {s.name: s for s in (
    DemoSource(), DorkSource(), WebsiteSource(), GithubSource(), PublicEmailsSource(), HunterSource(),
    DocumentsSource(), WaybackSource(), CommonCrawlSource(), DnsMailSource(),
    TyposquatSource(), SubdomainsSource(),
)}


def run_sources(names: list[str], target: Target) -> list[Person]:
    people: list[Person] = []
    for n in names:
        src = REGISTRY.get(n)
        if src:
            people.extend(src.search(target))
    return people


__all__ = ["REGISTRY", "Cancelled", "Finding", "Person", "Source", "SourceError", "Target", "run_sources"]
