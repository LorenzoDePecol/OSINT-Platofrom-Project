from .archive import CommonCrawlSource, WaybackSource
from .base import Cancelled, FileRef, Finding, Person, Source, SourceError, Target
from .buckets import BucketsSource
from .demo import DemoSource
from .dns_mail import DnsMailSource
from .documents import DocumentsSource
from .dorks import DorkSource
from .filedorks import FileDorksSource
from .github import GithubSource
from .github_secrets import GithubSecretsSource
from .hibp import HibpSource
from .hunter import HunterSource
from .internetdb import InternetDbSource
from .public_emails import PublicEmailsSource
from .rdap import RdapSource
from .subdomains import SubdomainsSource
from .typosquat import TyposquatSource
from .webhygiene import WebHygieneSource
from .website import WebsiteSource

# Per aggiungere una fonte: creare un modulo in app/sources/ e registrarla qui.
REGISTRY: dict[str, Source] = {s.name: s for s in (
    DemoSource(), DorkSource(), WebsiteSource(), GithubSource(), PublicEmailsSource(), HunterSource(),
    DocumentsSource(), WaybackSource(), CommonCrawlSource(), DnsMailSource(),
    TyposquatSource(), SubdomainsSource(),
    FileDorksSource(), InternetDbSource(), RdapSource(), WebHygieneSource(), GithubSecretsSource(),
    BucketsSource(), HibpSource(),
)}


def run_sources(names: list[str], target: Target) -> list[Person]:
    people: list[Person] = []
    for n in names:
        src = REGISTRY.get(n)
        if src:
            people.extend(src.search(target))
    return people


__all__ = ["REGISTRY", "Cancelled", "FileRef", "Finding", "Person", "Source", "SourceError", "Target", "run_sources"]
