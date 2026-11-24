from .base import Person, Source, Target
from .demo import DemoSource
from .dorks import DorkSource

# Per aggiungere una fonte: creare un modulo in app/sources/ e registrarla qui.
REGISTRY: dict[str, Source] = {s.name: s for s in (DemoSource(), DorkSource())}


def run_sources(names: list[str], target: Target) -> list[Person]:
    people: list[Person] = []
    for n in names:
        src = REGISTRY.get(n)
        if src:
            people.extend(src.search(target))
    return people


__all__ = ["REGISTRY", "Person", "Source", "Target", "run_sources"]
