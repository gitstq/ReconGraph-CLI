"""
Base class and registry for OSINT enrichers.
Each enricher takes an entity and returns discovered related entities and relations.
"""

from abc import ABC, abstractmethod
from typing import Optional
from dataclasses import dataclass

from .models import Entity, Relation, EntityType, RelationType


@dataclass
class EnrichResult:
    """Result from an enricher execution."""
    entities: list[Entity]
    relations: list[Relation]
    errors: list[str]
    warnings: list[str]
    enricher_name: str
    duration_ms: float = 0.0

    @property
    def success(self) -> bool:
        return len(self.errors) == 0

    @property
    def found_count(self) -> int:
        return len(self.entities)


class BaseEnricher(ABC):
    """Abstract base class for all OSINT enrichers."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Unique name of this enricher."""
        ...

    @property
    @abstractmethod
    def description(self) -> str:
        """Short description of what this enricher does."""
        ...

    @property
    @abstractmethod
    def supported_types(self) -> list[EntityType]:
        """Entity types this enricher can process."""
        ...

    @property
    def requires_api_key(self) -> bool:
        """Whether this enricher requires an API key."""
        return False

    @property
    def api_key_name(self) -> Optional[str]:
        """Name of the API key environment variable."""
        return None

    @abstractmethod
    def enrich(self, entity: Entity) -> EnrichResult:
        """Enrich an entity and return discovered entities and relations."""
        ...

    def can_enrich(self, entity: Entity) -> bool:
        """Check if this enricher can process the given entity."""
        return entity.entity_type in self.supported_types


class EnricherRegistry:
    """Registry for managing available enrichers."""

    def __init__(self):
        self._enrichers: dict[str, BaseEnricher] = {}

    def register(self, enricher: BaseEnricher):
        """Register an enricher."""
        self._enrichers[enricher.name] = enricher

    def get(self, name: str) -> Optional[BaseEnricher]:
        """Get an enricher by name."""
        return self._enrichers.get(name)

    def get_all(self) -> list[BaseEnricher]:
        """Get all registered enrichers."""
        return list(self._enrichers.values())

    def get_for_entity(self, entity: Entity) -> list[BaseEnricher]:
        """Get all enrichers that can process the given entity."""
        return [e for e in self._enrichers.values() if e.can_enrich(entity)]

    def list_names(self) -> list[str]:
        """List all enricher names."""
        return list(self._enrichers.keys())

    def __len__(self) -> int:
        return len(self._enrichers)
