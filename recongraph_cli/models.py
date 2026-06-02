"""
Core data models for ReconGraph CLI.
Defines Entity, Relation, and Graph data structures.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from datetime import datetime


class EntityType(Enum):
    """Supported entity types for OSINT investigation."""
    DOMAIN = "domain"
    IP = "ip"
    ASN = "asn"
    CIDR = "cidr"
    URL = "url"
    EMAIL = "email"
    PHONE = "phone"
    USERNAME = "username"
    HASH = "hash"
    CVE = "cve"
    ORGANIZATION = "organization"
    LOCATION = "location"
    PORT = "port"
    TECHNOLOGY = "technology"
    CERTIFICATE = "certificate"
    CUSTOM = "custom"


class RelationType(Enum):
    """Types of relationships between entities."""
    RESOLVES_TO = "resolves_to"
    HOSTED_ON = "hosted_on"
    BELONGS_TO = "belongs_to"
    CONTAINS = "contains"
    SUBDOMAIN_OF = "subdomain_of"
    OWNED_BY = "owned_by"
    LOCATED_IN = "located_in"
    USES = "uses"
    LINKED_TO = "linked_to"
    SAME_AS = "same_as"
    DERIVED_FROM = "derived_from"
    CUSTOM = "custom"


@dataclass
class Entity:
    """Represents an OSINT entity (domain, IP, email, etc.)."""
    value: str
    entity_type: EntityType
    labels: list[str] = field(default_factory=list)
    properties: dict = field(default_factory=dict)
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    source: Optional[str] = None
    confidence: float = 1.0

    def __post_init__(self):
        if self.first_seen is None:
            self.first_seen = datetime.utcnow().isoformat()
        if self.last_seen is None:
            self.last_seen = datetime.utcnow().isoformat()

    @property
    def unique_key(self) -> str:
        return f"{self.entity_type.value}:{self.value.lower()}"

    def to_dict(self) -> dict:
        return {
            "value": self.value,
            "type": self.entity_type.value,
            "labels": self.labels,
            "properties": self.properties,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "source": self.source,
            "confidence": self.confidence,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Entity":
        return cls(
            value=data["value"],
            entity_type=EntityType(data["type"]),
            labels=data.get("labels", []),
            properties=data.get("properties", {}),
            first_seen=data.get("first_seen"),
            last_seen=data.get("last_seen"),
            source=data.get("source"),
            confidence=data.get("confidence", 1.0),
        )


@dataclass
class Relation:
    """Represents a relationship between two entities."""
    source_key: str
    target_key: str
    relation_type: RelationType
    properties: dict = field(default_factory=dict)
    source: Optional[str] = None
    confidence: float = 1.0

    @property
    def unique_key(self) -> str:
        return f"{self.source_key}|{self.relation_type.value}|{self.target_key}"

    def to_dict(self) -> dict:
        return {
            "source": self.source_key,
            "target": self.target_key,
            "type": self.relation_type.value,
            "properties": self.properties,
            "source_enricher": self.source,
            "confidence": self.confidence,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Relation":
        return cls(
            source_key=data["source"],
            target_key=data["target"],
            relation_type=RelationType(data["type"]),
            properties=data.get("properties", {}),
            source=data.get("source_enricher"),
            confidence=data.get("confidence", 1.0),
        )
