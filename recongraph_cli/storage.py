"""
Graph storage engine using SQLite.
Provides persistent storage for entities and relations with graph query capabilities.
"""

import json
import sqlite3
import os
from typing import Optional
from pathlib import Path

from .models import Entity, Relation, EntityType, RelationType


class GraphStorage:
    """SQLite-backed graph storage for OSINT entities and relations."""

    def __init__(self, db_path: Optional[str] = None):
        if db_path is None:
            db_path = str(Path.home() / ".recongraph" / "graph.db")
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self._conn = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self):
        """Initialize database schema."""
        self._conn.executescript("""
            CREATE TABLE IF NOT EXISTS entities (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                type TEXT NOT NULL,
                labels TEXT DEFAULT '[]',
                properties TEXT DEFAULT '{}',
                first_seen TEXT,
                last_seen TEXT,
                source TEXT,
                confidence REAL DEFAULT 1.0
            );

            CREATE TABLE IF NOT EXISTS relations (
                key TEXT PRIMARY KEY,
                source_key TEXT NOT NULL,
                target_key TEXT NOT NULL,
                type TEXT NOT NULL,
                properties TEXT DEFAULT '{}',
                source TEXT,
                confidence REAL DEFAULT 1.0,
                FOREIGN KEY (source_key) REFERENCES entities(key),
                FOREIGN KEY (target_key) REFERENCES entities(key)
            );

            CREATE INDEX IF NOT EXISTS idx_entities_type ON entities(type);
            CREATE INDEX IF NOT EXISTS idx_entities_value ON entities(value);
            CREATE INDEX IF NOT EXISTS idx_relations_source ON relations(source_key);
            CREATE INDEX IF NOT EXISTS idx_relations_target ON relations(target_key);
            CREATE INDEX IF NOT EXISTS idx_relations_type ON relations(type);
        """)
        self._conn.commit()

    def add_entity(self, entity: Entity) -> bool:
        """Add or update an entity. Returns True if new, False if updated."""
        existing = self.get_entity(entity.unique_key)
        if existing:
            # Merge labels and properties
            existing.labels = list(set(existing.labels + entity.labels))
            existing.properties.update(entity.properties)
            existing.last_seen = entity.last_seen
            existing.confidence = max(existing.confidence, entity.confidence)
            self._conn.execute(
                "UPDATE entities SET labels=?, properties=?, last_seen=?, source=?, confidence=? WHERE key=?",
                (json.dumps(existing.labels), json.dumps(existing.properties),
                 existing.last_seen, entity.source or existing.source,
                 existing.confidence, entity.unique_key)
            )
            self._conn.commit()
            return False
        else:
            self._conn.execute(
                "INSERT INTO entities (key, value, type, labels, properties, first_seen, last_seen, source, confidence) VALUES (?,?,?,?,?,?,?,?,?)",
                (entity.unique_key, entity.value, entity.entity_type.value,
                 json.dumps(entity.labels), json.dumps(entity.properties),
                 entity.first_seen, entity.last_seen, entity.source, entity.confidence)
            )
            self._conn.commit()
            return True

    def add_relation(self, relation: Relation) -> bool:
        """Add a relation. Returns True if new, False if existed."""
        existing = self._conn.execute(
            "SELECT key FROM relations WHERE key=?", (relation.unique_key,)
        ).fetchone()
        if existing:
            return False
        self._conn.execute(
            "INSERT INTO relations (key, source_key, target_key, type, properties, source, confidence) VALUES (?,?,?,?,?,?,?)",
            (relation.unique_key, relation.source_key, relation.target_key,
             relation.relation_type.value, json.dumps(relation.properties),
             relation.source, relation.confidence)
        )
        self._conn.commit()
        return True

    def get_entity(self, key: str) -> Optional[Entity]:
        """Get an entity by its unique key."""
        row = self._conn.execute("SELECT * FROM entities WHERE key=?", (key,)).fetchone()
        if row:
            return Entity(
                value=row["value"],
                entity_type=EntityType(row["type"]),
                labels=json.loads(row["labels"]),
                properties=json.loads(row["properties"]),
                first_seen=row["first_seen"],
                last_seen=row["last_seen"],
                source=row["source"],
                confidence=row["confidence"],
            )
        return None

    def get_neighbors(self, entity_key: str) -> list[tuple[Entity, Relation, Entity]]:
        """Get all neighboring entities with their relations."""
        results = []
        # Outgoing relations
        rows = self._conn.execute(
            "SELECT r.*, e.* FROM relations r JOIN entities e ON r.target_key = e.key WHERE r.source_key=?",
            (entity_key,)
        ).fetchall()
        for row in rows:
            target = self.get_entity(row["target_key"])
            source = self.get_entity(entity_key)
            if target and source:
                rel = Relation(
                    source_key=row["source_key"],
                    target_key=row["target_key"],
                    relation_type=RelationType(row["type"]),
                    properties=json.loads(row["properties"]),
                    source=row["source"],
                    confidence=row["confidence"],
                )
                results.append((source, rel, target))

        # Incoming relations
        rows = self._conn.execute(
            "SELECT r.*, e.* FROM relations r JOIN entities e ON r.source_key = e.key WHERE r.target_key=?",
            (entity_key,)
        ).fetchall()
        for row in rows:
            source = self.get_entity(row["source_key"])
            target = self.get_entity(entity_key)
            if source and target:
                rel = Relation(
                    source_key=row["source_key"],
                    target_key=row["target_key"],
                    relation_type=RelationType(row["type"]),
                    properties=json.loads(row["properties"]),
                    source=row["source"],
                    confidence=row["confidence"],
                )
                results.append((source, rel, target))

        return results

    def search_entities(self, query: str, entity_type: Optional[EntityType] = None) -> list[Entity]:
        """Search entities by value (partial match)."""
        if entity_type:
            rows = self._conn.execute(
                "SELECT * FROM entities WHERE value LIKE ? AND type=?",
                (f"%{query}%", entity_type.value)
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM entities WHERE value LIKE ?",
                (f"%{query}%",)
            ).fetchall()
        return [self.get_entity(row["key"]) for row in rows if self.get_entity(row["key"])]

    def get_all_entities(self) -> list[Entity]:
        """Get all entities."""
        rows = self._conn.execute("SELECT key FROM entities").fetchall()
        return [self.get_entity(row["key"]) for row in rows]

    def get_all_relations(self) -> list[Relation]:
        """Get all relations."""
        rows = self._conn.execute("SELECT * FROM relations").fetchall()
        relations = []
        for row in rows:
            relations.append(Relation(
                source_key=row["source_key"],
                target_key=row["target_key"],
                relation_type=RelationType(row["type"]),
                properties=json.loads(row["properties"]),
                source=row["source"],
                confidence=row["confidence"],
            ))
        return relations

    def get_stats(self) -> dict:
        """Get graph statistics."""
        entity_count = self._conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0]
        relation_count = self._conn.execute("SELECT COUNT(*) FROM relations").fetchone()[0]
        type_counts = {}
        for row in self._conn.execute("SELECT type, COUNT(*) as cnt FROM entities GROUP BY type").fetchall():
            type_counts[row["type"]] = row["cnt"]
        return {
            "entities": entity_count,
            "relations": relation_count,
            "by_type": type_counts,
        }

    def export_json(self) -> dict:
        """Export the entire graph as JSON."""
        return {
            "entities": [e.to_dict() for e in self.get_all_entities()],
            "relations": [r.to_dict() for r in self.get_all_relations()],
            "stats": self.get_stats(),
        }

    def clear(self):
        """Clear all data."""
        self._conn.execute("DELETE FROM relations")
        self._conn.execute("DELETE FROM entities")
        self._conn.commit()

    def close(self):
        """Close database connection."""
        self._conn.close()
