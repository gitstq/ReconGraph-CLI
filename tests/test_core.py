"""
Unit tests for ReconGraph CLI core modules.
"""

import os
import sys
import json
import tempfile
import unittest

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from recongraph_cli.models import Entity, Relation, EntityType, RelationType
from recongraph_cli.storage import GraphStorage
from recongraph_cli.enricher_base import EnricherRegistry, EnrichResult
from recongraph_cli.enrichers import (
    DNSResolverEnricher,
    ReverseDNSLookupEnricher,
    IPGeolocationEnricher,
    EmailPatternEnricher,
    URLAnalyzerEnricher,
    PortScanEnricher,
    register_builtin_enrichers,
)
from recongraph_cli.cli import detect_entity_type


class TestModels(unittest.TestCase):
    """Test data models."""

    def test_entity_creation(self):
        entity = Entity(value="example.com", entity_type=EntityType.DOMAIN)
        self.assertEqual(entity.value, "example.com")
        self.assertEqual(entity.entity_type, EntityType.DOMAIN)
        self.assertEqual(entity.unique_key, "domain:example.com")
        self.assertIsNotNone(entity.first_seen)
        self.assertIsNotNone(entity.last_seen)

    def test_entity_serialization(self):
        entity = Entity(
            value="192.168.1.1",
            entity_type=EntityType.IP,
            labels=["test"],
            properties={"key": "value"},
        )
        d = entity.to_dict()
        self.assertEqual(d["value"], "192.168.1.1")
        self.assertEqual(d["type"], "ip")
        self.assertEqual(d["labels"], ["test"])

        restored = Entity.from_dict(d)
        self.assertEqual(restored.value, entity.value)
        self.assertEqual(restored.entity_type, entity.entity_type)

    def test_relation_creation(self):
        rel = Relation(
            source_key="domain:example.com",
            target_key="ip:1.2.3.4",
            relation_type=RelationType.RESOLVES_TO,
        )
        self.assertEqual(rel.unique_key, "domain:example.com|resolves_to|ip:1.2.3.4")

    def test_relation_serialization(self):
        rel = Relation(
            source_key="domain:example.com",
            target_key="ip:1.2.3.4",
            relation_type=RelationType.RESOLVES_TO,
            source="dns-resolve",
        )
        d = rel.to_dict()
        restored = Relation.from_dict(d)
        self.assertEqual(restored.source_key, rel.source_key)
        self.assertEqual(restored.relation_type, rel.relation_type)


class TestStorage(unittest.TestCase):
    """Test graph storage."""

    def setUp(self):
        self.db_file = tempfile.mktemp(suffix=".db")
        self.storage = GraphStorage(self.db_file)

    def tearDown(self):
        self.storage.close()
        if os.path.exists(self.db_file):
            os.unlink(self.db_file)

    def test_add_and_get_entity(self):
        entity = Entity(value="example.com", entity_type=EntityType.DOMAIN)
        is_new = self.storage.add_entity(entity)
        self.assertTrue(is_new)

        retrieved = self.storage.get_entity(entity.unique_key)
        self.assertIsNotNone(retrieved)
        self.assertEqual(retrieved.value, "example.com")

    def test_update_entity(self):
        entity = Entity(value="example.com", entity_type=EntityType.DOMAIN, labels=["first"])
        self.storage.add_entity(entity)

        updated = Entity(value="example.com", entity_type=EntityType.DOMAIN, labels=["second"])
        is_new = self.storage.add_entity(updated)
        self.assertFalse(is_new)

        retrieved = self.storage.get_entity(entity.unique_key)
        self.assertIn("first", retrieved.labels)
        self.assertIn("second", retrieved.labels)

    def test_add_relation(self):
        e1 = Entity(value="example.com", entity_type=EntityType.DOMAIN)
        e2 = Entity(value="1.2.3.4", entity_type=EntityType.IP)
        self.storage.add_entity(e1)
        self.storage.add_entity(e2)

        rel = Relation(
            source_key=e1.unique_key,
            target_key=e2.unique_key,
            relation_type=RelationType.RESOLVES_TO,
        )
        is_new = self.storage.add_relation(rel)
        self.assertTrue(is_new)

    def test_search_entities(self):
        self.storage.add_entity(Entity(value="example.com", entity_type=EntityType.DOMAIN))
        self.storage.add_entity(Entity(value="test.org", entity_type=EntityType.DOMAIN))
        self.storage.add_entity(Entity(value="1.2.3.4", entity_type=EntityType.IP))

        results = self.storage.search_entities("example")
        self.assertEqual(len(results), 1)

        results = self.storage.search_entities("", EntityType.DOMAIN)
        self.assertEqual(len(results), 2)

    def test_stats(self):
        self.storage.add_entity(Entity(value="example.com", entity_type=EntityType.DOMAIN))
        self.storage.add_entity(Entity(value="1.2.3.4", entity_type=EntityType.IP))

        stats = self.storage.get_stats()
        self.assertEqual(stats["entities"], 2)
        self.assertEqual(stats["relations"], 0)

    def test_export_json(self):
        self.storage.add_entity(Entity(value="example.com", entity_type=EntityType.DOMAIN))
        data = self.storage.export_json()
        self.assertIn("entities", data)
        self.assertIn("relations", data)
        self.assertEqual(len(data["entities"]), 1)

    def test_clear(self):
        self.storage.add_entity(Entity(value="example.com", entity_type=EntityType.DOMAIN))
        self.storage.clear()
        stats = self.storage.get_stats()
        self.assertEqual(stats["entities"], 0)


class TestEnrichers(unittest.TestCase):
    """Test enricher registry and built-in enrichers."""

    def test_registry(self):
        registry = EnricherRegistry()
        register_builtin_enrichers(registry)
        self.assertGreater(len(registry), 0)

    def test_dns_enricher_supported_types(self):
        enricher = DNSResolverEnricher()
        self.assertIn(EntityType.DOMAIN, enricher.supported_types)
        self.assertIn(EntityType.URL, enricher.supported_types)

    def test_email_enricher(self):
        enricher = EmailPatternEnricher()
        entity = Entity(value="test@example.com", entity_type=EntityType.EMAIL)
        result = enricher.enrich(entity)
        self.assertTrue(result.success)
        self.assertGreater(result.found_count, 0)

    def test_url_analyzer(self):
        enricher = URLAnalyzerEnricher()
        entity = Entity(value="https://example.com:8080/path?q=1", entity_type=EntityType.URL)
        result = enricher.enrich(entity)
        self.assertTrue(result.success)
        self.assertGreater(result.found_count, 0)

    def test_enricher_can_enrich(self):
        dns = DNSResolverEnricher()
        domain = Entity(value="example.com", entity_type=EntityType.DOMAIN)
        ip = Entity(value="1.2.3.4", entity_type=EntityType.IP)
        self.assertTrue(dns.can_enrich(domain))
        self.assertFalse(dns.can_enrich(ip))


class TestEntityDetection(unittest.TestCase):
    """Test automatic entity type detection."""

    def test_detect_domain(self):
        self.assertEqual(detect_entity_type("example.com"), EntityType.DOMAIN)

    def test_detect_ip(self):
        self.assertEqual(detect_entity_type("192.168.1.1"), EntityType.IP)
        self.assertEqual(detect_entity_type("8.8.8.8"), EntityType.IP)

    def test_detect_email(self):
        self.assertEqual(detect_entity_type("test@example.com"), EntityType.EMAIL)

    def test_detect_url(self):
        self.assertEqual(detect_entity_type("https://example.com"), EntityType.URL)
        self.assertEqual(detect_entity_type("http://test.org/path"), EntityType.URL)

    def test_detect_cve(self):
        self.assertEqual(detect_entity_type("CVE-2024-1234"), EntityType.CVE)

    def test_detect_hash_md5(self):
        self.assertEqual(detect_entity_type("d41d8cd98f00b204e9800998ecf8427e"), EntityType.HASH)

    def test_detect_hash_sha256(self):
        sha256 = "a" * 64
        self.assertEqual(detect_entity_type(sha256), EntityType.HASH)


if __name__ == "__main__":
    unittest.main()
