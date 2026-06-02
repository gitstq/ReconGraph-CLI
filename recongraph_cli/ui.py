"""
Terminal UI rendering utilities for ReconGraph CLI.
Provides colorful output, progress display, and graph visualization.
"""

import os
import sys
import json
import textwrap
from datetime import datetime
from typing import Optional

from .models import Entity, Relation, EntityType, RelationType


# ANSI color codes
class Colors:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    WHITE = "\033[37m"
    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"
    BG_BLUE = "\033[44m"


def supports_color() -> bool:
    """Check if terminal supports color output."""
    if os.environ.get("NO_COLOR"):
        return False
    if not hasattr(sys.stdout, "isatty"):
        return False
    if not sys.stdout.isatty():
        return os.environ.get("FORCE_COLOR", "")
    return True


# Global color support flag
COLOR_ENABLED = supports_color()


def style(text: str, *styles: str) -> str:
    """Apply color styles to text."""
    if not COLOR_ENABLED:
        return text
    color_map = {
        "reset": Colors.RESET, "bold": Colors.BOLD, "dim": Colors.DIM,
        "red": Colors.RED, "green": Colors.GREEN, "yellow": Colors.YELLOW,
        "blue": Colors.BLUE, "magenta": Colors.MAGENTA, "cyan": Colors.CYAN,
        "white": Colors.WHITE, "bg_red": Colors.BG_RED,
        "bg_green": Colors.BG_GREEN, "bg_blue": Colors.BG_BLUE,
    }
    result = ""
    for s in styles:
        result += color_map.get(s, "")
    result += text
    result += Colors.RESET
    return result


def print_banner():
    """Print the ReconGraph CLI banner."""
    banner = r"""
    ╔══════════════════════════════════════════════════════╗
    ║                                                      ║
    ║   🔍  ReconGraph CLI  v1.0.0                         ║
    ║   Lightweight OSINT Entity Relationship Graph Engine  ║
    ║                                                      ║
    ╚══════════════════════════════════════════════════════╝
"""
    print(style(banner, "cyan", "bold"))


def print_success(msg: str):
    print(f"  {style('✓', 'green', 'bold')} {msg}")


def print_error(msg: str):
    print(f"  {style('✗', 'red', 'bold')} {msg}")


def print_warning(msg: str):
    print(f"  {style('⚠', 'yellow', 'bold')} {msg}")


def print_info(msg: str):
    print(f"  {style('ℹ', 'blue', 'bold')} {msg}")


def print_step(step: int, total: int, msg: str):
    print(f"  {style(f'[{step}/{total}]', 'cyan', 'bold')} {msg}")


def print_entity(entity: Entity, indent: int = 2):
    """Print an entity with colored formatting."""
    prefix = " " * indent
    type_colors = {
        EntityType.DOMAIN: "yellow",
        EntityType.IP: "green",
        EntityType.ASN: "magenta",
        EntityType.URL: "blue",
        EntityType.EMAIL: "cyan",
        EntityType.ORGANIZATION: "white",
        EntityType.LOCATION: "blue",
        EntityType.PORT: "red",
        EntityType.TECHNOLOGY: "magenta",
        EntityType.CERTIFICATE: "yellow",
    }
    color = type_colors.get(entity.entity_type, "white")
    type_icon = {
        EntityType.DOMAIN: "🌐",
        EntityType.IP: "📡",
        EntityType.ASN: "🏢",
        EntityType.URL: "🔗",
        EntityType.EMAIL: "📧",
        EntityType.ORGANIZATION: "🏛️",
        EntityType.LOCATION: "📍",
        EntityType.PORT: "🚪",
        EntityType.TECHNOLOGY: "⚙️",
        EntityType.CERTIFICATE: "📜",
        EntityType.USERNAME: "👤",
        EntityType.HASH: "#️⃣",
        EntityType.CVE: "🔒",
        EntityType.PHONE: "📱",
        EntityType.CUSTOM: "📌",
    }
    icon = type_icon.get(entity.entity_type, "📌")

    labels_str = ""
    if entity.labels:
        labels_str = style(f" [{', '.join(entity.labels)}]", "dim")

    source_str = ""
    if entity.source:
        source_str = style(f" (via {entity.source})", "dim")

    print(f"{prefix}{icon} {style(entity.value, color, 'bold')}{labels_str}{source_str}")

    if entity.properties:
        for key, val in entity.properties.items():
            if isinstance(val, list):
                val = ", ".join(str(v) for v in val[:5])
            print(f"{prefix}    {style(key, 'dim')}: {val}")


def print_relation(source: Entity, relation: Relation, target: Entity, indent: int = 2):
    """Print a relation between entities."""
    prefix = " " * indent
    rel_icons = {
        RelationType.RESOLVES_TO: "→",
        RelationType.HOSTED_ON: "📦",
        RelationType.BELONGS_TO: "⊂",
        RelationType.CONTAINS: "⊕",
        RelationType.SUBDOMAIN_OF: "📁",
        RelationType.OWNED_BY: "👤",
        RelationType.LOCATED_IN: "📍",
        RelationType.USES: "⚙️",
        RelationType.LINKED_TO: "🔗",
        RelationType.SAME_AS: "≡",
        RelationType.DERIVED_FROM: "↩",
        RelationType.CUSTOM: "→",
    }
    icon = rel_icons.get(relation.relation_type, "→")
    rel_color = "cyan"

    type_colors = {
        EntityType.DOMAIN: "yellow",
        EntityType.IP: "green",
        EntityType.ASN: "magenta",
        EntityType.URL: "blue",
        EntityType.EMAIL: "cyan",
        EntityType.ORGANIZATION: "white",
        EntityType.LOCATION: "blue",
        EntityType.PORT: "red",
        EntityType.TECHNOLOGY: "magenta",
    }

    src_color = type_colors.get(source.entity_type, "white")
    tgt_color = type_colors.get(target.entity_type, "white")

    print(f"{prefix}{style(source.value[:30], src_color)} {style(icon, rel_color)} "
          f"[{style(relation.relation_type.value, rel_color)}] {style(icon, rel_color)} "
          f"{style(target.value[:40], tgt_color)}")


def print_graph_stats(stats: dict):
    """Print graph statistics."""
    print(style("\n  📊 Graph Statistics", "bold", "cyan"))
    print(f"  {'─' * 40}")
    print(f"  {style('Entities:', 'bold')} {style(str(stats['entities']), 'green', 'bold')}")
    print(f"  {style('Relations:', 'bold')} {style(str(stats['relations']), 'yellow', 'bold')}")
    if stats.get("by_type"):
        print(f"  {style('By Type:', 'bold')}")
        for etype, count in sorted(stats["by_type"].items(), key=lambda x: -x[1]):
            bar = "█" * min(count, 30)
            print(f"    {style(etype, 'cyan'):12} {style(bar, 'green')} {count}")


def print_enricher_result(result, entity: Entity):
    """Print the result of an enricher execution."""
    if result.success:
        print_success(f"{result.enricher_name}: found {result.found_count} entities ({result.duration_ms:.0f}ms)")
    else:
        print_error(f"{result.enricher_name}: {', '.join(result.errors[:2])}")

    for warning in result.warnings:
        print_warning(f"{result.enricher_name}: {warning}")


def render_ascii_graph(entities: list[Entity], relations: list[Relation], max_display: int = 20):
    """Render a simple ASCII graph visualization."""
    if not entities:
        print_info("No entities to visualize")
        return

    print(style("\n  🕸️ Entity Relationship Graph", "bold", "cyan"))
    print(f"  {'─' * 50}")

    # Build adjacency info
    entity_map = {e.unique_key: e for e in entities[:max_display]}
    displayed_relations = [r for r in relations
                           if r.source_key in entity_map and r.target_key in entity_map][:max_display * 2]

    # Print entities
    print(style("\n  Entities:", "bold"))
    for entity in entities[:max_display]:
        print_entity(entity, indent=4)

    # Print relations
    if displayed_relations:
        print(style("\n  Relations:", "bold"))
        for rel in displayed_relations:
            src = entity_map.get(rel.source_key)
            tgt = entity_map.get(rel.target_key)
            if src and tgt:
                print_relation(src, rel, tgt, indent=4)

    if len(entities) > max_display:
        print_info(f"... and {len(entities) - max_display} more entities")


def generate_markdown_report(entities: list[Entity], relations: list[Relation], stats: dict, target: str) -> str:
    """Generate a Markdown investigation report."""
    lines = [
        f"# 🔍 OSINT Investigation Report",
        f"",
        f"**Target:** `{target}`",
        f"**Date:** {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC",
        f"**Generated by:** ReconGraph CLI v1.0.0",
        f"",
        f"## 📊 Summary",
        f"",
        f"| Metric | Value |",
        f"|--------|-------|",
        f"| Total Entities | {stats['entities']} |",
        f"| Total Relations | {stats['relations']} |",
    ]

    if stats.get("by_type"):
        lines.append(f"")
        lines.append(f"### Entity Types")
        lines.append(f"")
        for etype, count in sorted(stats["by_type"].items(), key=lambda x: -x[1]):
            lines.append(f"- **{etype}**: {count}")

    lines.extend([
        f"",
        f"## 🌐 Entities",
        f"",
    ])

    for entity in entities:
        type_icon = {
            EntityType.DOMAIN: "🌐", EntityType.IP: "📡", EntityType.ASN: "🏢",
            EntityType.URL: "🔗", EntityType.EMAIL: "📧", EntityType.ORGANIZATION: "🏛️",
            EntityType.LOCATION: "📍", EntityType.PORT: "🚪", EntityType.TECHNOLOGY: "⚙️",
        }
        icon = type_icon.get(entity.entity_type, "📌")
        lines.append(f"### {icon} `{entity.value}`")
        lines.append(f"- **Type:** {entity.entity_type.value}")
        if entity.labels:
            lines.append(f"- **Labels:** {', '.join(entity.labels)}")
        if entity.source:
            lines.append(f"- **Source:** {entity.source}")
        if entity.properties:
            lines.append(f"- **Properties:**")
            for k, v in entity.properties.items():
                if isinstance(v, list):
                    v = ", ".join(str(x) for x in v[:5])
                lines.append(f"  - `{k}`: {v}")
        lines.append(f"")

    lines.extend([
        f"## 🔗 Relations",
        f"",
        f"| Source | Type | Target |",
        f"|--------|------|--------|",
    ])

    entity_map = {e.unique_key: e for e in entities}
    for rel in relations[:50]:
        src = entity_map.get(rel.source_key)
        tgt = entity_map.get(rel.target_key)
        if src and tgt:
            lines.append(f"| `{src.value}` | {rel.relation_type.value} | `{tgt.value}` |")

    lines.extend([
        f"",
        f"---",
        f"*Report generated by [ReconGraph CLI](https://github.com/gitstq/ReconGraph-CLI)*",
    ])

    return "\n".join(lines)
