"""
Main CLI entry point for ReconGraph CLI.
"""

import argparse
import json
import sys
import os
from pathlib import Path

from .models import Entity, EntityType, RelationType
from .storage import GraphStorage
from .enricher_base import EnricherRegistry
from .enrichers import register_builtin_enrichers
from .ui import (
    print_banner, print_success, print_error, print_warning, print_info,
    print_step, print_entity, print_graph_stats, print_enricher_result,
    render_ascii_graph, generate_markdown_report, style,
)


def detect_entity_type(value: str) -> EntityType:
    """Auto-detect entity type from input value."""
    value_lower = value.lower().strip()

    # IP address (IPv4)
    parts = value_lower.split(".")
    if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return EntityType.IP

    # Email
    if "@" in value_lower and "." in value_lower.split("@")[-1]:
        return EntityType.EMAIL

    # URL
    if value_lower.startswith(("http://", "https://")):
        return EntityType.URL

    # CIDR
    if "/" in value_lower and parts[0].replace(".", "").isdigit():
        return EntityType.CIDR

    # CVE
    if value_lower.startswith("cve-"):
        return EntityType.CVE

    # Hash (MD5, SHA1, SHA256)
    if len(value_lower) in (32, 40, 64) and all(c in "0123456789abcdef" for c in value_lower):
        return EntityType.HASH

    # Default to domain
    return EntityType.DOMAIN


def cmd_scan(args):
    """Execute OSINT scan on target entities."""
    print_banner()

    # Initialize storage and enrichers
    storage = GraphStorage(args.database)
    registry = EnricherRegistry()
    register_builtin_enrichers(registry)

    targets = args.targets
    selected_enrichers = args.enrichers
    max_depth = args.depth
    output_file = args.output

    print_info(f"Database: {args.database}")
    print_info(f"Targets: {', '.join(targets)}")
    print_info(f"Available enrichers: {len(registry)}")
    print()

    total_entities = 0
    total_relations = 0
    all_entities = []

    # Process each target
    for target in targets:
        entity_type = detect_entity_type(target)
        entity = Entity(
            value=target,
            entity_type=entity_type,
            source="input",
        )

        print(style(f"\n  🎯 Scanning: {target} ({entity_type.value})", "bold", "yellow"))
        print(f"  {'─' * 50}")

        # Add initial entity
        storage.add_entity(entity)
        all_entities.append(entity)

        # BFS enrichment up to max_depth
        current_level = [entity]
        for depth in range(max_depth):
            if not current_level:
                break

            next_level = []
            print(style(f"\n  📡 Depth {depth + 1}/{max_depth}", "bold", "cyan"))

            for current_entity in current_level:
                # Get applicable enrichers
                applicable = registry.get_for_entity(current_entity)
                if selected_enrichers:
                    applicable = [e for e in applicable if e.name in selected_enrichers]

                for enricher in applicable:
                    result = enricher.enrich(current_entity)
                    print_enricher_result(result, current_entity)

                    # Store discovered entities and relations
                    for new_entity in result.entities:
                        is_new = storage.add_entity(new_entity)
                        if is_new:
                            all_entities.append(new_entity)
                            next_level.append(new_entity)
                            total_entities += 1

                    for relation in result.relations:
                        # Ensure source entity exists
                        if not storage.get_entity(relation.source_key):
                            storage.add_entity(current_entity)
                        is_new = storage.add_relation(relation)
                        if is_new:
                            total_relations += 1

            current_level = next_level
            if not next_level:
                print_info(f"No new entities discovered at depth {depth + 1}")

    # Print results
    stats = storage.get_stats()
    print_graph_stats(stats)

    # Render graph visualization
    all_entities_list = storage.get_all_entities()
    all_relations_list = storage.get_all_relations()
    render_ascii_graph(all_entities_list, all_relations_list)

    # Export report
    if output_file:
        if output_file.endswith(".json"):
            export_data = storage.export_json()
            with open(output_file, "w", encoding="utf-8") as f:
                json.dump(export_data, f, indent=2, ensure_ascii=False)
            print_success(f"JSON report exported to: {output_file}")
        elif output_file.endswith(".md"):
            report = generate_markdown_report(
                all_entities_list, all_relations_list, stats,
                ", ".join(targets)
            )
            with open(output_file, "w", encoding="utf-8") as f:
                f.write(report)
            print_success(f"Markdown report exported to: {output_file}")
        else:
            print_warning(f"Unsupported output format: {output_file}")

    storage.close()
    print(style(f"\n  ✨ Scan complete! {total_entities} entities, {total_relations} relations discovered.", "green", "bold"))
    return 0


def cmd_enrichers(args):
    """List available enrichers."""
    print_banner()
    registry = EnricherRegistry()
    register_builtin_enrichers(registry)

    print(style(f"\n  📦 Available Enrichers ({len(registry)})", "bold", "cyan"))
    print(f"  {'─' * 60}")

    for enricher in registry.get_all():
        types_str = ", ".join(t.value for t in enricher.supported_types)
        api_key = style("🔑 API Key Required", "yellow") if enricher.requires_api_key else style("✓ Free", "green")
        print(f"\n  {style(enricher.name, 'bold', 'green')}")
        print(f"    {style('Description:', 'dim')} {enricher.description}")
        print(f"    {style('Input types:', 'dim')} {types_str}")
        print(f"    {style('Auth:', 'dim')} {api_key}")

    return 0


def cmd_graph(args):
    """Display current graph state."""
    print_banner()
    storage = GraphStorage(args.database)

    stats = storage.get_stats()
    if stats["entities"] == 0:
        print_warning("Graph is empty. Run a scan first.")
        storage.close()
        return 0

    print_graph_stats(stats)

    entities = storage.get_all_entities()
    relations = storage.get_all_relations()
    render_ascii_graph(entities, relations, max_display=args.limit)

    # Search if query provided
    if args.query:
        results = storage.search_entities(args.query)
        if results:
            print(style(f"\n  🔎 Search results for '{args.query}':", "bold", "cyan"))
            for entity in results:
                print_entity(entity)
        else:
            print_warning(f"No entities matching '{args.query}'")

    storage.close()
    return 0


def cmd_export(args):
    """Export graph data."""
    print_banner()
    storage = GraphStorage(args.database)

    stats = storage.get_stats()
    if stats["entities"] == 0:
        print_warning("Graph is empty. Nothing to export.")
        storage.close()
        return 0

    output = args.output or "recongraph_report.md"
    entities = storage.get_all_entities()
    relations = storage.get_all_relations()

    if output.endswith(".json"):
        data = storage.export_json()
        with open(output, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        print_success(f"JSON exported to: {output}")
    elif output.endswith(".md"):
        report = generate_markdown_report(entities, relations, stats, "ReconGraph Export")
        with open(output, "w", encoding="utf-8") as f:
            f.write(report)
        print_success(f"Markdown report exported to: {output}")
    else:
        print_error(f"Unsupported format: {output} (use .json or .md)")

    storage.close()
    return 0


def cmd_clear(args):
    """Clear graph data."""
    print_banner()
    storage = GraphStorage(args.database)
    storage.clear()
    print_success("Graph data cleared.")
    storage.close()
    return 0


def cmd_stats(args):
    """Show graph statistics."""
    print_banner()
    storage = GraphStorage(args.database)
    stats = storage.get_stats()
    print_graph_stats(stats)

    # Database size
    db_size = os.path.getsize(args.database) if os.path.exists(args.database) else 0
    print(f"\n  {style('Database size:', 'bold')} {db_size / 1024:.1f} KB")
    print(f"  {style('Database path:', 'bold')} {args.database}")

    storage.close()
    return 0


def main():
    parser = argparse.ArgumentParser(
        prog="recongraph",
        description="🔍 ReconGraph CLI - Lightweight OSINT Entity Relationship Graph Investigation Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  recongraph scan example.com
  recongraph scan 8.8.8.8 --depth 2 --output report.md
  recongraph scan example.com --enrichers dns-resolve ip-geo whois
  recongraph enrichers
  recongraph graph --query example
  recongraph export --output report.json
  recongraph stats
  recongraph clear
        """,
    )

    parser.add_argument("-v", "--version", action="version", version=f"ReconGraph CLI v1.0.0")
    parser.add_argument("-d", "--database", default=str(Path.home() / ".recongraph" / "graph.db"),
                       help="Path to SQLite database (default: ~/.recongraph/graph.db)")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # scan command
    scan_parser = subparsers.add_parser("scan", help="Scan target entities for OSINT data")
    scan_parser.add_argument("targets", nargs="+", help="Target entities (domains, IPs, emails, URLs)")
    scan_parser.add_argument("-e", "--enrichers", nargs="+", help="Specific enrichers to use")
    scan_parser.add_argument("--depth", type=int, default=2, help="Max enrichment depth (default: 2)")
    scan_parser.add_argument("-o", "--output", help="Output file path (.json or .md)")

    # enrichers command
    subparsers.add_parser("enrichers", help="List available enrichers")

    # graph command
    graph_parser = subparsers.add_parser("graph", help="Display current graph state")
    graph_parser.add_argument("-q", "--query", help="Search entities by value")
    graph_parser.add_argument("-l", "--limit", type=int, default=20, help="Max entities to display")

    # export command
    export_parser = subparsers.add_parser("export", help="Export graph data")
    export_parser.add_argument("-o", "--output", help="Output file path (.json or .md)")

    # clear command
    subparsers.add_parser("clear", help="Clear all graph data")

    # stats command
    subparsers.add_parser("stats", help="Show graph statistics")

    args = parser.parse_args()

    if args.command is None:
        parser.print_help()
        return 0

    commands = {
        "scan": cmd_scan,
        "enrichers": cmd_enrichers,
        "graph": cmd_graph,
        "export": cmd_export,
        "clear": cmd_clear,
        "stats": cmd_stats,
    }

    try:
        return commands[args.command](args)
    except KeyboardInterrupt:
        print(f"\n{style('  ⏹ Interrupted by user', 'yellow')}")
        return 130
    except Exception as e:
        print_error(f"Unexpected error: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
