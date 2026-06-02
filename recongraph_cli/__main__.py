"""
ReconGraph CLI - Lightweight Terminal OSINT Entity Relationship Graph Investigation Engine

A zero-dependency terminal tool for security researchers, analysts, and investigators
to explore entity relationships through OSINT enrichment.
"""

import sys
from .cli import main

if __name__ == "__main__":
    sys.exit(main())
