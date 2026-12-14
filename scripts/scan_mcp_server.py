"""Backwards-compatible alias of :mod:`app.scan` (the poisoning scanner CLI).

The implementation moved to ``app/scan.py`` so it ships in the PyPI wheel as
the ``aegis-mcp-scan`` console script. This module keeps the historical entry
points working unchanged::

    uv run python -m scripts.scan_mcp_server --manifest servers.json --json
    from scripts.scan_mcp_server import McpHttpClient, main

On import, ``sys.modules`` maps this name to :mod:`app.scan` itself, so
attribute patches (``monkeypatch.setattr(scan_mcp_server, "MAX_PAGES", 3)``)
reach the real implementation instead of a stale copy.
"""

import sys

from app import scan as _scan
from app.scan import ACCEPT as ACCEPT
from app.scan import CLIENT_INFO as CLIENT_INFO
from app.scan import EXIT_CLEAN as EXIT_CLEAN
from app.scan import EXIT_ERROR as EXIT_ERROR
from app.scan import EXIT_FINDINGS as EXIT_FINDINGS
from app.scan import LIST_METHODS as LIST_METHODS
from app.scan import MAX_PAGES as MAX_PAGES
from app.scan import PROTOCOL_VERSION as PROTOCOL_VERSION
from app.scan import McpHttpClient as McpHttpClient
from app.scan import ScanError as ScanError
from app.scan import build_parser as build_parser
from app.scan import collect as collect
from app.scan import fetch_manifest as fetch_manifest
from app.scan import load_manifests as load_manifests
from app.scan import main as main
from app.scan import parse_headers as parse_headers
from app.scan import render_json as render_json
from app.scan import render_text as render_text

if __name__ == "__main__":  # pragma: no cover
    sys.exit(_scan.main())
else:
    sys.modules[__name__] = _scan
