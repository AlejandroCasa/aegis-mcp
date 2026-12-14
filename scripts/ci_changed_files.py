"""Classify a pull request's changed files as docs/legal-only (CI helper).

Reads newline-separated repository paths (``git diff --name-only``) from
stdin and prints ``docs_only=true`` or ``docs_only=false`` in the
``$GITHUB_OUTPUT`` ``key=value`` format. A change set is docs/legal-only when it
is non-empty and every path's basename is, case-insensitively, ``LICENSE``,
``.gitignore`` or ends in ``.md`` (in any directory, e.g. ``docs/README.md``).

An empty change set is never docs-only, so CI fails safe and runs every gate.
Paths are only compared as strings; nothing is executed or opened. Usage::

    git diff --name-only "$BASE_SHA" HEAD \
        | uv run --no-sync python -m scripts.ci_changed_files >> "$GITHUB_OUTPUT"
"""

import sys
from collections.abc import Iterable
from pathlib import PurePosixPath

DOCS_EXACT_NAMES = frozenset({"license", ".gitignore"})
DOCS_SUFFIXES = (".md",)


def is_docs_file(path: str) -> bool:
    """True when ``path`` is a Markdown, ``LICENSE`` or ``.gitignore`` file."""
    name = PurePosixPath(path.strip().replace("\\", "/")).name.lower()
    if not name:
        return False
    return name in DOCS_EXACT_NAMES or name.endswith(DOCS_SUFFIXES)


def is_docs_only(paths: Iterable[str]) -> bool:
    """True when there is at least one path and every path is a docs file."""
    changed = [path for path in paths if path.strip()]
    return bool(changed) and all(is_docs_file(path) for path in changed)


def main() -> int:
    """Print the ``docs_only`` GitHub Actions output for paths on stdin."""
    paths = [line for line in sys.stdin.read().splitlines() if line.strip()]
    docs_only = is_docs_only(paths)
    print(f"docs_only={str(docs_only).lower()}")
    print(
        f"{len(paths)} changed file(s); docs/legal-only={docs_only}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
