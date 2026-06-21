"""Recursively walk a tool definition and yield every string value with its JSON path."""
from __future__ import annotations

from collections.abc import Generator


def walk_strings(obj: object, path: str = "") -> Generator[tuple[str, str], None, None]:
    """Yield (json_path, string_value) for every string in obj, including dict keys.

    Path conventions:
      - Dict value at key k from parent p:  p.k   (or just k at the root)
      - Dict key k at parent p:             p[~k]  (~ marks a key, not a value)
      - List item at index i from parent p: p[i]

    Non-string scalars (int, float, bool, None) are silently skipped.
    """
    if isinstance(obj, str):
        yield (path, obj)
    elif isinstance(obj, dict):
        for key, value in obj.items():
            # The key name is itself a potential injection site.
            yield (f"{path}[~{key}]", key)
            child_path = f"{path}.{key}" if path else key
            yield from walk_strings(value, child_path)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            yield from walk_strings(item, f"{path}[{i}]")
