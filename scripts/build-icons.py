#!/usr/bin/env python3
"""Build static/icons.svg — a sprite of the Font Awesome Free icons the UI uses.

Usage: python3 -I scripts/build-icons.py <path-to-extracted-fontawesome-free/package> static/icons.svg
Source: https://registry.npmjs.org/@fortawesome/fontawesome-free (v7.3.1)
Icons are CC BY 4.0 (https://fontawesome.com/license/free); attribution kept in the sprite.
"""
import re
import sys
from pathlib import Path

ICONS = [
    "folder", "sitemap", "building", "user", "users", "file", "chevron-right", "rotate-right",
    "magnifying-glass", "right-from-bracket", "plus", "pen", "arrows-up-down-left-right", "trash",
    "download", "lock", "server", "user-shield", "circle-exclamation", "circle-check", "circle-info",
    "triangle-exclamation", "database", "eye-slash", "folder-tree", "circle-nodes", "arrow-right", "xmark",
]

def main(pkg: str, out: str) -> None:
    symbols = []
    for name in ICONS:
        svg = (Path(pkg) / "svgs" / "solid" / f"{name}.svg").read_text()
        viewbox = re.search(r'viewBox="([^"]+)"', svg).group(1)
        paths = re.findall(r"<path[^>]*/>", svg)
        if not paths:
            raise SystemExit(f"no path in {name}")
        body = "".join(p.replace(' fill="currentColor"', "") for p in paths)
        symbols.append(f'<symbol id="fa-{name}" viewBox="{viewbox}">{body}</symbol>')
    Path(out).write_text(
        '<svg xmlns="http://www.w3.org/2000/svg">\n'
        "<!-- Font Awesome Free 7.3.1 by @fontawesome - https://fontawesome.com "
        "License - https://fontawesome.com/license/free (Icons: CC BY 4.0) Copyright Fonticons, Inc. -->\n"
        + "\n".join(symbols)
        + "\n</svg>\n"
    )

if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
