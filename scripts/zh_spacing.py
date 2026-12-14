#!/usr/bin/env python3
"""Insert a space between Chinese characters and adjacent ASCII letters or digits.

The Chinese lessons follow one rule (issue #112): a space separates a Chinese
character from an English word or a number, as in "使用 eBPF 跟踪 3 个函数".
Code blocks (fenced or indented), inline code, link targets, HTML tags, bare
URLs and section headings (## and deeper, whose text sets the anchor IDs) are
left as they are.

Usage:
    python3 scripts/zh_spacing.py --check [FILE ...]   # list lines that need a space
    python3 scripts/zh_spacing.py --write [FILE ...]   # fix them in place

Without FILE arguments every *.zh.md file outside src/third_party is processed,
together with the Chinese templates in scripts/ that generate README.zh.md and
src/SUMMARY.zh.md.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

CJK = "㐀-䶿一-鿿豈-﫿"
CJK_THEN_ASCII = re.compile(f"([{CJK}])([A-Za-z0-9])")
ASCII_THEN_CJK = re.compile(f"([A-Za-z0-9])([{CJK}])")

# Spans that must not change: inline code, link/image targets, autolinks and
# HTML tags, bare URLs.
PROTECTED = re.compile(
    r"(`+)(?:.+?)\1"  # inline code, any number of backticks
    r"|\]\([^)]*\)"  # ](target)
    r"|<[^>\n]+>"  # <https://...> and HTML tags
    r"|https?://[^\s)\]>]+"  # bare URLs
)
FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
SUBHEADING = re.compile(r"^#{2,6}\s")


def space_text(text: str) -> str:
    text = CJK_THEN_ASCII.sub(r"\1 \2", text)
    return ASCII_THEN_CJK.sub(r"\1 \2", text)


def space_line(line: str) -> str:
    out = []
    pos = 0
    for match in PROTECTED.finditer(line):
        out.append(space_text(line[pos : match.start()]))
        out.append(match.group(0))
        pos = match.end()
    out.append(space_text(line[pos:]))
    return "".join(out)


def space_markdown(text: str) -> str:
    lines = text.splitlines(keepends=True)
    fence = None
    for index, line in enumerate(lines):
        opening = FENCE.match(line)
        if fence is not None:
            if opening and opening.group(1)[0] == fence[0] and len(opening.group(1)) >= len(fence):
                fence = None
            continue
        if opening:
            fence = opening.group(1)
            continue
        if line.startswith("    ") or line.startswith("\t"):
            # Possible indented code block; leave it alone.
            continue
        if SUBHEADING.match(line):
            # Section headings give the page its anchor IDs; changing their
            # text would break links to those anchors.
            continue
        lines[index] = space_line(line)
    return "".join(lines)


def default_files() -> list[pathlib.Path]:
    candidates = list(REPO_ROOT.rglob("*.zh.md")) + list(REPO_ROOT.glob("scripts/*.zh.md.template"))
    return sorted(
        path
        for path in candidates
        if "third_party" not in path.relative_to(REPO_ROOT).parts and ".git" not in path.parts
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="report lines that need a space")
    mode.add_argument("--write", action="store_true", help="rewrite files in place")
    parser.add_argument("files", nargs="*", type=pathlib.Path)
    args = parser.parse_args(argv)

    files = args.files or default_files()
    changed = 0
    for path in files:
        before = path.read_text(encoding="utf-8")
        after = space_markdown(before)
        if before == after:
            continue
        changed += 1
        if args.write:
            path.write_text(after, encoding="utf-8")
            print(f"fixed {path}")
        else:
            for number, (old, new) in enumerate(zip(before.splitlines(), after.splitlines()), 1):
                if old != new:
                    print(f"{path}:{number}: {new.strip()}")
    if args.check and changed:
        print(f"{changed} file(s) need spacing; run with --write", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
