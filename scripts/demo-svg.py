#!/usr/bin/env python3
"""Render a terminal capture of attackscout-agent as docs/demo.svg.

Usage (from the repository root, after `go build -o attackscout-agent .`):

    cd testdata && ../attackscout-agent scan --root wordpress --nginx nginx \
        --explain --quiet > ../demo.txt; cd .. && python3 scripts/demo-svg.py demo.txt

The text is real output, shortened: only the lines kept below are drawn.
"""
import html
import sys

WIDTH = 124         # characters per line, longer lines are cut


def pick(lines):
    """Header and checks, then the first finding of a few different kinds
    with its explanation, then the summary. The component list is left out."""
    out, block, seen, section = [], [], set(), "head"
    wanted = ("sensitive-", "wpconfig-salt", "php-eol")
    for line in lines + [""]:
        if line in ("Checks", "Components", "Findings") or line.startswith("Summary"):
            section = line.split(":")[0]
        if section == "Components":
            continue
        if section == "Findings" and line.startswith("  ["):
            fid = line.split("] ", 1)[1].split(":", 1)[0]
            kind = next((w for w in wanted if w in fid), None)
            block = [] if kind is None or kind in seen else [line]
            if block:
                seen.add(kind)
                out.append(line)
            continue
        if section == "Findings" and line.startswith("      "):
            if block:
                out.append(line)
            continue
        if section == "Findings" and line == "" and out[-1] != "  [...]":
            out.append("  [...]")
        out.append(line)
    return [l.replace("\\", "/") for l in out]


def color(line):
    if line.startswith("  [CRITICAL]"):
        return "#ff6b6b"
    if line.startswith("  [HIGH]"):
        return "#ffa94d"
    if line.startswith("  [MEDIUM]"):
        return "#ffd43b"
    if "in plain words:" in line or "risk:" in line or "first step:" in line:
        return "#8ce99a"
    if "guide:" in line or line.startswith("https://"):
        return "#74c0fc"
    if line.startswith("AttackScout") or line in ("Checks", "Findings") or line.startswith("Summary"):
        return "#ffffff"
    return "#ced4da"


def main():
    lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
    lines = ["$ attackscout-agent scan --explain"] + pick(lines)
    lines = [l if len(l) <= WIDTH else l[: WIDTH - 1] + "…" for l in lines]
    lh, cw, pad = 18, 7.8, 16
    w = int(WIDTH * cw + 2 * pad)
    h = int(len(lines) * lh + 2 * pad + 28)
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="attackscout-agent scan --explain output">',
        f'<rect width="{w}" height="{h}" rx="8" fill="#1e1e2e"/>',
        '<circle cx="20" cy="16" r="6" fill="#ff5f56"/><circle cx="40" cy="16" r="6" fill="#ffbd2e"/><circle cx="60" cy="16" r="6" fill="#27c93f"/>',
        '<g font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="13" xml:space="preserve">',
    ]
    for i, l in enumerate(lines):
        y = pad + 28 + i * lh
        fill = "#b2f2bb" if i == 0 else color(l)
        parts.append(f'<text x="{pad}" y="{y}" fill="{fill}">{html.escape(l)}</text>')
    parts.append("</g></svg>")
    open("docs/demo.svg", "w", encoding="utf-8", newline="\n").write("\n".join(parts) + "\n")
    print(f"docs/demo.svg: {len(lines)} lines")


if __name__ == "__main__":
    main()
