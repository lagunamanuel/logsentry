"""Render a self-contained SVG from the measured medians."""
import csv
from html import escape
from pathlib import Path
import sys


def render(dest):
    with (dest / "summary.csv").open() as stream:
        rows = list(csv.DictReader(stream))
    metrics = [
        ("wall_s_median", "Wall time · s", "#22d3ee"),
        ("rss_mib_median", "Peak RSS · MiB", "#fbbf24"),
        ("cpu_pct_median", "CPU · % of one core", "#86efac"),
    ]
    sizes = list(dict.fromkeys(row["lines"] for row in rows))
    height = 120 + 78 * len(sizes) + 28 * len(rows)
    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1080 {height}">',
        '<rect width="100%" height="100%" fill="#101923"/>',
        '<g font-family="monospace" font-size="15" fill="#e2e8f0">',
        '<text x="26" y="40" font-size="24">LogSentry / Offline CLI</text>',
        '<text x="26" y="70">Medians · Each column is scaled independently within each input size.</text>',
    ]
    y = 110
    for size in sizes:
        subset = [row for row in rows if row["lines"] == size]
        svg.append(f'<text x="26" y="{y}" font-weight="bold">{int(size):,} lines</text>')
        for i, (metric, label, color) in enumerate(metrics):
            x = 200 + 290 * i
            maximum = max(float(row[metric]) for row in subset) or 1
            svg.append(f'<text x="{x}" y="{y}" fill="{color}">{label}</text>')
            for j, row in enumerate(subset, 1):
                value = float(row[metric])
                top = y + 28 * j
                if i == 0:
                    svg.append(f'<text x="26" y="{top}">{escape(row["mode"])}</text>')
                svg.append(f'<rect x="{x}" y="{top-11}" width="{185*value/maximum:.2f}" '
                           f'height="10" rx="3" fill="{color}"/>')
                svg.append(f'<text x="{x+265}" y="{top}" text-anchor="end">{value:.3f}</text>')
        y += 78 + 28 * len(subset)
    (dest / "results.svg").write_text("\n".join(svg + ["</g></svg>"]), encoding="utf-8")


if __name__ == "__main__":
    render(Path(sys.argv[1]))
