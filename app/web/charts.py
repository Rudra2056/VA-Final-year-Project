"""Turn counts into SVG coordinates for the Overview.

The security policy blocks inline styles and the lab has no internet access, so
charts are plain SVG drawn by the template. This module only does the geometry.
"""
from datetime import date

LEFT, TOP, HEIGHT, BASE = 34, 10, 130, 140  # plot area; labels sit below BASE


def axis_max(largest: int) -> int:
    """A round number at or above the largest value that splits into four whole steps."""
    step, scale = 1, 1
    while True:
        for m in (1, 2, 5):
            step = m * scale
            if step * 4 >= largest:
                return step * 4
        scale *= 10


def _ticks(top: int) -> list[dict]:
    return [{"y": BASE - HEIGHT * i / 4, "label": top * i // 4} for i in range(5)]


def columns(groups: list[tuple[str, list[tuple[str, int]]]]) -> dict:
    """Stacked columns. groups = [(label, [(css class, count), ...]), ...]"""
    longest = max((len(label) for label, _ in groups), default=0)
    width = max(340, LEFT + (7 * longest + 10) * len(groups))  # wide enough that labels never touch
    slot = (width - LEFT) / max(1, len(groups))
    top = axis_max(max((sum(n for _, n in parts) for _, parts in groups), default=0))
    bars, labels = [], []
    for i, (label, parts) in enumerate(groups):
        middle, y = LEFT + slot * (i + 0.5), float(BASE)
        for css, n in parts:
            h = HEIGHT * n / top
            y -= h
            if n:
                bars.append({"x": round(middle - 18, 1), "y": round(y, 1), "h": round(h, 1), "css": css})
        labels.append({"x": round(middle, 1), "text": label, "total": sum(n for _, n in parts), "y": round(y - 5, 1)})
    return {"width": width, "ticks": _ticks(top), "bars": bars, "labels": labels}


def running_total(days: list[tuple[str, int]]) -> dict:
    """A line through (ISO day, total). Days are spaced by the calendar, not evenly."""
    top = axis_max(days[-1][1] if days else 0)
    if not days:
        return {"width": 340, "ticks": _ticks(top), "points": [], "line": ""}
    first = date.fromisoformat(days[0][0])
    span = (date.fromisoformat(days[-1][0]) - first).days
    points = []
    for day, total in days:
        d = date.fromisoformat(day)
        x = LEFT + 30 + (340 - LEFT - 60) * ((d - first).days / span if span else 0.5)
        points.append({"x": round(x, 1), "y": round(BASE - HEIGHT * total / top, 1), "total": total,
                       "text": f"{d.day} {d:%b}"})
    return {"width": 340, "ticks": _ticks(top), "points": points,
            "line": " ".join(f"{p['x']},{p['y']}" for p in points)}
