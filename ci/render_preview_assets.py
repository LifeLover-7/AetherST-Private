"""Generate baked raster layers used by the lightweight canvas game.

Run with Pillow installed: python ci/render_preview_assets.py
The generated PNGs are checked into preview/assets and packaged by the WebView APK.
"""
from __future__ import annotations

from pathlib import Path
import random
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "preview" / "assets"
OUT.mkdir(parents=True, exist_ok=True)
SCALE = 2
W, H = 960, 1542


def canvas(size: tuple[int, int], color: str = "#000000") -> tuple[Image.Image, ImageDraw.ImageDraw]:
    image = Image.new("RGB", (size[0] * SCALE, size[1] * SCALE), color)
    return image, ImageDraw.Draw(image)


def box(draw: ImageDraw.ImageDraw, coords: tuple[float, ...], fill: str | None = None,
        outline: str | None = None, width: int = 1) -> None:
    c = tuple(round(v * SCALE) for v in coords)
    draw.rectangle(c, fill=fill, outline=outline, width=width * SCALE)


def line(draw: ImageDraw.ImageDraw, points: list[tuple[float, float]], fill: str,
         width: int = 1) -> None:
    draw.line([(round(x * SCALE), round(y * SCALE)) for x, y in points], fill=fill,
              width=max(1, width * SCALE), joint="curve")


def ellipse(draw: ImageDraw.ImageDraw, coords: tuple[float, ...], outline: str,
            width: int = 1) -> None:
    c = tuple(round(v * SCALE) for v in coords)
    draw.ellipse(c, outline=outline, width=width * SCALE)


def save(image: Image.Image, name: str) -> None:
    image = image.resize((image.width // SCALE, image.height // SCALE), Image.Resampling.LANCZOS)
    image.save(OUT / name, format="PNG", optimize=True, compress_level=9)


def render_grass() -> Image.Image:
    im, d = canvas((W, H), "#276c40")
    for i in range(8):
        box(d, (i * W / 8, 0, (i + 1) * W / 8, H),
            "#2b7143" if i % 2 else "#25653b")
    white = "#79a781"
    box(d, (30, 30, W - 30, H - 30), outline=white, width=3)
    line(d, [(0, H * .52), (W, H * .52)], white, 3)
    ellipse(d, (W / 2 - 80, H * .52 - 80, W / 2 + 80, H * .52 + 80), white, 3)
    return im


def render_indoor() -> Image.Image:
    im, d = canvas((W, H), "#a96f3e")
    for i in range(12):
        box(d, (i * W / 12, 0, (i + 1) * W / 12, H),
            "#b37a45" if i % 2 else "#9f6337")
    white = "#ecd6b5"
    box(d, (34, 34, W - 34, H - 34), outline=white, width=4)
    line(d, [(34, H / 2), (W - 34, H / 2)], white, 4)
    ellipse(d, (W / 2 - 92, H / 2 - 92, W / 2 + 92, H / 2 + 92), white, 4)
    for y, top in ((34, True), (H - 34, False)):
        by = y if top else y - 205
        box(d, (W * .25, by, W * .75, by + 205), outline=white, width=4)
        cy = by + (205 if top else 0)
        ellipse(d, (W / 2 - 70, cy - 70, W / 2 + 70, cy + 70), white, 3)
        d.ellipse(((W / 2 - 4) * SCALE, (by + (150 if top else 55) - 4) * SCALE,
                   (W / 2 + 4) * SCALE, (by + (150 if top else 55) + 4) * SCALE), fill="#fff3d7")
    box(d, (W * .49, 8, W * .49 + 10, H - 8), "#c39a69")
    return im


def render_asphalt() -> Image.Image:
    im, d = canvas((W, H), "#41474b")
    rng = random.Random(1729)
    for _ in range(400):
        x, y = rng.randrange(W), rng.randrange(H)
        color = "#51575a" if rng.randrange(2) else "#373d41"
        box(d, (x, y, x + rng.randrange(2, 6), y + rng.randrange(2, 6)), color)
    line_color = "#77745a"
    for x in range(55, W - 55, 58):
        box(d, (x, 88, x + 30, 92), line_color)
    return im


def render_glass() -> Image.Image:
    im, d = canvas((W, H), "#184b59")
    px = im.load()
    for y in range(im.height):
        t = y / max(1, im.height - 1)
        for x in range(im.width):
            v = int(7 * (x / max(1, im.width - 1)) + 9 * t)
            px[x, y] = (24 + v, 75 + v, 89 + v)
    d = ImageDraw.Draw(im)
    for i in range(5):
        x = i * 240
        line(d, [(x, 0), (x, H)], "#4b7880", 5)
    line(d, [(40, 80), (250, 80), (W - 40, H - 120), (W - 220, H - 120), (40, 80)], "#315f6a", 3)
    return im


def render_rug() -> Image.Image:
    im, d = canvas((W, H), "#792e3d")
    box(d, (38, 38, W - 38, H - 38), "#7e3341")
    box(d, (24, 24, W - 24, H - 24), outline="#dcae65", width=7)
    box(d, (43, 43, W - 43, H - 43), outline="#dcae65", width=2)
    for y in range(100, H - 80, 130):
        for x in range(95, W - 70, 120):
            line(d, [(x, y - 28), (x + 22, y), (x, y + 28), (x - 22, y), (x, y - 28)], "#b98b52", 2)
    return im


def render_carpet() -> Image.Image:
    im, d = canvas((W, H), "#34464c")
    for i in range(60):
        x = i * 17
        line(d, [(x, 0), (x + 4, H)], "#3c4d53" if i % 2 else "#2e4046", 2)
    for y in range(14, H, 22):
        line(d, [(0, y), (W, y)], "#3b4c50", 1)
    return im


def render_ball() -> Image.Image:
    size = 128 * SCALE
    im = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    px = im.load()
    center = (size - 1) / 2
    radius = 57 * SCALE
    for y in range(size):
        for x in range(size):
            dx, dy = x - center, y - center
            dist = (dx * dx + dy * dy) ** .5
            if dist <= radius:
                shade = max(0, min(1, (dx * -.23 + dy * -.32) / radius))
                edge = max(0, min(1, (radius - dist) / (4 * SCALE)))
                base = int(248 - shade * 22 - (1 - edge) * 19)
                px[x, y] = (base, max(0, base - 2), max(0, base - 10), 255)
    d = ImageDraw.Draw(im)
    d.ellipse((center - radius, center - radius, center + radius, center + radius),
              outline="#bdb8aa", width=2 * SCALE)
    # A handful of embedded dark panels give the ball surface visible texture at a glance.
    for cx, cy in ((64, 25), (93, 49), (82, 85), (43, 91), (29, 53)):
        r = 11 * SCALE
        points = []
        for i in range(5):
            import math
            angle = -math.pi / 2 + i * 2 * math.pi / 5
            points.append((int(cx * SCALE + math.cos(angle) * r),
                           int(cy * SCALE + math.sin(angle) * r)))
        d.polygon(points, fill="#d8d5cc")
        d.line(points + [points[0]], fill="#b7b2a5", width=1 * SCALE)
    return im


def render_table(color: str) -> Image.Image:
    import math
    from PIL import ImageColor

    im, d = canvas((W, H), color)
    base = ImageColor.getrgb(color)

    def tint(amount: float, toward: int = 255) -> str:
        rgb = tuple(round(channel * (1 - amount) + toward * amount) for channel in base)
        return "#%02x%02x%02x" % rgb

    # Long, quiet planks and flowing lengthwise grain. Avoid crosswise seams so
    # the tabletop reads as wood rather than a net or a grid.
    for plank in range(8):
        x0, x1 = plank * 120, (plank + 1) * 120
        box(d, (x0, 0, x1, H), tint(.025 if plank % 2 else .0, 255))
        if plank:
            box(d, (x0, 0, x0 + 1.5, H), tint(.20, 0))
            box(d, (x0 + 2, 0, x0 + 3, H), tint(.09, 255))
        for strand in range(3):
            center_x = x0 + 27 + strand * 32
            points = []
            for y in range(0, H + 1, 36):
                drift = math.sin(y * .006 + plank * .8 + strand) * 2.4
                drift += math.sin(y * .022 + strand * 2.3) * .8
                points.append((center_x + drift, y))
            line(d, points, tint(.10 if strand % 2 else .07, 255), 1)
        if plank in (1, 4, 6):
            knot_y = 275 + plank * 163
            ellipse(d, (x0 + 47, knot_y, x0 + 73, knot_y + 12), tint(.16, 0), 1)
            ellipse(d, (x0 + 51, knot_y + 3, x0 + 69, knot_y + 9), tint(.08, 255), 1)
    return im


SURFACES = {
    "grass": render_grass,
    "indoor": render_indoor,
    "asphalt": render_asphalt,
    "glass": render_glass,
    "rug": render_rug,
    "carpet": render_carpet,
}
for surface, render in SURFACES.items():
    save(render(), f"surface-{surface}.png")

for index, color in enumerate(("#763c1f", "#164b63", "#20533b", "#302650")):
    save(render_table(color), f"surface-table-{index}.png")
save(render_ball(), "ball-base.png")

# Transparent static net layers. Soft and team nets remain procedural because they react
# to impact position, vibration, and the currently selected team color.
NET_W, NET_H = 300, 78
for style in ("classic", "mesh", "paper"):
    im = Image.new("RGBA", (NET_W * SCALE, NET_H * SCALE), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    if style == "classic":
        for x in range(0, NET_W + 1, 24):
            line(d, [(x, 0), (x, NET_H)], "#ffffff55", 2)
        for y in range(0, NET_H + 1, 19):
            line(d, [(0, y), (NET_W, y)], "#ffffff55", 2)
    elif style == "mesh":
        for x in range(-NET_H, NET_W + NET_H, 20):
            line(d, [(x, 0), (x + NET_H, NET_H)], "#e2edf0b8", 2)
            line(d, [(x, NET_H), (x + NET_H, 0)], "#e2edf0b8", 2)
    else:
        rng = random.Random(77)
        for i in range(30):
            x, y = (i * 47) % NET_W, (i * 29) % NET_H
            box(d, (x, y, x + 2 + i % 3, y + 1), "#5f462e30")
        for i in range(7):
            x = 18 + i * 43
            line(d, [(x, 3), (x - 11, 25), (x + 13, 48), (x + 3, NET_H - 3)], "#6f573459", 2)
        line(d, [(5, 42), (105, 37), (204, 45), (295, 37)], "#6f573459", 2)
    save(im, f"net-{style}.png")

print(f"Generated baked preview assets in {OUT}")
