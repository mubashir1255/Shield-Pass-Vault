"""Make every icon file from assets/logo_source.jpg (a shield on a white background).

Run from the repository root:  python3 packaging/make_icons.py   (needs Pillow)

The white background is removed by flood-filling it from the image corners, so
the shield itself stays fully opaque (light parts included) and looks the same
on light and dark backgrounds. Only the outer edge keeps soft, partial alpha.
"""
from collections import deque
from pathlib import Path

from PIL import Image, ImageFilter

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "assets" / "logo_source.jpg"
ICON_SIZES = (16, 24, 32, 48, 64, 128, 256)
FILL = 0.88  # the shield's height as a share of the icon, leaving a margin


def is_background(rgb) -> bool:
    return min(rgb) >= 228 and max(rgb) - min(rgb) <= 18


def cut_out(img: Image.Image) -> Image.Image:
    img = img.convert("RGB")
    w, h = img.size
    px = img.load()
    background = [[False] * w for _ in range(h)]
    queue = deque((x, y) for x in (0, w - 1) for y in (0, h - 1))
    while queue:
        x, y = queue.popleft()
        if not (0 <= x < w and 0 <= y < h) or background[y][x] or not is_background(px[x, y]):
            continue
        background[y][x] = True
        queue.extend(((x + 1, y), (x - 1, y), (x, y + 1), (x, y - 1)))

    out = Image.new("RGBA", (w, h))
    dst = out.load()
    for y in range(h):
        for x in range(w):
            if background[y][x]:
                dst[x, y] = (255, 255, 255, 0)
                continue
            r, g, b = px[x, y]
            edge = any(0 <= x + dx < w and 0 <= y + dy < h and background[y + dy][x + dx]
                       for dx in (-1, 0, 1) for dy in (-1, 0, 1))
            if not edge:
                dst[x, y] = (r, g, b, 255)
                continue
            # Edge pixel blended with white: recover its colour and coverage.
            a = max(255 - r, 255 - g, 255 - b) / 255
            if a < 0.05:
                dst[x, y] = (255, 255, 255, 0)
                continue
            un = lambda c: max(0, min(255, round((c - 255 * (1 - a)) / a)))
            dst[x, y] = (un(r), un(g), un(b), round(a * 255))
    return out


def square(shield: Image.Image, size: int, fill: float = FILL) -> Image.Image:
    """Centre the shield on a transparent square, its height `fill` of the side."""
    scale = size * fill / shield.height
    resized = shield.resize((max(1, round(shield.width * scale)), round(shield.height * scale)),
                            Image.LANCZOS)
    canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    canvas.paste(resized, ((size - resized.width) // 2, (size - resized.height) // 2), resized)
    return canvas


def main():
    shield = cut_out(Image.open(SRC))
    shield = shield.crop(shield.getchannel("A").getbbox())

    assets = ROOT / "assets"
    square(shield, 256).save(assets / "logo_256.png")
    square(shield, 64).save(assets / "logo_64.png")
    faded = square(shield, 48)
    faded.putalpha(faded.getchannel("A").point(lambda v: int(v * 0.3)))
    faded.save(assets / "logo_faded_48.png")
    # White silhouette for the blue header bar.
    sil = square(shield, 32, fill=0.94)
    white = Image.new("RGBA", sil.size, (255, 255, 255, 0))
    white.putalpha(sil.getchannel("A"))
    white.save(assets / "logo_white_32.png")
    # Windows icon with every standard size.
    square(shield, 256).save(assets / "logo.ico", sizes=[(s, s) for s in ICON_SIZES])
    # Linux icon theme sizes for the .deb.
    icons = ROOT / "packaging" / "linux" / "icons"
    icons.mkdir(parents=True, exist_ok=True)
    for size in ICON_SIZES:
        square(shield, size).save(icons / f"{size}.png")
    print("icons written:", ", ".join(str(s) for s in ICON_SIZES))


if __name__ == "__main__":
    main()
