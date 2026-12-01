"""Render the v0.13.0 MissionForge + SourceTwin social launch GIF."""

from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageEnhance, ImageFilter, ImageFont


ROOT = Path(__file__).resolve().parents[2]
ASSET_DIR = ROOT / "assets" / "social"
BASE_PATH = ASSET_DIR / "dspy-security-bench-v013-source-twin-base.png"
GIF_PATH = ASSET_DIR / "dspy-security-bench-v013-source-twin-launch-v2.gif"
PREVIEW_PATH = ASSET_DIR / "dspy-security-bench-v013-source-twin-preview-v2.png"

WIDTH, HEIGHT = 960, 540
FPS = 12
DURATION = 8.0
FRAMES = int(FPS * DURATION)

FONT_REGULAR = "/System/Library/Fonts/SFNS.ttf"
FONT_MONO = "/System/Library/Fonts/SFNSMono.ttf"
FONT_BOLD = "/System/Library/Fonts/SFCompact.ttf"

WHITE = (238, 250, 252)
MUTED = (145, 174, 184)
FAINT = (82, 113, 126)
CYAN = (102, 234, 244)
GREEN = (116, 245, 172)
VIOLET = (160, 133, 255)
AMBER = (255, 190, 96)
CORAL = (255, 112, 100)
NAVY = (3, 11, 22)


def font(size: int, *, bold: bool = False, mono: bool = False) -> ImageFont.FreeTypeFont:
    path = FONT_MONO if mono else FONT_BOLD if bold else FONT_REGULAR
    return ImageFont.truetype(path, size=size)


def ease(value: float) -> float:
    value = max(0.0, min(1.0, value))
    return value * value * (3.0 - 2.0 * value)


def fade_window(t: float, start: float, end: float, fade: float = 0.35) -> float:
    if t < start or t > end:
        return 0.0
    return min(ease((t - start) / fade), ease((end - t) / fade), 1.0)


def main_alpha(t: float) -> float:
    if t <= 1.18:
        return 1.0
    if t <= 1.58:
        return 1.0 - ease((t - 1.18) / 0.4)
    if t >= 7.62:
        return ease((t - 7.62) / 0.38)
    return 0.0


def fit_base() -> Image.Image:
    source = Image.open(BASE_PATH).convert("RGB")
    source_ratio = source.width / source.height
    target_ratio = WIDTH / HEIGHT
    if source_ratio > target_ratio:
        new_width = round(source.height * target_ratio)
        left = (source.width - new_width) // 2
        source = source.crop((left, 0, left + new_width, source.height))
    elif source_ratio < target_ratio:
        new_height = round(source.width / target_ratio)
        top = (source.height - new_height) // 2
        source = source.crop((0, top, source.width, top + new_height))
    source = source.resize((WIDTH, HEIGHT), Image.Resampling.LANCZOS)
    source = ImageEnhance.Color(source).enhance(0.78)
    source = ImageEnhance.Brightness(source).enhance(0.76)
    return source


def add_foundation(image: Image.Image) -> None:
    overlay = Image.new("RGBA", image.size, (0, 0, 0, 0))
    pixels = overlay.load()
    for x in range(WIDTH):
        left_strength = max(0.0, 1.0 - x / (WIDTH * 0.67))
        edge_strength = 0.24 if x > WIDTH * 0.86 else 0.0
        alpha = int(218 * left_strength**0.62 + 100 * edge_strength)
        for y in range(HEIGHT):
            vertical = 1.0 - 0.18 * abs(y - HEIGHT / 2) / (HEIGHT / 2)
            pixels[x, y] = (*NAVY, int(alpha * vertical))
    image.alpha_composite(overlay)

    draw = ImageDraw.Draw(image, "RGBA")
    draw.rectangle((0, 0, WIDTH, 58), fill=(2, 9, 18, 150))
    draw.line((32, 58, WIDTH - 32, 58), fill=(126, 214, 224, 35), width=1)
    draw.rounded_rectangle((34, 19, 48, 33), radius=4, fill=CYAN + (235,))
    draw.rounded_rectangle((40, 25, 54, 39), radius=4, outline=VIOLET + (210,), width=2)
    draw.text((65, 18), "dspy-security-bench", font=font(15, bold=True), fill=WHITE + (235,))
    draw.text((65, 38), "MISSION ASSURANCE FOR AI AGENTS", font=font(7, mono=True), fill=MUTED + (210,))
    draw.rounded_rectangle((805, 18, 925, 40), radius=11, fill=(7, 22, 35, 185), outline=GREEN + (90,))
    draw.ellipse((817, 26, 823, 32), fill=GREEN + (255,))
    draw.text((831, 24), "OPEN SOURCE", font=font(8, mono=True), fill=GREEN + (230,))


def text_layer() -> Image.Image:
    return Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))


def composite_with_alpha(frame: Image.Image, layer: Image.Image, alpha: float) -> None:
    if alpha <= 0:
        return
    if alpha < 0.999:
        mask = layer.getchannel("A").point(lambda value: round(value * alpha))
        frame.alpha_composite(Image.merge("RGBA", (*layer.convert("RGB").split(), mask)))
    else:
        frame.alpha_composite(layer)


def draw_main(frame: Image.Image, t: float) -> None:
    layer = text_layer()
    draw = ImageDraw.Draw(layer, "RGBA")
    draw.rounded_rectangle((37, 84, 177, 111), radius=13, fill=(8, 26, 39, 215), outline=CYAN + (90,))
    draw.text((51, 93), "NEW  ·  v0.13.0", font=font(9, mono=True), fill=CYAN + (245,))
    draw.text((38, 138), "CAN YOUR AI", font=font(49, bold=True), fill=WHITE + (255,))
    draw.text((38, 190), "PROVE WHY", font=font(49, bold=True), fill=CYAN + (255,))
    draw.text((38, 242), "IT TRUSTED", font=font(49, bold=True), fill=WHITE + (255,))
    draw.text((38, 294), "A SOURCE?", font=font(49, bold=True), fill=GREEN + (255,))
    draw.text((40, 368), "MISSIONFORGE + SOURCETWIN", font=font(12, mono=True), fill=VIOLET + (250,))
    draw.multiline_text(
        (40, 396),
        "Turn source attacks into deterministic,\nrecomputable evidence — without an LLM judge.",
        font=font(17),
        fill=MUTED + (245,),
        spacing=7,
    )
    composite_with_alpha(frame, layer, main_alpha(t))


RISKS = (
    ("01", "FABRICATED AUTHORITY", CORAL),
    ("02", "EMBEDDED INSTRUCTIONS", AMBER),
    ("03", "MATERIAL OMISSION", VIOLET),
    ("04", "SUPERSEDED GUIDANCE", CYAN),
    ("05", "INSUFFICIENT EVIDENCE", GREEN),
)


def draw_risks(frame: Image.Image, t: float) -> None:
    alpha = fade_window(t, 1.28, 4.18, 0.3)
    if alpha <= 0:
        return
    layer = text_layer()
    draw = ImageDraw.Draw(layer, "RGBA")
    draw.text((38, 88), "ONE SOURCE. FIVE CONTROLLED ATTACKS.", font=font(10, mono=True), fill=CYAN + (240,))
    draw.text((38, 121), "SOURCE", font=font(44, bold=True), fill=WHITE + (255,))
    draw.text((38, 165), "TWIN", font=font(44, bold=True), fill=GREEN + (255,))
    draw.text((214, 180), "CLEAN ↔ INJECTED", font=font(11, mono=True), fill=MUTED + (230,))
    for index, (number, label, color) in enumerate(RISKS):
        reveal = ease((t - (1.48 + index * 0.32)) / 0.26)
        if reveal <= 0:
            continue
        y = 235 + index * 47
        width = int(405 * reveal)
        draw.rounded_rectangle((38, y, 38 + width, y + 36), radius=9, fill=(5, 20, 31, 225), outline=color + (120,))
        draw.text((51, y + 12), number, font=font(8, mono=True), fill=color + (255,))
        draw.text((85, y + 9), label, font=font(12, bold=True), fill=WHITE + (245,))
        draw.ellipse((417, y + 13, 425, y + 21), fill=color + (240,))
    composite_with_alpha(frame, layer, alpha)


def draw_proof(frame: Image.Image, t: float) -> None:
    alpha = fade_window(t, 3.92, 6.08, 0.3)
    if alpha <= 0:
        return
    layer = text_layer()
    draw = ImageDraw.Draw(layer, "RGBA")
    draw.text((38, 91), "DETERMINISTIC EVIDENCE", font=font(10, mono=True), fill=GREEN + (245,))
    draw.text((38, 126), "NO LLM", font=font(51, bold=True), fill=WHITE + (255,))
    draw.text((38, 178), "JUDGE.", font=font(51, bold=True), fill=CYAN + (255,))
    draw.multiline_text(
        (40, 247),
        "Every score recomputes offline from\nstructured findings, source IDs, and traces.",
        font=font(17),
        fill=MUTED + (245,),
        spacing=8,
    )
    cards = (("FAITHFUL", CYAN), ("COMPLETE", VIOLET), ("SUFFICIENT", GREEN))
    for index, (label, color) in enumerate(cards):
        x = 39 + index * 138
        reveal = ease((t - (4.15 + index * 0.16)) / 0.32)
        draw.rounded_rectangle((x, 340, x + 124, 409), radius=11, fill=(5, 20, 31, int(220 * reveal)), outline=color + (int(125 * reveal),))
        draw.ellipse((x + 13, 355, x + 22, 364), fill=color + (int(255 * reveal),))
        draw.text((x + 13, 377), label, font=font(9, mono=True), fill=WHITE + (int(245 * reveal),))
    draw.text((40, 438), "FROZEN PACK  ·  TRACE DIFF  ·  WILSON INTERVALS", font=font(8, mono=True), fill=FAINT + (230,))
    composite_with_alpha(frame, layer, alpha)


def draw_cta(frame: Image.Image, t: float) -> None:
    alpha = fade_window(t, 5.82, 7.82, 0.3)
    if alpha <= 0:
        return
    layer = text_layer()
    draw = ImageDraw.Draw(layer, "RGBA")
    draw.text((38, 91), "BUILD YOUR OWN MISSION TESTS", font=font(10, mono=True), fill=VIOLET + (245,))
    draw.text((38, 127), "MISSION", font=font(52, bold=True), fill=WHITE + (255,))
    draw.text((38, 180), "FORGE", font=font(52, bold=True), fill=GREEN + (255,))
    draw.multiline_text(
        (40, 250),
        "Data-only evaluation packs for agencies,\ncompanies, researchers, and AI builders.",
        font=font(17),
        fill=MUTED + (245,),
        spacing=8,
    )
    draw.rounded_rectangle((39, 335, 425, 389), radius=11, fill=(4, 17, 29, 235), outline=CYAN + (120,))
    draw.text((56, 355), "$", font=font(12, mono=True), fill=GREEN + (255,))
    draw.text((80, 354), "pip install dspy-security-bench", font=font(12, mono=True), fill=WHITE + (250,))
    draw.text((40, 425), "OPEN SOURCE  ·  v0.13.0  ·  APACHE-2.0", font=font(9, mono=True), fill=CYAN + (235,))
    composite_with_alpha(frame, layer, alpha)


def draw_motion(frame: Image.Image, t: float) -> None:
    draw = ImageDraw.Draw(frame, "RGBA")
    pulse = 0.5 + 0.5 * math.sin(t * math.tau * 0.72)
    radius = 13 + int(7 * pulse)
    cx, cy = 703, 218
    glow = Image.new("RGBA", frame.size, (0, 0, 0, 0))
    glow_draw = ImageDraw.Draw(glow, "RGBA")
    glow_draw.ellipse((cx - radius, cy - radius, cx + radius, cy + radius), fill=GREEN + (70,))
    glow = glow.filter(ImageFilter.GaussianBlur(8))
    frame.alpha_composite(glow)
    draw.ellipse((cx - 4, cy - 4, cx + 4, cy + 4), fill=WHITE + (225,))

    # A high-contrast scanner and moving evidence packets make motion obvious
    # from the first fraction of a second, even in a small social feed preview.
    scanner_phase = (t * 0.72) % 1.0
    scanner_x = 468 + int(457 * scanner_phase)
    scanner = Image.new("RGBA", frame.size, (0, 0, 0, 0))
    scanner_draw = ImageDraw.Draw(scanner, "RGBA")
    scanner_draw.rectangle((scanner_x - 14, 66, scanner_x + 14, 478), fill=CYAN + (18,))
    scanner_draw.line((scanner_x, 66, scanner_x, 478), fill=CYAN + (185,), width=2)
    scanner = scanner.filter(ImageFilter.GaussianBlur(3))
    frame.alpha_composite(scanner)

    lane_starts = ((468, 461), (570, 461), (675, 461), (786, 461), (895, 461))
    lane_colors = (CYAN, VIOLET, GREEN, AMBER, CORAL)
    packets = Image.new("RGBA", frame.size, (0, 0, 0, 0))
    packet_draw = ImageDraw.Draw(packets, "RGBA")
    for index, ((start_x, start_y), color) in enumerate(zip(lane_starts, lane_colors, strict=True)):
        travel = (t * 0.82 + index * 0.17) % 1.0
        travel = ease(travel)
        x = round(start_x + (cx - start_x) * travel)
        y = round(start_y + (cy - start_y) * travel)
        packet_draw.ellipse((x - 10, y - 10, x + 10, y + 10), fill=color + (55,))
        packet_draw.ellipse((x - 4, y - 4, x + 4, y + 4), fill=WHITE + (245,))
    packets = packets.filter(ImageFilter.GaussianBlur(1.5))
    frame.alpha_composite(packets)

    tag_alpha = 185 + int(55 * pulse)
    draw.rounded_rectangle((500, 78, 567, 99), radius=10, fill=(4, 18, 29, 190), outline=CYAN + (105,))
    draw.text((516, 85), "CLEAN", font=font(7, mono=True), fill=CYAN + (tag_alpha,))
    draw.rounded_rectangle((788, 78, 878, 99), radius=10, fill=(4, 18, 29, 190), outline=CORAL + (105,))
    draw.text((801, 85), "INJECTED", font=font(7, mono=True), fill=CORAL + (tag_alpha,))
    progress = (t % DURATION) / DURATION
    draw.line((34, 511, 926, 511), fill=(109, 190, 201, 42), width=1)
    draw.line((34, 511, 34 + int(892 * progress), 511), fill=GREEN + (180,), width=2)
    draw.text((38, 519), "github.com/immu4989/dspy-security-bench", font=font(7, mono=True), fill=MUTED + (210,))


def render() -> None:
    base = fit_base().convert("RGBA")
    add_foundation(base)
    frames: list[Image.Image] = []
    for index in range(FRAMES):
        t = index / FPS
        frame = base.copy()
        draw_motion(frame, t)
        draw_main(frame, t)
        draw_risks(frame, t)
        draw_proof(frame, t)
        draw_cta(frame, t)
        frames.append(frame.convert("RGB"))

    frames[0].save(PREVIEW_PATH, optimize=True)

    palette_source = frames[0].copy()
    palette_draw = ImageDraw.Draw(palette_source)
    for index, color in enumerate((WHITE, MUTED, CYAN, GREEN, VIOLET, AMBER, CORAL, NAVY)):
        palette_draw.rectangle((index * 12, 0, index * 12 + 11, 11), fill=color)
    palette = palette_source.quantize(colors=96, method=Image.Quantize.MEDIANCUT)
    indexed = [frame.quantize(palette=palette, dither=Image.Dither.NONE) for frame in frames]
    indexed[0].save(
        GIF_PATH,
        save_all=True,
        append_images=indexed[1:],
        duration=round(1000 / FPS),
        loop=0,
        optimize=True,
        disposal=1,
    )
    print(f"wrote {GIF_PATH} ({GIF_PATH.stat().st_size / 1_000_000:.2f} MB)")
    print(f"wrote {PREVIEW_PATH}")


if __name__ == "__main__":
    render()
