"""Draw who decides a guardian request, from the steps in docs/guardian.md.

Documentation tooling only; requires Pillow and local DejaVu fonts. It imports no
runtime module and runs no request. The labels are fixed text, not a recording.
"""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont
from render_field_guide import plate

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'assets/docs'
FONT = Path('/usr/share/fonts/truetype/dejavu')
PANEL, LINE = '#0c2a3d', '#346076'
INK, MUTED, CYAN, GOLD = '#f0f8ff', '#c6dfea', '#5bf5dc', '#ffcb80'
SOURCE = '0a23b800 / 22 DEC 2026'
TITLE = 'Who decides a guardian request?'
RULE = 'An assistant may ask. Only you can approve.'
STEPS = (
    ('01 / ASSISTANT', 'Ask', ('One listed action', 'One numbered target', 'No address or path')),
    ('02 / MEGALODON', 'Check', ('Is the case fresh?', 'Is the target known?', 'Do the guards allow it?')),
    ('03 / YOU', 'Approve', ('Read the real target', 'Enter its one code', 'Or deny it')),
    ('04 / ENFORCEMENT', 'Act', ('Check everything again', 'Carry out that request', 'Keep a way to undo')),
)
DEFAULTS = 'Off until you turn it on. With no approval, nothing happens.'
SCOPE = 'No agent or model is included, and none has been accepted.'


def font(size, bold=False):
    return ImageFont.truetype(str(FONT / ('DejaVuSans-Bold.ttf' if bold else 'DejaVuSans.ttf')), size)


def write(draw, at, text, face, fill, right):
    if at[0] + draw.textlength(text, font=face) > right:
        raise ValueError('Guardian label exceeds its panel: ' + text)
    draw.text(at, text, font=face, fill=fill)


def card(draw, box, step, *, size):
    label, title, lines = step
    x, y, right, _ = box
    accent = GOLD if title == 'Approve' else CYAN
    draw.rounded_rectangle(box, radius=16, fill=PANEL, outline=accent, width=3)
    write(draw, (x + 18, y + 18), label, font(size - 3, True), accent, right - 12)
    write(draw, (x + 18, y + 46), title, font(26, True), INK, right - 12)
    for row, line in enumerate(lines):
        write(draw, (x + 18, y + 94 + row * 31), line, font(size), MUTED, right - 12)


def desktop():
    image = plate((1200, 620))
    draw = ImageDraw.Draw(image)
    draw.rectangle((44, 38, 50, 148), fill=CYAN)
    write(draw, (72, 37), 'MEGALODON / GUARDIAN REQUESTS', font(18, True), CYAN, 860)
    draw.text((1156, 39), 'SOURCE ' + SOURCE, font=font(14), fill=MUTED, anchor='ra')
    write(draw, (72, 74), TITLE, font(42, True), INK, 1156)
    write(draw, (72, 132), RULE, font(21), MUTED, 1156)
    boxes = [(44 + n * 283, 212, 307 + n * 283, 412) for n in range(4)]
    for box, step in zip(boxes, STEPS, strict=True):
        card(draw, box, step, size=18)
    for left, right in zip(boxes, boxes[1:], strict=False):
        start, end, y = left[2] + 2, right[0] - 2, 312
        draw.line((start, y, end - 8, y), fill=LINE, width=3)
        draw.polygon(((end, y), (end - 10, y - 7), (end - 10, y + 7)), fill=CYAN)
    write(draw, (44, 455), DEFAULTS, font(23, True), GOLD, 1156)
    write(draw, (44, 501), SCOPE, font(21), MUTED, 1156)
    draw.line((44, 554, 1156, 554), fill=LINE, width=2)
    write(draw, (44, 575), 'FIELD GUIDE     /     WORKFLOW DIAGRAM     /     NO LIVE REQUEST OR ACTION',
          font(17, True), MUTED, 1156)
    return image


def mobile():
    image = Image.new('RGB', (600, 1230), '#031321')
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 0, 599, 7), fill=CYAN)
    write(draw, (24, 27), 'MEGALODON / GUARDIAN REQUESTS', font(19, True), CYAN, 576)
    write(draw, (24, 66), 'Who decides a request?', font(34, True), INK, 576)
    write(draw, (24, 118), RULE, font(22), MUTED, 576)
    for index, step in enumerate(STEPS):
        top = 168 + index * 232
        card(draw, (24, top, 576, top + 204), step, size=21)
        if index < len(STEPS) - 1:
            draw.polygon(((300, top + 224), (290, top + 211), (310, top + 211)), fill=CYAN)
    write(draw, (24, 1100), 'Off until you turn it on.', font(22, True), GOLD, 576)
    write(draw, (24, 1134), 'With no approval, nothing happens.', font(22, True), GOLD, 576)
    write(draw, (24, 1172), 'No agent or model is included or accepted.', font(20), MUTED, 576)
    write(draw, (24, 1202), 'Source ' + SOURCE, font(16), MUTED, 576)
    return image


def main():
    desktop().save(OUT / 'guardian-request.png', optimize=True)
    mobile().save(OUT / 'guardian-request-mobile.png', optimize=True)


if __name__ == '__main__':
    main()
