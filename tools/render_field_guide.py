"""Shared chart background. The editorial cover is a separate, pinned input."""
from math import cos, pi, sin

from PIL import Image, ImageDraw


def plate(size):
    """Create a dark hydrographic grid with range marks outside the text area."""
    w, h = size
    image = Image.new('RGB', size, '#031321')
    draw = ImageDraw.Draw(image)
    for y in range(h):
        t = max(0, 1 - y / 240)
        draw.line((0, y, w, y), fill=(3, 19 + int(17*t), 33 + int(19*t)))
    x0, y0 = w - 126, 108
    for radius in range(46, 262, 36):
        draw.ellipse((x0-radius, y0-radius, x0+radius, y0+radius), outline='#12394a')
    for step in range(120):
        angle = 2*pi*step/120
        draw.line([(x0+r*cos(angle), y0+r*sin(angle))
                   for r in (153, 164 if step % 5 == 0 else 157)], fill='#245568')
    for x, y in ((x0-46, y0), (x0-118, y0), (x0-82, y0)):
        draw.ellipse((x-3, y-3, x+3, y+3), fill='#46d9cf')
    draw.line((0, 0, w, 0), fill='#187389', width=6)
    draw.line((0, 0, w//4, 0), fill='#5bf5dc', width=6)
    return image
