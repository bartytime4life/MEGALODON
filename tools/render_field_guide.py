"""Draw the project title plate and shared diagram background from primitives."""
from math import cos, pi, sin
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
FONTS = Path('/usr/share/fonts/truetype/dejavu')
MINT, BLUE, GOLD = '#4ff3cf', '#68bfff', '#ffc272'


def plate(size):
    """Low-contrast contour lines sit behind headings and outside the panels."""
    w, h = size
    image = Image.new('RGB', size, '#061425')
    draw = ImageDraw.Draw(image)
    for y in range(h):
        t = max(0, 1 - y / (h * .68))
        draw.line((0, y, w, y), fill=(6, 20 + int(15*t), 37 + int(19*t)))
    for i in range(22):
        draw.line([(x, 20 + i*8 + 24*sin(x/87 + i*.09) + 19*cos(x/43 + i*.07))
                   for x in range(w*2//3, w+3, 3)], fill='#133248')
    for i, color in enumerate((MINT, BLUE, GOLD)):
        draw.rectangle((w*i//3, 0, w*(i+1)//3, 5), fill=color)
    return image


def cover():
    # Double-size coordinates keep the fine geometry crisp on high-density screens.
    image = Image.new('RGB', (2400, 820), '#051323')
    d = ImageDraw.Draw(image)
    cx, cy = 1730, 366
    for r in range(850, 0, -3):
        t = 1-r/850
        d.ellipse((cx-r, cy-r, cx+r, cy+r), fill=(5, 19+int(59*t), 35+int(68*t)))
    for x in range(60, 2400, 60):
        for y in range(40, 820, 60):
            d.ellipse((x, y, x+2, y+2), fill='#346175')
    for i in range(22):
        d.line([(x, 564+i*9 + 36*sin(x/162+i*.12) + 20*cos(x/100-i*.06))
                for x in range(0, 2404, 4)], fill='#12354c', width=2)
    for radius in (160, 260, 360, 460, 560):
        d.ellipse((cx-radius, cy-radius, cx+radius, cy+radius), outline='#205466', width=2)
    for i in range(120):
        a = i*pi/60
        length = 18 if i % 5 == 0 else 7
        d.line([(cx+cos(a)*r, cy+sin(a)*r) for r in (360, 360+length)],
               fill='#468595', width=3)
    for a, r in ((.48, 560), (3.86, 360), (5.71, 460), (2.51, 360)):
        x, y = cx+r*cos(a), cy+r*sin(a)
        d.ellipse((x-15, y-15, x+15, y+15), outline='#529eb3', width=2)
        d.ellipse((x-6, y-6, x+6, y+6), fill=GOLD)
    # Facets share vertices along the dorsal line, lateral line and belly.
    def facet(color, *points):
        d.polygon(points, fill=color)
    tail, waist, back, crown = (1310,394), (1480,352), (1720,246), (1950,234)
    brow, snout, jaw = (2150,279), (2300,352), (2130,426)
    mid, cheek, base = (1790,344), (2020,348), (1910,484)
    keel, lower = (1620,454), (1490,413)
    facet('#30b5bb', tail, (1160,173), (1270,244), (1370,375))
    facet('#16839c', tail, (1160,173), (1244,335))
    facet('#7af6d4', tail, (1244,335), (1264,438), (1176,572))
    facet('#227499', tail, (1176,572), (1380,398))
    facet('#2499af', (1630,290), (1703,175), (1820,64), (1790,252))
    facet('#55e3cf', (1820,64), (1790,226), (1850,256), (1750,284))
    facet('#177092', (1470,362), (1460,301), (1540,348))
    facet('#21799c', (1550,405), (1465,490), (1620,435))
    facet('#30a8ad', tail, waist, mid, lower)
    facet('#4099c4', waist, back, mid)
    facet('#54dece', back, crown, mid)
    facet('#1ea2b3', crown, mid, cheek)
    facet('#39c7bc', crown, cheek, brow)
    facet('#72f1d4', brow, cheek, snout)
    facet('#1a6896', tail, lower, mid)
    facet('#1d5182', lower, mid, keel)
    facet('#2378a0', mid, cheek, base)
    facet('#2a6092', mid, base, keel)
    facet('#95e8e0', keel, (1790,423), base)
    facet('#b9f5e6', base, cheek, jaw)
    facet('#53c6d0', cheek, snout, (2200,391), (2110,379), jaw)
    facet('#061a30', (2086,370), (2200,389), (2260,369), (2180,408))
    facet('#ccf9ec', (2070,414), (2180,408), (2230,396), jaw, base)
    facet('#19456d', (1914,392), (1814,409), (1530,608), (1750,538))
    facet('#3a9fb7', (1914,392), (1530,608), (1840,501))
    for x in (1954, 1973, 1992):
        facet('#103757', (x,320), (x-15,374), (x-10,410), (x-5,370))
    d.ellipse((2110,312,2144,340), fill='#07152a')
    d.ellipse((2121,318,2135,332), fill=GOLD)
    d.line([tail, waist, back, crown, brow, snout], width=4, fill='#98fbe3')
    def label(x, y, text, size, color, mono=False, bold=False):
        face = 'DejaVuSans' + ('Mono' if mono else '') + ('-Bold' if bold else '')
        font = ImageFont.truetype(str(FONTS / (face+'.ttf')), size)
        d.text((x,y), text, fill=color, font=font, anchor='lt')
    d.line((96,112,188,112), width=8, fill=MINT)
    label(218,94,'LOCAL DEFENSE   /   FIELD GUIDE',34,MINT,mono=True)
    label(85,216,'MEGALODON',136,'#f2fbff',bold=True)
    label(96,389,'Follow a finding back to its source.',54,'#c3e1ef')
    d.rectangle((0,664,2400,820), fill='#091c30')
    for x, name, note, color in [(96,'LINUX','Desktop',MINT),(840,'macOS','Core evaluation',BLUE),
                                  (1590,'WINDOWS','Core evaluation',GOLD)]:
        d.line((x,714,x,767), fill=color, width=7)
        label(x+30,724,name,36,color,mono=True,bold=True)
        label(x+223,722,note,38,'#ecf6ff')
    image.save(ROOT/'assets/docs/field-guide-cover.png', optimize=True)


if __name__ == '__main__':
    cover()
