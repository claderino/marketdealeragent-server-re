"""Pixel/row comparison of two captured BnS console windows."""
import sys
from PIL import Image, ImageChops

a = Image.open(sys.argv[1]).convert("RGB")
b = Image.open(sys.argv[2]).convert("RGB")
print("sizes", a.size, b.size)
diff = ImageChops.difference(a, b)
px = list(diff.getdata())
total = len(px)
changed = sum(1 for p in px if p != (0, 0, 0))
text_changed = sum(1 for y in range(30, 320) for x in range(a.size[0])
                   if diff.getpixel((x, y)) != (0, 0, 0))
print("different pixels: %d / %d = %.1f%%" % (changed, total, 100.0 * changed / total))
print("different pixels in log region (y 30..320): %d" % text_changed)
control_changed = sum(1 for y in range(320, a.size[1]) for x in range(a.size[0])
                      if diff.getpixel((x, y)) != (0, 0, 0))
control_total = (a.size[1] - 320) * a.size[0]
print("control region diff: %d / %d = %.1f%%" %
      (control_changed, control_total, 100.0 * control_changed / control_total))

# Locate blue text rows in each image.
def text_rows(img):
    rows = []
    for y in range(img.size[1]):
        n = sum(1 for x in range(img.size[0])
                if (lambda p: p[2] > 120 and p[2] > p[0] + 40 and p[2] > p[1] + 20)(img.getpixel((x, y))))
        if n > 15:
            rows.append(y)
    return rows

ra, rb = text_rows(a), text_rows(b)
print("orig blue rows:", ra[:8], "...", ra[-4:] if ra else [])
print("ours blue rows:", rb[:8], "...", rb[-4:] if rb else [])
