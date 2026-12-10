"""Look and feel: burgundy roses on silk beige. Drawn in code, no image files needed."""
import base64
import math
import random

DEFS = """<defs>
<radialGradient id="p" cx="50%" cy="100%" r="100%"><stop offset="0" stop-color="#2e0710"/><stop offset=".55" stop-color="#7a1a2e"/><stop offset="1" stop-color="#b0566a"/></radialGradient>
<radialGradient id="q" cx="35%" cy="30%" r="70%"><stop offset="0" stop-color="#fff"/><stop offset=".6" stop-color="#eaded8"/><stop offset="1" stop-color="#b39c97"/></radialGradient>
<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#efe5df"/><stop offset=".5" stop-color="#e6d6cf"/><stop offset="1" stop-color="#ddc6c2"/></linearGradient>
</defs>"""


def petal(r, w, rnd):
    j = lambda: rnd.uniform(.88, 1.1)
    return (f"M0 0C{-w*j():.0f} {-r*.35:.0f} {-w*1.05:.0f} {-r*j():.0f} {-w*.3:.0f} {-r*j():.0f}"
            f"Q0 {-r*.86:.0f} {w*.3:.0f} {-r*j():.0f}C{w*1.05:.0f} {-r*j():.0f} {w*j():.0f} {-r*.35:.0f} 0 0Z")


def flower(x, y, R, rnd):
    s = f'<g transform="translate({x} {y})">'
    for layer, (n, k, o) in enumerate([(7, 1, .82), (6, .76, .9), (6, .54, .95), (5, .34, 1)]):
        for i in range(n):
            a = 360 / n * i + layer * 27 + rnd.uniform(-9, 9)
            r = R * k
            s += (f'<g transform="rotate({a:.0f})"><path d="{petal(r, r*.62, rnd)}" fill="url(#p)" opacity="{o}" '
                  f'stroke="#d99aa6" stroke-opacity=".35"/>'
                  f'<path d="M0 0Q{r*.08:.0f} {-r*.4:.0f} {r*.18:.0f} {-r*.74:.0f}M0 0Q{-r*.1:.0f} {-r*.4:.0f} {-r*.2:.0f} {-r*.7:.0f}" '
                  f'fill="none" stroke="#2e0710" stroke-opacity=".35"/></g>')
    for _ in range(34):
        a = rnd.random() * 6.28
        d = rnd.random() * R * .17
        s += (f'<circle cx="{math.cos(a)*d:.0f}" cy="{math.sin(a)*d:.0f}" r="{R*.016+.6:.1f}" '
              f'fill="{rnd.choice(["#d9b38c", "#2e0710", "#c98a7a"])}"/>')
    return s + "</g>"


def leaf(x, y, a, l, c="#4a2a30"):
    return (f'<g transform="translate({x} {y}) rotate({a})" opacity=".85">'
            f'<path d="M0 0C{l*.35:.0f} {-l*.3:.0f} {l*.75:.0f} {-l*.22:.0f} {l} 0C{l*.7:.0f} {l*.26:.0f} {l*.3:.0f} {l*.26:.0f} 0 0Z" fill="{c}"/>'
            f'<path d="M0 0L{l*.92:.0f} 0" stroke="#c9a2a2" stroke-opacity=".45"/></g>')


def sprig(x, y, a, l, rnd):
    s = f'<g transform="translate({x} {y}) rotate({a})" stroke="#5a1624" fill="none" stroke-width="2">'
    s += f'<path d="M0 0Q{l*.4:.0f} {-l*.1:.0f} {l} {-l*.05:.0f}"/>'
    for i in range(1, 6):
        px = l * i / 6.2
        py = -l * .05 * i / 5
        d = (-1) ** i * rnd.randint(22, 38)
        s += f'<path d="M{px:.0f} {py:.0f}L{px+8:.0f} {py+d:.0f}"/><circle cx="{px+8:.0f}" cy="{py+d:.0f}" r="5" fill="#7a1a2e" stroke="none"/>'
    return s + "</g>"


def waves(x, y, w, h, tilt, n=26):
    s = '<g fill="none" stroke="#b9808c" stroke-opacity=".38" stroke-width="1">'
    for i in range(n):
        o = i * h / n
        s += (f'<path d="M{x} {y+o+tilt:.0f}C{x+w*.3:.0f} {y+o-tilt:.0f} {x+w*.65:.0f} {y+o+tilt*1.6:.0f} {x+w} {y+o-tilt*.4:.0f}"/>')
    return s + "</g>"


def sparkle(x, y, r, c="#7a1f32"):
    return (f'<path transform="translate({x} {y})" d="M0 {-r}Q{r*.12:.1f} {-r*.12:.1f} {r} 0Q{r*.12:.1f} {r*.12:.1f} 0 {r}'
            f'Q{-r*.12:.1f} {r*.12:.1f} {-r} 0Q{-r*.12:.1f} {-r*.12:.1f} 0 {-r}Z" fill="{c}"/>')


def pearl(x, y, r):
    return f'<circle cx="{x}" cy="{y}" r="{r}" fill="url(#q)"/>'


def svg(w, h, body):
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" preserveAspectRatio="xMidYMid slice">{DEFS}<rect width="{w}" height="{h}" fill="url(#bg)"/>{body}</svg>'


def desktop():
    rnd = random.Random(7)
    b = waves(-20, 150, 360, 150, 22) + waves(1030, 480, 360, 260, -26, 30) + waves(860, 30, 300, 70, 10, 10)
    b += leaf(1250, 260, 205, 190) + leaf(1290, 270, 160, 150, "#5a3238") + leaf(1210, 150, 190, 150, "#4a2a30")
    b += sprig(1300, 330, 190, 190, rnd) + sprig(1080, 110, 175, 150, rnd)
    b += flower(1190, 70, 130, rnd) + flower(1300, 30, 100, rnd) + flower(1300, 270, 90, rnd)
    b += leaf(170, 470, -75, 190) + leaf(190, 560, -20, 160, "#5a3238") + leaf(120, 460, -100, 120)
    b += sprig(150, 500, -80, 170, rnd) + sprig(330, 530, 200, 120, rnd)
    b += flower(80, 670, 125, rnd) + flower(230, 730, 85, rnd) + flower(20, 520, 80, rnd)
    for x, y, r in [(180, 100, 14), (1148, 366, 16), (1262, 536, 9), (113, 364, 7), (228, 566, 6)]:
        b += sparkle(x, y, r)
    for x, y, r in [(398, 14, 6), (143, 241, 10), (1120, 621, 11), (957, 753, 7)]:
        b += pearl(x, y, r)
    return svg(1366, 768, b)


def mobile():
    rnd = random.Random(11)
    b = waves(-20, 640, 440, 120, 14, 18)
    b += leaf(330, 70, 200, 110) + sprig(360, 20, 180, 110, rnd)
    b += flower(370, 20, 80, rnd) + flower(300, 0, 55, rnd)
    b += leaf(70, 770, -100, 100) + sprig(200, 790, 200, 110, rnd)
    b += flower(20, 790, 80, rnd) + flower(150, 800, 60, rnd)
    b += sparkle(40, 120, 10) + sparkle(360, 700, 9) + pearl(30, 400, 7) + pearl(360, 450, 6)
    return svg(390, 800, b)


def _uri(markup):
    return "url(data:image/svg+xml;base64," + base64.b64encode(markup.encode()).decode() + ")"


HEADER = """<div class="sfp-head"><div class="sfp-orn">✦ ─── ❀ ─── ✦</div>
<h1>Secure File Protector</h1><p>Information Security project · Use test files only</p></div>"""


def css():
    return f"""<style>
@import url('https://fonts.googleapis.com/css2?family=Newsreader:ital,opsz,wght@0,6..72,400;0,6..72,600;1,6..72,700&display=swap');
html, body, .stApp, .stApp p, .stApp label, .stApp span, .stApp button, .stApp input, .stApp textarea, .stApp h1, .stApp h2, .stApp h3 {{ font-family: 'Newsreader', Georgia, serif; }}
[data-testid="stIconMaterial"], .material-symbols-rounded, .material-icons {{ font-family: 'Material Symbols Rounded' !important; }}
.stApp {{ background: {_uri(desktop())} center/cover fixed no-repeat; }}
[data-testid="stHeader"] {{ background: transparent; }}
[data-testid="stMainBlockContainer"] {{
  max-width: 720px; margin: 48px auto; padding: 36px 48px 40px;
  background: rgba(251,246,243,.93); border-radius: 30px;
  box-shadow: 0 18px 50px rgba(90,22,36,.18), inset 0 0 0 1px rgba(255,255,255,.6);
}}
.sfp-head {{ text-align: center; margin-bottom: 10px; }}
.sfp-orn {{ color: #7a1f32; letter-spacing: 2px; font-size: 13px; }}
.sfp-head h1 {{ font-style: italic; font-weight: 700; font-size: 2.7rem; color: #6a1829; margin: 6px 0 2px; padding: 0; }}
.sfp-head p {{ color: #8a5a63; margin: 0; font-size: 1.05rem; }}
.stTabs [data-baseweb="tab-list"] {{ gap: 14px; border-bottom: 1px solid rgba(122,31,50,.2); }}
.stTabs [aria-selected="true"] {{ color: #7a1f32; }}
.stTabs [data-baseweb="tab-highlight"] {{ background: #7a1f32; }}
[data-testid="stTextInput"] input, [data-testid="stFileUploaderDropzone"], [data-baseweb="input"], [data-baseweb="base-input"] {{
  background: #fcf3f0 !important; border-radius: 10px; }}
[data-baseweb="input"], [data-testid="stFileUploaderDropzone"] {{ border: 1px solid rgba(122,31,50,.22) !important; }}
.stButton > button, .stDownloadButton > button, [data-testid="stFormSubmitButton"] > button {{
  border-radius: 999px; padding: 8px 26px; border: 1px solid #7a1f32; }}
.stButton > button[kind="primary"] {{ background: #7a1f32; color: #fff; }}
.stButton > button[kind="primary"]:hover {{ background: #5e1626; border-color: #5e1626; }}
[data-testid="stCodeBlock"] {{ border-radius: 12px; }}
@media (max-width: 640px) {{
  .stApp {{ background: {_uri(mobile())} center/cover fixed no-repeat; }}
  [data-testid="stMainBlockContainer"] {{ margin: 70px auto 40px; width: calc(100% - 28px); padding: 22px 18px 28px; border-radius: 26px; }}
  .sfp-head h1 {{ font-size: 2rem; }}
}}
</style>"""
