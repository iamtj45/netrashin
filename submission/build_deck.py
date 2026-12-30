"""Build the Goa Buildathon '27 Stage 1 deck on the team's seminar template.

  <python with python-pptx> submission/build_deck.py

Keeps the template's masters, layouts, title band and footer (no logo); replaces the slides.
Numbers come from our own result files (attack_lab/results.md, models/attack_model.json)
so the slides always match the latest tests. Edit TEAM below, then rebuild.
"""

import copy
import json
import re
from pathlib import Path

from lxml import etree
from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.dml.color import RGBColor
from pptx.enum.chart import XL_CHART_TYPE, XL_LABEL_POSITION, XL_LEGEND_POSITION
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.shapes import PP_PLACEHOLDER
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "23cse3001 7th drc.pptx"
OUT = ROOT / "submission" / "Goa_Buildathon_27_Stage1.pptx"

TEAM = {"name": "AstraKage",
        "members": "Tejas Bhawre, Tanmay Sahare, Parth Shinde, Harshit Singh Rana",
        "link": "https://netrashin.streamlit.app",
        "code": "https://github.com/iamtj45/netrashin"}

FONT = "Times New Roman"
NAVY, NAVY2 = RGBColor(0x33, 0x33, 0x99), RGBColor(0x33, 0x33, 0xB2)
LAVENDER, WHITE = RGBColor(0xE8, 0xE8, 0xF4), RGBColor(0xFF, 0xFF, 0xFF)
INK, MUTED = RGBColor(0x1A, 0x1A, 0x1A), RGBColor(0x55, 0x55, 0x66)
SOFT = RGBColor(0x99, 0x99, 0xCC)


# ----- numbers from our result files -----

def coverage() -> dict:
    rows = []
    for line in (ROOT / "attack_lab" / "results.md").read_text().splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 5 and cells[0] in ("recorded", "dataset", "live", "https log"):
            rows.append(cells)
    normal = [r for r in rows if "quiet" in r[2]]
    attacks = [r for r in rows if "quiet" not in r[2]]
    return {"attacks": len(attacks), "caught": sum("✅" in r[2] for r in attacks),
            "normal": len(normal), "quiet": sum("✅" in r[2] for r in normal)}


MODEL = json.loads((ROOT / "models" / "attack_model.json").read_text())
F1 = {k: v["f1-score"] for k, v in MODEL["test"]["per_class"].items()}


# ----- helpers -----

def clear_slides(prs):
    ids = prs.slides._sldIdLst
    for sld in list(ids):
        prs.part.drop_rel(sld.rId)
        ids.remove(sld)


def style_run(run, size=16, bold=False, color=INK, italic=False):
    run.font.name, run.font.size, run.font.bold, run.font.italic = FONT, Pt(size), bold, italic
    run.font.color.rgb = color


def put(paragraph, txt, size=16, bold=False, color=INK, italic=False):
    """Add one styled run with its text to a paragraph."""
    run = paragraph.add_run()
    run.text = txt
    style_run(run, size, bold, color, italic)
    return run


def add_footer(slide):
    """Date and slide number, copied from the layout like the template's slides."""
    for ph in slide.slide_layout.placeholders:
        if ph.placeholder_format.type in (PP_PLACEHOLDER.DATE, PP_PLACEHOLDER.SLIDE_NUMBER):
            slide.shapes._spTree.append(copy.deepcopy(ph._element))


def content_slide(prs, title, notes="", logo=True):
    slide = prs.slides.add_slide(prs.slide_layouts[1])  # "Title and Content"
    for ph in list(slide.placeholders):
        if ph.placeholder_format.type == PP_PLACEHOLDER.OBJECT:
            ph._element.getparent().remove(ph._element)
    tf = slide.shapes.title.text_frame
    tf.text = title
    for r in tf.paragraphs[0].runs:
        r.font.name = FONT
    add_footer(slide)
    if notes:
        slide.notes_slide.notes_text_frame.text = notes
    return slide


def text(slide, x, y, w, h, parts, size=16, color=INK, bold=False, italic=False,
         align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP, name=None):
    """parts: a string, or a list of paragraphs; a paragraph is a string or [(text, bold)]."""
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    if name:
        box.name = name
    tf = box.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = Inches(0.05)
    tf.vertical_anchor = anchor
    paragraphs = parts if isinstance(parts, list) else [parts]
    for i, para in enumerate(paragraphs):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        runs = para if isinstance(para, list) else [(para, bold)]
        for t, b in runs:
            put(p, t, size, b, color, italic)
    return box


def bullets(slide, x, y, w, h, items, size=16, gap=6, color=INK):
    """Bulleted list; an item is a string or [(text, bold), ...]."""
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(gap)
        ppr = p._p.get_or_add_pPr()
        ppr.set("marL", str(Inches(0.25)))
        ppr.set("indent", str(-Inches(0.25)))
        font = etree.SubElement(ppr, qn("a:buFont"))
        font.set("typeface", "Arial")
        etree.SubElement(ppr, qn("a:buChar")).set("char", "•")
        for t, b in (item if isinstance(item, list) else [(item, False)]):
            put(p, t, size, b, color)
    return box


def box(slide, x, y, w, h, parts, fill=NAVY, color=WHITE, size=14, bold=False,
        line=None, radius=0.12, align=PP_ALIGN.CENTER, shape=MSO_SHAPE.ROUNDED_RECTANGLE):
    s = slide.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    if shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        s.adjustments[0] = radius
    if fill is None:
        s.fill.background()
    else:
        s.fill.solid()
        s.fill.fore_color.rgb = fill
    if line:
        s.line.color.rgb, s.line.width = line, Pt(1.25)
    else:
        s.line.fill.background()
    s.shadow.inherit = False
    tf = s.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = Inches(0.08)
    tf.margin_top = tf.margin_bottom = Inches(0.04)
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    paragraphs = parts if isinstance(parts, list) else [parts]
    for i, para in enumerate(paragraphs):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        runs = para if isinstance(para, list) else [(para, bold)]
        for t, b in runs:
            put(p, t, size, b, color)
    return s


def arrow(slide, x1, y1, x2, y2, color=NAVY):
    c = slide.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1),
                                   Inches(x2), Inches(y2))
    c.line.color.rgb, c.line.width = color, Pt(1.75)
    etree.SubElement(c.line._get_or_add_ln(), qn("a:tailEnd")).set("type", "triangle")
    return c


def table(slide, x, y, w, rows, widths, size=12, header_size=13, row_h=0.36):
    t = slide.shapes.add_table(len(rows), len(rows[0]), Inches(x), Inches(y), Inches(w),
                               Inches(row_h * len(rows))).table
    for i, cw in enumerate(widths):
        t.columns[i].width = Inches(cw)
    for r, row in enumerate(rows):
        t.rows[r].height = Inches(row_h)
        for c, value in enumerate(row):
            cell = t.cell(r, c)
            cell.fill.solid()
            cell.fill.fore_color.rgb = NAVY if r == 0 else (WHITE if r % 2 else LAVENDER)
            cell.margin_left = cell.margin_right = Inches(0.07)
            cell.margin_top = cell.margin_bottom = Inches(0.03)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            tf = cell.text_frame
            tf.word_wrap = True
            runs = value if isinstance(value, list) else [(str(value), r == 0 or c == 0)]
            p = tf.paragraphs[0]
            for txt, b in runs:
                put(p, txt, header_size if r == 0 else size, b, WHITE if r == 0 else INK)
    return t


def stat(slide, x, y, w, number, label, size=34, label_size=13):
    text(slide, x, y, w, 0.62, number, size=size, bold=True, color=NAVY)
    text(slide, x, y + 0.62, w, 0.8, label, size=label_size, color=MUTED)


# ----- the slides -----

def title_slide(prs):
    slide = prs.slides.add_slide(prs.slide_layouts[0])
    for ph in list(slide.placeholders):
        if ph.placeholder_format.type != PP_PLACEHOLDER.CENTER_TITLE:
            ph._element.getparent().remove(ph._element)
    title = slide.shapes.title
    title.left, title.top, title.width, title.height = Inches(0.7), Inches(1.5), Inches(8.6), Inches(2.1)
    tf = title.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    style_run(p.add_run(), 16, False, WHITE)
    p.runs[0].text = "Goa Buildathon '27, Open Innovation Track: Stage 1"
    p2 = tf.add_paragraph()
    style_run(p2.add_run(), 32, True, WHITE)
    p2.runs[0].text = "NetraShin"
    pt = tf.add_paragraph()
    style_run(pt.add_run(), 21, True, WHITE)
    pt.runs[0].text = "See the attack. Understand it. Act safely."
    p3 = tf.add_paragraph()
    style_run(p3.add_run(), 15, False, WHITE)
    p3.runs[0].text = "An AI security guard for hospitals, banks and government offices."
    p4 = tf.add_paragraph()
    style_run(p4.add_run(), 15, False, WHITE)
    p4.runs[0].text = ("Finds attacks, checks quantum-safe encryption, explains in plain words, "
                       "acts by sector and drafts the CERT-In report")
    for para in (p, p2, pt, p3, p4):
        para.alignment = PP_ALIGN.CENTER
    text(slide, 1.25, 4.15, 7.5, 2.4,
         [[(f"Team {TEAM['name']} presents NetraShin", True)], TEAM["members"], "",
          f"Live demo: {TEAM['link']}", f"Code: {TEAM['code']}"], size=16, align=PP_ALIGN.CENTER)
    slide.notes_slide.notes_text_frame.text = (
        "One line: NetraShin is a ready-to-install system that watches an institution's network, finds "
        "attacks and weak (not quantum-safe) encryption, explains them in plain words, takes "
        "the safe action for that sector and drafts the CERT-In report.")


def problem(prs):
    s = content_slide(prs, "Problem Statement",
                      "Numbers and sources from the project plan, section 2.")
    text(s, 0.45, 1.15, 8.1, 0.8, "Hospitals, banks and government offices are prime targets, "
         "and the staff on duty are rarely security experts.", size=17, italic=True)
    stat(s, 0.45, 2.3, 2.9, "29.4 lakh", "cyber incidents handled by CERT-In in 2025, up from "
         "13.9 lakh in 2022 [1, 2]")
    stat(s, 3.55, 2.3, 2.9, "11 days", "AIIMS Delhi ran patient services by hand after a "
         "ransomware attack in 2022 [3]")
    stat(s, 6.65, 2.3, 2.9, "5%", "of organisations have moved to quantum-safe encryption; "
         "only 43% can even see what they use [5, 6]")
    bullets(s, 0.45, 4.2, 9.1, 2.8, [
        [("Harvest now, decrypt later: ", True), ("data stolen today under old locks can be "
          "unlocked by quantum computers later, and health, bank and citizen records stay "
          "valuable for decades [4]", False)],
        [("Deadline: ", True), ("NIST will phase out today's locks after 2030 and ban them "
          "after 2035 [7]", False)],
        [("6 hours: ", True), ("incidents must be reported to CERT-In within 6 hours [8], yet "
          "alerts are written for experts and every sector gets the same response", False)],
    ], size=16)


def solution(prs):
    s = content_slide(prs, "Proposed Solution",
                      "AI detects the problem, AI explains why, AI writes the report, and "
                      "humans stay in control of the actions.")
    io_ = dict(fill=WHITE, color=INK, line=NAVY)
    rule = dict(fill=LAVENDER, color=INK)
    ai = dict(fill=NAVY, color=WHITE)
    box(s, 2.9, 1.2, 3.6, 0.7, [[("Watch live traffic", True)], "inside the institution"],
        size=13, **io_)
    row2 = [("Check the lock", "quantum-safe or old", rule),
            ("Find attacks", "LightGBM model + 14 rules", ai),
            ("Show why", "SHAP: top 3 traffic signs", ai)]
    for i, (a, b, st) in enumerate(row2):
        box(s, 0.45 + i * 3.1, 2.45, 2.85, 0.85, [[(a, True)], b], size=13, **st)
        arrow(s, 4.7, 1.9, 1.87 + i * 3.1, 2.45)
    box(s, 1.45, 3.85, 3.1, 0.8, [[("Risk score", True)], "0 to 100 per connection"],
        size=13, **rule)
    box(s, 5.45, 3.85, 3.1, 0.8, [[("Sector settings", True)], "hospital, bank, government"],
        size=13, **rule)
    for x in (1.87, 4.97, 8.07):
        arrow(s, x, 3.3, 3.0 if x < 5 else 7.0, 3.85)
    row4 = [("Explain simply", "LLM writes a plain message", ai),
            ("Take action", "rule table: block or ask staff", rule),
            ("CERT-In draft", "LLM writes, staff send", ai)]
    for i, (a, b, st) in enumerate(row4):
        box(s, 0.45 + i * 3.1, 5.15, 2.85, 0.85, [[(a, True)], b], size=13, **st)
        arrow(s, 5.0, 4.65, 1.87 + i * 3.1, 5.15)
    box(s, 2.9, 6.3, 3.6, 0.55, [[("Dashboard", True), (": one screen for staff", False)]],
        size=13, **io_)
    for i in range(3):
        arrow(s, 1.87 + i * 3.1, 6.0, 4.7, 6.3)
    for i, (label, st) in enumerate([("AI step", ai), ("Rule or check", rule),
                                     ("Input or output", io_)]):
        box(s, 7.0, 6.25 + i * 0.22, 0.3, 0.17, "", radius=0.1, **st)
        text(s, 7.35, 6.18 + i * 0.22, 1.9, 0.3, label, size=11, color=MUTED)


def innovation(prs):
    s = content_slide(prs, "Innovation and Uniqueness",
                      "Each row is something we built and tested, not a plan.")
    text(s, 0.45, 1.2, 8.1, 0.9, "One tool that detects, explains, acts and reports, while "
         "humans stay in control of every disruptive action.", size=17, italic=True)
    table(s, 0.45, 2.35, 9.1, [
        ["", "Typical tool", "Our system"],
        ["Quantum readiness", "Not checked", "Checks the lock of every secure connection; flags old and downgraded locks"],
        ["Alerts", "Written for experts", "Plain message for each sector's staff, with the 3 reasons (SHAP)"],
        ["Response", "Same for everyone", "Sector rule table, e.g. hospital: slow the attacker, never cut the network"],
        ["Reporting", "Written by hand", "CERT-In draft with the 6-hour deadline; staff check and send"],
        ["Attacks inside HTTPS", "Invisible, or needs decryption", "Read from the web server's own log; we never decrypt"],
        ["Detection", "Bought black box", "Our own LightGBM model plus 14 attack rules; every alert explained"],
    ], [2.0, 2.2, 4.9], size=13, header_size=14, row_h=0.62)


def detects(prs):
    cov = coverage()
    s = content_slide(prs, "What It Detects",
                      "Tests: recorded attack files, real attacks run against our own machine "
                      "(loopback only), and real attack traffic from CSE-CIC-IDS2018.")
    stat(s, 0.45, 1.15, 3.9, f"{cov['caught']} / {cov['attacks']}", "attack tests caught",
         size=36)
    stat(s, 4.4, 1.15, 4.1, "0", "false alarms in 20,145 real connections on our network",
         size=36)
    table(s, 0.45, 2.55, 9.1, [
        ["Attack family", "Attacks tested", "Caught by"],
        ["Flooding (DoS, DDoS)", "SYN, UDP, ICMP and HTTP floods, Slowloris, flood from 200 machines, real GoldenEye attack", "Rules + model"],
        ["Scanning (Recon)", "Port scan, ping sweep, network sweep, hidden-page scan", "Rules"],
        ["Password guessing", "Web login (new or one connection), over HTTPS, real SSH attack", "Rules + model"],
        ["Web attacks", "SQL injection, XSS, path traversal, command injection, also over HTTPS", "Rules + model"],
        ["Spoofing", "Fake gateway (ARP), forged DNS answer", "Rules"],
        ["Botnet", "Mirai-style Telnet scanning", "Rules"],
        ["Intruder inside", "Spreading to 15 machines; real infected PC scanning 21 machines", "Rules + model"],
    ], [2.05, 5.45, 1.6], size=12, header_size=13, row_h=0.5)
    text(s, 0.45, 6.62, 9.1, 0.4, f"Normal traffic tests that stayed quiet: {cov['quiet']} of "
         f"{cov['normal']}. Recorded files, real attacks on our own machine, and real attack "
         "traffic from CSE-CIC-IDS2018.", size=11, color=MUTED)


def model(prs):
    s = content_slide(prs, "Attack Model Results",
                      "Infiltration and Web are weak because of known label errors in the "
                      "dataset; the rules cover both.")
    text(s, 0.45, 1.2, 8.1, 0.9, "LightGBM [13] with balanced training; an alarm needs 90% "
         "confidence; SHAP [12] explains every alert.", size=17, italic=True)
    t = MODEL["test"]
    table(s, 0.45, 2.35, 4.45, [
        ["Measure", "Result"],
        ["Data", "CSE-CIC-IDS2018 [9]: 16.2 M flows, 10.3 M after cleaning"],
        ["Split", "80% train and validate (10-fold), 20% test"],
        ["Features", "42 that match live traffic (at least 95%)"],
        ["10-fold macro F1", "0.764 ± 0.003"],
        ["Test: attacks caught", f"91.7% of {t['flows'] / 1e6:.2f} M test flows"],
        ["Test: false alarms", f"{t['false_alarm_rate'] * 1000:.1f} per 1,000 normal flows"],
    ], [1.75, 2.7], size=12, header_size=13, row_h=0.52)
    order = ["Brute force", "DoS", "Botnet", "Normal", "DDoS", "Web attack", "Infiltration"]
    data = CategoryChartData()
    data.categories = order
    data.add_series("F1", [round(F1[k], 3) for k in order])
    chart = s.shapes.add_chart(XL_CHART_TYPE.BAR_CLUSTERED, Inches(5.1), Inches(2.3),
                               Inches(4.5), Inches(4.0), data).chart
    chart.font.name, chart.font.size = FONT, Pt(12)
    chart.has_legend = False
    chart.has_title = True
    chart.chart_title.text_frame.text = "Test F1 per class"
    style_run(chart.chart_title.text_frame.paragraphs[0].runs[0], 13, True)
    plot = chart.plots[0]
    plot.gap_width = 60
    plot.has_data_labels = True
    plot.data_labels.number_format, plot.data_labels.number_format_is_linked = "0.000", False
    plot.data_labels.position = XL_LABEL_POSITION.OUTSIDE_END
    plot.data_labels.font.size = Pt(11)
    for i, k in enumerate(order):
        point = plot.series[0].points[i]
        point.format.fill.solid()
        point.format.fill.fore_color.rgb = SOFT if F1[k] < 0.5 else NAVY
    va = chart.value_axis
    va.maximum_scale, va.minimum_scale = 1.15, 0
    va.has_major_gridlines = False
    va.visible = False
    chart.category_axis.reverse_order = True
    chart.category_axis.tick_labels.font.size = Pt(12)
    text(s, 0.45, 6.35, 9.1, 0.65, "Weak classes are covered by rules: false alarms on the "
         "dataset's web server fell from 52.5% to 0%, and the real intruder's scan is caught "
         "(slide 5).", size=12, color=MUTED)


def locks(prs):
    s = content_slide(prs, "Quantum Lock Check",
                      "Real capture of our own network, 21 Dec 2026. Downgraded is not an "
                      "attack here: those servers simply do not support quantum-safe locks yet.")
    counts = {"Quantum-safe": 11948, "Old": 1056, "Downgraded": 646}
    total = sum(counts.values())
    data = CategoryChartData()
    data.categories = [f"{k}: {v:,} ({v / total:.1%})" for k, v in counts.items()]
    data.add_series("Locks", list(counts.values()))
    chart = s.shapes.add_chart(XL_CHART_TYPE.DOUGHNUT, Inches(0.3), Inches(1.2),
                               Inches(4.2), Inches(4.4), data).chart
    chart.font.name, chart.font.size = FONT, Pt(13)
    chart.has_title = False
    chart.has_legend = True
    chart.legend.include_in_layout = False
    chart.legend.position = XL_LEGEND_POSITION.BOTTOM
    plot = chart.plots[0]
    plot.has_data_labels = False
    for i, c in enumerate([NAVY, RGBColor(0xC0, 0x50, 0x4D), RGBColor(0xE3, 0x9A, 0x3B)]):
        pt = plot.series[0].points[i]
        pt.format.fill.solid()
        pt.format.fill.fore_color.rgb = c
    text(s, 0.4, 5.65, 4.1, 0.9, "13,650 secure connections on our real network: "
         "87.5% already quantum-safe.", size=13, color=MUTED, align=PP_ALIGN.CENTER)
    bullets(s, 4.75, 2.3, 4.85, 4.6, [
        [("Reads only the handshake: ", True), ("the name of the key exchange at the start "
          "of each secure connection. Nothing is decrypted.", False)],
        [("Safe: ", True), ("X25519MLKEM768 (post-quantum). ", False), ("Old: ", True),
         ("x25519, secp256r1.", False)],
        [("Downgraded: ", True), ("our side offered a quantum-safe lock, the server picked an "
          "old one. These servers form the upgrade list before 2030.", False)],
        [("Coverage: ", True), ("TLS 1.2, TLS 1.3 and QUIC; downgrade tested with our own "
          "OpenSSL servers.", False)],
    ], size=15, gap=9)


def actions(prs):
    s = content_slide(prs, "Sector-Specific Safe Actions",
                      "Bank DoS: if the sender address could be faked, it is slowed down "
                      "instead of blocked.")
    text(s, 0.45, 1.2, 9.1, 0.9, "The AI never chooses the action: each sector's settings "
         "file does. Tested by replaying the same attacks as each sector:", size=17, italic=True)
    table(s, 0.45, 2.2, 9.1, [
        ["Same attack", "Hospital", "Bank", "Government office"],
        ["Password guessing", "Block 1 h", "Block 24 h", "Block 6 h"],
        ["Scanning", "Watch only", "Block 1 h", "Block 30 min"],
        ["Flooding (DoS)", "Slow down, never cut", "Block 1 h (slow down if faked)",
         "Slow down 1 h"],
        ["DDoS (200 senders)", "Protect target 30 min", "Protect target 1 h", "Protect target 1 h"],
        ["Spoofing", "Cut off device after staff confirm", "Cut off at once", "Staff confirm"],
        ["Intruder inside", "Isolate 4 h after staff confirm", "Isolate 24 h at once",
         "Isolate 12 h after staff confirm"],
    ], [2.0, 2.6, 2.2, 2.3], size=12, header_size=14, row_h=0.43)
    box(s, 0.45, 5.35, 9.1, 1.55, [
        [("Safety rules built into the code: ", True),
         ("never block this machine, the gateway or the DNS server; never block an address "
          "that could be faked; uncertain alerts and more than 10 to 20 actions a minute wait "
          "for staff; every block expires and can be undone.", False)],
        [("Real infected PC from the dataset: ", True), ("1,212 alerts became just 6 "
          "actions.", False)]], fill=LAVENDER, color=INK, size=14, align=PP_ALIGN.LEFT,
        radius=0.06)


def three_sectors(prs):
    s = content_slide(prs, "Same Attack, Three Sectors",
                      "Real dashboard screenshots: the same recorded intruder (10.0.0.20 trying "
                      "to log in to 10 inside computers) checked as each sector. Detection is "
                      "identical; the risk, the message and the action follow the sector.")
    rows = [("hospital", "Hospital", "Isolate 4 h", "waits for staff"),
            ("bank", "Bank", "Isolate 24 h", "done at once"),
            ("government", "Government office", "Isolate 12 h", "waits for staff")]
    w = 6.0
    h = w * 558 / 2060
    for i, (key, name, action, who) in enumerate(rows):
        y = 1.2 + i * (h + 0.14)
        box(s, 0.4, y, 2.6, h, [[(name, True)], "", [(action, True)], who],
            fill=NAVY if i != 1 else NAVY2, size=14, radius=0.08)
        s.shapes.add_picture(str(ROOT / "submission" / "assets" / f"sector_{key}.png"),
                             Inches(3.15), Inches(y), Inches(w), Inches(h))
    text(s, 0.4, 1.2 + 3 * (h + 0.14) - 0.02, 9.2, 0.5,
         "Same detection; each message speaks to that sector: patients, customers or citizens.",
         size=13, color=MUTED)


def risk_report(prs):
    s = content_slide(prs, "Risk Score and CERT-In Draft",
                      "Defend in one line: mostly the attack, plus how weak the encryption is, plus "
                      "how sensitive the place is. Simple, explainable, tunable.")
    box(s, 0.45, 1.2, 8.1, 0.75, [[("Risk = 100 × (0.6 × attack confidence + 0.2 × old lock "
        "+ 0.2 × sector sensitivity)", True)]], fill=NAVY, size=15)
    table(s, 0.45, 2.35, 4.4, [
        ["Situation", "Hospital", "Bank"],
        ["Sure attack, no lock", "98", "100"],
        ["Normal, old lock", "38", "40"],
        ["Normal, quantum-safe", "18", "20"],
    ], [2.2, 1.1, 1.1], size=13, header_size=13, row_h=0.42)
    bullets(s, 0.45, 4.25, 4.45, 2.7, [
        "Facts and the action sentence are written by code; the LLM writes only the description",
        "The LLM sees a masked summary: no IP addresses, no raw traffic",
        "One draft per incident; never sent automatically",
    ], size=14, gap=6)
    box(s, 5.1, 2.35, 4.5, 3.25, "", fill=LAVENDER, line=None, radius=0.05)
    text(s, 5.3, 2.45, 4.1, 0.5, "Why these weights", size=16, bold=True, color=NAVY)
    bullets(s, 5.3, 2.95, 4.15, 3.2, [
        [("Risk = how likely × how bad, ", True), ("as in NIST, OWASP and CVSS", False)],
        [("Attack 0.6: ", True), ("an attack now is the biggest danger; normal traffic never passes 40", False)],
        [("Old lock 0.2: ", True), ("traffic stolen today can be read later by quantum computers", False)],
        [("Sector 0.2: ", True), ("the same attack hurts a bank or hospital more", False)],
        [("Starting choice: ", True), ("every point is explainable and each institution can tune it", False)],
    ], size=13, gap=5)


def dashboard(prs):
    s = content_slide(prs, "Dashboard: Watch Attacks Live",
                      "Online demo: choose Live replay and press Start. Recorded test attacks play "
                      "in real time; the guard's rules check every packet again, so each alert "
                      "appears at the moment it was raised. In Goa, the same screen watches a "
                      "real network live.")
    w = 4.55
    s.shapes.add_picture(str(ROOT / "submission" / "assets" / "live_replay.png"),
                         Inches(0.4), Inches(1.15), Inches(w), Inches(w * 1247 / 1070))
    text(s, 5.2, 1.2, 4.4, 0.9, "Like Wireshark, but in plain words", size=19, bold=True)
    bullets(s, 5.2, 2.0, 4.4, 4.2, [
        [("Traffic flows live: ", True), ("one line per packet, e.g. \"tries to log in "
          "as 'admin'\"", False)],
        [("Colours: ", True), ("green normal, yellow unusual, red part of a caught attack",
          False)],
        [("Alert pops up ", True), ("with risk, plain message, action and CERT-In draft",
          False)],
        [("Every attack plays about 75 s: ", True), ("the full show (15 types plus normal "
          "traffic) or pick one", False)],
        [("Attack me now: ", True), ("a fresh 75 s attack mixed with normal office traffic; "
          "the guard catches it live and shows the block", False)],
        [("Switch sector ", True), ("and the action and message change", False)],
    ], size=14, gap=6)
    text(s, 5.2, 6.15, 4.4, 0.8, "Online: replays and fresh test traffic, blocking simulated "
         "(labelled). On site: real live traffic and real blocking.", size=12, color=MUTED)



def users(prs):
    s = content_slide(prs, "Target Users and Expected Impact",
                      "Runs on one computer inside the institution's network.")
    text(s, 0.45, 1.2, 8.1, 0.9, "For institutions without a security team: the nurse, "
         "branch manager or IT officer on duty.", size=17, italic=True)
    cards = [("Hospitals", "Patient records, lab and imaging systems. Never cuts the network; "
              "medical devices are isolated only after staff confirm."),
             ("Banks", "Customer accounts and money. Acts at once and blocks for longer; "
              "messages focus on customer money."),
             ("Government offices", "Citizen data and public services. Blocks outside "
              "attackers; keeps office machines as evidence.")]
    for i, (head, body) in enumerate(cards):
        box(s, 0.45 + i * 3.1, 2.35, 2.9, 2.25, [[(head, True)], body], fill=LAVENDER,
            color=INK, size=14, align=PP_ALIGN.LEFT, radius=0.06)
    impact = [("Seconds", "from attack to plain message and safe action"),
              ("6 hours", "CERT-In draft ready at once, with its deadline"),
              ("2030", "upgrade list of servers still on old locks"),
              ("1 PC", "inside the network; only masked summaries leave")]
    for i, (n, label) in enumerate(impact):
        stat(s, 0.45 + i * 2.3, 4.95, 2.15, n, label, size=28, label_size=13)


def stack(prs):
    s = content_slide(prs, "Proposed Technology Stack", "Everything is open source except the LLM service.")
    table(s, 0.45, 2.35, 9.1, [
        ["Layer", "What we use"],
        ["Capture", "Wireshark (dumpcap, tshark), scapy"],
        ["Traffic features", "Our CICFlowMeter-compatible extractor: 42 features checked against the dataset"],
        ["Attack detection", "LightGBM, scikit-learn, and 14 rule detectors in Python"],
        ["Explanation", "SHAP TreeExplainer [12]"],
        ["Plain words and report", "LLM through Groq (gpt-oss-120b), masked summaries, backup messages"],
        ["Action", "nftables firewall, one settings file per sector"],
        ["Dashboard", "Streamlit"],
    ], [2.4, 6.7], size=13, header_size=14, row_h=0.46)
    text(s, 0.45, 1.2, 8.1, 0.95, [[("Deployment: ", True), ("a laptop for the live demo (no "
         "internet needed); an upload-only online copy; for institutions, one install "
         "package on a PC inside their network.", False)]], size=15)
    text(s, 0.45, 6.2, 9.1, 0.7, "Data: CSE-CIC-IDS2018 [9], 10 days of labelled traffic "
         "from a lab network with 7 attack families.", size=13, color=MUTED)


def future(prs):
    s = content_slide(prs, "Future Work",
                      "Everything on the earlier slides is built and tested today (20 to 30 Dec). "
                      "These are the next steps, in order.")
    text(s, 0.45, 1.2, 9.1, 0.9, "Built and tested today: watching, lock check, 7 attack families, "
         "plain explanations, sector actions with real blocking, risk score, CERT-In drafts, "
         "dashboard.", size=16, italic=True)
    steps = [("1", "Finale in Goa (36 h)", "Live demo on two laptops, and a trap website judges can attack for real"),
             ("2", "Pilot", "One hospital or bank, with written permission, on its real network"),
             ("3", "Wider coverage", "IPv6, more attack types and regular model updates"),
             ("4", "Scale up", "One dashboard for many branches; alerts in Indian languages")]
    for i, (n, head, body) in enumerate(steps):
        x = 0.45 + i * 2.32
        box(s, x, 2.6, 2.1, 0.75, [[(f"{n}. {head}", True)]], fill=NAVY, size=14, radius=0.1)
        box(s, x, 3.45, 2.1, 1.75, body, fill=LAVENDER, color=INK, size=14, radius=0.06)
        if i < 3:
            arrow(s, x + 2.12, 2.97, x + 2.3, 2.97)
    box(s, 0.45, 5.6, 9.1, 0.8, [[("Rule that stays: ", True),
        ("the AI explains, people decide. Actions follow a fixed rule table, and staff send the "
         "CERT-In report.", False)]], fill=WHITE, color=INK, line=SOFT, size=14,
        align=PP_ALIGN.LEFT, radius=0.08)


def limits(prs):
    s = content_slide(prs, "Honest Limits",
                      "Say these openly if judges ask.")
    table(s, 0.45, 2.35, 9.1, [
        ["Limit", "What we do about it"],
        ["The dataset has known label errors [10]", "Rules cover the weak classes; we also test on real traffic"],
        ["Our feature tool differs from the dataset's [11]", "We keep only the 42 features that match at least 95%"],
        ["HTTPS to outside websites cannot be read", "The institution's own sites are read from the server log"],
        ["Brand-new attacks that look normal may be missed", "Model updates, like antivirus updates"],
        ["Live test ran on one PC with a virtual second machine; spoofing and DDoS were recorded traffic replayed live", "Repeat on two real laptops for the finale"],
    ], [4.4, 4.7], size=13, header_size=14, row_h=0.62)
    text(s, 0.45, 1.2, 8.1, 0.9, "We measure, report the weak spots, and fix what we can.",
         size=17, italic=True)


def references(prs):
    s = content_slide(prs, "References", logo=True)
    refs = [
        "PIB, Ministry of Electronics & IT, CERT-In incident figures: pib.gov.in/PressReleasePage.aspx?PRID=2116341",
        "PIB Backgrounder on CERT-In: pib.gov.in/pressreleasepage.aspx?PRID=2217537",
        "Hindustan Times, 3 Dec 2022, AIIMS Delhi ransomware attack",
        "Palo Alto Networks, Harvest Now Decrypt Later: paloaltonetworks.com/cyberpedia/harvest-now-decrypt-later-hndl",
        "Dark Reading (Ponemon Institute study), 12 Nov 2026: post-quantum cryptography discovery",
        "DigiCert quantum readiness study, 8 May 2025",
        "NIST IR 8547, transition to post-quantum cryptography (via PostQuantum.com)",
        "Lok Sabha unstarred question AU3822 (CERT-In 6-hour reporting rule)",
        "UNB CIC, CSE-CIC-IDS2018 dataset: unb.ca/cic/datasets/ids-2018.html",
        "Liu, Engelen et al., Error Prevalence in NIDS Datasets, IEEE CNS 2022",
        "arXiv 2511.08660, CICFlowMeter flaws and tool differences",
        "SHAP TreeExplainer documentation: shap.readthedocs.io",
        "Ke et al., LightGBM: A Highly Efficient Gradient Boosting Decision Tree, NeurIPS 2017",
    ]
    text(s, 0.4, 1.15, 8.2, 5.85, [f"[{i}]  {r}" for i, r in enumerate(refs, 1)], size=11)


def thanks(prs):
    s = content_slide(prs, "", logo=True)
    text(s, 0.5, 2.6, 9.0, 1.0, "THANK YOU !", size=36, bold=True, color=NAVY,
         align=PP_ALIGN.CENTER)
    text(s, 0.5, 3.7, 9.0, 0.6, "Questions are welcome", size=18, color=MUTED,
         align=PP_ALIGN.CENTER)
    text(s, 0.5, 5.05, 9.0, 0.5, f"Code: {TEAM['code']}", size=15, color=INK,
         align=PP_ALIGN.CENTER)
    text(s, 0.5, 4.6, 9.0, 0.5, f"Try it online: {TEAM['link']}", size=15, color=INK,
         align=PP_ALIGN.CENTER)


def main():
    prs = Presentation(str(TEMPLATE))
    clear_slides(prs)
    for build in (title_slide, problem, solution, innovation, detects, model, locks, actions,
                  three_sectors, risk_report, dashboard, users, stack, future, limits, references, thanks):
        build(prs)
    meta = prs.core_properties
    meta.author = meta.last_modified_by = "Team AstraKage"
    meta.title = "NetraShin: Goa Buildathon '27 Stage 1"
    prs.save(str(OUT))
    print(f"Saved {OUT} ({len(prs.slides)} slides); coverage {coverage()}")


if __name__ == "__main__":
    main()
