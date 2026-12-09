"""PDF renderer for the evidence-driven shared report model."""
import io
import time
from xml.sax.saxutils import escape
import pandas as pd
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.platypus import (
    HRFlowable,
    Image,
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from . import VERSION
from .insights import build_insights
from .report import build_report_model, status_style

NAVY, TEAL, GREY, SOFT = colors.HexColor("#1F3A5F"), colors.HexColor("#2A7F8E"), colors.HexColor("#D5DCE8"), colors.HexColor("#F6F8FB")
ss = getSampleStyleSheet()
H = ParagraphStyle("H", parent=ss["Heading2"], textColor=NAVY, fontSize=12.5, spaceBefore=14, spaceAfter=2)
B = ParagraphStyle("B", parent=ss["BodyText"], fontSize=9, leading=12); C = ParagraphStyle("C", parent=B, fontSize=7.2, leading=9)
CH = ParagraphStyle("CH", parent=C, textColor=colors.white, fontName="Helvetica-Bold"); NOTE = ParagraphStyle("N", parent=B, fontSize=8, textColor=colors.HexColor("#5A6578"))
P = lambda t, st=B: Paragraph(escape(str(t)), st)

def sec(n, title, sub=""): return [Paragraph(f"{n}&nbsp;&nbsp;{escape(title)}", H), HRFlowable(width="100%", thickness=1.3, color=TEAL, spaceAfter=5)] + ([P(sub, NOTE), Spacer(1, 3)] if sub else [])

def table(df, total=180, maxrows=None):
    if df is None or not len(df): return P("Not available for this evidence.", NOTE)
    df = df.head(maxrows) if maxrows else df; cols = list(df.columns)
    widths = []
    for column in cols:
        values = df[column].dropna().astype(str).tolist()
        longest_word = max(
            (
                len(word)
                for value in values + [str(column)]
                for word in str(value).split()
            ),
            default=11,
        )
        widths.append(min(max(len(str(column)), longest_word, 11), 42) + 3)
    w = [x * total / sum(widths) for x in widths]
    values = df.astype(object).where(pd.notna(df), "–").astype(str).values.tolist()
    t = Table([[P(c, CH) for c in cols]] + [[P(v, C) for v in r] for r in values], colWidths=[x * mm for x in w], repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY), ("GRID", (0, 0), (-1, -1), .4, GREY), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, SOFT])])); return t

def fig(R, name, w=175):
    b = R["fig"](name)
    if not b: return None
    iw, ih = ImageReader(io.BytesIO(b)).getSize(); return Image(io.BytesIO(b), width=w * mm, height=w * mm * ih / iw)

def build_pdf(case, S, F, prof, outcome, tz, meta, R=None):
    R = R or build_insights(S, F, prof, tz)
    sections = build_report_model(case, S, F, prof, outcome, tz, meta, R)
    overall = (outcome or {}).get("overall", {})
    status = str(overall.get("status", "ANALYSIS_STATUS_UNAVAILABLE"))
    _status_class, col = status_style(status)
    buf = io.BytesIO()
    def foot(c, d):
        c.saveState(); c.setFont("Helvetica", 7); c.setFillColor(colors.HexColor("#8C2F39")); c.drawString(15 * mm, 8 * mm, "FOR AUTHORISED OFFICIAL USE ONLY"); c.setFillColor(colors.grey); c.drawRightString(195 * mm, 8 * mm, f"{case.id} · page {d.page}"); c.restoreState()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=14 * mm, bottomMargin=16 * mm, title=f"{case.id} report")
    banner = Table([[Paragraph(f'<font color="white" size="16"><b>Smartwatch Evidence Analysis Report</b></font><br/><font color="#BFD0E6" size="8">{escape(case.id)} · tool v{VERSION} · generated {time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())}</font>', B)]], colWidths=[180 * mm],
                   style=[("BACKGROUND", (0, 0), (-1, -1), NAVY), ("LINEBELOW", (0, 0), (-1, -1), 3.5, TEAL), ("LEFTPADDING", (0, 0), (-1, -1), 10), ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 10)])
    conclusion = Table(
        [[Paragraph(
            f"<b>Conclusion: {escape(status.replace('_', ' '))}</b><br/>"
            f"{escape(str(overall.get('headline', 'No conclusion supplied.')))}",
            B,
        )]],
        colWidths=[180 * mm],
        style=[
            ("LINEBEFORE", (0, 0), (0, -1), 4, colors.HexColor(col)),
            ("BACKGROUND", (0, 0), (-1, -1), SOFT),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ],
    )
    story = [banner, Spacer(1, 5), conclusion]
    for number, section in enumerate(sections, start=1):
        story.append(KeepTogether(sec(number, section["title"], section.get("subtitle", ""))))
        for paragraph in section.get("paragraphs", []):
            story.append(P(paragraph))
        for caption, data in section.get("tables", []):
            if caption:
                story.append(P(caption, H))
            row_count = len(data) if data is not None else 0
            story.append(table(data, maxrows=30))
            if row_count > 30:
                story.append(P(
                    f"{row_count - 30:,} further rows are available in appendix/export.",
                    NOTE,
                ))
        for figure in section.get("figures", []):
            image = fig(R, figure["name"])
            if image:
                story.append(KeepTogether([image, P(figure["caption"], NOTE)]))
        story.append(Spacer(1, 4))
    doc.build(story, onFirstPage=foot, onLaterPages=foot)
    return buf.getvalue()
