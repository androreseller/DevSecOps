#!/usr/bin/env python3
"""
PROTEMPLATE - Professional Report Template
==========================================
Reusable template untuk generate laporan PDF profesional
dengan table yang rapi, column widths tetap, dan typography konsisten.

Fitur:
  - FixedWidthTable: colWidths tidak ter-override oleh _calc()
  - Typography: NotoSans (Segoe UI) dengan leading=12 untuk readability
  - Table padding: header=12pt, data=8pt
  - Title/subtitle spacing: spaceAfter=18pt, Spacer 4mm
  - All cells = Paragraph objects (HTML tags dirender, bukan raw text)

Cara pakai:
  1. Copy template ini ke project baru
  2. Sesuaikan data, judul, dan konten
  3. Jalankan python report_template.py
  4. Hasil: output.pdf

Author: PT Smart Asia Energy
Version: 1.0
"""

from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib import colors
from reportlab.lib.units import mm, cm
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
)
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from datetime import datetime
import os

# ==================== FONT SETUP ====================
try:
    pdfmetrics.registerFont(TTFont('NotoSans', r'C:\Windows\Fonts\segoeui.ttf'))
    pdfmetrics.registerFont(TTFont('NotoSans-Bold', r'C:\Windows\Fonts\segoeuib.ttf'))
    HAS_FONT = True
except Exception:
    HAS_FONT = False

def gf(w='normal'):
    """Get font name: NotoSans or fallback to Helvetica."""
    if HAS_FONT:
        return 'NotoSans-Bold' if w == 'bold' else 'NotoSans'
    return 'Helvetica-Bold' if w == 'bold' else 'Helvetica'

# ==================== STYLE DEFINITIONS ====================
# Title section styles
title_style = ParagraphStyle(
    'Title', fontName=gf('bold'), fontSize=18, spaceAfter=18,
    textColor=colors.HexColor('#1a1a2e'), alignment=1
)
subtitle_style = ParagraphStyle(
    'Subtitle', fontSize=10, spaceBefore=2, spaceAfter=10,
    textColor=colors.HexColor('#666666'), alignment=1
)
section_style = ParagraphStyle(
    'Section', fontName=gf('bold'), fontSize=11, spaceBefore=6, spaceAfter=3,
    textColor=colors.HexColor('#1a1a2e')
)
subsection_style = ParagraphStyle(
    'SubSection', fontName=gf('bold'), fontSize=9, spaceBefore=4, spaceAfter=2,
    textColor=colors.HexColor('#2d3748')
)
body_style = ParagraphStyle(
    'Body', fontSize=7.5, leading=10, spaceAfter=1, fontName=gf()
)

# Table cell styles - leading=12 for proper row height
TABLE_BODY = ParagraphStyle('TableBody', fontSize=7.5, leading=12, fontName=gf())
TABLE_BODY_BOLD = ParagraphStyle('TableBodyBold', fontSize=7.5, leading=12, fontName=gf('bold'))

# ==================== COLORS ====================
HEADER_BG = colors.HexColor('#1a1a2e')
ROW_ALT = colors.HexColor('#f0f0f8')

# ==================== KEY FIX: FixedWidthTable ====================
class FixedWidthTable(Table):
    """
    CRITICAL FIX: Prevents reportlab's _calc() from overriding colWidths.
    Always use this instead of Table() for consistent column widths.
    """
    def wrap(self, availWidth, availHeight):
        if hasattr(self, '_fixedColWidths') and self._fixedColWidths:
            self._colWidths = list(self._fixedColWidths)
        return super().wrap(availWidth, availHeight)

# ==================== TABLE HELPERS ====================
def make_table(data, col_widths=None):
    """
    Create a professional table with:
    - FixedWidthTable (colWidths never overridden)
    - Header row: padding 12pt (taller, more readable)
    - Data rows: padding 8pt
    - Grid lines, alternating row colors
    """
    t = FixedWidthTable(data, colWidths=col_widths, repeatRows=1)
    if col_widths:
        t._fixedColWidths = list(col_widths)
    t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), HEADER_BG),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('GRID', (0, 0), (-1, -1), 0.3, colors.HexColor('#cccccc')),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, ROW_ALT]),
        # Header: taller
        ('TOPPADDING', (0, 0), (-1, 0), 12),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
        ('LEFTPADDING', (0, 0), (-1, 0), 8),
        ('RIGHTPADDING', (0, 0), (-1, 0), 8),
        # Data rows
        ('TOPPADDING', (0, 1), (-1, -1), 8),
        ('BOTTOMPADDING', (0, 1), (-1, -1), 8),
        ('LEFTPADDING', (0, 1), (-1, -1), 8),
        ('RIGHTPADDING', (0, 1), (-1, -1), 8),
    ]))
    return t

# Cell creation helpers
def td(text, style=TABLE_BODY):
    """Create a Paragraph cell (all cells should be Paragraph)."""
    return Paragraph(text, style)

def td_b(text):
    """Bold table cell."""
    return Paragraph(text, TABLE_BODY_BOLD)

# Inline HTML color helpers
def sev(color, label):
    return Paragraph(f'<font color="{color}"><b>{label}</b></font>', TABLE_BODY)

def stat_text(color, label):
    return Paragraph(f'<font color="{color}"><b>{label}</b></font>', TABLE_BODY)

def red(text):
    return Paragraph(f'<font color="#dc3545"><b>{text}</b></font>', TABLE_BODY)

def green(text):
    return Paragraph(f'<font color="#28a745"><b>{text}</b></font>', TABLE_BODY)

def orange(text):
    return Paragraph(f'<font color="#fd7e14"><b>{text}</b></font>', TABLE_BODY)

def cell_white_bold(text):
    return Paragraph(f'<font color="#ffffff"><b>{text}</b></font>', TABLE_BODY_BOLD)

# ==================== PAGE NUMBERING ====================
def add_page_number(canvas, doc):
    canvas.saveState()
    canvas.setFont('Helvetica', 7)
    canvas.drawRightString(290*mm, 8*mm, f'Page {doc.page}')
    canvas.restoreState()

# ==================== EXAMPLE USAGE ====================
if __name__ == '__main__':
    # === CUSTOMIZE THESE FOR YOUR PROJECT ===
    REPORT_TITLE = 'PT Smart Asia Energy'
    REPORT_SUBTITLE = 'Your Report Title Here'
    OUTPUT_FILE = 'output.pdf'

    story = []

    # ---- COVER PAGE ----
    story.append(Spacer(1, 12*mm))
    story.append(Paragraph(REPORT_TITLE, title_style))
    story.append(Paragraph(REPORT_SUBTITLE, subtitle_style))
    story.append(Spacer(1, 4*mm))

    # Example info table
    info = [
        [td_b('Report Date'), td(datetime.now().strftime('%B %d, %Y'))],
        [td_b('Prepared By'), td('Your Name')],
        [td_b('Version'), td('1.0')],
    ]
    story.append(make_table(info, [4*cm, 14*cm]))
    story.append(Spacer(1, 6*mm))

    # ---- CHAPTER 1 ----
    story.append(Paragraph('1. INTRODUCTION', section_style))
    story.append(Paragraph(
        'This is an example paragraph using the template. '
        'Edit this content for your project.',
        body_style
    ))
    story.append(Spacer(1, 3*mm))

    # ---- CHAPTER 2: EXAMPLE TABLE ----
    story.append(Paragraph('2. EXAMPLE DATA', section_style))

    example_data = [
        [cell_white_bold('ID'), cell_white_bold('Name'), cell_white_bold('Status'), cell_white_bold('Priority')],
        ['001', 'Task Alpha', stat_text('#28a745', 'Done'), green('High')],
        ['002', 'Task Beta', stat_text('#fd7e14', 'In Progress'), orange('Medium')],
        ['003', 'Task Gamma', stat_text('#dc3545', 'Blocked'), red('Critical')],
    ]
    # colWidths: adjust based on your content
    story.append(make_table(example_data, [2*cm, 5*cm, 3.5*cm, 3*cm]))
    story.append(Spacer(1, 6*mm))

    # ---- BUILD PDF ----
    doc = SimpleDocTemplate(
        OUTPUT_FILE,
        pagesize=landscape(A4),
        topMargin=10*mm, bottomMargin=10*mm,
        leftMargin=10*mm, rightMargin=10*mm,
    )
    doc.build(story, onFirstPage=add_page_number, onLaterPages=add_page_number)

    print(f'[OK] Report generated: {OUTPUT_FILE}')
    print(f'[OK] Size: {os.path.getsize(OUTPUT_FILE):,} bytes')

    # Verify page count
    try:
        import PyPDF2
        with open(OUTPUT_FILE, 'rb') as f:
            reader = PyPDF2.PdfReader(f)
            print(f'[OK] Pages: {len(reader.pages)}')
    except:
        pass
