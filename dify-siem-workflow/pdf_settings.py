"""
PDF_REPORT_SETTINGS - Default Configuration
============================================
Configuration standar untuk semua PDF export/print report.

Gunakan: from pdf_settings import *

Author: PT Smart Asia Energy
Version: 1.0
"""

from reportlab.lib import colors
from reportlab.lib.units import mm, cm
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Table, SimpleDocTemplate
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

# ==================== FONT ====================
try:
    pdfmetrics.registerFont(TTFont('NotoSans', r'C:\Windows\Fonts\segoeui.ttf'))
    pdfmetrics.registerFont(TTFont('NotoSans-Bold', r'C:\Windows\Fonts\segoeuib.ttf'))
    HAS_FONT = True
except Exception:
    HAS_FONT = False

def gf(w='normal'):
    """Font name: NotoSans (Segoe UI) atau fallback Helvetica."""
    if HAS_FONT:
        return 'NotoSans-Bold' if w == 'bold' else 'NotoSans'
    return 'Helvetica-Bold' if w == 'bold' else 'Helvetica'

# ==================== PAGE DEFAULT ====================
PAGE_SIZE = 'landscape'  # 'landscape' or 'portrait'
PAGE_MARGIN_MM = 10       # Top, bottom, left, right

# ==================== TYPOGRAPHY ====================
TITLE_FONT_SIZE = 18
TITLE_SPACE_AFTER = 18    # Jarak judul ke subtitle
TITLE_TEXT_COLOR = '#1a1a2e'

SUBTITLE_FONT_SIZE = 10
SUBTITLE_SPACE_BEFORE = 2
SUBTITLE_SPACE_AFTER = 10
SUBTITLE_TEXT_COLOR = '#666666'

SECTION_FONT_SIZE = 11
SUBSECTION_FONT_SIZE = 9
BODY_FONT_SIZE = 7.5
BODY_LEADING = 10

# ==================== TABLE DEFAULTS ====================
TABLE_HEADER_BG = '#1a1a2e'
TABLE_ROW_ALT = '#f0f0f8'
TABLE_GRID_COLOR = '#cccccc'
TABLE_GRID_WIDTH = 0.3

TABLE_HEADER_TOP_PAD = 12
TABLE_HEADER_BOTTOM_PAD = 12
TABLE_HEADER_LEFT_PAD = 8
TABLE_HEADER_RIGHT_PAD = 8

TABLE_DATA_TOP_PAD = 8
TABLE_DATA_BOTTOM_PAD = 8
TABLE_DATA_LEFT_PAD = 8
TABLE_DATA_RIGHT_PAD = 8

TABLE_ROW_HEIGHT = 12     # leading untuk cell text (row height)

# ==================== TABLE CELL STYLES ====================
def make_table_styles():
    """Default TableStyle untuk semua tabel."""
    bg = colors.HexColor(TABLE_HEADER_BG)
    alt = colors.HexColor(TABLE_ROW_ALT)
    grid = colors.HexColor(TABLE_GRID_COLOR)
    
    return TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), bg),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('GRID', (0, 0), (-1, -1), TABLE_GRID_WIDTH, grid),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, alt]),
        # Header row
        ('TOPPADDING', (0, 0), (-1, 0), TABLE_HEADER_TOP_PAD),
        ('BOTTOMPADDING', (0, 0), (-1, 0), TABLE_HEADER_BOTTOM_PAD),
        ('LEFTPADDING', (0, 0), (-1, 0), TABLE_HEADER_LEFT_PAD),
        ('RIGHTPADDING', (0, 0), (-1, 0), TABLE_HEADER_RIGHT_PAD),
        # Data rows
        ('TOPPADDING', (0, 1), (-1, -1), TABLE_DATA_TOP_PAD),
        ('BOTTOMPADDING', (0, 1), (-1, -1), TABLE_DATA_BOTTOM_PAD),
        ('LEFTPADDING', (0, 1), (-1, -1), TABLE_DATA_LEFT_PAD),
        ('RIGHTPADDING', (0, 1), (-1, -1), TABLE_DATA_RIGHT_PAD),
    ])

# ==================== FIXED WIDTH TABLE ====================
class FixedWidthTable(Table):
    """Table yang menjaga colWidths tetap (tidak di-override _calc)."""
    def wrap(self, availWidth, availHeight):
        if hasattr(self, '_fixedColWidths') and self._fixedColWidths:
            self._colWidths = list(self._fixedColWidths)
        return super().wrap(availWidth, availHeight)

# ==================== DOCUMENT DEFAULT ====================
def make_doc(filename):
    """Create SimpleDocTemplate dengan default settings."""
    size = landscape_A4 if PAGE_SIZE == 'landscape' else A4
    margin = PAGE_MARGIN_MM * mm
    return SimpleDocTemplate(
        filename,
        pagesize=size,
        topMargin=margin, bottomMargin=margin,
        leftMargin=margin, rightMargin=margin,
        title='Security Report',
        author='PT Smart Asia Energy',
    )

from reportlab.lib.pagesizes import A4, landscape
landscape_A4 = landscape(A4)

# ==================== PAGE NUMBER ====================
def add_page_number(canvas, doc):
    """Default page numbering di kanan bawah."""
    canvas.saveState()
    canvas.setFont('Helvetica', 7)
    canvas.drawRightString(290*mm, 8*mm, f'Page {doc.page}')
    canvas.restoreState()

# ==================== COLOR HELPERS ====================
def hex(color):
    """Convert hex color to reportlab color."""
    return colors.HexColor(color)

def red(text):
    return f'<font color="#dc3545"><b>{text}</b></font>'

def green(text):
    return f'<font color="#28a745"><b>{text}</b></font>'

def orange(text):
    return f'<font color="#fd7e14"><b>{text}</b></font>'

def yellow(text):
    return f'<font color="#ffc107"><b>{text}</b></font>'

# ==================== EXAMPLE ====================
if __name__ == '__main__':
    """Quick test: generate sample PDF."""
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib import colors
    
    landscape_A4 = landscape(A4)
    
    from reportlab.platypus import Paragraph, Spacer, Table, TableStyle
    
    story = []
    
    # Title
    title_s = ParagraphStyle('T', fontName=gf('bold'), fontSize=TITLE_FONT_SIZE,
                             spaceAfter=TITLE_SPACE_AFTER, textColor=colors.HexColor(TITLE_TEXT_COLOR),
                             alignment=1)
    subtitle_s = ParagraphStyle('S', fontSize=SUBTITLE_FONT_SIZE,
                                spaceBefore=SUBTITLE_SPACE_BEFORE, spaceAfter=SUBTITLE_SPACE_AFTER,
                                textColor=colors.HexColor(SUBTITLE_TEXT_COLOR), alignment=1)
    
    story.append(Spacer(1, 12*mm))
    story.append(Paragraph('PT Smart Asia Energy', title_s))
    story.append(Paragraph('PDF Report Settings - Test', subtitle_s))
    story.append(Spacer(1, 4*mm))
    
    # Sample table
    styles = make_table_styles()
    t = FixedWidthTable([
        [f'<font color="#ffffff"><b>Column</b></font>' for _ in range(4)],
        ['Data 1', 'Data 2', 'Data 3', 'Data 4'],
    ], colWidths=[3*cm, 3*cm, 3*cm, 3*cm])
    t._fixedColWidths = [3*cm, 3*cm, 3*cm, 3*cm]
    t.setStyle(styles)
    story.append(t)
    
    doc = make_doc('test_pdf_settings.pdf')
    doc.build(story, onFirstPage=add_page_number)
    
    print(f'[OK] test_pdf_settings.pdf generated')
    import os
    print(f'[OK] Size: {os.path.getsize("test_pdf_settings.pdf"):,} bytes')
