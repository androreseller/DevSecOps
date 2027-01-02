"""
PT Smart Asia Energy - SIEM Blind Spot Simulation
Convert Markdown to PDF using ReportLab
"""
import markdown
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch, mm
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_JUSTIFY
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, ListFlowable, ListItem
)
from reportlab.lib import colors
import sys
import os

def create_pdf_from_md(md_file, pdf_file):
    """Convert markdown file to PDF using ReportLab"""
    print(f"[1/4] Reading markdown: {md_file}")
    with open(md_file, 'r', encoding='utf-8') as f:
        md_content = f.read()

    print(f"[2/4] Parsing markdown...")
    # Convert markdown to HTML
    html = markdown.markdown(
        md_content,
        extensions=['tables', 'fenced_code', 'toc']
    )

    print(f"[3/4] Generating PDF...")
    # Create PDF
    doc = SimpleDocTemplate(
        pdf_file,
        pagesize=A4,
        rightMargin=20*mm,
        leftMargin=20*mm,
        topMargin=20*mm,
        bottomMargin=20*mm
    )

    # Styles
    styles = getSampleStyleSheet()

    # Custom styles
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Heading1'],
        fontSize=24,
        textColor=colors.HexColor('#2980b9'),
        spaceAfter=12,
        spaceBefore=24,
        alignment=TA_LEFT,
        borderWidth=0,
        borderPadding=0
    )

    heading_style = ParagraphStyle(
        'CustomHeading',
        parent=styles['Heading2'],
        fontSize=16,
        textColor=colors.HexColor('#2c3e50'),
        spaceAfter=8,
        spaceBefore=16,
        borderWidth=0,
        borderPadding=0
    )

    subheading_style = ParagraphStyle(
        'SubHeading',
        parent=styles['Heading3'],
        fontSize=13,
        textColor=colors.HexColor('#3498db'),
        spaceAfter=6,
        spaceBefore=12
    )

    body_style = ParagraphStyle(
        'CustomBody',
        parent=styles['Normal'],
        fontSize=10,
        lineSpacing=1.4,
        alignment=TA_JUSTIFY
    )

    code_style = ParagraphStyle(
        'Code',
        parent=styles['Normal'],
        fontName='Courier',
        fontSize=8,
        textColor=colors.white,
        backColor=colors.HexColor('#2c3e50'),
        spaceBefore=6,
        spaceAfter=6
    )

    bullet_style = ParagraphStyle(
        'Bullet',
        parent=body_style,
        leftIndent=20,
        bulletIndent=10,
        bulletFontName='Helvetica',
        bulletFontSize=10,
        bulletColor=colors.HexColor('#3498db')
    )

    # Elements
    elements = []
    elements.append(Paragraph("PT Smart Asia Energy - SIEM Blind Spot Simulation", title_style))
    elements.append(Spacer(1, 12))
    elements.append(Paragraph("Case 24: SIEM Blind Spot & Failure of Critical Security Detection", 
                               ParagraphStyle('Subtitle', parent=body_style, fontSize=12, textColor=colors.HexColor('#7f8c8d'))))
    elements.append(Spacer(1, 18))
    elements.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor('#ecf0f1')))
    elements.append(Spacer(1, 12))

    # Parse HTML and convert to ReportFlowable elements
    import re
    
    lines = html.split('\n')
    for line in lines:
        line = line.strip()
        
        # Skip empty lines
        if not line:
            continue
        
        # Headers
        if line.startswith('<h1>'):
            elements.append(Spacer(1, 12))
            text = re.sub(r'<[^>]+>', '', line)
            elements.append(Paragraph(text, title_style))
        elif line.startswith('<h2>'):
            text = re.sub(r'<[^>]+>', '', line)
            elements.append(Paragraph(text, heading_style))
        elif line.startswith('<h3>'):
            text = re.sub(r'<[^>]+>', '', line)
            elements.append(Paragraph(text, subheading_style))
        elif line.startswith('<h4>'):
            text = re.sub(r'<[^>]+>', '', line)
            elements.append(Paragraph(text, subheading_style))
        elif line.startswith('<table>'):
            # Parse table
            table_data = []
            rows = re.findall(r'<tr>(.*?)</tr>', line + ''.join(lines[lines.index(line)+1:lines.index(line)+20]))
            for row in rows:
                cells = re.findall(r'<th[^>]*>(.*?)</th>|<td[^>]*>(.*?)</td>', row)
                table_data.append([Paragraph(c[0] or c[1], body_style) for c in cells])
            
            if table_data:
                table = Table(table_data)
                table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2980b9')),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, 0), 10),
                    ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                    ('FONTSIZE', (0, 1), (-1, -1), 9),
                    ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.HexColor('#f8f9fa'), colors.white]),
                    ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#ddd')),
                    ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                    ('PADDING', (0, 0), (-1, -1), 8),
                ]))
                elements.append(table)
                elements.append(Spacer(1, 12))
        elif line.startswith('<ul>'):
            # Parse list
            items = re.findall(r'<li>(.*?)</li>', line + ''.join(lines[lines.index(line):lines.index(line)+10]))
            for item in items:
                text = re.sub(r'<[^>]+>', '', item).strip()
                if text:
                    elements.append(Paragraph(f"• {text}", bullet_style))
            elements.append(Spacer(1, 6))
        elif line.startswith('<ol>'):
            # Parse ordered list
            items = re.findall(r'<li>(.*?)</li>', line + ''.join(lines[lines.index(line):lines.index(line)+10]))
            for i, item in enumerate(items, 1):
                text = re.sub(r'<[^>]+>', '', item).strip()
                if text:
                    elements.append(Paragraph(f"{i}. {text}", body_style))
            elements.append(Spacer(1, 6))
        elif line.startswith('<pre>'):
            text = re.sub(r'<[^>]+>', '', line)
            elements.append(Paragraph(text, code_style))
        elif line.startswith('<hr>'):
            elements.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#ecf0f1')))
            elements.append(Spacer(1, 6))
        elif line.startswith('<p>') or (line.startswith('<') and line.endswith('>')):
            # Skip other HTML tags, just get text
            text = re.sub(r'<[^>]+>', '', line)
            if text.strip():
                elements.append(Paragraph(text.strip(), body_style))
                elements.append(Spacer(1, 4))
        elif line:
            # Regular text
            elements.append(Paragraph(line, body_style))
            elements.append(Spacer(1, 4))

    # Build PDF
    doc.build(elements)
    
    file_size = os.path.getsize(pdf_file) / 1024
    print(f"[OK] PDF created: {pdf_file}")
    print(f"[OK] File size: {file_size:.1f} KB")
    print(f"[OK] Pages: {len(doc.pages)}")
    return pdf_file

if __name__ == "__main__":
    import os
    md_file = os.path.join(os.getcwd(), "NEXT_STEPS_DATA.md")
    pdf_file = os.path.join(os.getcwd(), "NEXT_STEPS_DATA.pdf")

    if not os.path.exists(md_file):
        print(f"ERROR: Markdown file not found: {md_file}")
        sys.exit(1)

    create_pdf_from_md(md_file, pdf_file)
