"""
PT Smart Asia Energy - SIEM Blind Spot Simulation
Convert Markdown to PDF with WeasyPrint
"""
import markdown
from weasyprint import HTML
import sys

def convert_md_to_pdf(md_file, pdf_file):
    """Convert markdown file to PDF"""
    print(f"[1/3] Reading markdown: {md_file}")
    with open(md_file, 'r', encoding='utf-8') as f:
        md_content = f.read()

    print(f"[2/3] Converting markdown to HTML...")
    html = markdown.markdown(
        md_content,
        extensions=['tables', 'fenced_code', 'toc']
    )

    # Add CSS styling for professional PDF output
    css = """
    body {
        font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        font-size: 11pt;
        line-height: 1.6;
        color: #2c3e50;
        max-width: 900px;
        margin: 0 auto;
        padding: 40px;
        background: white;
    }
    h1 {
        font-size: 24pt;
        color: #2980b9;
        border-bottom: 3px solid #3498db;
        padding-bottom: 10px;
        margin-top: 30px;
        margin-bottom: 20px;
    }
    h2 {
        font-size: 18pt;
        color: #2c3e50;
        border-bottom: 2px solid #bdc3c7;
        padding-bottom: 8px;
        margin-top: 25px;
        margin-bottom: 15px;
    }
    h3 {
        font-size: 14pt;
        color: #2980b9;
        margin-top: 20px;
        margin-bottom: 10px;
    }
    h4 {
        font-size: 12pt;
        color: #34495e;
        margin-top: 15px;
        margin-bottom: 8px;
    }
    table {
        border-collapse: collapse;
        width: 100%;
        margin: 15px 0;
        font-size: 10pt;
        box-shadow: 0 2px 5px rgba(0,0,0,0.1);
    }
    th {
        background-color: #2980b9;
        color: white;
        padding: 10px;
        text-align: left;
        font-weight: bold;
    }
    td {
        padding: 8px;
        border: 1px solid #ddd;
    }
    tr:nth-child(even) {
        background-color: #f8f9fa;
    }
    tr:hover {
        background-color: #e8f4f8;
    }
    pre {
        background-color: #2c3e50;
        color: #ecf0f1;
        padding: 15px;
        border-radius: 6px;
        overflow-x: auto;
        font-size: 9pt;
        margin: 15px 0;
        box-shadow: 0 2px 5px rgba(0,0,0,0.1);
    }
    code {
        font-family: 'Consolas', 'Monaco', monospace;
        font-size: 9pt;
    }
    p {
        margin-bottom: 12px;
        text-align: justify;
    }
    ul, ol {
        margin-left: 20px;
        margin-bottom: 12px;
    }
    li {
        margin-bottom: 6px;
    }
    strong {
        color: #2c3e50;
        font-weight: bold;
    }
    hr {
        border: none;
        border-top: 2px solid #ecf0f1;
        margin: 20px 0;
    }
    .emoji {
        font-size: 1.2em;
    }
    """

    print(f"[3/3] Generating PDF...")
    full_html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>PT Smart Asia Energy - SIEM Blind Spot Simulation</title>
    <style>{css}</style>
</head>
<body>
{html}
</body>
</html>"""

    HTML(string=full_html).write_pdf(pdf_file)
    print(f"[OK] PDF created: {pdf_file}")
    print(f"[OK] File size: {len(open(pdf_file, 'rb').read()) / 1024:.1f} KB")
    return pdf_file

if __name__ == "__main__":
    import os
    md_file = os.path.join(os.getcwd(), "NEXT_STEPS_DATA.md")
    pdf_file = os.path.join(os.getcwd(), "NEXT_STEPS_DATA.pdf")

    if not os.path.exists(md_file):
        print(f"ERROR: Markdown file not found: {md_file}")
        sys.exit(1)

    convert_md_to_pdf(md_file, pdf_file)
