import os
from pathlib import Path
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, HRFlowable

def gerar_pdf_en(output_path: str):
    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        rightMargin=54,
        leftMargin=54,
        topMargin=54,
        bottomMargin=54,
    )
    
    styles = getSampleStyleSheet()
    
    primary_color = colors.HexColor("#0b1120")
    accent_color = colors.HexColor("#0284c7")
    text_color = colors.HexColor("#1e293b")
    
    title_style = ParagraphStyle(
        'DocTitleEN',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=22,
        leading=26,
        textColor=primary_color,
        spaceAfter=6,
    )
    
    subtitle_style = ParagraphStyle(
        'DocSubtitleEN',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=12,
        leading=16,
        textColor=accent_color,
        spaceAfter=14,
    )
    
    h1_style = ParagraphStyle(
        'Heading1_EN',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=13.5,
        leading=17,
        textColor=primary_color,
        spaceBefore=12,
        spaceAfter=5,
    )
    
    body_style = ParagraphStyle(
        'Body_EN',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10,
        leading=14.5,
        textColor=text_color,
        spaceAfter=7,
    )
    
    bullet_style = ParagraphStyle(
        'Bullet_EN',
        parent=body_style,
        leftIndent=15,
        spaceAfter=3,
    )

    story = []
    
    story.append(Paragraph("LONGINUS PROTOCOL", title_style))
    story.append(Paragraph("Manifesto & Call to Cognitive Sovereignty (v2.6)", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=1.5, color=accent_color, spaceBefore=0, spaceAfter=10))
    
    story.append(Paragraph("1. Historical Manifesto & Cognitive Sovereignty", h1_style))
    story.append(Paragraph(
        "The <b>Longinus Protocol</b> arises from a historical lineage of intellectual resistance and decentralized knowledge preservation: "
        "faced with the extreme centralization of Artificial Intelligence infrastructures within a few corporate monopolies, human "
        "knowledge has become raw material extracted without consent, attribution, or sovereignty for its creators.",
        body_style
    ))
    story.append(Paragraph(
        "Just as historical networks of scribes, clandestine libraries, and community archives preserved cultural memory beyond "
        "the reach of censorship or institutional capture, Longinus proposes <b>resistance through architecture</b>: each individual "
        "maintains inviolable possession of their own cognitive territory (the local vault) and refuses to feed opaque surveillance "
        "or extractive training systems.",
        body_style
    ))
    story.append(Paragraph(
        "Choosing a <i>Local-First</i>, cryptographically signed architecture free from mandatory central servers is not merely "
        "an engineering decision — it is the political and technical principle ensuring human memory remains autonomous, auditable, "
        "and belonging to its authors.",
        body_style
    ))
    
    story.append(Paragraph("2. Technical Thesis & Single-Player Architecture (Zero-Daemon)", h1_style))
    story.append(Paragraph(
        "Operationally, the protocol establishes a distillation, semantic audit, and cryptographic sealing layer between personal "
        "knowledge repositories (such as Markdown vaults in Obsidian) and autonomous AI agents. Instead of granting unrestricted "
        "read access to raw, private files, the local node transforms selected notes into structured, compact, and verifiable "
        "<code>.lng</code> packages, served on demand via Model Context Protocol (MCP).",
        body_style
    ))
    story.append(Paragraph(
        "The <b>v2.6</b> release consolidates the <b>Single-Player First (Zero-Daemon)</b> architecture: the protocol delivers "
        "immediate value to the individual operator — reducing token consumption, eliminating private context leaks, and structuring "
        "thematic shards — before activating federated synchronization or on-chain settlement.",
        body_style
    ))
    
    story.append(Paragraph("3. The Triad Pipeline (Adam – Lilith – Eva)", h1_style))
    story.append(Paragraph(
        "Local node processing operates deterministically and decoupled from the conversational agent in three strict stages:",
        body_style
    ))
    story.append(Paragraph("• <b>Adam (Ingestion & Sanitization):</b> Read-only scanning with incremental tracking via SHA-256 hashes. Applies strict PII and personal data filtering (names, paths, credentials) as configured in the node.", bullet_style))
    story.append(Paragraph("• <b>Lilith (The Scales — Semantic Audit):</b> Multi-engine audit responsible for evaluating thematic consistency, removing noise, and applying adversarial scrutiny before approving fragments.", bullet_style))
    story.append(Paragraph("• <b>Eva (Cryptographic Sealing):</b> Fixes the status as published, computes the canonical hash, and applies local HMAC-SHA256 signatures before writing the definitive package to <code>brain_publico/</code>.", bullet_style))
    
    story.append(Paragraph("4. Merit Ledger & Token LNG Genesis Projection", h1_style))
    story.append(Paragraph(
        "Cognitive merit generated by each distillation is recorded in a local append-only ledger (<code>ledger_merito.json</code>). "
        "The <b>LNG token standard (ERC-20 on L2 EVM)</b> is 1:1 backed by audited merit via Proof-of-Distillation, securely unlocked "
        "sovereignly only after network maturity gates are met.",
        body_style
    ))
    
    story.append(Paragraph("5. External Pilot (Gate 1.8)", h1_style))
    story.append(Paragraph(
        "<b>Gate 1.8</b> validates controlled external operator testing applying the <b>10-Minute Rule</b>: extracting the package, "
        "initializing the node (<code>init_node.py</code>), distilling real notes, and querying via MCP or the local Portal Tester. "
        "No personal data ever leaves the operator's computer.",
        body_style
    ))
    story.append(Spacer(1, 8))
    story.append(Paragraph("<b>Official Hashes for this Release (v2.6):</b>", body_style))
    story.append(Paragraph("• <code>longinus-singleplayer-v2.6.zip</code>: <code>72068cc1789a504f75c3e9c2ebe7e2d00249b53f819696f7da2b38fe81ea7500</code>", bullet_style))
    story.append(Paragraph("• <code>calcular_pioneiros.py</code> (Genesis Lock): <code>b282529a591a933b5fca8f1c6e0e13fcda41a8e8b302fa99edfd47262402e026</code>", bullet_style))

    doc.build(story)
    print(f"EN PDF generated successfully at: {output_path}")

if __name__ == "__main__":
    out = str(
        Path(__file__).resolve().parent
        / "dist"
        / "piloto-externo-v2.6"
        / "Manifesto_Cognitive_Sovereignty_Longinus_EN.pdf"
    )
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    gerar_pdf_en(out)
