import os
from pathlib import Path
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, HRFlowable, KeepTogether

def gerar_pdf(output_path: str):
    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        rightMargin=54,
        leftMargin=54,
        topMargin=54,
        bottomMargin=54,
    )
    
    styles = getSampleStyleSheet()
    
    # Custom styles
    primary_color = colors.HexColor("#0b1120")
    accent_color = colors.HexColor("#0284c7")
    text_color = colors.HexColor("#1e293b")
    muted_color = colors.HexColor("#64748b")
    
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=22,
        leading=26,
        textColor=primary_color,
        spaceAfter=6,
    )
    
    subtitle_style = ParagraphStyle(
        'DocSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=12,
        leading=16,
        textColor=accent_color,
        spaceAfter=14,
    )
    
    h1_style = ParagraphStyle(
        'Heading1_Custom',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=14,
        leading=18,
        textColor=primary_color,
        spaceBefore=14,
        spaceAfter=6,
    )
    
    body_style = ParagraphStyle(
        'Body_Custom',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10.5,
        leading=15,
        textColor=text_color,
        spaceAfter=8,
    )
    
    bullet_style = ParagraphStyle(
        'Bullet_Custom',
        parent=body_style,
        leftIndent=15,
        spaceAfter=4,
    )

    story = []
    
    # Header
    story.append(Paragraph("PROTOCOLO LONGINUS", title_style))
    story.append(Paragraph("Manifesto & Chamado à Soberania Cognitiva (v2.6)", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=1.5, color=accent_color, spaceBefore=0, spaceAfter=12))
    
    # Section 1
    story.append(Paragraph("1. Manifesto Histórico e Soberania Cognitiva", h1_style))
    story.append(Paragraph(
        "O <b>Protocolo Longinus</b> nasce de uma linhagem histórica de resistência intelectual e preservação descentralizada do saber: "
        "diante da concentração extrema das infraestruturas de Inteligência Artificial em poucos monopólios corporativos, o conhecimento "
        "humano tornou-se matéria-prima extraída sem consentimento, sem atribuição e sem soberania para quem o produz.",
        body_style
    ))
    story.append(Paragraph(
        "Assim como as redes históricas de escribas, bibliotecas clandestinas e arquivos comunitários que preservaram a memória cultural "
        "fora do alcance de censura, apagamento ou captura institucional, o Longinus propõe a <b>resistência pela arquitetura</b>: "
        "cada indivíduo mantém a posse inviolável de seu próprio território cognitivo (o cofre local) e recusa-se a alimentar sistemas "
        "opacos de vigilância ou treinamento extrativista.",
        body_style
    ))
    story.append(Paragraph(
        "A escolha por uma arquitetura <i>Local-First</i>, criptograficamente assinada e livre de servidores centrais obrigatórios não "
        "é apenas uma decisão de engenharia — é o princípio político e técnico que garante que a memória humana permaneça autônoma, "
        "auditável e pertencente aos seus autores.",
        body_style
    ))
    
    # Section 2
    story.append(Paragraph("2. Tese Técnica & Arquitetura Single-Player (Zero-Daemon)", h1_style))
    story.append(Paragraph(
        "Em termos operacionais, o protocolo estabelece uma camada de destilação, auditoria semântica e selagem criptográfica entre "
        "repositórios pessoais de conhecimento (como cofres Markdown no Obsidian) e agentes autônomos de IA. Em vez de conceder leitura "
        "irrestrita sobre arquivos brutos e privados, o nó local transforma notas selecionadas em pacotes estruturados, compactos e verificáveis "
        "(<code>.lng</code>), servidos sob demanda por meio do <i>Model Context Protocol</i> (MCP).",
        body_style
    ))
    story.append(Paragraph(
        "A revisão <b>v2.6</b> consolida a arquitetura <b>Single-Player First (Zero-Daemon)</b>: o protocolo entrega valor imediato ao operador "
        "individual — reduzindo consumo de tokens, eliminando vazamento de contexto privado e estruturando shards temáticos — antes de ativar "
        "sincronização federada ou liquidação on-chain.",
        body_style
    ))
    
    # Section 3
    story.append(Paragraph("3. O Pipeline Tríade (Adam – Lilith – Eva)", h1_style))
    story.append(Paragraph(
        "O processamento no nó local opera de forma determinística e desacoplada do agente conversacional em três estágios estritos:",
        body_style
    ))
    story.append(Paragraph("• <b>Adam (Ingestão & Sanitização):</b> Varredura read-only com rastreamento incremental por hash SHA-256. Aplica a filtragem rigorosa de PII e dados pessoais (nomes, caminhos, chaves) conforme configurado no nó.", bullet_style))
    story.append(Paragraph("• <b>Lilith (A Balança — Crivo Semântico):</b> Auditoria multi-motor responsável por avaliar consistência temática, remover ruído e aplicar o crivo adversarial antes de aprovar o fragmento.", bullet_style))
    story.append(Paragraph("• <b>Eva (Selagem Criptográfica):</b> Fixa o estado como publicado, calcula o hash canônico e aplica a assinatura HMAC-SHA256 local antes de gravar o pacote definitivo em <code>brain_publico/</code>.", bullet_style))
    
    # Section 4
    story.append(Paragraph("4. Ledger de Mérito & Projeção Gênese do Token LNG", h1_style))
    story.append(Paragraph(
        "O mérito cognitivo gerado por cada destilação é registrado em um livro-razão <i>append-only</i> local (<code>ledger_merito.json</code>). "
        "O padrão de token <b>LNG (ERC-20 em L2 EVM)</b> é lastreado 1:1 no mérito auditado por prova de destilação (Proof-of-Distillation), "
        "desbloqueado de forma soberana apenas após o atingimento das travas de maturidade da rede.",
        body_style
    ))
    
    # Section 5
    story.append(Paragraph("5. Chamado ao Piloto Externo (Gate 1.8)", h1_style))
    story.append(Paragraph(
        "O <b>Gate 1.8</b> valida o teste piloto controlado com operadores externos aplicando a <b>Regra dos 10 Minutos</b>: "
        "extrair o pacote, inicializar o nó (<code>init_node.py</code>), destilar notas reais e consultar via MCP ou Portal Tester local. "
        "Nenhum dado pessoal deixa o computador do operador.",
        body_style
    ))
    story.append(Spacer(1, 10))
    story.append(Paragraph("<b>Hashes Oficiais desta Versão (v2.6):</b>", body_style))
    story.append(Paragraph("• <code>longinus-singleplayer-v2.6.zip</code>: <code>72068cc1789a504f75c3e9c2ebe7e2d00249b53f819696f7da2b38fe81ea7500</code>", bullet_style))
    story.append(Paragraph("• <code>calcular_pioneiros.py</code> (Trava de Gênese): <code>b282529a591a933b5fca8f1c6e0e13fcda41a8e8b302fa99edfd47262402e026</code>", bullet_style))

    doc.build(story)
    print(f"PDF generated successfully at: {output_path}")

if __name__ == "__main__":
    out = str(
        Path(__file__).resolve().parent
        / "dist"
        / "piloto-externo-v2.6"
        / "Manifesto_Soberania_Cognitiva_Longinus.pdf"
    )
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    gerar_pdf(out)
