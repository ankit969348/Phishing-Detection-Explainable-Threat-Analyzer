"""Generates official ThreatLens PDF scan & phishing incident reports."""
from datetime import datetime, timezone
from html import escape
import io


def explain_flag_detail(flag):
    """Map a detection red-flag string into structured XAI explanation details."""
    text = str(flag or "")
    value = text.lower()
    if "urgency/pressure" in value:
        return {
            "title": "Urgency and pressure language",
            "explanation": "The message contains words that create urgency or pressure, such as immediately, verify, suspend or password.",
            "risk": "Attackers often use urgent language to make recipients act without verifying the request.",
            "action": "Verify the request through the organization's official website or app. Do not follow unexpected links.",
        }
    if "does not use https" in value:
        return {
            "title": "HTTPS protection not detected",
            "explanation": "The submitted URL uses HTTP instead of HTTPS.",
            "risk": "Data exchanged with an HTTP website is not protected by HTTPS encryption during transmission.",
            "action": "Avoid entering credentials or personal information. Navigate to the official HTTPS website instead.",
        }
    if "many hyphens" in value:
        return {
            "title": "Unusual number of hyphens",
            "explanation": "The URL contains multiple hyphens in its address.",
            "risk": "Attackers sometimes create misleading domain names that imitate trusted brands or login pages.",
            "action": "Inspect the actual registered domain carefully before opening the website.",
        }
    if "suspicious keyword" in value:
        return {
            "title": "Suspicious URL keywords",
            "explanation": "The URL contains words commonly associated with account access or verification, such as login, secure, verify or account.",
            "risk": "These terms can be used to make a fraudulent website appear like a genuine account or banking service.",
            "action": "Do not enter credentials until you independently verify the website address.",
        }
    if "ip address" in value:
        return {
            "title": "IP address used instead of a domain",
            "explanation": "The website address appears to use a direct IP address.",
            "risk": "Some malicious websites use direct IP addresses to avoid recognizable domain names.",
            "action": "Verify the destination independently before visiting it.",
        }
    if "subdomain" in value:
        return {
            "title": "Unusual subdomain structure",
            "explanation": "The URL contains several subdomains.",
            "risk": "Complex subdomain structures can make an unrelated domain look like a trusted organization.",
            "action": "Read the registered domain from right to left and verify its ownership.",
        }
    if "at sign" in value or "@" in value:
        return {
            "title": "Unusual @ symbol in URL",
            "explanation": "The URL contains an @ symbol, which can make its destination confusing.",
            "risk": "In URLs, text before @ may be interpreted as user information rather than the destination host.",
            "action": "Do not open the link until you have verified its actual destination.",
        }
    if "long url" in value:
        return {
            "title": "Unusually long URL",
            "explanation": "The URL exceeds the configured length threshold.",
            "risk": "Long URLs can hide confusing paths or misleading parameters.",
            "action": "Inspect the domain and avoid shortened or unexpected links.",
        }
    if "newly registered" in value or "recently registered" in value:
        return {
            "title": "Young / recently registered domain",
            "explanation": text,
            "risk": "Phishing campaigns frequently register throwaway domains shortly before launching attacks.",
            "action": "Treat recently registered domains requesting logins or payments with high caution.",
        }
    if "high-risk domain extension" in value:
        return {
            "title": "High-risk top-level domain",
            "explanation": text,
            "risk": "Certain low-cost or permissive domain extensions are disproportionately abused in phishing kits.",
            "action": "Confirm the official domain of the organization before trusting any link.",
        }
    return {
        "title": "Additional detection indicator",
        "explanation": text,
        "risk": "This indicator was returned by the configured detection system.",
        "action": "Review the submitted content carefully before interacting with it.",
    }


def _risk_interpretation_text(risk_score):
    score = float(risk_score or 0)
    if score >= 70:
        return "The model classifies this result as PHISHING (70-100). Treat it as potentially malicious and block/avoid interaction."
    if score >= 40:
        return "The model classifies this result as SUSPICIOUS (40-69). Additional manual verification is strongly recommended."
    return "The model classifies this result as LEGITIMATE (0-39). This does not guarantee safety."


def _build_minimal_pdf(lines):
    """Zero-dependency fallback PDF generator producing a valid single-page PDF 1.4 document."""
    def _pdf_escape(s):
        return str(s).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    safe_lines = [line[:95] for line in lines[:48]]
    content_ops = ["BT", "/F1 10 Tf", "50 780 Td", "14 TL"]
    for idx, line in enumerate(safe_lines):
        if idx == 0:
            content_ops.append(f"({_pdf_escape(line)}) Tj")
        else:
            content_ops.append(f"T* ({_pdf_escape(line)}) Tj")
    content_ops.append("ET")
    stream_bytes = "\n".join(content_ops).encode("latin-1", errors="replace")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii") + stream_bytes + b"\nendstream\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(buf.tell())
        buf.write(obj)
    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.write(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return buf.getvalue()


def generate_scan_report_pdf(
    *,
    report_code,
    verdict,
    risk_score,
    target_type,
    reported_channel="",
    scanned_url="",
    email_content="",
    domain="",
    domain_creation_date="",
    domain_age_days=None,
    red_flags=None,
    explanations=None,
    scan_payload=None,
    reporter_username="Guest",
    reporter_email="",
    user_note="",
    metadata=None,
    created_at=None,
):
    """Build a formatted A4 PDF report for a scan / phishing incident."""
    red_flags = red_flags or []
    explanations = explanations or [explain_flag_detail(f) for f in red_flags]
    scan_payload = scan_payload or {}
    metadata = metadata or {}
    created_str = (created_at or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M:%S UTC")

    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError:
        fallback_lines = [
            "THREATLENS - OFFICIAL CYBERSECURITY THREAT REPORT",
            f"Report Code: {report_code} | Generated: {created_str}",
            f"Verdict: {str(verdict).upper()} | Risk Score: {float(risk_score or 0):.1f}/100",
            f"Target Type: {target_type} | Channel: {reported_channel or target_type}",
            f"Reporter: {reporter_username} ({reporter_email or 'N/A'})",
            f"Scanned URL: {scanned_url or 'N/A'}",
            f"Domain: {domain or 'N/A'} | Created: {domain_creation_date or 'N/A'}",
            f"Email Preview: {(email_content or 'N/A')[:200]}",
            "Detected Indicators:",
        ]
        for idx, exp in enumerate(explanations, 1):
            fallback_lines.append(f"  {idx}. {exp.get('title', 'Indicator')}: {exp.get('explanation', '')}")
        if user_note:
            fallback_lines.append(f"User Note: {user_note}")
        fallback_lines.append(_risk_interpretation_text(risk_score))
        return _build_minimal_pdf(fallback_lines)

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=f"ThreatLens Security Report - {report_code}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "TLTitle",
        parent=styles["Heading1"],
        fontSize=16,
        leading=20,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=4,
    )
    eyebrow_style = ParagraphStyle(
        "TLEyebrow",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor("#1d4ed8"),
        fontName="Helvetica-Bold",
        spaceAfter=4,
    )
    section_style = ParagraphStyle(
        "TLSection",
        parent=styles["Heading2"],
        fontSize=11.5,
        leading=15,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=10,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "TLBody",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#334155"),
    )
    small_style = ParagraphStyle(
        "TLSmall",
        parent=styles["Normal"],
        fontSize=8.2,
        leading=11.5,
        textColor=colors.HexColor("#64748b"),
    )

    verdict_upper = str(verdict or "unknown").upper()
    verdict_color = (
        colors.HexColor("#b91c1c")
        if verdict_upper == "PHISHING"
        else colors.HexColor("#b45309")
        if verdict_upper == "SUSPICIOUS"
        else colors.HexColor("#047857")
    )

    story = [
        Paragraph("THREATLENS · OFFICIAL CYBERSECURITY THREAT ASSESSMENT REPORT", eyebrow_style),
        Paragraph("Phishing Detection &amp; Explainable Threat Analysis", title_style),
        Paragraph(
            f"Report ID: <b>{escape(str(report_code))}</b> &nbsp;|&nbsp; Generated: {escape(created_str)}",
            small_style,
        ),
        Spacer(1, 8),
    ]

    summary_rows = [
        ["Verdict", Paragraph(f"<font color='{verdict_color.hexval()}'><b>{escape(verdict_upper)}</b></font>", body_style),
         "Risk Score", Paragraph(f"<b>{float(risk_score or 0):.1f} / 100</b>", body_style)],
        ["Scan Type", escape(str(target_type).upper()),
         "Reported Channel", escape(str(reported_channel or target_type).upper())],
        ["Reporter", escape(str(reporter_username or "Guest")),
         "Reporter Email", escape(str(reporter_email or "Not provided"))],
        ["Client IP", escape(str(metadata.get("client_ip") or "N/A")),
         "Source View", escape(str(metadata.get("reported_from") or "ThreatLens Web App"))],
    ]
    summary_table = Table(summary_rows, colWidths=[28 * mm, 62 * mm, 32 * mm, 56 * mm])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0")),
        ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#e2e8f0")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.8),
        ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0f172a")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(summary_table)

    story.append(Paragraph("Submitted Content", section_style))
    if scanned_url:
        story.append(Paragraph(f"<b>Scanned URL:</b> {escape(scanned_url)}", body_style))
        story.append(Spacer(1, 4))
    if email_content:
        clipped = email_content if len(email_content) <= 2500 else email_content[:2500] + " ... [truncated]"
        story.append(Paragraph(f"<b>Scanned Email / Message Content:</b><br/>{escape(clipped).replace(chr(10), '<br/>')}", body_style))
        story.append(Spacer(1, 4))
    if not scanned_url and not email_content:
        story.append(Paragraph("No URL or email body provided.", body_style))

    if domain or domain_creation_date or domain_age_days is not None:
        story.append(Paragraph("Domain Intelligence", section_style))
        age_str = (
            f"{domain_age_days:,} days ({domain_age_days / 365:.1f} yrs)"
            if isinstance(domain_age_days, int)
            else "Not publicly listed"
        )
        dom_rows = [[
            "Verified Domain", escape(domain or "N/A"),
            "Creation Date", escape(domain_creation_date or "Hidden / WHOIS Protected"),
            "Domain Age", escape(age_str),
        ]]
        dom_table = Table(dom_rows, colWidths=[28 * mm, 36 * mm, 26 * mm, 34 * mm, 22 * mm, 32 * mm])
        dom_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
            ("FONTNAME", (4, 0), (4, -1), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(dom_table)

    story.append(Paragraph("Explainable Threat Analysis", section_style))
    if explanations:
        for idx, exp in enumerate(explanations, 1):
            title = escape(str(exp.get("title") or f"Indicator {idx}"))
            expl = escape(str(exp.get("explanation") or ""))
            risk = escape(str(exp.get("risk") or ""))
            action = escape(str(exp.get("action") or ""))
            card_data = [[
                Paragraph(
                    f"<b>{idx}. {title}</b><br/>"
                    f"{expl}<br/>"
                    f"<b>Why is this risky?</b> {risk}<br/>"
                    f"<b>Recommended action:</b> {action}",
                    body_style,
                )
            ]]
            card = Table(card_data, colWidths=[178 * mm])
            card.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
                ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#cbd5e1")),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]))
            story.append(card)
            story.append(Spacer(1, 5))
    else:
        story.append(Paragraph("No specific red-flag indicators were itemized; classification was driven by ML risk scoring.", body_style))

    # Include secondary channel summary for combined scans if present
    if isinstance(scan_payload, dict) and ("email" in scan_payload and "url" in scan_payload):
        story.append(Paragraph("Combined Scan Breakdown", section_style))
        for ch in ("email", "url"):
            ch_data = scan_payload.get(ch) or {}
            story.append(Paragraph(
                f"<b>{ch.upper()} Assessment:</b> {escape(str(ch_data.get('label', 'unknown')).upper())} "
                f"(Risk Score: {float(ch_data.get('risk_score') or 0):.1f}/100)",
                body_style,
            ))

    if user_note:
        story.append(Paragraph("Reporter Notes", section_style))
        story.append(Paragraph(escape(user_note), body_style))

    story.append(Paragraph("Risk Score Interpretation", section_style))
    story.append(Paragraph(_risk_interpretation_text(risk_score), body_style))
    story.append(Paragraph("Thresholds: 0-39 Legitimate | 40-69 Suspicious | 70-100 Phishing", small_style))
    story.append(Spacer(1, 8))

    if metadata.get("user_agent") or metadata.get("timezone") or metadata.get("scan_timestamp"):
        story.append(Paragraph(
            f"Telemetry — Scan Time: {escape(str(metadata.get('scan_timestamp') or 'N/A'))} | "
            f"Timezone: {escape(str(metadata.get('timezone') or 'N/A'))} | "
            f"User-Agent: {escape(str(metadata.get('user_agent') or 'N/A')[:120])}",
            small_style,
        ))
        story.append(Spacer(1, 4))

    story.append(Paragraph(
        "Disclaimer: This report is an automated ThreatLens ML & heuristic assessment for security operations review.",
        small_style,
    ))

    doc.build(story)
    return buffer.getvalue()
