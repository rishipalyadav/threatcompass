"""
report/markdown_builder.py

Generates Markdown exports of the threat report.
Two functions:
  generate_markdown()         — full detailed report
  generate_summary_markdown() — concise one-page summary
"""

from datetime import datetime


def generate_markdown(report) -> str:
    """Full detailed Markdown report."""
    s = report.system
    lines = []

    lines.append(f"# ThreatCompass Report — {s.project_name}")
    lines.append("")
    lines.append(f"**Industry:** {s.domain.upper()}  ")
    lines.append(f"**Overall Risk:** {report.risk_rating}  ")
    lines.append(f"**User Type:** {s.user_type.replace('_', ' ').title()}  ")
    lines.append(f"**Generated:** {datetime.now().strftime('%d %b %Y, %H:%M')}  ")
    lines.append(f"**Frameworks:** OWASP LLM Top 10 (2025) + PHANTOM-B (Shostack, 2026)")
    lines.append("")
    lines.append(f"> {s.summary}")
    lines.append("")

    # Risk summary
    lines.append("## Risk Summary")
    lines.append("")
    lines.append("| Total | Critical | High | Medium | Low |")
    lines.append("|---|---|---|---|---|")
    lines.append(
        f"| {report.total_threats} | {report.critical_count} | "
        f"{report.high_count} | {report.medium_count} | {report.low_count} |"
    )
    lines.append("")

    # System profile
    lines.append("## System Profile")
    lines.append("")
    lines.append("| Property | Value |")
    lines.append("|---|---|")
    lines.append(f"| AI Model | {s.llm_model} |")
    lines.append(f"| Provider | {s.llm_provider} |")
    lines.append(f"| Hosting | {s.llm_hosting} |")
    lines.append(f"| Fine-tuned | {s.fine_tuned} |")
    lines.append(f"| User Type | {s.user_type.replace('_', ' ').title()} |")
    lines.append(f"| User Type Basis | {s.user_type_reasoning if s.user_type_reasoning else 'Not specified'} |")
    lines.append(f"| RAG | {s.has_rag} |")
    lines.append(f"| Handles PII | {s.handles_pii} |")
    lines.append(f"| Financial Data | {s.handles_financial_data} |")
    lines.append(f"| KYC Data | {s.handles_kyc_data} |")
    lines.append(f"| Agentic Actions | {s.has_agentic_actions} |")
    lines.append(f"| Human-in-loop | {s.human_in_the_loop} |")
    lines.append(f"| Initiate Transactions | {s.can_initiate_transactions} |")
    lines.append(f"| Freeze Accounts | {s.can_freeze_accounts} |")
    lines.append("")

    # Assumptions
    if s.assumptions:
        lines.append("## ⚠ Assumptions Made")
        lines.append("")
        for a in s.assumptions:
            lines.append(f"- {a}")
        lines.append("")

    # Threats
    lines.append("## Identified Threats")
    lines.append("")
    for threat in report.threats:
        signals = f"{getattr(threat, 'signals_detected', '?')}/{getattr(threat, 'signals_total', '?')}"
        framework = getattr(threat, 'framework', 'OWASP')
        ref_label = "PHANTOM-B Reference" if framework == "PHANTOM-B" else "OWASP Reference"
        fw_label = f"🟣 PHANTOM-B" if framework == "PHANTOM-B" else "🔵 OWASP LLM Top 10"
        lines.append(f"### {threat.threat_id}: {threat.threat_name} — `{threat.severity}`")
        lines.append("")
        lines.append(
            f"*Framework: {fw_label}* · "
            f"*Confidence: {signals} signals detected* · "
            f"[{ref_label}]({threat.owasp_reference})"
        )
        lines.append("")
        if threat.narrative:
            lines.append(threat.narrative)
        else:
            lines.append("**Evidence:**")
            for e in threat.evidence:
                lines.append(f"- {e}")
            lines.append("")
            lines.append("**Mitigations:**")
            for m in threat.mitigations:
                lines.append(f"- {m}")
        lines.append("")
        if getattr(threat, 'severity_override_reason', None):
            lines.append(
                f"> ✏️ Severity overridden to `{threat.severity}`: "
                f"{threat.severity_override_reason}"
            )
            lines.append("")
        lines.append("---")
        lines.append("")

    # Not applicable
    if report.not_applicable:
        lines.append(f"## ✅ {len(report.not_applicable)} Threat(s) Not Applicable")
        lines.append("")
        for t in report.not_applicable:
            reason = getattr(t, 'not_applicable_reason', '') or ''
            lines.append(
                f"- **{t.threat_id}: {t.threat_name}**"
                + (f" — {reason}" if reason else "")
            )
        lines.append("")

    # GRC Checklist
    lines.append("## GRC & Governance Checklist")
    lines.append("")
    grc_items = [
        "Document AI system in the risk register with this threat model as evidence",
        "Add LLM provider to Third-Party Risk Management register",
        "Define and approve an AI Acceptable Use Policy",
        "Establish audit logging requirements for all AI-driven actions",
        "Schedule threat model review when architecture changes significantly",
        "Define escalation path for AI-related security incidents",
    ]
    if s.is_bfsi:
        grc_items += [
            "Review against RBI guidelines on AI in financial services",
            "Verify LLM provider data residency meets RBI outsourcing requirements",
            "Confirm incident response runbook covers AI-specific failure modes",
        ]
    if s.has_agentic_actions:
        grc_items += [
            "Define maximum impact boundaries for all AI-triggered actions",
            "Test human-in-the-loop controls as part of UAT",
        ]
    for item in grc_items:
        lines.append(f"- [ ] {item}")
    lines.append("")

    # Footer
    lines.append("---")
    lines.append("")
    lines.append(
        "*ThreatCompass is an experimental tool intended to support, not replace, "
        "professional threat modeling. Outputs should be independently reviewed by "
        "qualified security professionals before informing risk decisions.*"
    )
    lines.append("")
    lines.append(
        f"*Made by [NotYourCISO](https://notyourciso.medium.com) with ❤️ · "
        f"ThreatCompass for AI Products · Generated {datetime.now().strftime('%d %b %Y')}*"
    )

    return "\n".join(lines)


def generate_summary_markdown(report) -> str:
    """Concise one-page summary Markdown report."""
    s = report.system
    lines = []

    lines.append(f"# ThreatCompass Summary — {s.project_name}")
    lines.append("")
    lines.append(f"**Industry:** {s.domain.upper()}  ")
    lines.append(f"**Overall Risk:** {report.risk_rating}  ")
    lines.append(f"**User Type:** {s.user_type.replace('_', ' ').title()}  ")
    lines.append(f"**Generated:** {datetime.now().strftime('%d %b %Y, %H:%M')}  ")
    lines.append(f"**Frameworks:** OWASP LLM Top 10 (2025) + PHANTOM-B (Shostack, 2026)")
    lines.append("")
    lines.append(f"> {s.summary}")
    lines.append("")

    # Risk counts
    lines.append("## Risk Summary")
    lines.append("")
    lines.append("| Total | Critical | High | Medium | Low |")
    lines.append("|---|---|---|---|---|")
    lines.append(
        f"| {report.total_threats} | {report.critical_count} | "
        f"{report.high_count} | {report.medium_count} | {report.low_count} |"
    )
    lines.append("")

    # System profile — compact
    lines.append("## System Profile")
    lines.append("")
    lines.append("| Property | Value |")
    lines.append("|---|---|")
    lines.append(f"| AI Model | {s.llm_model} |")
    lines.append(f"| Provider | {s.llm_provider} |")
    lines.append(f"| Hosting | {s.llm_hosting} |")
    lines.append(f"| Fine-tuned | {s.fine_tuned} |")
    lines.append(f"| User Type | {s.user_type.replace('_', ' ').title()} |")
    lines.append(f"| User Type Basis | {s.user_type_reasoning if s.user_type_reasoning else 'Not specified'} |")
    lines.append(f"| RAG | {s.has_rag} |")
    lines.append(f"| Handles PII | {s.handles_pii} |")
    lines.append(f"| Financial Data | {s.handles_financial_data} |")
    lines.append(f"| KYC Data | {s.handles_kyc_data} |")
    lines.append(f"| Agentic Actions | {s.has_agentic_actions} |")
    lines.append(f"| Human-in-loop | {s.human_in_the_loop} |")
    lines.append(f"| Initiate Transactions | {s.can_initiate_transactions} |")
    lines.append(f"| Freeze Accounts | {s.can_freeze_accounts} |")
    lines.append("")

    # Assumptions
    if s.assumptions:
        lines.append("## ⚠ Assumptions Made")
        lines.append("")
        for a in s.assumptions:
            lines.append(f"- _{a}_")
        lines.append("")

    # Top 3 priority actions
    lines.append("## 🎯 Top Priority Actions")
    lines.append("")
    top_threats = [t for t in report.threats
                   if t.severity in ("CRITICAL", "HIGH")][:3]
    if top_threats:
        for i, threat in enumerate(top_threats, 1):
            top_mit = threat.mitigations[0] if threat.mitigations else "See detailed report"
            lines.append(f"{i}. **[{threat.threat_id}] [{threat.severity}]** {top_mit}")
    else:
        lines.append("No Critical or High severity threats identified.")
    lines.append("")

    # All threats — table
    lines.append("## 🚨 All Threats at a Glance")
    lines.append("")
    lines.append("| ID | Threat | Framework | Severity | Confidence |")
    lines.append("|---|---|---|---|---|")
    for threat in report.threats:
        signals = f"{getattr(threat, 'signals_detected', '?')}/{getattr(threat, 'signals_total', '?')}"
        framework = getattr(threat, 'framework', 'OWASP')
        fw_label = "🟣 PHANTOM-B" if framework == "PHANTOM-B" else "🔵 OWASP"
        lines.append(
            f"| {threat.threat_id} | {threat.threat_name} | "
            f"{fw_label} | **{threat.severity}** | {signals} signals |"
        )
    lines.append("")

    # Not applicable
    if report.not_applicable:
        lines.append(f"## ✅ {len(report.not_applicable)} Threat(s) Not Applicable")
        lines.append("")
        for t in report.not_applicable:
            reason = getattr(t, 'not_applicable_reason', '') or ''
            lines.append(
                f"- **{t.threat_id}: {t.threat_name}**"
                + (f" — {reason}" if reason else "")
            )
        lines.append("")

    # Footer
    lines.append("---")
    lines.append("")
    lines.append(
        "*ThreatCompass is an experimental tool intended to support, not replace, "
        "professional threat modeling. Outputs should be independently reviewed by "
        "qualified security professionals before informing risk decisions.*"
    )
    lines.append("")
    lines.append(
        f"*Made by [NotYourCISO](https://notyourciso.medium.com) with ❤️ · "
        f"ThreatCompass for AI Products · Generated {datetime.now().strftime('%d %b %Y')}*"
    )

    return "\n".join(lines)