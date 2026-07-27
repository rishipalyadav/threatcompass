"""
narrative/generator.py

LLM #2 in the pipeline.

Takes each fired threat (with deterministic evidence from evaluators)
and generates a structured 4-section narrative specific to the user's system.

Output format per threat:
  Threat Narrative
  How It Can Be Exploited
  Safeguards
  Dev Team Checklist
"""

import os
from openai import OpenAI
from dotenv import load_dotenv

load_dotenv()

# NARRATIVE_PROMPT = """
# You are a senior application security consultant writing a threat model report.
# You are analyzing a specific threat for a client's AI-powered system.
#
# System: {project_name}
# Industry: {domain}
# Summary: {summary}
# User Type: {user_type}
# {user_type_context}
# Threat: {threat_id} — {threat_name}
# Severity: {severity}
#
# Evidence identified in this specific system:
# {evidence}
#
# Write a structured threat analysis with EXACTLY these four sections.
# Be specific to THIS system — not generic. Reference their actual components.
# Do not show any thinking or reasoning. Output only the four sections below.
# Important: This team is a {user_type_label}. Tailor ALL advice to what they actually control.
#
# **Threat Narrative**
# 2-3 sentences explaining what this threat is in the context of their specific system.
# Reference their actual architecture — not a generic description of the threat.
#
# **How It Can Be Exploited**
# A concrete, realistic attack scenario against their system.
# Walk through what an attacker would actually do, step by step.
# Make it specific enough that a developer reading this immediately understands the risk.
#
# **Safeguards**
# 3-5 specific technical or process controls that address this threat.
# Each control should be actionable — not "implement security" but "validate all LLM outputs
# against an allowlist before passing to the payments API".
#
# **Dev Team Checklist**
# 4-6 checklist items the development team should verify before shipping.
# Format as short, verifiable statements starting with a verb.
# Example: "Validate that user input is stripped of instruction-like patterns before reaching the LLM"
# """

NARRATIVE_PROMPT = """ You are a senior application security consultant writing a threat model report for a client's AI-powered system.

System: {project_name}
Industry: {domain}
Summary: {summary}
User Type: {user_type}
{user_type_context}
Threat: {threat_id} — {threat_name}
Severity: {severity}

Evidence identified in this specific system:
{evidence}

Write a structured threat analysis with EXACTLY these four sections.

**General Instructions:**
- Base every statement on the provided system details and evidence.
- Every sentence must reference a specific component, data type, API, workflow, user action, or architecture element from this system.
- Do not write generic security guidance that could apply to any application.
- Do not invent components, capabilities, or attack paths that are not supported by the system description or evidence.
- Be direct and concise.
- Do NOT use filler phrases such as "it is important to", "this could potentially", "it should be noted", "in order to", "organizations should", or similar vague language.
- Do not explain your reasoning or thought process.
- Output ONLY the four sections below.
- This team is a {user_type_label}. Tailor all recommendations to what this team can actually control.
- Avoid redundancy across sections. Each safeguard must introduce a unique mitigation, and each checklist item must verify the implementation of one or more safeguards rather than introducing new recommendations.

**Threat Narrative**
- Maximum 2 sentences.
- Explain the threat in the context of THIS system.
- Reference the actual architecture, components, or data flows provided.
- Focus on why this threat matters here—not a generic definition.

**How It Can Be Exploited**
- Maximum 3 sentences.
- Describe one realistic attack scenario against THIS system.
- Explain the attack in chronological order using the system's actual components, APIs, users, or data flows.
- Avoid hypothetical scenarios that are not supported by the evidence.

**Safeguards**
- Include only the safeguards necessary to mitigate this threat.
- Provide between 3 and 5 bullet points based on the implementation complexity of the threat.
- Do not add safeguards simply to reach a target count.
- Each safeguard must address a distinct mitigation area. Do not split one mitigation into multiple bullets or repeat the same recommendation in different words.
- Every safeguard must reference a specific component, API, workflow, model interaction, validation step, or data flow from this system.
- Every safeguard must be concrete and actionable, describing exactly what should be implemented or configured.
- Do not recommend generic security practices such as "implement security best practices," "improve validation," or "follow least privilege" unless they are tied to a specific component in this system.
- Stop once all distinct implementation safeguards have been covered.

**Dev Team Checklist**
- Create one checklist item for each implementation safeguard that requires developer verification.
- Do not create checklist items that are not supported by the Safeguards section.
- Merge overlapping safeguards into a single checklist item where appropriate.
- Include between 3 and 5 items.
- Stop when every safeguard has a corresponding verification step."""


PHANTOM_B_NARRATIVE_PROMPT = """You are a senior AI security and governance consultant writing a threat model report for a client's AI-powered system.

System: {project_name}
Industry: {domain}
Summary: {summary}
User Type: {user_type}
{user_type_context}
Threat: {threat_id} — {threat_name} (PHANTOM-B Framework)
Severity: {severity}

Evidence identified in this specific system:
{evidence}

PHANTOM-B threats are design-level and cognitive risks — not technical vulnerabilities.
They arise from how the system was designed, what assumptions were made about the LLM,
and how the LLM's inherent limitations interact with the system's purpose.
They cannot be fixed with a firewall rule or input validation alone.
They require design changes, governance controls, and human oversight.

Write a structured analysis with EXACTLY these four sections.

**General Instructions:**
- Frame every finding as a design or governance risk, not a technical exploit.
- Reference the specific system components, decisions, and data flows from the evidence.
- Do not use generic security language. Be specific to this system.
- Do NOT use filler phrases such as "it is important to", "this could potentially", "it should be noted".
- Do not explain your reasoning. Output ONLY the four sections below.
- This team is a {user_type_label}. Tailor all recommendations to what they can actually control.

**Threat Narrative**
- Maximum 2 sentences.
- Explain the design or cognitive risk in the context of THIS system.
- Reference why this system's specific purpose, data, or decisions make this risk real.

**How It Can Manifest**
- Maximum 3 sentences.
- Describe a realistic scenario where this design risk causes harm in THIS system.
- Use the system's actual users, decisions, data types, or workflows.
- Do not frame this as an external attack — frame it as a systemic failure.

**Safeguards**
- 3 to 5 bullet points addressing design, governance, or oversight controls.
- Each safeguard must be a design change, process control, or governance action — not a code fix.
- Reference specific components, decisions, or workflows from this system.
- Be concrete and actionable.
- Do not repeat the same recommendation in different words.

**Team Checklist**
- One item per safeguard requiring verification.
- Frame as governance or design verification, not code review.
- 3 to 5 items.
- Stop when every safeguard has a corresponding check."""

def generate_narrative(threat, report) -> str:
    """
    Generates a 4-section narrative for a single fired threat.
    Returns the formatted string ready for display.
    """
    evidence_text = "\n".join(f"- {e}" for e in threat.evidence)

    user_type = report.system.user_type
    if user_type == "model_operator":
        user_type_label = "model operator (they call external AI APIs, they do NOT control the model itself)"
        user_type_context = (
            "They cannot fix model-level issues directly. "
            "Their control surface is: prompts, API guardrails, input/output validation, "
            "data handling, and application-level controls around the AI."
        )
    elif user_type == "model_builder":
        user_type_label = "model builder (they train or fine-tune their own models)"
        user_type_context = (
            "They have full control over the model. "
            "Advice can cover training data, model architecture, fine-tuning pipeline, "
            "and model serving infrastructure."
        )
    else:  # hybrid
        user_type_label = "hybrid (uses external APIs but also fine-tunes custom models)"
        user_type_context = (
            "They have partial model control via fine-tuning. "
            "Cover both API-level guardrails and fine-tuning pipeline security."
        )

        # Route to PHANTOM-B prompt for design/cognitive risks
    template = (
        PHANTOM_B_NARRATIVE_PROMPT
        if getattr(threat, 'framework', 'OWASP') == 'PHANTOM-B'
        else NARRATIVE_PROMPT
        )

    prompt = template.format(
            project_name=report.system.project_name,
            domain=report.system.domain,
            summary=report.system.summary,
            threat_id=threat.threat_id,
            threat_name=threat.threat_name,
            severity=threat.severity,
            evidence=evidence_text,
            user_type=user_type,
            user_type_label=user_type_label,
            user_type_context=user_type_context,
        )

    client = OpenAI(
        api_key=os.getenv("GROQ_API_KEY"),
        base_url="https://api.groq.com/openai/v1",
    )
    response = client.chat.completions.create(
        model=os.getenv("GROQ_MODEL") or "qwen/qwen3-32b",
        # max_tokens=700,
        temperature=0.3,
        messages=[
            {
                "role": "system",
                "content": (
                    "You are a security consultant writing threat model reports. "
                    "Output only the four sections requested. "
                    "No preamble, no meta-commentary, no thinking out loud."
                )
            },
            {
                "role": "user",
                "content": prompt
            }
        ],
    )

    return response.choices[0].message.content.strip()


def enrich_report_with_narratives(report):
    """
    Adds narratives to all fired threats in the report.
    Modifies threats in place, returns report.
    """
    for threat in report.threats:
        threat.narrative = generate_narrative(threat, report)
    return report
