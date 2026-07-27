"""
PHANTOM-B: Hallucination

LLMs are always hallucinating — all outputs come from the same
statistical token prediction engine. The risk is not that the model
"makes mistakes" but that it produces confident, plausible-sounding
outputs that are factually wrong, with no internal signal that
something has gone wrong.

In BFSI systems, hallucinated account balances, policy terms, or
regulatory guidance can cause direct customer harm.
"""

from .base import BaseEvaluator
from typing import List


class PHANTOM_Hallucination(BaseEvaluator):
    threat_id = "PB-H"
    threat_name = "Hallucination"
    framework = "PHANTOM-B"
    owasp_reference = "https://shostack.org/files/papers/PHANTOM-B_Whitepaper_Shostack.pdf"

    def fires(self, system) -> bool:
        return (
            system.customer_facing or
            system.can_approve_decisions or
            system.handles_financial_data or
            not system.human_in_the_loop
        )

    def get_severity(self, system) -> str:
        if system.can_approve_decisions and not system.human_in_the_loop:
            return "CRITICAL"
        if system.is_bfsi and system.customer_facing:
            return "HIGH"
        if system.handles_financial_data:
            return "HIGH"
        return "MEDIUM"

    def get_evidence(self, system) -> List[str]:
        evidence = []
        if system.customer_facing:
            evidence.append(
                "System is customer-facing — hallucinated responses about "
                "account balances, product terms, or eligibility reach customers "
                "directly with no correction layer."
            )
        if system.can_approve_decisions and not system.human_in_the_loop:
            evidence.append(
                "System makes approval decisions without human review — "
                "a hallucinated assessment (wrong credit score interpretation, "
                "misread document) translates directly into a wrong decision at scale."
            )
        if system.handles_financial_data:
            evidence.append(
                "System handles financial data — hallucinated figures, rates, "
                "or balances in responses carry direct financial harm potential."
            )
        if not system.human_in_the_loop:
            evidence.append(
                "No human-in-the-loop — there is no correction mechanism "
                "between the LLM output and the customer or downstream system."
            )
        return evidence

    def get_mitigations(self, system) -> List[str]:
        mitigations = [
            "Never treat LLM output as ground truth for factual claims — "
            "retrieve facts from authoritative sources and use the LLM only "
            "to present them, not to generate them.",
            "Add output validation for any factual field — account numbers, "
            "balances, dates, policy terms — verify against source systems "
            "before surfacing to users.",
            "Design UI to signal AI-generated content clearly — "
            "users should know they are reading LLM output, not authoritative data.",
        ]
        if not system.human_in_the_loop:
            mitigations.append(
                "Introduce human review checkpoints for any output that "
                "informs a decision or is presented as factual to customers."
            )
        if system.is_bfsi:
            mitigations.append(
                "Log all LLM outputs with timestamps — required for dispute "
                "resolution when customers act on hallucinated information."
            )
        return mitigations

    def get_signal_count(self) -> int:
        return 4

    def not_applicable_reason(self, system) -> str:
        return (
            "System is not customer-facing, does not make approval decisions, "
            "and has human review in place — hallucination risk is mitigated "
            "by the human oversight layer."
        )