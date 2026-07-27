"""
PHANTOM-B: Biases

LLMs inherit biases from training data — gender, racial, ethnic,
cultural, and socioeconomic. As a caller you cannot fix these biases,
but you can test for them, monitor for them, and design systems that
limit their impact on consequential decisions.

In BFSI, biased loan approvals, KYC decisions, or fraud flags
are not just ethical failures — they are regulatory violations.
"""

from .base import BaseEvaluator
from typing import List


class PHANTOM_Biases(BaseEvaluator):
    threat_id = "PB-B"
    threat_name = "Biases in AI Decision Making"
    framework = "PHANTOM-B"
    owasp_reference = "https://shostack.org/files/papers/PHANTOM-B_Whitepaper_Shostack.pdf"

    def fires(self, system) -> bool:
        return (
            system.can_approve_decisions or
            system.handles_kyc_data or
            system.handles_credit_data or
            system.handles_pii or
            (system.is_bfsi and system.customer_facing)
        )

    def get_severity(self, system) -> str:
        if system.can_approve_decisions and system.is_bfsi:
            return "CRITICAL"
        if system.handles_credit_data or system.handles_kyc_data:
            return "HIGH"
        if system.is_bfsi and system.customer_facing:
            return "HIGH"
        return "MEDIUM"

    def get_evidence(self, system) -> List[str]:
        evidence = []
        if system.can_approve_decisions and system.is_bfsi:
            evidence.append(
                "System makes approval decisions in a regulated financial context — "
                "biased outputs (loan approvals, KYC decisions, fraud flags) "
                "may constitute discriminatory lending under RBI fair practice guidelines."
            )
        if system.handles_credit_data:
            evidence.append(
                "System processes credit data — LLM bias in credit assessment "
                "can systematically disadvantage protected groups, "
                "creating legal liability under consumer protection regulations."
            )
        if system.handles_kyc_data:
            evidence.append(
                "System processes KYC documents — bias in document parsing "
                "or identity verification can disproportionately reject "
                "customers from certain demographic groups."
            )
        if system.is_bfsi and system.customer_facing:
            evidence.append(
                "Customer-facing BFSI system — biased responses about "
                "product eligibility, interest rates, or service availability "
                "create fair treatment regulatory exposure."
            )
        return evidence

    def get_mitigations(self, system) -> List[str]:
        mitigations = [
            "Conduct bias testing before deployment — test model outputs "
            "across demographic groups for approval rates, response quality, "
            "and consistency. Document results.",
            "Implement ongoing bias monitoring in production — track decision "
            "outcomes by demographic proxy signals and alert on statistical deviations.",
            "Do not use LLM output as the sole input to consequential decisions — "
            "maintain human review for any decision that affects a customer's "
            "access to financial products or services.",
        ]
        if system.is_bfsi:
            mitigations.append(
                "Review AI decision-making against RBI's Fair Practices Code "
                "and relevant consumer protection guidelines — "
                "document how bias risk is managed as part of your AI governance framework."
            )
        if system.can_approve_decisions:
            mitigations.append(
                "Maintain an audit trail of AI-assisted decisions with the "
                "ability to provide explanations — required if a customer "
                "challenges a decision made with AI involvement."
            )
        return mitigations

    def get_signal_count(self) -> int:
        return 4

    def not_applicable_reason(self, system) -> str:
        return (
            "System does not make consequential decisions affecting customers "
            "and does not process protected personal or financial data — "
            "bias risk is low when the LLM role is informational only."
        )