"""
PHANTOM-B: Anthropomorphization

Anthropomorphization is attributing human traits — intent, understanding,
judgment, remorse — to an LLM. LLMs are statistical token predictors.
They do not understand context, feel guilt, or know when to refuse.

The risk: systems are designed assuming the LLM will "know better."
It will not. Design decisions built on this assumption create gaps
that cannot be patched with prompt engineering.
"""

from .base import BaseEvaluator
from typing import List


class PHANTOM_Anthropomorphization(BaseEvaluator):
    threat_id = "PB-A"
    threat_name = "Anthropomorphization"
    framework = "PHANTOM-B"
    owasp_reference = "https://shostack.org/files/papers/PHANTOM-B_Whitepaper_Shostack.pdf"

    def fires(self, system) -> bool:
        return (
            system.has_agentic_actions or
            system.can_approve_decisions or
            (system.accepts_user_input and not system.human_in_the_loop) or
            system.human_confirmation_required is False and system.has_agentic_actions
        )

    def get_severity(self, system) -> str:
        if system.has_agentic_actions and not system.human_in_the_loop:
            return "HIGH"
        if system.can_approve_decisions:
            return "HIGH"
        if system.is_bfsi:
            return "MEDIUM"
        return "MEDIUM"

    def get_evidence(self, system) -> List[str]:
        evidence = []
        if system.has_agentic_actions and not system.human_in_the_loop:
            evidence.append(
                "System grants the LLM real-world actions without a human check — "
                "this assumes the LLM will 'know' when not to act. "
                "It will not. It predicts the next token."
            )
        if system.can_approve_decisions:
            evidence.append(
                "System relies on LLM judgment for approval decisions — "
                "the LLM does not exercise judgment, it generates plausible output. "
                "Designing as if it does creates systematic decision errors."
            )
        if system.accepts_user_input and not system.human_in_the_loop:
            evidence.append(
                "System accepts user input and acts on it without human review — "
                "assumes the LLM will correctly interpret intent and context. "
                "Adversarial or ambiguous inputs expose this assumption."
            )
        return evidence

    def get_mitigations(self, system) -> List[str]:
        return [
            "Replace design assumptions about LLM 'understanding' with "
            "explicit deterministic controls — authorization, validation, "
            "and action boundaries should be in code, not in the prompt.",
            "Audit your system prompt for phrases like 'the AI will decide', "
            "'the AI knows when to refuse', or 'the AI understands context' — "
            "each is a design assumption that needs a deterministic alternative.",
            "Test adversarially — assume the LLM will do the wrong thing "
            "and design controls that prevent harm when it does.",
            "Document explicitly what the LLM is and is not trusted to do — "
            "this forces the team to confront anthropomorphization assumptions "
            "before they become architectural decisions.",
        ]

    def get_signal_count(self) -> int:
        return 3

    def not_applicable_reason(self, system) -> str:
        return (
            "System does not grant the LLM agentic actions or approval authority, "
            "and has human review in place — anthropomorphization risk is low "
            "when the LLM role is informational rather than decisional."
        )