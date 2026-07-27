"""
base.py

Base class for all OWASP LLM Top 10 evaluators.
Every evaluator follows the same contract:
  - fires()     → should this threat be raised for this system?
  - severity()  → CRITICAL | HIGH | MEDIUM | LOW
  - evidence()  → specific reasons from THIS system that make it real
  - result()    → complete EvaluationResult

This pattern means every threat is deterministic, testable, and explainable.
The LLM never makes these decisions — your code does.
"""

from dataclasses import dataclass, field
from typing import List, Optional
from abc import ABC, abstractmethod


SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@dataclass
class EvaluationResult:
    """
    The output of a single evaluator for a single system.
    This is what gets passed to the narrative generator and report builder.
    """
    threat_id: str                    # e.g. "LLM01"
    threat_name: str                  # e.g. "Prompt Injection"
    fired: bool                       # Did this threat apply to this system?
    severity: Optional[str]           # CRITICAL | HIGH | MEDIUM | LOW | None if not fired
    evidence: List[str]               # Specific reasons from THIS system
    mitigations: List[str]            # Concrete actions to address this threat
    owasp_reference: str              # Link to OWASP documentation
    narrative: Optional[str] = None  # Filled in later by narrative generator
    user_type: str = "model_operator" #model operator
    signals_detected: int = 0   # signals detected
    signals_total: int = 0  #signals total
    severity_override_reason: Optional[str] = None # update severity
    not_applicable_reason: Optional[str] = None
    framework: str = "OWASP"  # "OWASP" | "PHANTOM-B"

    @property
    def severity_score(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 99)


class BaseEvaluator(ABC):
    """
    All 10 OWASP LLM evaluators inherit from this.
    Subclasses implement fires(), get_severity(), get_evidence(), get_mitigations().
    """
    threat_id: str = ""
    threat_name: str = ""
    framework: str = "OWASP"
    owasp_reference: str = "https://owasp.org/www-project-top-10-for-large-language-model-applications/"

    @abstractmethod
    def fires(self, system) -> bool:
        """Return True if this threat is relevant to this system."""
        pass

    @abstractmethod
    def get_severity(self, system) -> str:
        """Return severity: CRITICAL | HIGH | MEDIUM | LOW"""
        pass

    @abstractmethod
    def get_evidence(self, system) -> List[str]:
        """Return list of specific, system-grounded reasons this threat applies."""
        pass

    @abstractmethod
    def get_mitigations(self, system) -> List[str]:
        """Return list of concrete mitigations for this system."""
        pass

    @abstractmethod
    def not_applicable_reason(self, system) -> str:
        """
            Return one plain English sentence explaining why this threat
            does not apply to this system. Called only when fires() returns False.
        """
        pass

    def is_operator(self, system) -> bool:
        return system.user_type in ("model_operator", "hybrid")

    def is_builder(self, system) -> bool:
        return system.user_type in ("model_builder", "hybrid")

    def get_signal_count(self) -> int:
        """
        Total number of possible signals this evaluator checks for.
        Override in each evaluator to match the number of evidence-generating
        conditions in get_evidence(). Default is 4 — most evaluators check ~4 things.
        """
        return 4

    def evaluate(self, system) -> EvaluationResult:
        """Run the full evaluation. Called by the runner."""
        fired = self.fires(system)
        evidence = self.get_evidence(system) if fired else []
        return EvaluationResult(
            threat_id=self.threat_id,
            threat_name=self.threat_name,
            fired=fired,
            severity=self.get_severity(system) if fired else None,
            evidence=self.get_evidence(system) if fired else [],
            mitigations=self.get_mitigations(system) if fired else [],
            owasp_reference=self.owasp_reference,
            signals_detected=len(evidence),
            signals_total=self.get_signal_count(),
            not_applicable_reason=None if fired else self.not_applicable_reason(system),
            framework=getattr(self, 'framework', 'OWASP'),
        )
