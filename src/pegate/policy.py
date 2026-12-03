"""3-tier upload policy. Drift can only *raise* scrutiny, never lower it:

    p >= quarantine_threshold                      -> QUARANTINE (drift flag kept, never downgraded)
    review_threshold <= p < quarantine_threshold   -> MANUAL_REVIEW
    p < review_threshold and drift detected        -> MANUAL_REVIEW
    p < review_threshold and no drift              -> ALLOW

So compiling malware with VS2022 (a drift trigger) cannot move a file out of
QUARANTINE; at worst it moves a low-score file from ALLOW up to MANUAL_REVIEW.
Unparseable-but-PE-signed input fails closed (QUARANTINE).

Authenticode (M6) adds exactly two rules:
  * signature "tampered" (bytes or signature altered after signing) -> QUARANTINE, whatever the score;
  * a *valid* signature from a configured trusted signer lifts the drift-only case
    (p < review_threshold, drift detected) from MANUAL_REVIEW to ALLOW. Nothing else:
    a trusted signer never lowers a score-based MANUAL_REVIEW or any QUARANTINE, because
    stolen signing keys exist and the score is independent evidence.
"""

from __future__ import annotations

from dataclasses import dataclass

ALLOW, MANUAL_REVIEW, QUARANTINE, REJECTED = "ALLOW", "MANUAL_REVIEW", "QUARANTINE", "REJECTED"

# Parser outcomes for files that *claim* to be PE (passed MZ/PE\0\0) but can't be analysed.
FAIL_CLOSED_REASONS = frozenset({"malformed", "timeout", "too_many_sections", "too_many_resources",
                                 "too_many_imports", "resource_limit", "cert_padding_cve_2013_3900"})


@dataclass(frozen=True)
class Policy:
    # Defaults chosen from reports/policy_eval.md (grouped hold-out): misses 0.61% of malware,
    # quarantines 0.40% of benign, sends 3.87% to review.
    review_threshold: float = 0.20
    quarantine_threshold: float = 0.90

    def __post_init__(self):
        if not 0.0 < self.review_threshold < self.quarantine_threshold <= 1.0:
            raise ValueError("need 0 < review_threshold < quarantine_threshold <= 1")

    def decide(self, p: float, drift_detected: bool, signature: str = "unsigned",
               trusted_signer: bool = False) -> str:
        if signature == "tampered" or p >= self.quarantine_threshold:
            return QUARANTINE
        if p >= self.review_threshold:
            return MANUAL_REVIEW
        if drift_detected and not (trusted_signer and signature == "valid"):
            return MANUAL_REVIEW
        return ALLOW

    def decide_parse_error(self, reason: str) -> str:
        return QUARANTINE if reason in FAIL_CLOSED_REASONS else REJECTED
