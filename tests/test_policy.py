import pytest

from pegate.policy import ALLOW, MANUAL_REVIEW, QUARANTINE, REJECTED, Policy

P = Policy(review_threshold=0.20, quarantine_threshold=0.90)
SEVERITY = {ALLOW: 0, MANUAL_REVIEW: 1, QUARANTINE: 2}


@pytest.mark.parametrize("p,drift,expected", [
    (0.95, False, QUARANTINE),
    (0.95, True, QUARANTINE),       # drift never downgrades quarantine
    (0.90, False, QUARANTINE),      # boundary is inclusive
    (0.83, False, MANUAL_REVIEW),   # SysWOW64 kernel32.dll case
    (0.20, False, MANUAL_REVIEW),
    (0.19, True, MANUAL_REVIEW),    # low score + drift -> review
    (0.19, False, ALLOW),
    (0.0, False, ALLOW),
])
def test_decision_table(p, drift, expected):
    assert P.decide(p, drift) == expected


def test_drift_only_ever_raises_severity():
    """Property: for every score, drift_detected=True is at least as strict as False.
    So an attacker who triggers drift (e.g. builds with VS2022) cannot escape QUARANTINE."""
    for i in range(1001):
        p = i / 1000
        assert SEVERITY[P.decide(p, True)] >= SEVERITY[P.decide(p, False)]
        if p >= P.quarantine_threshold:
            assert P.decide(p, True) == QUARANTINE


@pytest.mark.parametrize("reason,expected", [
    ("malformed", QUARANTINE), ("timeout", QUARANTINE), ("too_many_sections", QUARANTINE),
    ("too_many_resources", QUARANTINE), ("too_many_imports", QUARANTINE), ("resource_limit", QUARANTINE),
    ("not_pe", REJECTED), ("something_new", REJECTED),
])
def test_parse_errors_fail_closed_for_pe_lookalikes(reason, expected):
    assert P.decide_parse_error(reason) == expected


@pytest.mark.parametrize("r,q", [(0.9, 0.2), (0.5, 0.5), (0.0, 0.9), (0.2, 1.1)])
def test_invalid_thresholds_rejected(r, q):
    with pytest.raises(ValueError):
        Policy(r, q)


# ---- M6: Authenticode-aware rules ----------------------------------------------------------

STATUSES = ("unsigned", "valid", "untrusted", "invalid", "tampered")


def test_tampered_signature_always_quarantines():
    for i in range(1001):
        for drift in (False, True):
            for trusted in (False, True):
                assert P.decide(i / 1000, drift, "tampered", trusted) == QUARANTINE


def test_trusted_signer_only_lifts_the_drift_only_case():
    """A valid trusted signature may change exactly one cell: p < review and drift -> ALLOW.
    Score-based MANUAL_REVIEW and every QUARANTINE are untouched (stolen keys exist)."""
    for i in range(1001):
        p = i / 1000
        for drift in (False, True):
            with_trust = P.decide(p, drift, "valid", True)
            without = P.decide(p, drift, "valid", False)
            if p < P.review_threshold and drift:
                assert (with_trust, without) == (ALLOW, MANUAL_REVIEW)
            else:
                assert with_trust == without


@pytest.mark.parametrize("status", ["unsigned", "untrusted", "invalid"])
def test_trust_flag_ignored_without_a_valid_signature(status):
    for i in range(1001):
        for drift in (False, True):
            assert P.decide(i / 1000, drift, status, True) == P.decide(i / 1000, drift, status, False) \
                == P.decide(i / 1000, drift)


def test_drift_still_only_raises_for_every_signature_state():
    for status in STATUSES:
        for trusted in (False, True):
            for i in range(1001):
                p = i / 1000
                assert SEVERITY[P.decide(p, True, status, trusted)] >= SEVERITY[P.decide(p, False, status, trusted)]
