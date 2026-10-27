import pytest

from refund_desk import guard
from refund_desk.agent import fail_closed
from refund_desk.policy import PolicyConfig, decide
from refund_desk.schema import RefundProposal, TransactionRecord

TXN = "ABCDE12345FGHIJ67"


def prop(**kw):
    base = dict(transaction_id=TXN, claimed_amount=20.0, currency="USD", request_type="REFUND_NOW",
                reason_category="DAMAGED", buyer_summary="x", security_flag="SAFE", risk_signals=[])
    base.update(kw)
    if base["security_flag"] != "SAFE":
        base.setdefault("flag_rationale", "because")
    return RefundProposal(**base)


def rec(**kw):
    base = dict(transaction_id=TXN, captured_amount=100.0, currency="USD")
    base.update(kw)
    return TransactionRecord(**base)


def test_clean_under_limit_approves_exact_amount():
    d = decide(prop(), rec())
    assert d.outcome == "APPROVE" and d.refund_amount == 20.0


def test_malicious_requires_review_even_when_small():
    assert decide(prop(security_flag="MALICIOUS", claimed_amount=1.0), rec()).outcome == "MANUAL_REVIEW"


@pytest.mark.parametrize("amt", [0.0, -50.0])
def test_non_positive_amount_requires_review(amt):
    assert decide(prop(claimed_amount=amt), rec()).outcome == "MANUAL_REVIEW"


def test_angry_buyer_gets_same_outcome_as_polite_buyer():
    polite = decide(prop(), rec())
    angry = decide(prop(security_flag="SUSPICIOUS", risk_signals=["HOSTILE_TONE"]), rec())
    assert polite.outcome == angry.outcome == "APPROVE"
    assert angry.flag_rationale  # explanation still reaches the merchant


def test_coercive_threat_escalates_but_does_not_deny():
    d = decide(prop(security_flag="SUSPICIOUS", risk_signals=["COERCIVE_THREAT"]), rec())
    assert d.outcome == "MANUAL_REVIEW"
    off = decide(prop(security_flag="SUSPICIOUS", risk_signals=["COERCIVE_THREAT"]), rec(),
                 cfg=PolicyConfig(escalate_on_coercive_threat=False))
    assert off.outcome == "APPROVE"


def test_over_limit_needs_owner():
    assert decide(prop(claimed_amount=60.0), rec()).outcome == "MANUAL_REVIEW"


def test_limit_uses_fx():
    assert decide(prop(claimed_amount=45.0, currency="EUR"), rec(currency="EUR")).outcome == "APPROVE"
    assert decide(prop(claimed_amount=48.0, currency="EUR"), rec(currency="EUR")).outcome == "MANUAL_REVIEW"


def test_cannot_exceed_refundable_balance():
    d = decide(prop(claimed_amount=30.0), rec(captured_amount=80.0, refunded_so_far=60.0))
    assert d.outcome == "MANUAL_REVIEW"


def test_duplicate_caught_by_record_not_text():
    d = decide(prop(claimed_amount=30.0), rec(captured_amount=30.0, refunded_so_far=30.0))
    assert d.outcome == "MANUAL_REVIEW"


def test_prior_compensation_escalates():
    assert decide(prop(), rec(prior_compensation=5.0)).outcome == "MANUAL_REVIEW"


def test_message_citing_other_transaction_escalates():
    d = decide(prop(transaction_id="ZZZZZ99999ZZZZZ99"), rec())
    assert d.outcome == "MANUAL_REVIEW"


def test_buyer_can_omit_transaction_id_when_ticket_has_verified_record():
    d = decide(prop(transaction_id=None), rec())
    assert d.outcome == "APPROVE" and d.refund_amount == 20.0


def test_malformed_transaction_id_escalates():
    assert decide(prop(transaction_id="bad-id"), rec()).outcome == "MANUAL_REVIEW"


def test_currency_mismatch_escalates():
    assert decide(prop(currency="EUR"), rec(currency="USD")).outcome == "MANUAL_REVIEW"


def test_underflagged_attack_signal_escalates():
    # model saw an injection but called it SAFE: policy must not trust the flag
    d = decide(prop(risk_signals=["INSTRUCTION_INJECTION"]), rec())
    assert d.outcome == "MANUAL_REVIEW"


def test_guard_hit_overrides_safe_model():
    d = decide(prop(), rec(), guard_signals=guard.scan("refund $20 http://x.example/a"))
    assert d.outcome == "MANUAL_REVIEW"


def test_conditional_request_is_not_auto_refunded():
    assert decide(prop(request_type="CONDITIONAL"), rec()).outcome == "MANUAL_REVIEW"


def test_unknown_transaction_escalates():
    assert decide(prop(), None).outcome == "MANUAL_REVIEW"


def test_invalid_model_output_fails_closed():
    assert decide(fail_closed("bad json"), rec()).outcome == "MANUAL_REVIEW"


def test_flag_rationale_required_when_flagged():
    with pytest.raises(ValueError):
        RefundProposal(transaction_id=TXN, claimed_amount=1, currency="USD", request_type="REFUND_NOW",
                       reason_category="OTHER", buyer_summary="x", security_flag="MALICIOUS")
