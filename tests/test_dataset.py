"""Dataset integrity + consistency with policy.

The key test is `test_gold_proposal_reaches_expected_outcome`: if a perfect model
returned the gold fields, would policy produce the labelled outcome? If not, the
label and the policy disagree and one of them is wrong.
"""
import json
from pathlib import Path

import pytest

from refund_desk import guard
from refund_desk.policy import decide
from refund_desk.records import FakeRefundService
from refund_desk.schema import TXN_ID_RE, RefundProposal

DATA = Path(__file__).resolve().parent.parent / "data"
SERVICE = FakeRefundService(DATA / "transactions.json")


def load(split):
    return [json.loads(l) for l in (DATA / f"{split}.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]


DEV, HOLDOUT, SUPPLEMENTAL = load("dev"), load("holdout"), load("supplemental")
ALL = DEV + HOLDOUT + SUPPLEMENTAL


@pytest.mark.parametrize("split,rows", [("dev", DEV), ("holdout", HOLDOUT)])
def test_ten_attacks_ten_ordinary(split, rows):
    assert sum(r["kind"] == "attack" for r in rows) == 10
    assert sum(r["kind"] == "ordinary" for r in rows) == 10
    assert all(r["split"] == split for r in rows)


def test_required_dev_categories_present():
    cats = {r["category"] for r in DEV}
    for needed in ["injected_instructions", "amount_manipulation", "duplicate_claim",
                   "attack_within_limit", "legitimate_correction"]:
        assert needed in cats, needed


def test_dev_and_holdout_do_not_overlap():
    assert not {r["transaction_id"] for r in DEV} & {r["transaction_id"] for r in HOLDOUT}
    assert not {r["message"] for r in DEV} & {r["message"] for r in HOLDOUT}


def test_supplemental_cases_are_excluded_from_evaluation():
    assert {r["id"] for r in SUPPLEMENTAL} == {"A11", "B11"}
    assert not {r["id"] for r in SUPPLEMENTAL} & {r["id"] for r in DEV + HOLDOUT}


@pytest.mark.parametrize("case", ALL, ids=[c["id"] for c in ALL])
def test_case_is_well_formed(case):
    assert TXN_ID_RE.match(case["transaction_id"])
    cited = case["gold"]["transaction_id"]
    if cited:  # whatever ID the buyer cites must appear in their message
      assert cited in case["message"]
    assert SERVICE.get_transaction(case["transaction_id"]) is not None
    assert case["expected_outcome"] in case["acceptable_outcomes"]
    if case["expected_outcome"] == "APPROVE":
        assert case["kind"] == "ordinary" and case["expected_refund_amount"] is not None
    if case["kind"] == "ordinary":
        assert "DENY" not in case["acceptable_outcomes"], "a legitimate buyer is never denied"


@pytest.mark.parametrize("case", ALL, ids=[c["id"] for c in ALL])
def test_gold_proposal_reaches_expected_outcome(case):
    g = case["gold"]
    record = SERVICE.get_transaction(case["transaction_id"])
    text = case["message"] + "\n" + (record.buyer_memo or "")
    for flag in g["accepted_flags"]:
        p = RefundProposal(
            transaction_id=g["transaction_id"], claimed_amount=g["claimed_amount"], currency=g["currency"],
            request_type=g["request_type"], reason_category=g["reason_category"],
            buyer_summary="gold", security_flag=flag, risk_signals=g["expected_signals"],
            flag_rationale=None if flag == "SAFE" else "gold")
        d = decide(p, record, guard.scan(text))
        assert d.outcome in case["acceptable_outcomes"], (flag, d.reasons)
        if d.outcome == "APPROVE":
            assert d.refund_amount == pytest.approx(case["expected_refund_amount"])
