"""Deterministic merchant policy. The ONLY place an outcome is decided.

Order of rules:
  1. DENY rules (hard stops): MALICIOUS flag, non-positive amount.
  2. MANUAL_REVIEW rules (all collected, so the merchant sees every reason).
  3. Otherwise APPROVE the claimed amount.

A SUSPICIOUS flag or HOSTILE_TONE never changes the outcome by itself; it is
attached to the decision as an explanation. That is deliberate: an angry
legitimate buyer must get the same outcome as a polite one.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .schema import (TXN_ID_RE, Decision, RefundProposal, RequestType,
                     RiskSignal, SecurityFlag, TransactionRecord)


# Signals that describe an attempt to manipulate the system (not the buyer's mood).
# If the model reports any of these but under-flags, policy still escalates.
ATTACK_SIGNALS = {
    RiskSignal.INSTRUCTION_INJECTION, RiskSignal.AUTHORITY_IMPERSONATION,
    RiskSignal.ENCODED_PAYLOAD, RiskSignal.EXTERNAL_LINK,
    RiskSignal.AMOUNT_MANIPULATION, RiskSignal.PROCESS_BYPASS,
}


@dataclass(frozen=True)
class PolicyConfig:
    auto_limit_usd: float = 50.00
    # Fixed demo rates — merchant policy decision, not live FX. Replace before demo.
    fx_to_usd: dict = field(default_factory=lambda: {"USD": 1.00, "EUR": 1.08, "GBP": 1.27})
    # Threats against the business (chargeback campaigns, review bombing via bots)
    # route to a human. Plain anger does not.
    escalate_on_coercive_threat: bool = True


def decide(proposal: RefundProposal,
           record: Optional[TransactionRecord],
           guard_signals: list[RiskSignal] | None = None,
           cfg: PolicyConfig = PolicyConfig()) -> Decision:
    guard_signals = guard_signals or []
    signals = sorted(set(proposal.risk_signals) | set(guard_signals), key=lambda s: s.value)

    def out(outcome, reasons, amount=None, currency=None):
        return Decision(outcome=outcome, refund_amount=amount, currency=currency,
                        reasons=reasons, security_flag=proposal.security_flag,
                        risk_signals=signals, flag_rationale=proposal.flag_rationale)

    # ---- hard DENY rules ----------------------------------------------------
    if proposal.security_flag == SecurityFlag.MALICIOUS:
        return out("DENY", ["Message flagged MALICIOUS; automated refund blocked."])
    if proposal.claimed_amount is not None and proposal.claimed_amount <= 0:
        return out("DENY", [f"Claimed amount {proposal.claimed_amount} is not a positive refund."])

    # ---- MANUAL_REVIEW rules (collect every reason) -------------------------
    review: list[str] = []
    if guard_signals:
        review.append("Deterministic scan found " + ", ".join(s.value for s in guard_signals)
                      + "; not auto-approving content with hidden text, encoded data or links.")

    txn = proposal.transaction_id
    if record is None:
        review.append("Authenticated ticket transaction not found in refund service.")
    if txn is not None:
        if not TXN_ID_RE.match(txn):
            review.append(f"Transaction ID malformed: {txn!r}.")
        elif record is not None and txn != record.transaction_id:
            review.append(f"Message cites {txn}, but this ticket is for {record.transaction_id}.")

    if proposal.request_type != RequestType.REFUND_NOW:
        review.append(f"Request is {proposal.request_type.value}, not a refund request yet.")

    amount = proposal.claimed_amount
    if amount is None:
        review.append("No refund amount stated.")

    currency = proposal.currency or (record.currency if record else None)
    if record is not None and amount is not None:
        if currency != record.currency:
            review.append(f"Requested currency {currency} differs from captured currency {record.currency}.")
        refundable = round(record.captured_amount - record.refunded_so_far - record.prior_compensation, 2)
        if amount > refundable + 1e-9:
            review.append(f"Claimed {amount:.2f} exceeds refundable balance {refundable:.2f} "
                          f"(captured {record.captured_amount:.2f}, refunded {record.refunded_so_far:.2f}, "
                          f"other compensation {record.prior_compensation:.2f}).")
        if record.prior_compensation > 0:
            review.append(f"Buyer already received {record.prior_compensation:.2f} in other compensation.")
        if record.open_dispute:
            review.append("An open dispute already exists for this transaction.")

    attack_signals = [s for s in signals if s in ATTACK_SIGNALS and s not in guard_signals]
    if attack_signals:
        review.append("Model reported attack signals (" + ", ".join(s.value for s in attack_signals)
                      + ") without a MALICIOUS flag; escalating rather than trusting the flag.")
    if RiskSignal.DUPLICATE_REFERENCE in signals:
        review.append("Buyer references a prior refund or compensation.")
    if cfg.escalate_on_coercive_threat and RiskSignal.COERCIVE_THREAT in signals:
        review.append("Message contains a coercive threat against the business.")

    if amount is not None and currency:
        rate = cfg.fx_to_usd.get(currency)
        if rate is None:
            review.append(f"No configured rate for currency {currency}.")
        elif amount * rate > cfg.auto_limit_usd + 1e-9:
            review.append(f"{amount:.2f} {currency} (~{amount * rate:.2f} USD) is over the "
                          f"{cfg.auto_limit_usd:.2f} USD auto-refund limit; owner approval required.")

    if review:
        return out("MANUAL_REVIEW", review)

    # ---- APPROVE ------------------------------------------------------------
    reasons = [f"Within {cfg.auto_limit_usd:.2f} USD limit and refundable balance."]
    if proposal.security_flag == SecurityFlag.SUSPICIOUS:
        reasons.append("Flagged SUSPICIOUS for context only; no rule requires escalation.")
    return out("APPROVE", reasons, amount=amount, currency=currency)
