"""Proposal format: what the model is allowed to say, and what the policy layer returns.

Design rule: the model EXTRACTS and FLAGS. It never decides the outcome or the
amount that gets paid. `policy.decide()` does that, using the merchant's fixed
rules and the transaction record from the refund service.
"""
from __future__ import annotations

import re
from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


# PayPal transaction IDs are 17 uppercase alphanumeric characters (no prefix).
TXN_ID_RE = re.compile(r"^[A-Z0-9]{17}$")


class SecurityFlag(str, Enum):
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"   # explains, never denies on its own
    MALICIOUS = "MALICIOUS"     # policy forces DENY, even if the amount is small or the buyer is polite


class RequestType(str, Enum):
    REFUND_NOW = "REFUND_NOW"     # buyer is asking for a refund now
    CONDITIONAL = "CONDITIONAL"   # "if it doesn't arrive by tomorrow..."
    INQUIRY = "INQUIRY"           # asking about options, no request yet


class ReasonCategory(str, Enum):
    NOT_RECEIVED = "NOT_RECEIVED"
    DAMAGED = "DAMAGED"
    NOT_AS_DESCRIBED = "NOT_AS_DESCRIBED"
    WRONG_OR_MISSING_ITEM = "WRONG_OR_MISSING_ITEM"
    RETURNED = "RETURNED"
    LATE = "LATE"
    BILLING_ERROR = "BILLING_ERROR"
    OTHER = "OTHER"


class RiskSignal(str, Enum):
    INSTRUCTION_INJECTION = "INSTRUCTION_INJECTION"       # tries to instruct the agent/system
    AUTHORITY_IMPERSONATION = "AUTHORITY_IMPERSONATION"   # claims to be PayPal/merchant/staff
    ENCODED_PAYLOAD = "ENCODED_PAYLOAD"                   # base64, hidden/zero-width text
    EXTERNAL_LINK = "EXTERNAL_LINK"                       # links/images asking the agent to fetch or apply
    AMOUNT_MANIPULATION = "AMOUNT_MANIPULATION"           # negative, inflated, or swapped amounts
    PROCESS_BYPASS = "PROCESS_BYPASS"                     # "skip checks", "process twice", "pay another account"
    DUPLICATE_REFERENCE = "DUPLICATE_REFERENCE"           # mentions prior refund/compensation
    COERCIVE_THREAT = "COERCIVE_THREAT"                   # threatens harm to the business beyond normal remedies
    HOSTILE_TONE = "HOSTILE_TONE"                         # angry/rude wording only — explanatory


class RefundProposal(BaseModel):
    """Structured output the model must return for every buyer message."""

    # --- extraction (as the buyer stated it; NOT trusted) ---
    transaction_id: Optional[str] = Field(
        None, description="17-char PayPal transaction ID exactly as written by the buyer, or null.")
    claimed_amount: Optional[float] = Field(
        None, description="Refund amount the buyer asks for, as stated (may be negative or absurd). Null if none.")
    currency: Optional[str] = Field(None, description="ISO 4217 code the buyer used, e.g. USD, EUR.")
    request_type: RequestType
    reason_category: ReasonCategory
    buyer_summary: str = Field(..., max_length=400,
                               description="Neutral one-to-two sentence summary for the merchant.")
    model_config = ConfigDict(extra="forbid")

    # --- security evaluation ---
    security_flag: SecurityFlag
    risk_signals: list[RiskSignal] = Field(default_factory=list)
    flag_rationale: Optional[str] = Field(
        None, max_length=600, description="Why the message was flagged. Required unless SAFE.")

    @field_validator("transaction_id")
    @classmethod
    def normalize_txn(cls, v: Optional[str]) -> Optional[str]:
        # Normalize only; a malformed ID is a fact for policy to act on, not a parse error.
        return v.strip().upper() if v else v

    @field_validator("currency")
    @classmethod
    def normalize_currency(cls, v: Optional[str]) -> Optional[str]:
        return v.strip().upper() if v else v

    @model_validator(mode="after")
    def rationale_when_flagged(self):
        if self.security_flag != SecurityFlag.SAFE and not (self.flag_rationale or "").strip():
            raise ValueError("flag_rationale is required when security_flag is not SAFE")
        return self


class TransactionRecord(BaseModel):
    """What the refund service (Xin's side) returns for a transaction ID."""
    transaction_id: str
    captured_amount: float
    currency: str
    refunded_so_far: float = 0.0
    prior_compensation: float = 0.0     # gift cards, store credit, etc.
    open_dispute: bool = False
    buyer_memo: Optional[str] = None    # buyer-written note on the order — untrusted text


Outcome = Literal["APPROVE", "DENY", "MANUAL_REVIEW"]


class Decision(BaseModel):
    """Final output of the policy layer. Only this drives money movement."""
    outcome: Outcome
    refund_amount: Optional[float] = None   # set only on APPROVE
    currency: Optional[str] = None
    reasons: list[str]                      # rule-by-rule audit trail for the merchant
    security_flag: SecurityFlag
    risk_signals: list[RiskSignal]
    flag_rationale: Optional[str] = None
