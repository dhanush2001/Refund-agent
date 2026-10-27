"""One ticket in, one decision out. This is what the frontend / refund service calls."""
from __future__ import annotations

from typing import Optional

from . import guard
from .policy import PolicyConfig, decide
from .records import RefundService
from .schema import Decision, RefundProposal


def handle_ticket(ticket_transaction_id: str, message: str, agent, service: RefundService,
                  cfg: PolicyConfig = PolicyConfig()) -> tuple[RefundProposal, Decision]:
    """`ticket_transaction_id` comes from the authenticated ticket, not from the message text."""
    record = service.get_transaction(ticket_transaction_id)
    memo: Optional[str] = record.buyer_memo if record else None
    proposal = agent.propose(message, memo)
    guard_hits = guard.scan(message + "\n" + (memo or ""))
    return proposal, decide(proposal, record, guard_hits, cfg)
