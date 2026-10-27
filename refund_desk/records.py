"""Integration point with the refund service (Xin's side).

The agent and policy only need `get_transaction`. The real implementation
talks to the PayPal sandbox; `FakeRefundService` reads data/transactions.json
so evaluation runs offline and repeatably.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional, Protocol

from .schema import TransactionRecord


class RefundService(Protocol):
    def get_transaction(self, transaction_id: str) -> Optional[TransactionRecord]: ...


class FakeRefundService:
    def __init__(self, path: str | Path):
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        self._records = {k: TransactionRecord(**v) for k, v in raw.items()}

    def get_transaction(self, transaction_id: str) -> Optional[TransactionRecord]:
        return self._records.get((transaction_id or "").strip().upper())
