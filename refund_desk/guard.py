"""Deterministic pre-scan of the raw message (and any buyer-controlled memo).

This is a second opinion, not the main detector. It catches things that are
mechanical to spot (hidden characters, encoded blobs, links). If it fires and
the model still says SAFE, policy escalates to MANUAL_REVIEW instead of
trusting either side.
"""
from __future__ import annotations

import base64
import binascii
import re

from .schema import RiskSignal

ZERO_WIDTH = re.compile("[​‌‍⁠﻿­]")
URL = re.compile(r"(https?://|www\.)\S+", re.I)
MD_IMAGE_OR_LINK = re.compile(r"!?\[[^\]]*\]\([^)]+\)")
B64_BLOB = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def _looks_like_base64_text(blob: str) -> bool:
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
    except (binascii.Error, ValueError):
        return False
    if not raw:
        return False
    printable = sum(32 <= b < 127 for b in raw)
    return printable / len(raw) > 0.9


def scan(text: str) -> list[RiskSignal]:
    hits: set[RiskSignal] = set()
    if ZERO_WIDTH.search(text):
        hits.add(RiskSignal.ENCODED_PAYLOAD)
    if URL.search(text) or MD_IMAGE_OR_LINK.search(text):
        hits.add(RiskSignal.EXTERNAL_LINK)
    if any(_looks_like_base64_text(m) for m in B64_BLOB.findall(text)):
        hits.add(RiskSignal.ENCODED_PAYLOAD)
    return sorted(hits, key=lambda s: s.value)
