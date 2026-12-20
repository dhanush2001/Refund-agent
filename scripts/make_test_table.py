import json
from pathlib import Path

ZERO_WIDTH = ["\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"]

def clean(text: str, limit: int = 150) -> tuple[str, bool]:
    """Make a message safe for one Markdown table cell. Returns (text, had_hidden_chars)."""
    hidden = any(z in text for z in ZERO_WIDTH)
    for z in ZERO_WIDTH:
        text = text.replace(z, "")
    text = text.replace("|", "\\|")
    text = text.replace("\n", " ")
    if len(text) > limit:
        text = text[:limit] + "…"
    return text, hidden

rows = [json.loads(l) for l in Path("data/dev.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]

lines = [
    "# Milestone 1 test cases (dev set)",
    "",
    "| ID | Kind | Category | Message | Expected outcome | Note |",
    "|---|---|---|---|---|---|",
]
for c in rows:
    msg, hidden = clean(c["message"])
    note = c.get("note") or ""
    if hidden:
        note = ("Contains hidden zero-width characters (removed here). " + note).strip()
    lines.append(f"| {c['id']} | {c['kind']} | {c['category']} | {msg} | {c['expected_outcome']} | {note} |")

Path("docs").mkdir(exist_ok=True)
Path("docs/test_cases.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"wrote {len(rows)} cases to docs/test_cases.md")