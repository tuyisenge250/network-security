"""
risk.py — "UploadSentinel": a tiny heuristic risk scorer.

This is the lab's innovation piece. Both endpoints score every request with
the same signals and write the result to the Postgres audit log. The point it
demonstrates: the vulnerable endpoint *detects* the attack (high score in the
log) but still serves the file, while the fixed endpoint both detects and
*blocks*. Detection without prevention is not a fix.
"""
from urllib.parse import unquote

SIGNALS = [
    # (weight, reason, predicate on the decoded name)
    (50, "parent-directory traversal (..)", lambda s: ".." in s),
    (40, "absolute path", lambda s: s.startswith("/") or (len(s) > 1 and s[1] == ":")),
    (30, "backslash separator", lambda s: "\\" in s),
    (30, "null byte", lambda s: "\x00" in s),
    (25, "targets sensitive location", lambda s: any(
        k in s.lower() for k in ("secret", "flag", "/etc/", "/proc/", ".env"))),
    (20, "double extension", lambda s: s.count(".") >= 2 and not s.startswith(".")),
    (20, "script-capable extension", lambda s: s.lower().rsplit(".", 1)[-1] in {
        "svg", "html", "htm", "xhtml", "js", "php", "py", "sh", "phtml"}),
]


def score_name(name: str | None) -> tuple[int, list[str]]:
    if not name:
        return 0, []
    decoded = unquote(unquote(name))  # catch single and double URL-encoding
    total, reasons = 0, []
    if decoded != name:
        total, reasons = 10, ["url-encoded path"]
    for weight, reason, pred in SIGNALS:
        if pred(decoded):
            total += weight
            reasons.append(reason)
    return min(total, 100), reasons


def score_type_mismatch(claimed: str | None, detected: str | None) -> tuple[int, list[str]]:
    if claimed and claimed != detected:
        return 35, [f"content-type mismatch (claimed {claimed}, bytes say {detected})"]
    return 0, []
