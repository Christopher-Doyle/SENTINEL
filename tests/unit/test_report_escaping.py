"""Markdown escaping for incident reports: hostile log content must stay inert text."""

import pytest

from sentinel_api.services.reports import md


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, "-"),
        ("203.0.113.66", "203.0.113.66"),  # plain values stay readable
        ("2026-11-30 20:11:38 UTC", "2026-11-30 20:11:38 UTC"),
        ("ST-R002", "ST-R002"),
        ("<script>alert(1)</script>", "&lt;script&gt;alert(1)&lt;/script&gt;"),
        ("<img src=x onerror=alert(1)>", "&lt;img src=x onerror=alert(1)&gt;"),
        ("[click me](javascript:alert(1))", r"\[click me\](javascript:alert(1))"),
        ("![img](http://x/y.png)", r"!\[img\](hxxp[:]//x/y.png)"),
        ("**bold** | table | _em_ `code` ~~s~~", r"\*\*bold\*\* \| table \| \_em\_ \`code\` \~\~s\~\~"),
        ("visit https://evil.example/path", "visit hxxps[:]//evil.example/path"),
        ("www.evil.example", "www[.]evil.example"),
        ("line one\n# heading\n- item", r"line one # heading - item"),
        ("# heading", r"\# heading"),
        ("- list", r"\- list"),
        ("1. ordered", r"1\. ordered"),
        ("back\\slash", r"back\\slash"),
        ("a & b", "a &amp; b"),
        # Autolinks can start right after "_" or a digit, and for any scheme.
        ("foo_https://evil.example", r"foo\_hxxps[:]//evil.example"),
        ("9http://evil.example", "9hxxp[:]//evil.example"),
        ("_www.evil.example", r"\_www[.]evil.example"),
        ("xwww.evil.example", "xwww[.]evil.example"),
        ("ftp://files.example/x", "ftp[:]//files.example/x"),
        ("HTTPS://EVIL.EXAMPLE", "HxxPS[:]//EVIL.EXAMPLE"),
        # GFM autolinks bare e-mail addresses and mailto:/xmpp: values; an escaped "@" stops both.
        ("liam.chen@example.com", r"liam.chen\@example.com"),
        ("mailto:attacker@evil.example", r"mailto:attacker\@evil.example"),
        ("xmpp:bot@evil.example/res", r"xmpp:bot\@evil.example/res"),
    ],
)
def test_md_escaping(raw: object, expected: str) -> None:
    assert md(raw) == expected


def test_md_never_emits_raw_angle_brackets_or_newlines() -> None:
    hostile = "<a href='x'>\r\n> quote\n<!-- c -->"
    out = md(hostile)
    assert "<" not in out and ">" not in out and "\n" not in out and "\r" not in out
