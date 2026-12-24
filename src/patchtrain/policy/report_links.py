"""Links that name one security report (V4-D77).

An ID that OSV lacks is paired with one OSV has only through a link that
names a single report: an advisory, an issue, a pull request, a commit or
a report page. A project home page, a package page or a bare host names
many reports, so it pairs nothing. The shapes are listed, not guessed: a
link of any other shape pairs nothing, and the ID stays uncovered.
"""

import re
import urllib.parse
from typing import Final

_REPO: Final = r"/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"
_GHSA: Final = r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}"

SHAPES: Final[dict[str, tuple[re.Pattern[str], ...]]] = {
    "github.com": tuple(
        re.compile(p, re.IGNORECASE)
        for p in (
            _REPO + r"/(?:issues|pull)/\d+",
            _REPO + r"/commit/[0-9a-f]{7,40}",
            _REPO + r"/security/advisories/" + _GHSA,
            r"/advisories/" + _GHSA,
        )
    ),
    "gitlab.com": tuple(
        re.compile(p, re.IGNORECASE)
        for p in (
            r"(?:/[A-Za-z0-9_.-]+){2,}/-/(?:issues|merge_requests)/\d+",
            r"(?:/[A-Za-z0-9_.-]+){2,}/-/commit/[0-9a-f]{7,40}",
        )
    ),
    "hackerone.com": (re.compile(r"/reports/\d+"),),
    "huntr.com": (re.compile(r"/bounties/[0-9a-f-]{8,}", re.IGNORECASE),),
    "huntr.dev": (re.compile(r"/bounties/[0-9a-f-]{8,}", re.IGNORECASE),),
    "nvd.nist.gov": (re.compile(r"/vuln/detail/CVE-\d{4}-\d{4,}"),),
    "npmjs.com": (re.compile(r"/advisories/\d+"),),
    "snyk.io": (re.compile(r"/vuln/SNYK-[A-Z0-9-]+-\d+"),),
    "security.snyk.io": (re.compile(r"/vuln/SNYK-[A-Z0-9-]+-\d+"),),
}
"""Per host (without `www.`), the paths that name one report. A path
matches whole, with at most one trailing `/`, and with no query."""


def names_one_report(url: str | None) -> bool:
    """Says whether a link names one security report.

    Args:
        url: A stored reference URL, or None.

    Returns:
        True when the link is https or http, has no query, and its host and
        whole path are one of `SHAPES`.
    """
    if not url:
        return False
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    host = (parts.hostname or "").lower().removeprefix("www.")
    if parts.scheme not in ("http", "https") or parts.query or parts.port:
        return False
    path = parts.path.removesuffix("/") if parts.path != "/" else ""
    return any(shape.fullmatch(path) for shape in SHAPES.get(host, ()))
