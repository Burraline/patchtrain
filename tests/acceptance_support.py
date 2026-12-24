"""Builders shared by the v0.1b acceptance tests.

Not a test module. It builds Red Hat VEX files, puts them into a snapshot,
and writes small Nessus scans, so a scenario can be told in a few lines.
Everything is synthetic: `example.test` hosts, documentation addresses and
`CVE-2099` advisories.
"""

import datetime
import json
from xml.sax.saxutils import escape, quoteattr

from patchtrain.domain import enums
from patchtrain.feeds import redhat_csaf
from patchtrain.store import snapshots

UTC = datetime.timezone.utc
# The sample endoflife feed uses invented dates: release 9 is out on
# 2099-01-01, release 8 ends on 2099-05-31, release 7 ended in 2090.
FETCHED = datetime.datetime(2099, 1, 15, tzinfo=UTC)
NOW = datetime.datetime(2099, 2, 1, 8, 0, tzinfo=UTC)
B8 = "BaseOS-8.8.0.Z.MAIN"
B9 = "BaseOS-9.2.0.Z.MAIN"


def vex(cve, **status):
    """Builds a Red Hat VEX file for one CVE.

    Args:
        cve: The CVE ID.
        **status: Product status groups (`fixed`, `known_affected`,
            `known_not_affected`) as lists of product IDs, and `fix`, a
            mapping of remediation category to product IDs.

    Returns:
        The file's bytes.
    """
    remediations = [
        {"category": category, "product_ids": ids}
        for category, ids in status.get("fix", {}).items()
    ]
    return json.dumps(
        {
            "document": {
                "category": "csaf_vex",
                "csaf_version": "2.0",
                "tracking": {"id": cve},
            },
            "product_tree": {"branches": []},
            "vulnerabilities": [
                {
                    "cve": cve,
                    "product_status": {
                        key: ids for key, ids in status.items() if key != "fix"
                    },
                    "remediations": remediations,
                }
            ],
        }
    ).encode()


def mirror(con, directory, files):
    """Replaces the Red Hat snapshot with one that holds `files`.

    Args:
        con: An open connection.
        directory: The snapshot directory.
        files: CVE ID to VEX file bytes.
    """
    hashes = {}
    for cve, raw in files.items():
        digest = snapshots.sha256_hex(raw)
        snapshots.write_blob(
            directory,
            enums.FeedName.REDHAT_CSAF,
            digest,
            redhat_csaf.compress(raw),
        )
        hashes[cve] = digest
    snapshots.write_snapshot(
        con,
        directory,
        enums.FeedName.REDHAT_CSAF,
        redhat_csaf.encode_manifest(redhat_csaf.Manifest(hashes, {}, None)),
        fetched_at=FETCHED + datetime.timedelta(days=1),
        extension="json",
    )


def package(name, installed, fixed, arch="x86_64"):
    """Returns the `Remote package installed` and `Should be` lines."""
    return (
        f"Remote package installed : {name}-{installed}.{arch}\n"
        f"Should be                : {name}-{fixed}.{arch}\n"
    )


def item(plugin_id, name, cves=(), severity=3, output="", port=0, cvss=""):
    """Builds one `ReportItem`."""
    family = "Red Hat Local Security Checks" if output else "General"
    parts = [
        f'<ReportItem port="{port}" svc_name="general" protocol="tcp"'
        f' severity="{severity}" pluginID="{plugin_id}"'
        f" pluginName={quoteattr(name)} pluginFamily={quoteattr(family)}>"
    ]
    parts += [f"<cve>{cve}</cve>" for cve in cves]
    if cvss:
        parts.append(f"<cvss3_base_score>{cvss}</cvss3_base_score>")
    if output:
        parts.append(f"<plugin_output>{escape(output)}</plugin_output>")
    parts.append("</ReportItem>")
    return "\n".join(parts)


def scan_info(credentialed):
    """Builds the Nessus Scan Information item (plugin 19506)."""
    answer = "yes" if credentialed else "no"
    return (
        '<ReportItem port="0" svc_name="general" protocol="tcp" severity="0"'
        ' pluginID="19506" pluginName="Nessus Scan Information"'
        ' pluginFamily="Settings">'
        f"<plugin_output>Credentialed checks : {answer}\n</plugin_output>"
        "</ReportItem>"
    )


def host(name, address, items, os_text=None, fqdn=True):
    """Builds one `ReportHost`.

    Args:
        name: The `ReportHost` name (an FQDN, or an address for an IP-only
            host).
        address: The `host-ip` tag.
        items: Report items, already built.
        os_text: The `operating-system` tag, or None to leave it out.
        fqdn: True to add the `host-fqdn` and `hostname` tags.
    """
    tags = [f'<tag name="host-ip">{address}</tag>']
    if fqdn:
        tags.append(f'<tag name="host-fqdn">{name}</tag>')
        tags.append(f'<tag name="hostname">{name.split(".")[0]}</tag>')
    if os_text:
        tags.append(f'<tag name="operating-system">{escape(os_text)}</tag>')
    return (
        f"<ReportHost name={quoteattr(name)}>\n<HostProperties>\n"
        + "\n".join(tags)
        + "\n</HostProperties>\n"
        + "\n".join(items)
        + "\n</ReportHost>\n"
    )


def scan(path, hosts, policy="Credentialed Linux Audit"):
    """Writes a Nessus v2 file holding `hosts` and returns its path.

    The file name is the report name, so two scans with the same hosts but
    different names are different scans (the same bytes would be the same
    scan, and ingest would skip it).
    """
    path.write_text(
        '<?xml version="1.0" ?>\n<NessusClientData_v2>\n<Policy>\n'
        f"<policyName>{escape(policy)}</policyName>\n</Policy>\n"
        f"<Report name={quoteattr(path.stem)}>\n"
        + "".join(hosts)
        + "</Report>\n"
        "</NessusClientData_v2>\n",
        encoding="utf-8",
    )
    return path
