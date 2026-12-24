"""The cluster frozen on each decision (V2-D17).

A decision stores the cluster (the application name a source gave) it was
made with, so a later scan that renames the application does not hide what an
earlier decision used. Every host name and product is synthetic
(`example.test`).
"""

import datetime

import cluster_exception_test as base

from patchtrain.services import evaluate as evaluate_service
from patchtrain.services import ingest as ingest_service

# Pytest registers the fixture under its own name (`env`), so the shared one
# is reused as it is.
_env = base._env  # pylint: disable=protected-access

_LATER = base._NOW + datetime.timedelta(days=1)  # pylint: disable=protected-access


def _clusters(con, run_id):
    """Returns host -> (stored cluster, exception id) for one run.

    Args:
        con: An open connection.
        run_id: The run to read.

    Returns:
        The decisions of the run, one entry per host and package key.
    """
    return {
        (host, package): (cluster, exc)
        for host, package, cluster, exc in con.execute(
            "SELECT split_part(f.asset_id, ':', 2), f.package_key,"
            " d.evaluated_cluster, d.exception_id"
            " FROM decisions d JOIN findings f USING (finding_id)"
            " WHERE d.run_id = ?",
            [run_id],
        ).fetchall()
    }


def test_each_decision_stores_the_cluster_it_was_made_with(env):
    con, directory, _ = env
    # pylint: disable=protected-access
    base._queues(con, directory, "r1")
    assert _clusters(con, "r1") == {
        ("host-001.example.test", "example corp/widget"): ("billing", None),
        ("host-001.example.test", "example corp/gadget"): ("billing", None),
        ("host-002.example.test", "example corp/widget"): ("payroll", None),
        ("host-003.example.test", "example corp/widget"): (None, None),
    }


def test_the_cluster_is_stored_whether_or_not_an_exception_matched(env):
    con, directory, _ = env
    # pylint: disable=protected-access
    exception_id = base._add(con).exception_id
    base._queues(con, directory, "r1")
    stored = _clusters(con, "r1")
    assert stored[("host-001.example.test", "example corp/widget")] == (
        "billing",
        exception_id,
    )
    assert stored[("host-002.example.test", "example corp/widget")] == (
        "payroll",
        None,
    )


def test_a_renamed_application_leaves_the_earlier_decision_unchanged(env):
    con, directory, tmp_path = env
    # pylint: disable=protected-access
    exception_id = base._add(con).exception_id
    base._queues(con, directory, "r1")
    renamed = tmp_path / "renamed.csv"
    renamed.write_text(
        base._HEAD + base._ROWS.replace("billing", "invoicing"),
        encoding="utf-8",
    )
    ingest_service.ingest_file(con, renamed, now=_LATER, scanner="generic")
    evaluate_service.evaluate(
        con, directory, now=_LATER, run_id="r2", fleet_rules_path=None
    )
    first = ("host-001.example.test", "example corp/widget")
    # The earlier run keeps the cluster and the exception it matched.
    assert _clusters(con, "r1")[first] == ("billing", exception_id)
    # The new run used the new name, so the exception no longer applies.
    assert _clusters(con, "r2")[first] == ("invoicing", None)
