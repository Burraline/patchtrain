"""Runtime-requirement warnings beside the upgrade class (UE-D1, UE-D4).

A fix whose PyPI `requires-python` or npm `engines.node` floor is above the
installed version's gets one warning. Requirements are untrusted text: one
that cannot be read is counted and gives no warning.
"""

import pytest

from patchtrain.domain import enums
from patchtrain.policy import ceiling
from patchtrain.policy import lifecycle
from patchtrain.policy import upgrade_warnings as uw
from patchtrain.store import db

_E = enums.PackageEcosystem


@pytest.mark.parametrize(
    ("text", "floor"),
    [
        (">=14.17", (14, 17, 0)),
        (">= 0.10.0", (0, 10, 0)),
        ("*", (0, 0, 0)),
        ("^12.20.0 || >=14", (12, 20, 0)),
        (">=10 <12", (10, 0, 0)),
        ("4.x", (4, 0, 0)),
        ("1.2 - 3", (1, 2, 0)),
        ("~0.10.0", (0, 10, 0)),
        (">=v8.0.0", (8, 0, 0)),
        (">=1.0.0-rc.1", (1, 0, 0)),
        ("<=12", (0, 0, 0)),
        ("node 14", None),
        (">=14.x.1junk", None),
        (">=1" + "0" * 20, None),
    ],
)
def test_the_lowest_node_version_a_range_allows(text, floor):
    assert uw._node_floor(text) == floor  # pylint: disable=protected-access


@pytest.mark.parametrize(
    ("text", "floor"),
    [
        (">=3.6", (3, 6)),
        (">=3.7, <4", (3, 7)),
        ("!=3.0.*,!=3.1.*,!=3.2.*,>=2.7", (2, 7)),
        ("~=3.8", (3, 8)),
        ("==3.10.*", (3, 10)),
        ("<3", (2, 0)),
        (">=4", None),
        ("python 3", None),
    ],
)
def test_the_lowest_python_a_requires_python_allows(text, floor):
    assert uw._python_floor(text) == floor  # pylint: disable=protected-access


_PUBLISHED = ("1.0.0", "1.1.0", "1.2.0", "2.0.0")


@pytest.mark.parametrize(
    ("runtime", "expected"),
    [
        # Raised: one reason, naming both texts.
        (
            {"1.0.0": ">=12.20", "1.1.0": ">=14.17"},
            uw.Warnings(("engines.node >=12.20 -> >=14.17",)),
        ),
        # The installed version states none, the fix states one.
        ({"1.1.0": ">=14"}, uw.Warnings(("engines.node none -> >=14",))),
        # Same floor written differently, lowered, or dropped: no warning.
        ({"1.0.0": ">=14", "1.1.0": ">= 14.0.0"}, uw.Warnings()),
        ({"1.0.0": ">=14", "1.1.0": ">=12"}, uw.Warnings()),
        ({"1.0.0": ">=14"}, uw.Warnings()),
        ({"1.0.0": "*", "1.1.0": "*"}, uw.Warnings()),
        # Unreadable on either side: counted, no reason.
        ({"1.0.0": "", "1.1.0": ">=14"}, uw.Warnings(unreadable=1)),
        ({"1.0.0": "junk", "1.1.0": "junk"}, uw.Warnings(unreadable=2)),
        # Not recorded at all (an older snapshot).
        (None, uw.Warnings()),
    ],
)
def test_npm_runtime_warnings(runtime, expected):
    assert (
        uw.runtime_warnings(_E.NPM, "1.0.0", "1.1.0", _PUBLISHED, runtime)
        == expected
    )


def test_a_long_requirement_is_cut_in_the_reason():
    long = ">=14.17.0 " + "<99 " * 20
    found = uw.runtime_warnings(
        _E.NPM, "1.0.0", "1.1.0", _PUBLISHED, {"1.1.0": long.strip()}
    )
    (reason,) = found.reasons
    assert reason == "engines.node none -> " + long.strip()[:45] + "..."


def test_pypi_versions_match_as_pep_440_compares():
    found = uw.runtime_warnings(
        _E.PYPI,
        "2.0",
        "2.1",
        ("2.0.0", "2.1.0"),
        {"2.0.0": ">=3.6", "2.1.0": ">=3.7"},
    )
    assert found == uw.Warnings(("requires-python >=3.6 -> >=3.7",))


@pytest.mark.parametrize(
    ("ecosystem", "installed", "fix"),
    [
        (_E.NPM, "0.9.0", "1.1.0"),  # The installed version is not published.
        (_E.NPM, "1.0.0", "1.9.0"),  # Nor is the fix.
        (_E.NPM, "not a version", "1.1.0"),
        (_E.MAVEN, "1.0.0", "1.1.0"),  # Maven states no requirement.
    ],
)
def test_no_warning_without_both_requirements(ecosystem, installed, fix):
    assert (
        uw.runtime_warnings(
            ecosystem, installed, fix, _PUBLISHED, {"1.1.0": ">=99"}
        )
        == uw.Warnings()
    )


def _published(runtime):
    return ceiling.Published(_PUBLISHED, frozenset(), "snap-1", runtime)


def test_a_warning_never_changes_the_class_or_the_ceiling():
    plain = ceiling.compute(_E.NPM, "1.0.0", "1.1.0", _published(None))
    warned = ceiling.compute(
        _E.NPM, "1.0.0", "1.1.0", _published({"1.1.0": ">=14"})
    )
    assert (
        (warned.upgrade_class, warned.upgrade_ceiling)
        == (
            plain.upgrade_class,
            plain.upgrade_ceiling,
        )
        == (enums.UpgradeClass.SAME_BRANCH, "1.2.0")
    )
    assert (plain.warnings, warned.warnings) == (
        (),
        ("engines.node none -> >=14",),
    )
    assert warned.evidence == plain.evidence


def test_a_major_move_can_carry_a_warning_too():
    found = ceiling.compute(
        _E.NPM, "1.0.0", "2.0.0", _published({"2.0.0": ">=18"})
    )
    assert (found.upgrade_class, found.warnings) == (
        enums.UpgradeClass.MAJOR_BREAKING,
        ("engines.node none -> >=18",),
    )


def test_unreadable_requirements_are_counted_in_the_evidence():
    found = ceiling.compute(
        _E.NPM, "1.0.0", "1.1.0", _published({"1.0.0": "", "1.1.0": "?"})
    )
    assert not found.warnings
    assert found.evidence == (
        "newest of 3 published releases on the installed branch"
        " (snap-1), 2 runtime requirements unreadable"
    )


def test_no_ceiling_means_no_warning():
    found = ceiling.compute(_E.NPM, "1.0.0", "1.1.0", None)
    assert (found.upgrade_ceiling, found.warnings) == (None, ())


def test_a_new_database_has_the_upgrade_warnings_column(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    try:
        assert con.execute(
            "SELECT data_type FROM information_schema.columns"
            " WHERE table_name = 'decisions'"
            " AND column_name = 'upgrade_warnings'"
        ).fetchone() == ("VARCHAR[]",)
    finally:
        con.close()


# --- the shipped list (UE-D2) -----------------------------------------------


@pytest.mark.parametrize(
    ("ecosystem", "name", "added", "expected"),
    [
        (
            _E.NPM,
            "typescript",
            (),
            "listed: minor releases may break (typescript)",
        ),
        (_E.PYPI, "NumPy", (), "listed: minor releases may break (numpy)"),
        (_E.NPM, "TypeScript", (), None),  # npm names are exact.
        (_E.NPM, "numpy", (), None),  # Listed for PyPI only.
        (
            _E.PYPI,
            "Example_Lib",
            {(_E.PYPI, "example-lib")},
            "listed: minor releases may break (example-lib, fleet rules)",
        ),
        (_E.MAVEN, "com.example:lib", (), None),
    ],
)
def test_listed_reason(ecosystem, name, added, expected):
    assert uw.listed_reason(ecosystem, name, added) == expected


def test_every_shipped_entry_names_its_source():
    assert set(uw.MINOR_RELEASES_MAY_BREAK) == {
        (_E.NPM, "typescript"),
        (_E.PYPI, "numpy"),
    }
    assert all(
        source.startswith("https://")
        for source in uw.MINOR_RELEASES_MAY_BREAK.values()
    )


@pytest.mark.parametrize(
    ("upgrade_class", "warned"),
    [
        (enums.UpgradeClass.SAME_BRANCH, True),
        (enums.UpgradeClass.MAJOR_BREAKING, False),
        (enums.UpgradeClass.UNKNOWN, False),
        (None, False),
    ],
)
def test_the_listed_warning_only_joins_a_same_branch_class(
    upgrade_class, warned
):
    result = lifecycle.Result(
        enums.LifecycleState.PATCH_AVAILABLE,
        enums.LifecycleReason.SCANNER_FIX_AVAILABLE,
        upgrade_class=upgrade_class,
        ceiling_note="ceiling 1.2.0, evidence",
        upgrade_warnings=("engines.node none -> >=14",),
    )
    found = lifecycle.with_warning(result, "listed: x")
    assert found.upgrade_warnings == (
        ("engines.node none -> >=14", "listed: x")
        if warned
        else ("engines.node none -> >=14",)
    )
    assert found.ceiling_note == (
        "ceiling 1.2.0, evidence, warning: listed: x"
        if warned
        else "ceiling 1.2.0, evidence"
    )
    assert (found.state, found.upgrade_class) == (
        result.state,
        result.upgrade_class,
    )
    assert lifecycle.with_warning(result, None) == result


# --- Rust (V4-D18) -----------------------------------------------------


@pytest.mark.parametrize(
    ("text", "floor"),
    [
        ("1.70", (1, 70, 0)),
        ("1.70.0", (1, 70, 0)),
        ("1.56.1", (1, 56, 1)),
        ("1", (1, 0, 0)),
    ],
)
def test_the_rust_version_a_crate_states(text, floor):
    assert uw._rust_floor(text) == floor  # pylint: disable=protected-access


@pytest.mark.parametrize(
    "text", ["", "junk", "1.70.0-beta.1", "1.2.3.4", ">=1.70", "1.x", "-1.2"]
)
def test_an_unreadable_rust_version_has_no_floor(text):
    assert uw._rust_floor(text) is None  # pylint: disable=protected-access


@pytest.mark.parametrize(
    ("runtime", "expected"),
    [
        ({"1.1.0": "1.70"}, uw.Warnings(("rust none -> 1.70",))),
        (
            {"1.0.0": "1.56", "1.1.0": "1.70.0"},
            uw.Warnings(("rust 1.56 -> 1.70.0",)),
        ),
        # The same floor written two ways, lowered, or dropped: no warning.
        ({"1.0.0": "1.70", "1.1.0": "1.70.0"}, uw.Warnings()),
        ({"1.0.0": "1.70", "1.1.0": "1.56"}, uw.Warnings()),
        ({"1.0.0": "1.70"}, uw.Warnings()),
        ({"1.0.0": "", "1.1.0": "1.70"}, uw.Warnings(unreadable=1)),
        (None, uw.Warnings()),
    ],
)
def test_cargo_runtime_warnings(runtime, expected):
    assert (
        uw.runtime_warnings(_E.CARGO, "1.0.0", "1.1.0", _PUBLISHED, runtime)
        == expected
    )


# --- Go (V4-D18, V4-D19) -----------------------------------------------

_GO_PUBLISHED = ("v0.1.0", "v0.2.0", "v1.0.0")


@pytest.mark.parametrize(
    ("text", "floor"),
    [
        ("1.23.0", (1, 23, 0)),
        ("1.11", (1, 11, 0)),
        ("1.21rc1", (1, 21, 0)),
        ("none", (0, 0, 0)),
    ],
)
def test_the_go_version_a_module_states(text, floor):
    assert uw._go_floor(text) == floor  # pylint: disable=protected-access


@pytest.mark.parametrize("text", ["", "junk", "1", "1.2.3.4", "v1.2", ">=1.2"])
def test_an_unreadable_go_version_has_no_floor(text):
    assert uw._go_floor(text) is None  # pylint: disable=protected-access


@pytest.mark.parametrize(
    ("runtime", "expected"),
    [
        (
            {"v0.1.0": "1.13", "v0.2.0": "1.23.0"},
            uw.Warnings(("go 1.13 -> 1.23.0",)),
        ),
        (
            {"v0.1.0": "none", "v0.2.0": "1.22"},
            uw.Warnings(("go none -> 1.22",)),
        ),
        # A fix floor below 1.21 was advice, not a minimum (point 2).
        (
            {"v0.1.0": "none", "v0.2.0": "1.18"},
            uw.Warnings(
                (
                    "go none -> 1.18 (a language version before Go 1.21,"
                    " not a minimum)",
                )
            ),
        ),
        ({"v0.1.0": "1.23", "v0.2.0": "1.23.0"}, uw.Warnings()),
        ({"v0.1.0": "1.23", "v0.2.0": "1.20"}, uw.Warnings()),
        # A version whose go.mod was not read is not "no requirement".
        ({"v0.1.0": "1.13"}, uw.Warnings()),
        ({"v0.2.0": "1.23"}, uw.Warnings()),
        ({"v0.1.0": "", "v0.2.0": "1.23"}, uw.Warnings(unreadable=1)),
        (None, uw.Warnings()),
    ],
)
def test_go_runtime_warnings(runtime, expected):
    # The installed version is as a scanner writes it, the fix as OSV does.
    assert (
        uw.runtime_warnings(_E.GO, "v0.1.0", "0.2.0", _GO_PUBLISHED, runtime)
        == expected
    )


# --- Ruby (V4-D18, V4-D20) ---------------------------------------------


@pytest.mark.parametrize(
    ("text", "floor"),
    [
        (">= 2.4.0", (2, 4, 0)),
        (">=2.5", (2, 5, 0)),
        (">= 2.7, < 4", (2, 7, 0)),
        ("~> 3.0", (3, 0, 0)),
        ("~> 3.1.2", (3, 1, 2)),
        ("= 3.1.5", (3, 1, 5)),
        ("> 2.0", (2, 0, 0)),
        (">= 2.5, >= 2.7", (2, 7, 0)),
        (">= 0", (0, 0, 0)),
        ("< 3", (0, 0, 0)),
        ("!= 2.0", (0, 0, 0)),
    ],
)
def test_the_lowest_ruby_a_required_ruby_version_allows(text, floor):
    assert uw._ruby_floor(text) == floor  # pylint: disable=protected-access


@pytest.mark.parametrize(
    "text",
    [
        "",
        "junk",
        ">=",
        ">= x",
        "?? 1.2",
        ">= 2.4.0.rc1",
        ">= 2.4 junk",
        ", >= 2",
    ],
)
def test_an_unreadable_ruby_requirement_has_no_floor(text):
    assert uw._ruby_floor(text) is None  # pylint: disable=protected-access


@pytest.mark.parametrize(
    ("runtime", "expected"),
    [
        (
            {"1.0.0": ">= 2.5", "1.1.0": ">= 3.2"},
            uw.Warnings(("ruby >= 2.5 -> >= 3.2",)),
        ),
        ({"1.1.0": ">= 3.2"}, uw.Warnings(("ruby none -> >= 3.2",))),
        (
            {"1.0.0": ">= 0", "1.1.0": "~> 3.1"},
            uw.Warnings(("ruby >= 0 -> ~> 3.1",)),
        ),
        ({"1.0.0": ">= 3.2", "1.1.0": ">= 3.2.0"}, uw.Warnings()),
        ({"1.0.0": ">= 3.2", "1.1.0": ">= 2.7"}, uw.Warnings()),
        ({"1.0.0": ">= 3.2"}, uw.Warnings()),
        ({"1.0.0": "", "1.1.0": ">= 3.2"}, uw.Warnings(unreadable=1)),
        (None, uw.Warnings()),
    ],
)
def test_rubygems_runtime_warnings(runtime, expected):
    assert (
        uw.runtime_warnings(_E.RUBYGEMS, "1.0.0", "1.1.0", _PUBLISHED, runtime)
        == expected
    )
