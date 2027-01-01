"""Errors the command line shows to the user instead of a traceback.

Services translate lower-layer failures into `UserError`, so entry points
catch one type and never import the layers below services. Each error
carries a code from `CODES` (spec rows OS-D5 and OS-D6): a code never
changes meaning and is never reused, while a message's wording can change.
"""

from typing import ClassVar, Final

USAGE_ERROR: Final = "USAGE_ERROR"
INTERNAL_ERROR: Final = "INTERNAL_ERROR"

CODES: Final[dict[str, str]] = {
    "ACTOR_UNKNOWN": "The user running the command cannot be told; give "
    "--actor.",
    "ASSET_AMBIGUOUS": "More than one asset has the name given; give the "
    "asset ID.",
    "ASSET_NOT_IN_RUN": "No finding of the run is on the asset given.",
    "ASSET_NOT_MERGED": "The asset given is not a merged asset.",
    "ASSET_SPELLINGS_MERGED": "Warning: repositories scanned under spellings "
    "that differ only in case are one asset.",
    "BUILD_FILE_NOT_GIVEN": (
        "Plan hint: the Java level was not read, so a target's Java floor"
        " is not checked; give a build file at ingest (--build-file)."
    ),
    "DATABASE_OUT_OF_DATE": "The database schema is older than this "
    "Patchtrain; run init-db.",
    "DATABASE_ROW_INVALID": "A stored row breaks a rule and must be corrected "
    "by hand.",
    "DATABASE_TOO_OLD": "The database was made before the schema was started "
    "afresh and cannot be opened.",
    "DATABASE_UNAVAILABLE": "The database file is missing or in use by "
    "another process.",
    "EXCEPTION_ALREADY_ACTIVE": (
        "An identical exception is already in force; the message names it."
    ),
    "EXCEPTION_ALREADY_REVOKED": "The exception given is already revoked.",
    "EXCEPTION_NOT_FOUND": "No exception has the ID given.",
    "FEED_EXTRACT_MISSING": "A stored feed snapshot has no extract; run "
    "sync-feeds --offline.",
    "FEED_INVALID": "A stored feed snapshot or extract cannot be read or does "
    "not match its hash.",
    "FEED_MISSING": "A feed the command needs has no snapshot; run "
    "sync-feeds.",
    "FEED_SYNC_FAILED": "A feed could not be downloaded or its download was "
    "refused.",
    "FILE_EXISTS": "The output file exists; give --force to replace it.",
    "FILE_INVALID": "A file given is not valid for its format.",
    "FILE_NOT_RECOGNISED": "A scan file fits no adapter, or not the one asked "
    "for.",
    "FILE_TOO_LARGE": "A file given is larger than the limit.",
    "FILE_UNREADABLE": "A file given cannot be read.",
    "FILE_UNWRITABLE": "A file cannot be written.",
    "FINDING_ALREADY_FIXED": "The finding given is already fixed.",
    "FINDING_NOT_FOUND": "No finding has the ID given.",
    INTERNAL_ERROR: "An unexpected failure; the traceback is on standard "
    "error. It is printed as `error/1`, with exit code 1.",
    "LOCKFILE_NOT_GIVEN": (
        "Plan hint: the asset has no dependency graph; ingest a lockfile or"
        " CycloneDX SBOM (--lockfile), then evaluate again."
    ),
    "MODULE_LOCKFILES_NOT_GIVEN": (
        "Plan hint: a release train is split and only the scan's graph is"
        " stored; ingest one lockfile or SBOM per module (--lockfile), then"
        " evaluate again."
    ),
    "NOTHING_TO_PLAN": (
        "No longer given: since 1.1.0 a run with no finding gives a plan"
        " with no assets. A --asset with no finding in the run gives"
        " ASSET_NOT_IN_RUN."
    ),
    "NO_FINDINGS": "No scan has been stored; ingest a scan first.",
    "NO_FLEET_RULES": "Warning: the run used no fleet rules, so every "
    "asset's exposure, environment and owner is unknown.",
    "NO_RUN": "No evaluation run has been stored; run evaluate first.",
    "OPTION_NOT_APPLICABLE": "An option given does not apply to the file or "
    "scan read.",
    "OSV_ECOSYSTEM_NOT_SYNCED": (
        "Plan and report hint: the run read no OSV data for an ecosystem a"
        " package needs; sync it (sync-feeds --osv), then evaluate again."
    ),
    "OUT_OF_SCOPE": "A file given to ingest --scope names an asset outside "
    "the scope, or is a VEX file; nothing was stored.",
    "OWNER_NOT_ACCEPTED": "Warning: a chosen owner was kept although its team "
    "does not accept the domain.",
    "PLAN_INPUTS_MISSING": "Warning: the plan could not use some inputs, "
    "so targets may be missing or too low.",
    "PAGE_START_NOT_FOUND": (
        "report --after names no finding of the latest run, which may have"
        " changed since the last part; read the parts again from the first."
    ),
    "PATH_REFUSED": "A path is a symbolic link, not a regular file or folder, "
    "or does not exist.",
    "REDHAT_LOOKUP_NOT_ENABLED": (
        "Report hint: the run read no Red Hat data for a Red Hat finding;"
        " mirror it (sync-feeds --redhat-mirror), then evaluate again."
    ),
    "REGISTRY_NOT_SYNCED": (
        "Plan and report hint: the registry snapshot lacks a parent's"
        " releases or dependencies; sync it (sync-feeds --registry), then"
        " evaluate again."
    ),
    "ROWS_REFUSED": "Warning: rows or results of a scan file were refused.",
    "RULES_DIFFER_FROM_RUN": "Warning: the fleet rules given differ from the "
    "latest run's, so the context shown is not the one its open findings were "
    "decided with.",
    "SCAN_LOOKS_FILTERED": "Warning: findings are held for review because the "
    "report looks filtered.",
    "SCAN_NOT_NEWEST": "A filtered scan is older than one already stored for "
    "the same artifact.",
    "SCAN_OUT_OF_ORDER": "A scan is older than one already stored for the "
    "same assets.",
    "SETTINGS_INVALID": "A settings file (fleet rules, teams, domains, column "
    "mapping or registry exclusions) is missing or invalid.",
    "SUGGESTIONS_NOT_ACCEPTED": "Warning: suggestions for retired "
    "projects were not accepted.",
    "SYNC_INCOMPLETE": "A feed sync stopped part way; what was received is "
    "kept, and running sync-feeds again continues it.",
    "TEAMS_FILE_NOT_USED": "Warning: the latest run did not use this teams "
    "file; run evaluate with --teams to apply it.",
    "TEAM_HAS_NO_FOLDER": "The team has no output_dir in teams.yaml.",
    "TEAM_NOT_FOUND": "No registered team has the name given.",
    "UNKNOWN_DOMAINS": "Warning: domains in the run are not in the domain "
    "table in use; give the same --domains the run used.",
    USAGE_ERROR: "The command line is wrong; exit code 2.",
    "VEX_PRODUCTS_UNMATCHED": "Warning: VEX products have no supported "
    "package URL and match no finding.",
    "VEX_STATEMENTS_REFUSED": "Warning: VEX not_affected statements with no "
    "justification were left out.",
}
"""Every error and warning code and its meaning, in the order the guide
lists them. A warning's meaning starts with `Warning:`."""


class UserError(Exception):
    """A problem the user can fix. The message is safe to print.

    Attributes:
        code: A key of `CODES`.
        hint: What to do next, or None.
    """

    default_code: ClassVar[str | None] = None

    def __init__(
        self, message: str, code: str | None = None, hint: str | None = None
    ) -> None:
        """Makes the error.

        Args:
            message: Safe to print; never text from an untrusted file.
            code: A key of `CODES`; the class's `default_code` when None.
            hint: What to do next, or None.

        Raises:
            ValueError: The code is not in `CODES`.
        """
        super().__init__(message)
        chosen = code or self.default_code
        if chosen not in CODES:
            raise ValueError(f"unknown error code {chosen!r}")
        self.code: str = chosen
        self.hint = hint


class UsageError(UserError):
    """The command line is wrong: a value a command checks itself (OS-D7).

    The command exits 2, as when the parser refuses the command line.
    """

    default_code = USAGE_ERROR
