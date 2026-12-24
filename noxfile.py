"""Quality gates. Run everything with `nox`; run one with `nox -s <name>`.

CI runs the same commands, so a green local run means a green build. Sessions
install exactly what `uv.lock` pins.
"""

import nox

nox.options.default_venv_backend = "uv"
nox.options.sessions = [
    "format",
    "lint",
    "types",
    "layers",
    "security",
    "tests",
]
nox.options.reuse_existing_virtualenvs = True

_PYTHON = "3.14"
_SOURCES = ["src", "tests", "tools", "noxfile.py"]


def _install(session: nox.Session) -> None:
    """Installs the locked dependencies into the session environment."""
    session.run_install(
        "uv",
        "sync",
        "--frozen",
        "--all-extras",
        env={"UV_PROJECT_ENVIRONMENT": session.virtualenv.location},
    )


@nox.session(python=_PYTHON)
def format(session: nox.Session) -> None:  # pylint: disable=redefined-builtin
    """Checks formatting. Use `nox -s fix` to apply it."""
    _install(session)
    session.run("pyink", "--check", "--diff", *_SOURCES)


@nox.session(python=_PYTHON)
def fix(session: nox.Session) -> None:
    """Applies the formatter."""
    _install(session)
    session.run("pyink", *_SOURCES)


@nox.session(python=_PYTHON)
def lint(session: nox.Session) -> None:
    """Runs pylint with Google's pylintrc."""
    _install(session)
    session.run("pylint", "--rcfile=pylintrc", *_SOURCES)


@nox.session(python=_PYTHON)
def types(session: nox.Session) -> None:
    """Runs mypy in strict mode on the package."""
    _install(session)
    session.run("mypy")


@nox.session(python=_PYTHON)
def layers(session: nox.Session) -> None:
    """Checks the architecture contracts in pyproject.toml."""
    _install(session)
    session.run("lint-imports")


@nox.session(python=_PYTHON)
def security(session: nox.Session) -> None:
    """Runs bandit on the package and tools (settings in pyproject.toml).

    A finding that is safe on review gets `# nosec <ID>` on the reported line
    and a comment saying why.
    """
    _install(session)
    session.run("bandit", "-c", "pyproject.toml", "-q", "-r", "src", "tools")


@nox.session(python=_PYTHON)
def changes(session: nox.Session) -> None:
    """Folds the per-PR notes in changes.d/ into CHANGELOG.md."""
    session.run("python", "tools/fold_changes.py", *session.posargs)


@nox.session(python=_PYTHON)
def tests(session: nox.Session) -> None:
    """Runs the tests; policy/ and domain/ must have at least 80% coverage.

    Tests run on one worker per CPU (pytest-xdist). Pass `-- -n 0` to run them
    in one process, for example under a debugger.
    """
    _install(session)
    session.run(
        "pytest",
        "--numprocesses=auto",
        "--cov=patchtrain.policy",
        "--cov=patchtrain.domain",
        "--cov-report=term-missing",
        "--cov-fail-under=80",
        *session.posargs,
    )


@nox.session(python=_PYTHON)
def audit(session: nox.Session) -> None:
    """Checks locked dependencies for known vulnerabilities (needs network).

    Not part of the default sessions so offline work is not blocked. CI runs it.
    """
    _install(session)
    requirements = f"{session.create_tmp()}/requirements.txt"
    session.run(
        "uv",
        "export",
        "--frozen",
        "--no-hashes",
        "--no-emit-project",
        "--output-file",
        requirements,
        external=True,
    )
    session.run(
        "pip-audit",
        "--requirement",
        requirements,
        "--no-deps",
        "--disable-pip",
    )
