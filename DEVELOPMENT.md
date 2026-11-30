# PyADTPulse Development Guide

Welcome! This guide explains how to set up a local development environment for contributing to pyadtpulse.

---

## 📦 Requirements

Before you start, ensure you have installed:

- Python 3.10 or newer (the version in `.python-version` is what uv installs by default)
- Git
- [`uv`](https://github.com/astral-sh/uv) 0.9.17 or newer

---

## 🧪 Setting Up the Development Environment with `uv`

This project uses [`uv`](https://github.com/astral-sh/uv), a fast Python package manager, to manage dependencies.

### 🔧 Installation (one-time setup)

If you don't have `uv` installed yet see the uv [installation guide](https://docs.astral.sh/uv/getting-started/installation/)

---

### 📦 Setup Python Environment

From the root of the project, run:

```bash
uv sync
uv run pre-commit install
```

`uv sync` creates the `.venv` virtual environment (or updates it) and installs the package
with the `dev` and `testing` dependency groups. `uv.lock` is not committed, so `uv sync`
resolves dependencies from `pyproject.toml` and writes a local `uv.lock`. Releases newer than
2 days are skipped (`exclude-newer = "2 days"` in `[tool.uv]`). To try a brand-new release of
one package anyway:

```bash
uv lock --exclude-newer-package "NAME=0 days"
```

`pre-commit install` installs the hooks from your `.venv`: ruff lint and format, YAML/TOML/JSON
checks, a check that blocks commits straight to `master` (work on a branch), and a
commit-msg hook that rejects messages that aren't conventional commits.

### Running Scripts

With uv, we don't need to activate the .venv to interact with it.

- New dependencies can be added using `uv add package_name`
  (`uv add --group testing package_name` for a test-only one)
- The .venv will be used automatically when running python scripts or packages using
  `uv run ./script.py` or `uv run pytest tests`, for example

### Tests and checks

Run the tests the way CI does:

```bash
uv run --no-dev --frozen pytest --isolate
```

`--isolate` (from pytest-isolate) runs each test in its own process, as CI does; plain
`uv run pytest tests` also works. HTTP responses are mocked with `aioresponses` and the HTML
files in `tests/data_files/`, so the tests never contact ADT.

Lint and format:

```bash
uv run ruff check
uv run ruff format --check
uv run deptry .   # imports vs. declared dependencies
```

Ruff also formats the Python code blocks in Markdown files such as `README.md`.

Ruff is pinned to one exact version in two places: the `dev` group in `pyproject.toml` and
the `ruff-pre-commit` `rev` in `.pre-commit-config.yaml` (CI installs the `pyproject.toml`
one). Bump both together. Dependabot opens separate pip and pre-commit PRs for each ruff
release.

To run every
pre-commit hook on all files:

```bash
uv run pre-commit run --all-files
```

### Updating python versions

`.python-version` is used by uv to install the correct version of python in the .venv.
The `requires-python` field in `pyproject.toml` is used by uv to determine functioning
versions of dependencies.

If the python version needs to be updated, the exact version to use should be updated in
`.python-version`, and `pyproject.toml` should be reviewed to ensure its criteria work with
`.python-version`.

For example: if `pyproject.toml` has `requires-python = "==3.13.3"` and `.python-version`
is `3.13.4`, there will be issues.

---

## 📥 Turning a portal capture into test fixtures

`scripts/capture_to_fixture.py` turns a raw capture of the Pulse portal into sanitized
fixtures for `tests/data_files/`. It reads a browser HAR file or a directory written by a
capture script, keeps only the responses you pick, replaces identifying values with dummy
ones, and runs a leak check before it writes anything.

### Keep raw captures private

A raw capture holds your session cookie, your login and often your password. Keep it out of
every repository:

```bash
mkdir -p ~/.local/share/adtpulse-captures && chmod 700 ~/.local/share/adtpulse-captures
```

Save HAR files and capture directories there. Never commit, attach or paste them. The script
refuses to read a capture, a secrets file or a mapping file from inside a git checkout, and
warns when the capture's directory is readable by other users.

### Capture formats

- **HAR**: in the browser's DevTools, Network tab, turn on Preserve log, load the pages, then
  export the log as HAR, with response bodies.
- **Scripted capture directory**: one JSON sidecar per response next to the body file it
  names, for example `0001-summary.meta.json` and `0001-summary.html`:

  ```json
  {
    "method": "GET",
    "url": "https://portal.adtpulse.com/myhome/31.0.0-39/summary/summary.jsp",
    "status": 200,
    "timestamp": "2026-11-30T05:12:00Z",
    "form": null,
    "body": "0001-summary.html",
    "content_type": "text/html;charset=UTF-8",
    "request_headers": {"Cookie": "JSESSIONID=..."},
    "response_headers": {}
  }
  ```

  `method`, `url` (the final URL, so it carries the portal version), `status`, `timestamp`
  and `body` are required. `form` holds POST fields as an object or a list of
  `[name, value]` pairs. Headers are optional but help: they never reach a fixture, and the
  script reads cookie and token values from them so the leak check knows to look for them.
  Any `*.json` holding an object with `method` and `url` counts as a sidecar.

### Workflow

List what the capture holds. This prints paths and query parameter names, never values:

```bash
uv run python scripts/capture_to_fixture.py list ~/.local/share/adtpulse-captures/history.har
```

Write the fixtures you need. `--pick` takes a path (the part after `/myhome/<version>`, or
its tail) and a file name; add `@N` when the path matches more than one entry, or give the
entry's index from `list`:

```bash
uv run python scripts/capture_to_fixture.py extract \
    ~/.local/share/adtpulse-captures/history.har \
    --secrets ~/.local/share/adtpulse-captures/secrets.json \
    --map ~/.local/share/adtpulse-captures/mapping.json \
    --pick history/history.jsp=history.html \
    --pick summary/summary.jsp@1=summary.html \
    --pick 14=alarm_history.html
```

Fixtures go to `tests/data_files/` (`--out` changes that); an existing file is overwritten
only with `--force`. Each HTML fixture starts with a comment giving the portal version (from
the request URL), the capture date, the request (method, path and sanitized query), the
POST field names (never their values) and the status. A JSON or other non-HTML fixture gets
that text in a `<name>.meta.txt` file beside it.

The run prints what it replaced, by kind and dummy, never the real values. If the leak check
finds a real value left in any output, it lists the file, line and kind, and writes nothing.

### What gets replaced

Found automatically, each real value getting one dummy for the whole run:

| Kind | Dummy |
|---|---|
| UUIDs (`sat`, `globalSAToken`, other IDs) | `00000000-0000-4000-8000-000000000001` |
| Site and network IDs (`networkid`) | `100000za000001` |
| Email addresses | `user1@example.com` |
| IPv4 addresses | `192.0.2.1` (RFC 5737 ranges) |
| MAC addresses | `02:00:00:00:00:01` |
| Phone numbers | `555-555-0101` |
| Serial numbers after a "Serial Number" label | `SN00000000001` |
| Session IDs and tokens | `REDACTEDTOKEN0001` |
| The site name (page title, location) | `Test Site` |
| The signed-in user's name (welcome line, history) | `Test User` |
| Sensitive form fields (login, password, fingerprint) | `redacted-1` |

Cookie, `Authorization` and token headers never reach a fixture. Their values, and the
values of sensitive form fields and query parameters, are also hunted for in bodies.
Netmasks, loopback addresses and dotted firmware versions (`Firmware Version: 9.4.0.32`) are
kept.

No pattern finds a street address, a family member's name or a zone named after someone's
room. List those in a secrets file, a JSON object of real value to dummy (`null` picks a
dummy for you), kept with the capture:

```json
{"42 Elm Street": "1 Example Road", "Emma's Room": "Bedroom", "Jordan": null}
```

Secrets-file values match regardless of case. Every value is also replaced when the page
writes it URL-encoded (once or twice), as HTML entities or JSON/JavaScript-escaped, in any
mix, and glued to an escape before it (`sat%3D<uuid>`, `sat\u003d<uuid>`). The dummy is
written in the same encoding. Base64 forms and values inside base64 tokens are replaced too
(the history page base64-encodes zone names). The leak check looks for every real value in
all of these forms, and also runs its patterns on a fully decoded copy of each fixture.

`--map` keeps the real-to-dummy mapping in a file so later captures reuse the same dummies.
It holds the real values, so it lives with the captures (the script writes it mode 600).

### Before committing

Check fixtures again after any hand edit, and review the diff:

```bash
uv run python scripts/capture_to_fixture.py check tests/data_files/history.html \
    --secrets ~/.local/share/adtpulse-captures/secrets.json \
    --map ~/.local/share/adtpulse-captures/mapping.json
git diff tests/data_files/
```

`check` exits non-zero if a known real value, or anything real-looking that no mapping
covers (an email outside `example.com`, an address outside the documentation ranges, a
UUID that isn't a dummy), is in the files. Older fixtures in `tests/data_files/` predate
this script and fail it.

---

## 🚀 Releasing

Releases are automatic. Every push to `master` runs `.github/workflows/pypi-publish.yml`,
which runs the tests, then uses [Commitizen](https://commitizen-tools.github.io/commitizen/)
to read the commits since the last tag:

| Commit type | Release |
|---|---|
| `feat:` | minor (1.3.0 → 1.4.0) |
| `fix:`, `perf:`, `refactor:` | patch (1.3.0 → 1.3.1) |
| `BREAKING CHANGE:` footer or `!` after the type | major |
| `docs:`, `ci:`, `build:`, `chore:`, `test:`, `style:` | no release |

If there's something to release, the workflow bumps `version` in `pyproject.toml` (the only
place the version is set), adds a section to `CHANGELOG.md`, commits
`bump: version X → Y` to `master`, tags it `X.Y.Z` (no `v`), creates the GitHub release, and
publishes to PyPI with trusted publishing (the `pypi` environment). Don't edit the version
or the changelog by hand.

Because the version comes from commit messages, every commit must be a
[conventional commit](https://www.conventionalcommits.org/). The Validate workflow checks
each commit in a PR, and `uv run pre-commit install` adds a commit-msg hook that checks
locally. `uv run cz commit` writes one interactively. To preview the next release:

```bash
uv run cz bump --dry-run --yes
```

Pushing an `X.Y.Z` tag by hand still publishes that tag without a bump.

### Major releases and the `dev` branch

A breaking change (`!` after the type, or a `BREAKING CHANGE:` footer) makes a major release
as soon as it reaches `master`, so two breaking PRs merged one after the other would publish
two majors. Breaking work therefore targets the `dev` branch instead. CI runs on PRs into
`dev`, but nothing is released from it. When the major release is ready, open one PR from
`dev` into `master`; merging it publishes the new major. Non-breaking fixes keep going to
`master`; merge `master` into `dev` after each one so `dev` stays current.
