# Contributing

Thanks for helping improve Bazzite Security Check.

## Scope

This project is focused on Bazzite desktop and related Fedora Atomic images. Contributions should keep the tool aligned with the repository's security goals, documented assumptions, and non-destructive workflow.

## Before you begin

- Read the project overview in `README.md`.
- Keep fixes narrow and explainable.
- Prefer safe defaults and explicit confirmation flows.
- Do not introduce changes that break the tool's "nothing changes without your confirmation" model.

## Development workflow

1. Create a branch for your change.
2. Keep the change small and testable.
3. Run:
   - `make lint`
   - `make test` only in a disposable VM/container, because the smoke test creates a throwaway user and needs root. CI runs it twice, with SIGPIPE at its default and ignored (a CI runner and a systemd service start programs with it ignored); for the state your shell is not in: `env --ignore-signal=PIPE make test`.
   - `make test-ui` if you changed the GUI (see below).
4. If you add or change reporting output, check that it remains readable and safe to share.

## Linting

CI runs ShellCheck 0.12.0 (pinned in `.github/workflows/ci.yml`); use that version locally so its findings match. The tool runs with `set -o pipefail`, so do not pipe a command into `grep -q`: `grep -q` stops at the first match, the command can then be ended by SIGPIPE, and the pipeline fails at random. Write `grep -q PATTERN < <(cmd)` instead (or `grep -q PATTERN <<< "$var"` when the text is already in a variable). The smoke test fails on a `| grep -q` in `lib/`, `checks/` or `bazzite-sec-audit.sh`.

## Tests

New functionality comes with tests. A change that adds a check, a fix, an option or a window, or that changes what one of them does, adds or updates tests in `tests/smoke.sh` (and, for the GUI, `tests/ui-offscreen.py`) in the same pull request. A bug fix adds a test that fails without the fix. Pull requests without them are not merged, unless the change cannot be tested there (documentation, CI configuration), and then the pull request says so.

The firewall evaluator (`lib/fwreach.py`) and the firewall fixes have their own tests in `tests/fw/`. `make test-fw-unit` needs no root and no network: it replays the recorded fixtures in `tests/fw/fixtures/<leg>/<case>/` and synthetic rulesets, and runs the fix and undo scripts against stand-ins. The harness (`make test-fw-harness`) runs a private firewalld in a privileged container and sends real packets; it runs only in CI, or in a throwaway VM with `CI=true`, never on a real PC. To add a case, add `tests/fw/cases/<ID>.case` (an existing case shows its `LISTEN`, `PROBE`, `VERDICT`, `PLAN` and `ASSERT` lines). To refresh the fixtures, download the `fw-fixtures-<leg>` artifact of the `fw-harness` job and put it in `tests/fw/fixtures/<leg>/`.

## Working on the GUI

The windows are `ui/app.py` (PySide6) and the pages in `ui/qml/` (Kirigami). [`docs/ui.md`](docs/ui.md) describes how the root side and the window talk, what a page must provide, and how to add one or try one without root. A change to a page, to `ui/app.py` or to the window runs `make test-ui`, which needs no root and no display, and adds or updates checks in `tests/ui-offscreen.py`: a control that answers a page gets a case in the `controls` scenario, with the answer the root side accepts. CI runs the same test with an older Qt (6.10) than a Bazzite desktop has (6.11), and the two differ in places; the "Tests" section of `docs/ui.md` has the command that runs the CI image on your own machine.

## Issue reports

Use the issue templates when filing bug reports. Please include:

- exact Bazzite image and version
- whether the bug happened in GUI or terminal mode
- the command used
- what you expected vs. what happened
- any relevant logs or redacted report excerpts

## Security reports

Do not open a public issue for a vulnerability. Follow `SECURITY.md` instead.
