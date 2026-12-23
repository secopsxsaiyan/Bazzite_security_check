.PHONY: lint test test-ui test-fw-unit test-fw-harness shellcheck.sarif

SHELLCHECK_ARGS := -x -S warning -e SC2034 bazzite-sec-audit.sh get.sh lib/*.sh checks/*.sh tests/smoke.sh tests/ui-e2e.sh tests/ui/readme-samples.sh tests/fw/*.sh

# ShellCheck every script (modules are followed from the entry script).
lint:
	shellcheck $(SHELLCHECK_ARGS)
	python3 -c "import ast, sys; [ast.parse(open(f).read(), f) for f in sys.argv[1:]]" ui/app.py tests/ui-offscreen.py tests/ui/e2e-front.py lib/fwreach.py $(wildcard tests/fw/*.py)
	@# get.sh carries its own copy of the release key: it must be release-signers.
	sed -n "/<< 'KEYS'\$$/,/^KEYS\$$/p" get.sh | sed '1d;$$d' | cmp - release-signers \
	  || { echo "get.sh: the key between << 'KEYS' and KEYS must equal release-signers"; exit 1; }

# The same findings as SARIF, for GitHub code scanning. ShellCheck exits
# non-zero when it finds something; the file is still written then, and
# `make lint` is what fails the build.
shellcheck.sarif:
	shellcheck -f json1 $(SHELLCHECK_ARGS) | .github/scripts/shellcheck-sarif.py > $@

# Simulated Bazzite PC with stubbed tools. Needs root and creates a test
# user: run it only in a throwaway container or VM.
#
# The suite runs with SIGPIPE as it finds it: at its default from a
# terminal, ignored on a CI runner. The tool is started both ways too (a
# systemd service has it ignored), and bash cannot change it afterwards, so
# both must pass. For the state you are not in:
#   env --ignore-signal=PIPE make test    env --default-signal=PIPE make test
test:
	sudo tests/smoke.sh

# The real front end (ui/app.py and every page in ui/qml/) off-screen:
# every page is shown and answered with the keyboard. Needs no root and no
# display, but PySide6 with Qt Quick, Kirigami and qqc2-desktop-style, which
# a Bazzite or Fedora KDE PC has. Not part of `make test`. A scenario by
# name, pictures of the pages: make test-ui UI_TEST_ARGS="--shots /tmp/shots pages"
test-ui:
	python3 -I tests/ui-offscreen.py $(UI_TEST_ARGS)
	bash tests/ui-e2e.sh

# Firewall evaluator (lib/fwreach.py) unit tests: replays the harness
# fixtures in tests/fw/fixtures/ offline and runs synthetic rulesets
# (test_fwreach.py), then firewalld state, zones, drift, explanations and
# the TSV output with nft, ip and busctl answered from the fixtures
# (test_fwstate.py), then which devices keep access to a blocked port, from
# firewalld settings (test_fwkeep.py), then the bsc-block fix: gate, verify and bindings over
# the fixtures, and the fix and undo scripts run with stand-ins for
# firewall-cmd and the helper (test_fwfix.py), then the zone fixes: entries
# mapped to their rules, unused port entries, gate narrow, verify --zone and
# the narrowing scripts (test_fwzone.py), then random rulesets checked
# against a second, packet-by-packet interpreter (test_fwmeta.py; a longer
# search: BSC_FW_META_CASES=20000 BSC_FW_META_SEED=N). Python and bash, no root, no
# network, no firewall touched: fine on any machine.
test-fw-unit:
	python3 -I tests/fw/test_fwreach.py
	python3 -I tests/fw/test_fwstate.py
	python3 -I tests/fw/test_fwkeep.py
	python3 -I tests/fw/test_fwfix.py
	python3 -I tests/fw/test_fwzone.py
	python3 -I tests/fw/test_fwmeta.py

# Firewall harness (tests/fw/, plan section 3): a private firewalld in a
# throwaway privileged Fedora container, real packets over a veth pair, one
# case per tests/fw/cases/*.case. CI ONLY (job fw-harness): it needs
# docker --privileged and loads kernel modules, so it refuses to start
# unless CI=true. Never run it on a real PC.
#   FW_IMAGE  the image, by digest (the workflow passes each leg's image)
#   FW_CASES  all, or v1 (the cases marked V1)
#   FW_LEG    the leg's name in the summary
#   FW_OUT    where results, summary.md and fixtures/ go
FW_IMAGE ?= registry.fedoraproject.org/fedora@sha256:16145613663a5e031a1c63d18496399a5a3479833d306c039d8f8c337cae66e3
FW_CASES ?= all
FW_LEG ?= f45
FW_OUT ?= $(CURDIR)/fw-out
test-fw-harness:
	@test "$$CI" = true || { echo "test-fw-harness runs only in CI (a throwaway runner or VM with CI=true)"; exit 1; }
	mkdir -p "$(FW_OUT)"
	docker run --rm --privileged -e BSC_FW_IMAGE="$(FW_IMAGE)" \
	  -v "$(CURDIR):/src:ro" -v "$(FW_OUT):/out" "$(FW_IMAGE)" \
	  bash /src/tests/fw/ci-run.sh "$(FW_CASES)" /out "$(FW_LEG)"
