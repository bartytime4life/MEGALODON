#!/usr/bin/env bash
# The commands behind the hosted release packet: prepare the locked tools, build the two packages,
# run one of the nine checks, or assemble what they left. Needs these variables:
#   SRC checkout of the candidate   WORK scratch folder   OUT packet folder
#   COMMIT and TREE of the candidate   PY312 and PY311 interpreters
# Only `prepare` uses the network, for hash-locked wheels. Called by .github/workflows/release-packet.yml.
set -euo pipefail
unset PYTHONPATH PYTHONHOME
export PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1
SELF="$SRC/tools/release_checks.sh"
SUBJECTS="$OUT/subjects"
TEST="$WORK/test/bin/python"

unchanged() {
  test "$(git -C "$SRC" rev-parse --verify HEAD)" = "$COMMIT"
  test "$(git -C "$SRC" rev-parse --verify 'HEAD^{tree}')" = "$TREE"
  test -z "$(git -C "$SRC" status --porcelain --untracked-files=normal)"
}

download() { # interpreter, folder, locks...
  local python=$1 folder=$2; shift 2
  "$python" -I -m pip download --quiet --require-hashes --only-binary=:all: --no-cache-dir --dest "$folder" "${@/#/-r}"
}

install() { # interpreter, folder, locks...
  local python=$1 folder=$2; shift 2
  "$python" -I -m pip install --quiet --no-index --find-links "$folder" --require-hashes \
    --only-binary=:all: --no-cache-dir "${@/#/-r}"
}

wheel_file() { local found=("$SUBJECTS"/megalodon_defense-*.whl); test "${#found[@]}" -eq 1 && echo "${found[0]}"; }
sdist_file() { local found=("$SUBJECTS"/megalodon_defense-*.tar.gz); test "${#found[@]}" -eq 1 && echo "${found[0]}"; }

prepare() {
  test "$(id -u)" -ne 0
  unchanged
  mkdir -p "$WORK" "$OUT"
  chmod 700 "$WORK" "$OUT"
  local build=constraints/build-linux-cp312.txt tests=constraints/test-linux-cp312.txt browser=constraints/browser-linux-cp311.txt
  cd "$SRC"
  "$PY312" -I -m venv "$WORK/build"
  download "$WORK/build/bin/python" "$WORK/wheels" "$build"
  install "$WORK/build/bin/python" "$WORK/wheels" "$build"
  "$PY312" -I -m venv "$WORK/test"
  download "$TEST" "$WORK/wheels" "$tests"
  install "$TEST" "$WORK/wheels" "$tests" "$build"
  "$TEST" -I -m pip install --quiet --no-index --no-deps --no-build-isolation -e .
  "$TEST" -I -m pip check
  # The browser check writes pictures, so it gets its own copy of the same commit.
  git clone --quiet --no-hardlinks "$SRC" "$WORK/browser-source"
  git -C "$WORK/browser-source" checkout --quiet --detach "$COMMIT"
  "$PY311" -I -m venv "$WORK/browser"
  download "$WORK/browser/bin/python" "$WORK/browser-wheels" "$browser"
  install "$WORK/browser/bin/python" "$WORK/browser-wheels" "$browser"
  (cd "$WORK/browser-source" && "$WORK/browser/bin/python" -I -m pip install --quiet --no-index --no-deps --no-build-isolation -e .)
  "$WORK/browser/bin/python" -I -m pip check
  unchanged
}

build() { # prints the SHA-256 of subjects.json on its last line
  unchanged
  cd "$SRC"
  mkdir -m 700 "$SUBJECTS"
  mkdir -p "$OUT/logs"
  PIP_NO_INDEX=1 "$WORK/build/bin/python" -I -m build --no-isolation --sdist --wheel --outdir "$SUBJECTS" \
    >"$OUT/logs/build.log" 2>&1 || { tail -n 40 "$OUT/logs/build.log"; return 1; }
  local version
  version="$("$TEST" -c 'import megalodon; print(megalodon.__version__)')"
  "$PY312" -I tools/release_subjects.py collect --github-actions-origin --checkout . \
    --expected-commit "$COMMIT" --expected-tree "$TREE" --package-version "$version" \
    --wheel "$(wheel_file)" --sdist "$(sdist_file)" >"$WORK/subjects.json"
  mv "$WORK/subjects.json" "$SUBJECTS/subjects.json"
  "$PY312" -I tools/release_subjects.py verify --github-actions-origin --directory "$SUBJECTS" \
    --expected-commit "$COMMIT" --expected-tree "$TREE"
  unchanged
  sha256sum "$SUBJECTS/subjects.json" | cut -d ' ' -f 1
}

empty_folder() { HOME="$(mktemp -d "$WORK/run.XXXXXX")"; export HOME; cd "$HOME"; }

installed_smoke() { # environment folder: runs the installed package away from the checkout
  local bin="$1/bin"
  empty_folder
  "$bin/python" -I -c 'import megalodon, pathlib, sys
path = pathlib.Path(megalodon.__file__).resolve()
print(path)
raise SystemExit(0 if path.is_relative_to(pathlib.Path(sys.prefix).resolve()) else "imported from outside the environment")'
  "$bin/megalodon" --help >/dev/null
  "$bin/megalodon" --version
  "$bin/megalodon-evaluate" --help >/dev/null
  "$bin/python" -m megalodon.offline --help >/dev/null
  "$bin/python" -m megalodon run --source sample --max-events 1
  "$bin/megalodon-evaluate" reference verify
  "$bin/megalodon-evaluate" reference port tcp 443
  "$bin/megalodon-evaluate" corpus --scenario dns-protocol-gates-v1
}

compile() { cd "$SRC"; PYTHONDONTWRITEBYTECODE='' PYTHONPYCACHEPREFIX="$WORK/bytecode" "$TEST" -m compileall -q megalodon tests; }

repository_tests() { cd "$SRC"; "$TEST" -m pytest -ra; }

cli_smoke() {
  empty_folder
  "$TEST" -m megalodon --help >/dev/null
  "$TEST" -m megalodon --version
  "$TEST" -m megalodon.offline --help >/dev/null
  "$TEST" -m megalodon.evaluation --help >/dev/null
  "$TEST" -m megalodon firewall-plan 8.8.8.8 --reason "release check"
  "$TEST" -m megalodon posture --platform windows
}

sample_jsonl() {
  empty_folder
  "$TEST" -m megalodon run --source sample --max-events 13
  "$TEST" -m megalodon run --source sample --demo-threat --max-events 149
  "$TEST" -m megalodon run --source jsonl --input "$SRC/examples/events.jsonl" --max-events 100
}

backup_restore() {
  cd "$SRC"
  EXPECTED_COMMIT="$COMMIT" EXPECTED_TREE="$TREE" PYTHONPATH="$SRC" "$TEST" tests/recovery_rehearsal.py
  # Then the same exercise with the exact wheel that the packet keeps.
  local wheel receipt="$OUT/installed-wheel-recovery.json" python="$WORK/recovery/bin/python"
  wheel="$(wheel_file)"
  "$PY312" -I -m venv "$WORK/recovery"
  "$python" -I -m pip install --quiet --no-index --no-deps --no-cache-dir "$wheel"
  empty_folder
  "$python" -I "$SRC/tools/installed_recovery_evidence.py" --expected-commit "$COMMIT" --expected-tree "$TREE" collect \
    --checkout "$SRC" --wheel "$wheel" --build-python "$WORK/build/bin/python" --subjects-directory "$SUBJECTS" >"$receipt"
  "$python" -I "$SRC/tools/installed_recovery_evidence.py" --expected-commit "$COMMIT" --expected-tree "$TREE" \
    verify "$receipt" --subjects-directory "$SUBJECTS"
}

native_failure_paths() {
  cd "$SRC"
  "$TEST" -m pytest -ra tests/test_sqlite_recovery_native_failures.py tests/test_sqlite_recovery_runtime.py \
    tests/test_sqlite_recovery_engine.py tests/test_sqlite_lock_preservation.py \
    tests/test_sqlite_connect_substitution.py tests/test_baseline_nonroot_acceptance.py
}

wheel_install_smoke() {
  local wheel sdist
  wheel="$(wheel_file)"; sdist="$(sdist_file)"
  (cd "$SRC"; MEGALODON_TEST_WHEEL="$wheel" MEGALODON_TEST_SDIST="$sdist" "$TEST" -c 'import runpy
runpy.run_path("tests/test_license_metadata.py")["test_built_distributions_carry_license_metadata"]()')
  "$PY312" -I -m venv "$WORK/wheel"
  "$WORK/wheel/bin/python" -I -m pip install --no-index --no-deps --no-cache-dir "$wheel"
  "$WORK/wheel/bin/python" -I -m pip check
  installed_smoke "$WORK/wheel"
}

sdist_install_smoke() {
  local sdist
  sdist="$(sdist_file)"
  "$PY312" -I -m venv "$WORK/sdist"
  (cd "$SRC"; install "$WORK/sdist/bin/python" "$WORK/wheels" constraints/build-linux-cp312.txt)
  "$WORK/sdist/bin/python" -I -m pip install --no-index --no-deps --no-build-isolation --no-cache-dir "$sdist"
  "$WORK/sdist/bin/python" -I -m pip check
  installed_smoke "$WORK/sdist"
}

loopback_browser() {
  cd "$WORK/browser-source"
  /opt/google/chrome/chrome --version
  export BROWSER_PYTHON="$WORK/browser/bin/python" BROWSER_LOG="$WORK/openbox.log"
  xvfb-run -a bash -c 'set -euo pipefail
    openbox --sm-disable --replace >"$BROWSER_LOG" 2>&1 &
    manager=$!
    trap "kill $manager 2>/dev/null || true" EXIT
    for _ in $(seq 1 50); do
      if xprop -root _NET_SUPPORTING_WM_CHECK 2>/dev/null | grep -q "_NET_SUPPORTING_WM_CHECK(WINDOW)"; then
        "$BROWSER_PYTHON" tests/browser_native_profile.py
        exit
      fi
      sleep 0.1
    done
    cat "$BROWSER_LOG"
    exit 1'
}

run() { # check, minutes: keep the log and the result, then make sure the checkout did not change
  "$PY312" -I "$SRC/tools/hosted_release_packet.py" check "$1" --out "$OUT" --minutes "$2" -- bash "$SELF" body "$1"
  unchanged
}

assemble() {
  "$PY312" -I "$SRC/tools/hosted_release_packet.py" assemble --out "$OUT" --checkout "$SRC" \
    --expected-commit "$COMMIT" --expected-tree "$TREE" --expected-subjects-sha256 "sha256:${1:-none}"
}

case "${1:-}" in
  prepare) prepare ;;
  build) build ;;
  run) run "$2" "$3" ;;
  assemble) assemble "${2:-}" ;;
  body)
    case "$2" in
      compile|repository_tests|cli_smoke|loopback_browser|sample_jsonl|backup_restore|native_failure_paths|wheel_install_smoke|sdist_install_smoke) "$2" ;;
      *) echo "unknown check" >&2; exit 2 ;;
    esac ;;
  *) echo "usage: release_checks.sh prepare|build|run CHECK MINUTES|assemble SUBJECTS_SHA256" >&2; exit 2 ;;
esac
