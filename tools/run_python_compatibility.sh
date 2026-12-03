#!/usr/bin/env bash
# Run only inside a disposable, network-disconnected Linux environment.
set -euo pipefail
umask 022

if [ "$#" -ne 4 ] || [ "$(id -u)" -eq 0 ]; then
  echo "Usage (non-root): run_python_compatibility.sh ABS_PYTHON SOURCE EMPTY_WORK WHEELHOUSE" >&2
  exit 2
fi
python_bin=$1
source_dir=$(realpath -e -- "$2")
work=$(realpath -e -- "$3")
wheelhouse=$(realpath -e -- "$4")
if [[ "$python_bin" != /* || "$work" == "$source_dir" || "$work" == "$source_dir/"* ]] ||
   [ -n "$(find "$work" -mindepth 1 -maxdepth 1 -print -quit)" ]; then
  echo "A disposable, empty work directory outside the source is required." >&2
  exit 2
fi
profile=$("$python_bin" -I -B - <<'PY'
import os
import platform
import socket
import sys
import sysconfig

supported = ((3, 11), (3, 12), (3, 14))
if (sys.implementation.name != "cpython" or sys.version_info[:2] not in supported
        or sys.platform != "linux" or platform.machine() != "x86_64"
        or not os.confstr("CS_GNU_LIBC_VERSION").startswith("glibc ")
        or sysconfig.get_config_var("Py_GIL_DISABLED")):
    raise SystemExit("TEST_INPUT_PROFILE:UNSUPPORTED")
if {name for _, name in socket.if_nameindex()} != {"lo"}:
    raise SystemExit("TEST_INPUT_PROFILE:NETWORK_NAMESPACE_REQUIRED")
print(f"cp{sys.version_info.major}{sys.version_info.minor}")
PY
)

mkdir -p "$work"/{source,home/.config/megalodon,tmp}
cp -a -- "$source_dir/." "$work/source/"
cd "$work/source"

export HOME="$work/home" TMPDIR="$work/tmp"
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR
unset PYTHONHOME PYTHONPATH PYTHONPYCACHEPREFIX VIRTUAL_ENV MEGALODON_TEST_NATIVE_HOLDER
export LC_ALL=C.UTF-8 PYTHONDONTWRITEBYTECODE=1
export PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTEST_PLUGINS='' PYTEST_ADDOPTS=''
export PIP_CONFIG_FILE=/dev/null PIP_DISABLE_PIP_VERSION_CHECK=1
export PIP_CONSTRAINT="$PWD/constraints/ci.txt" PIP_BUILD_CONSTRAINT="$PWD/constraints/ci.txt"

# A contaminated outer home makes accidental fallback to it observable.
for name in tamper.json process-allow.json; do
  printf '%s\n' '{"synthetic_compatibility_sentinel":true}' > "$HOME/.config/megalodon/$name"
done

"$python_bin" -I -B tools/probe_python_compatibility.py | tee "$work/runtime.json"
"$python_bin" -I -B tools/build_input_inventory.py --check
"$python_bin" -I -m venv "$work/venv"
python="$work/venv/bin/python"
locks=(-r "constraints/test-linux-$profile.txt")
if [ "$profile" = cp312 ]; then
  locks+=(-r constraints/build-linux-cp312.txt)
fi

"$python" -I -m pip --version
"$python" -I -m pip install --no-index --find-links "$wheelhouse" --require-hashes \
  --only-binary=:all: --no-cache-dir "${locks[@]}"
# The backend was hash-verified above; pip rejects build constraints when
# isolation is disabled. Clear only this command's isolated-build setting.
env -u PIP_BUILD_CONSTRAINT "$python" -I -m pip install -c constraints/ci.txt --no-index --no-cache-dir \
  --no-build-isolation -e '.[test]'
"$python" -I -m pip check
"$python" -I -X "pycache_prefix=$work/compile-cache" -m compileall -q megalodon tests
"$python" -I -B -m pytest -ra --basetemp "$work/pytest-temp" \
  --junitxml "$work/pytest.xml" -o junit_family=xunit2 -p no:cacheprovider \
  tests/test_home_isolation.py tests/test_response_engine.py \
  tests/test_sqlite_connect_substitution.py tests/test_sqlite_lock_preservation.py \
  tests/test_storage_schema.py tests/test_stage0_boundary.py \
  tests/test_enforcement_scheduled_cli.py tests/test_tshark_stage0_entry.py \
  tests/test_offline.py::test_subprocess_drains_pipes_and_respects_exact_bounds \
  tests/test_offline.py::test_process_failures_are_bounded_and_sanitized \
  tests/test_offline.py::test_process_cleanup_failure_does_not_replace_the_primary_refusal \
  tests/test_offline.py::test_descendant_pipe_holder_is_killed
