#!/bin/bash
# Finder shortcut for a reviewed, already installed Mac evaluation.
set -eu
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
unset CDPATH BROWSER PYTHONHOME PYTHONPATH
[ "$#" -eq 0 ] && [ "$EUID" -ne 0 ] && [ "$UID" = "$EUID" ] &&
  [ "$(/usr/bin/uname -s)" = Darwin ] && [ -t 0 ] && [ -t 1 ] || exit 2

# Prefer the checkout containing this shortcut. Never search Downloads, guess
# the latest installation or run a selected interpreter before confirmation.
here="$(cd -P -- "$(dirname -- "$0")" && pwd -P)"
case "$here" in */packaging/macos) here="${here%/packaging/macos}" ;; esac
root=""
if [ -f "$here/tools/macos_evaluation_open.py" ] && [ -x "$here/.venv/bin/python" ]; then
  root="$here"
fi
if ! reply="$(/usr/bin/osascript - "$root" "$HOME/MEGALODON-Mac" <<'APPLESCRIPT'
on run argv
    set folderPath to item 1 of argv
    try
        if folderPath is "" then
            set startFolder to path to home folder
            try
                set startFolder to (POSIX file (item 2 of argv)) as alias
            end try
            set folderPath to POSIX path of (choose folder with prompt "Choose your reviewed MEGALODON folder containing Open-MEGALODON-Evaluation.command." default location startFolder)
        end if
        set details to "Open a private, read-only sample in your browser. Your temporary password appears in Terminal." & return & return & "With support, check installed Mac tools and start local Ollama if available. Local clients can use and change existing Ollama models. This shortcut starts no inference, capture or scan." & return & return & "Use only a folder you trust." & return & folderPath
        set picked to button returned of (display dialog details with title "MEGALODON" buttons {"Cancel", "Dashboard Only", "Start with Support"} default button "Start with Support" cancel button "Cancel")
        return picked & folderPath
    on error number -128
        return "Cancel"
    end try
end run
APPLESCRIPT
)"; then
  echo "Could not open the Finder dialog. Launch from an interactive Mac Terminal." >&2
  exit 2
fi
case "$reply" in
  "Start with Support/"*) mode=support ;;
  "Dashboard Only/"*) mode=dashboard ;;
  Cancel) exit 0 ;;
  *) exit 2 ;;
esac
root="/${reply#*/}"
root="${root%/}"
fail_setup() {
  echo "Select a private, current MEGALODON folder with completed Mac setup and its own .venv." >&2
  exit 2
}
[[ "$root" = /* && "$root" != *[[:cntrl:]]* ]] || fail_setup
for folder in "$root" "$root/.venv" "$root/.venv/bin" "$root/tools"; do
  [ -d "$folder" ] && [ ! -L "$folder" ] && [ -O "$folder" ] || fail_setup
  perms="$(/usr/bin/stat -f %Lp "$folder")" || fail_setup
  [[ "$perms" =~ ^[0-7]+$ ]] && (( (8#$perms & 022) == 0 )) || fail_setup
done
cd -P -- "$root"
[ "$PWD" = "$root" ] && [ -x .venv/bin/python ] && [ -f tools/macos_evaluation_open.py ] &&
  [ -f megalodon/dashboard_macos_sample.py ] || fail_setup

# Keep stdin attached to Terminal for the private sign-in and Control-C.
exec /usr/bin/env -i HOME="$HOME" PATH="$PATH" TMPDIR="${TMPDIR:-/tmp}" .venv/bin/python -IB -c '
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, chdir
from datetime import datetime, timezone
import inspect, json, os, re, runpy, signal, stat, struct, subprocess, sys, tempfile, time
from pathlib import Path

TOOLS = {"tshark": "TShark", "zeek": "Zeek", "suricata": "Suricata",
         "yara": "YARA", "clamav": "ClamAV", "aide": "AIDE"}
ENDPOINT = "127.0.0.1:11434"
OPTIONAL_ERRORS = (OSError, ValueError, KeyError, TypeError, RuntimeError, ImportError, struct.error,
                   subprocess.SubprocessError)


def helper(root, name):
    path = root / "tools" / name
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise ValueError("Untrusted Mac helper")
    return path


def check_tools(root):
    try:
        worker = helper(root, "macos_companion_check.py")
        result = subprocess.run([sys.executable, "-IB", str(worker), "--session"],
                                cwd=root, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, timeout=12, check=True)
        if len(result.stdout) > 4096:
            raise ValueError
        report = json.loads(result.stdout)
        if not isinstance(report, dict) or type(report.get("schema")) is not int or report["schema"] != 1:
            raise ValueError
        labels = {"responded": "version OK", "private_present": "private files present",
                  "setup_needed": "setup needed", "unverified": "unverified", "missing": "not found"}
        rows = [label + " · " + labels[report["tools"][key]["status"]] for key, label in TOOLS.items()]
        print("Mac version checks\n  " + "\n  ".join(rows), flush=True)
    except OPTIONAL_ERRORS:
        print("Mac version checks unavailable. Use Prepare your Mac to review locations.", flush=True)


def ollama_binary(root):
    app = Path("/Applications/Ollama.app")
    if app.exists() or app.is_symlink():
        binary = app / "Contents/Resources/ollama"
        if binary.resolve(strict=True) != binary or not binary.is_file() or not os.access(binary, os.X_OK):
            raise ValueError
        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "--deep",
                        "-R=anchor apple generic and identifier \"com.electron.ollama\"", str(app)],
                       check=True, timeout=8, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return binary
    return brew_ollama(runpy.run_path(str(helper(root, "macos_companion_check.py"))))


def brew_ollama(mac):
    # Homebrew also links bin/ollama to libexec/ollama within the same keg.
    # No other extra hop, external target, script or alternate prefix.
    prefix, cpu = mac["_profile"]()
    mac["_directory"](prefix.parent)
    for folder in (prefix, prefix / "bin"):
        mac["_directory"](folder, shared=True)
    link = os.readlink(prefix / "bin/ollama")
    match = re.fullmatch(r"\.\./Cellar/ollama/([0-9][A-Za-z0-9._-]{0,63})/bin/ollama", link)
    if not match:
        raise ValueError
    keg = prefix / "Cellar/ollama" / match[1]
    mac["_directory"](prefix / "Cellar", shared=True)
    for folder in (keg.parent, keg, keg / "bin"):
        mac["_directory"](folder)
    if not (keg / "bin/ollama").is_symlink():
        return mac["_binary"](prefix, cpu, "ollama", "ollama")
    if os.readlink(keg / "bin/ollama") != "../libexec/ollama":
        raise ValueError
    mac["_directory"](keg / "libexec")
    binary = keg / "libexec/ollama"
    info = binary.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.getuid())
            or info.st_nlink != 1 or info.st_mode & 0o6022 or not info.st_mode & 0o111):
        raise ValueError
    with os.fdopen(os.open(binary, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb", buffering=0) as stream:
        if (not os.path.samestat(info, os.fstat(stream.fileno()))
                or struct.unpack("<II4xI", stream.read(16)) != (0xFEEDFACF, cpu, 2)):
            raise ValueError
    return binary


def stop(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=4)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def listening(child):
    # Check this child only. Do not send requests to a possibly unrelated API.
    deadline = time.monotonic() + 6
    while child.poll() is None and time.monotonic() < deadline:
        result = subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-p", str(child.pid),
                                 "-iTCP", "-sTCP:LISTEN", "-Ffn"], timeout=2,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if result.returncode == 0:
            fields = result.stdout.splitlines()
            return (len(fields) == 3 and fields[0] == f"p{child.pid}".encode()
                    and fields[1].startswith(b"f") and fields[1][1:].isdigit()
                    and fields[2] == b"n127.0.0.1:11434" and child.poll() is None)
        time.sleep(0.25)
    return False


def start_ollama(root, work, core, session):
    try:
        core["available_port"](11434)
    except (ValueError, OSError):
        print("Ollama · port 11434 unavailable. Existing services left alone.", flush=True)
        return
    try:
        binary = ollama_binary(root)
        home = work / "ollama"
        home.mkdir(mode=0o700)
        env = {"HOME": str(home), "TMPDIR": str(home), "PATH": "/usr/bin:/bin",
               "OLLAMA_HOST": ENDPOINT, "OLLAMA_NO_CLOUD": "1", "OLLAMA_NOPRUNE": "1"}
        models = Path.home() / ".ollama/models"
        if models.is_dir() and models.resolve() == models:
            env["OLLAMA_MODELS"] = str(models)
        with ExitStack() as pending:
            child = subprocess.Popen([str(binary), "serve"], cwd=home, env=env,
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
            pending.callback(stop, child)
            if not listening(child):
                raise ValueError
            session.enter_context(pending.pop_all())
            print("Ollama · listening locally for this session. No model requested.", flush=True)
    except FileNotFoundError:
        print("Ollama · local installation or verification tool not found.", flush=True)
    except OPTIONAL_ERRORS:
        print("Ollama · unable to verify startup. Continuing without it.", flush=True)


def launch(root, mode):
    if mode not in ("dashboard", "support") or not sys.stdin.isatty() or not sys.stdout.isatty():
        return 2
    core = runpy.run_path(str(helper(root, "macos_evaluation_open.py")))
    core["_require_environment"](root)
    from megalodon.cli import main
    if "available_port" not in core or "macos_sample_since" not in inspect.signature(main).parameters:
        print("This installation predates the Mac dashboard. Choose a newer completed Mac setup.")
        return 2
    try:
        port = core["available_port"](None)
    except ValueError:
        print("Dashboard ports 8797–8806 are busy. Close an earlier sample and try again.")
        return 2
    sample, view = core["commands"](sys.executable, port)
    print("MEGALODON  /  Preparing your Mac sample…", flush=True)
    with tempfile.TemporaryDirectory(prefix="macos-evaluation-", dir=root) as temp, ExitStack() as session:
        since = datetime.now(timezone.utc)
        result = subprocess.run(sample, cwd=temp, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=60)
        if result.returncode or len(result.stdout) > 16384 or not core["_valid_sample"](json.loads(result.stdout)):
            print("Sample preparation failed. No dashboard or supporting tools started.")
            return 2
        if mode == "support":
            print("Checking Mac tools and local Ollama…", flush=True)
            worker = session.enter_context(ThreadPoolExecutor(max_workers=1))
            worker.submit(check_tools, root)
            start_ollama(root, Path(temp), core, session)
        print("Sign in with the temporary password below. Keep Terminal open. Press Control-C to stop.", flush=True)
        with chdir(temp):
            try:
                main(view[4:] + ["--open-browser"], macos_sample_since=since)
            except SystemExit as exc:
                return exc.code if type(exc.code) is int else 2
    return 2


def interrupt(*args):
    raise KeyboardInterrupt


try:
    signal.signal(signal.SIGHUP, interrupt)
    signal.signal(signal.SIGTERM, interrupt)
    raise SystemExit(launch(Path.cwd(), sys.argv[1]))
except KeyboardInterrupt:
    print("MEGALODON stopped.")
    raise SystemExit(130)
except (OSError, KeyError, ValueError, ImportError, subprocess.SubprocessError):
    print("Could not launch. Check the selected Mac installation and its private environment.")
    raise SystemExit(2)
' "$mode"
