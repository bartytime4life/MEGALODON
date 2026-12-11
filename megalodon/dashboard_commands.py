"""Display-only Linux package commands captured before dashboard startup."""

from pathlib import Path
import os
import shlex
import sys
import tomllib


def _absolute_command_path(value: str) -> bool:
    return (
        0 < len(value) <= 4096
        and Path(value).is_absolute()
        and not any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value)
    )


def _source_checkout() -> Path | None:
    """Offer a source reinstall only when this package is loaded from a checkout."""
    checkout = Path(__file__).absolute().parent.parent
    if not _absolute_command_path(str(checkout)):
        return None
    try:
        with (checkout / "pyproject.toml").open("rb") as handle:
            raw = handle.read(65537)
        if len(raw) > 65536:
            return None
        project = tomllib.loads(raw.decode("utf-8")).get("project", {})
        if not isinstance(project, dict) or project.get("name") != "megalodon-defense":
            return None
    except (OSError, ValueError, RecursionError):
        return None
    return checkout


def local_python_lifecycle() -> dict[str, dict[str, str | None]] | None:
    """Use the actual interpreter, retaining its virtual-environment symlink.

    Nothing is executed. Paths are shown only in the local dashboard's command
    cards; the shared hosted assets and telemetry receipts remain unchanged.
    """
    if sys.platform != "linux" or not _absolute_command_path(sys.executable):
        return None
    python = [sys.executable, "-m", "pip"]
    checkout = _source_checkout()
    return {
        "core": {
            "verify": shlex.join([*python, "show", "megalodon-defense"]),
            "uninstall": shlex.join([*python, "uninstall", "megalodon-defense"]),
            "reinstall": (
                shlex.join([
                    *python, "install", "--force-reinstall", "--no-deps",
                    "--editable", str(checkout),
                ]) if checkout is not None else None
            ),
            "note": (
                "These commands use the Python environment running this dashboard. "
                "They work in a new terminal without activating it. "
                + (
                    "Reinstall names this source checkout explicitly and keeps it editable; "
                    "review the checkout first. Build dependencies may be downloaded. "
                    if checkout is not None else
                    "No source checkout was identified for this installation. "
                    "Reinstall using your original reviewed package source. "
                )
                + "Package metadata does not verify SQLite support or operational acceptance."
            ),
        },
        "scapy": {
            "verify": shlex.join([*python, "show", "scapy"]),
            "uninstall": shlex.join([*python, "uninstall", "scapy"]),
            "reinstall": shlex.join([*python, "install", "--force-reinstall", "scapy>=2.5,<3"]),
            "note": (
                "These commands use the Python environment running this dashboard; "
                "activation is not required in a new terminal. Use its approved package "
                "source. Reinstall may download packages and grants no capture privilege. "
                "The version range is not a pinned artifact."
            ),
        },
    }


def local_hud_launch() -> dict[str, str]:
    """Return one closed relaunch context for the currently serving HUD.

    The desktop installer supplies only a validated absolute launcher path. A
    source launch uses its reviewed checkout launcher and the exact Python
    interpreter already serving this dashboard, so it also works from a new
    terminal outside that checkout. Ordinary package launches use the serving
    interpreter. Nothing here executes a command.
    """
    # A Mac core evaluation is not a qualified full HUD or Linux desktop.
    if sys.platform == "darwin":
        return {"mode": "source", "command": ""}
    launcher = os.environ.get("MEGALODON_LAUNCHER_PATH", "")
    if os.environ.get("MEGALODON_INSTALL_MODE") == "desktop" and _absolute_command_path(launcher):
        try:
            candidate = Path(launcher)
            valid_launcher = candidate.is_file() and not candidate.is_symlink()
        except OSError:
            valid_launcher = False
        if valid_launcher:
            return {"mode": "desktop", "command": shlex.join([launcher])}
    if not _absolute_command_path(sys.executable):
        return {"mode": "source", "command": ""}
    checkout = _source_checkout() if sys.platform == "linux" else None
    if checkout is not None:
        source_launcher = checkout / "scripts" / "start-local.sh"
        try:
            valid_launcher = (
                _absolute_command_path(str(source_launcher))
                and source_launcher.is_file()
                and not source_launcher.is_symlink()
                and os.access(source_launcher, os.X_OK)
            )
        except OSError:
            valid_launcher = False
        if not valid_launcher:
            return {"mode": "source", "command": ""}
        return {
            "mode": "source",
            "command": shlex.join([
                "env", f"MEGALODON_PYTHON={sys.executable}", str(source_launcher),
            ]),
        }
    return {
        "mode": "source",
        "command": shlex.join([sys.executable, "-m", "megalodon", "hud"]),
    }


def local_account_commands() -> dict[str, str] | None:
    """Offer reusable password commands only for the installed desktop HUD."""
    if (sys.platform != "linux" or not _absolute_command_path(sys.executable)
            or local_hud_launch()["mode"] != "desktop"):
        return None
    base = [sys.executable, "-m", "megalodon.local_install", "password"]
    return {action: shlex.join([*base, action]) for action in ("set", "status")}


def local_companion_command() -> str | None:
    """Use the serving environment for copied companion commands, from any cwd."""
    if sys.platform != "linux" or not _absolute_command_path(sys.executable):
        return None
    # Source checkouts may not be installed as packages, so use their existing
    # reviewed entry script. Installed releases use isolated module execution.
    checkout = _source_checkout()
    if checkout is not None:
        return shlex.join(["env", f"MEGALODON_PYTHON={sys.executable}", str(checkout / "scripts" / "manage-companion.sh")])
    return shlex.join([sys.executable, "-I", "-m", "megalodon.tool_setup"])
