"""Entrypoint for the private Windows install."""
import argparse
import ctypes
import sys
from . import __version__


def main():
    parser = argparse.ArgumentParser(description="MEGALODON Windows monitor")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--live", action="store_true", help="Start Windows endpoint monitoring immediately")
    parser.add_argument("--inspect", action="store_true", help="Open Live mode and inspect the default adapter with Suricata")
    parser.add_argument("--classic", action="store_true", help="Use the simple built-in window instead of the full one")
    args = parser.parse_args()
    try:
        classic = args.classic
        if not classic:
            from .window import WindowUnavailable, run
            try:
                run(args.live or args.inspect, inspect=args.inspect)
            except WindowUnavailable:
                classic = True
        if classic:
            from .ui import run as run_classic
            run_classic(args.live or args.inspect, inspect=args.inspect)
    except Exception as exc:
        error = f"Monitor stopped ({type(exc).__name__}). Run Install-MEGALODON.ps1 to verify this installation."
        if sys.stderr is None:
            ctypes.windll.user32.MessageBoxW(None, error, "MEGALODON", 0x10)
        else:
            print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
