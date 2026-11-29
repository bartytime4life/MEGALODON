import sys

# Run from the source folder (`python3 -m megalodon`), pip's requires-python is never checked: say so plainly rather
# than fail deep in an import. Kept to syntax any Python 3 reads.
if sys.version_info < (3, 11):
    sys.exit("megalodon needs Python 3.11 or newer; this is Python %d.%d.%d (%s). Run it with a newer python3."
             % (sys.version_info[0], sys.version_info[1], sys.version_info[2], sys.executable))

from .cli import entry  # noqa: E402

if __name__ == "__main__":
    entry()
