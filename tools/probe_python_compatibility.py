"""Record CPython/SQLite behavior using a disposable database and Python child."""

from contextlib import closing
import json
import os
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys
import sysconfig
from tempfile import TemporaryDirectory


def require(condition, code):
    if not condition:
        raise RuntimeError(code)


def writer_child(database):
    with closing(sqlite3.connect(database, timeout=0.0)) as connection:
        try:
            connection.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError as error:
            return "busy" if error.sqlite_errorcode == sqlite3.SQLITE_BUSY else "other"
        connection.rollback()
        return "available"


def child_result(database):
    result = subprocess.run(
        [sys.executable, "-I", "-B", __file__, "--writer", str(database)],
        check=True, capture_output=True, text=True, timeout=5,
    )
    return result.stdout.strip()


def probe():
    with TemporaryDirectory(prefix="megalodon-sqlite-compat-") as temporary:
        database = Path(temporary) / "synthetic.sqlite3"
        with closing(sqlite3.connect(database)) as connection:
            row = connection.execute("PRAGMA journal_mode=WAL").fetchone()
            require(row == ("wal",), "WAL_MODE")
            connection.execute("CREATE TABLE input (value TEXT NOT NULL)")
            connection.execute("INSERT INTO input VALUES (:value)", {"value": "synthetic"})
            connection.commit()
            require(connection.execute("SELECT value FROM input").fetchone() == ("synthetic",),
                    "NAMED_BINDING_READBACK")
            try:
                connection.execute("SELECT :value", ("synthetic",))
            except sqlite3.ProgrammingError:
                sequence_rejected = True
            else:
                sequence_rejected = False
            require(sequence_rejected == (sys.version_info[:2] >= (3, 14)), "NAMED_BINDING_CONTROL")

            connection.execute("BEGIN IMMEDIATE")
            require(child_result(database) == "busy", "WAL_WRITER_LOCK")
            connection.rollback()
            require(child_result(database) == "available", "WAL_WRITER_UNLOCK")

            options = [option for (option,) in connection.execute("PRAGMA compile_options")]
            with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as reader:
                require(reader.execute("SELECT count(*) FROM input").fetchone() == (1,), "URI_READONLY_READ")
                try:
                    reader.execute("DELETE FROM input")
                except sqlite3.OperationalError as error:
                    require(error.sqlite_errorcode == sqlite3.SQLITE_READONLY, "URI_READONLY_ERROR")
                else:
                    raise RuntimeError("URI_READONLY_WRITE")

    return {
        "python": platform.python_version(),
        "implementation": sys.implementation.name,
        "soabi": sysconfig.get_config_var("SOABI"),
        "arch": platform.machine(),
        "kernel": platform.release(),
        "libc": os.confstr("CS_GNU_LIBC_VERSION"),
        "sqlite": sqlite3.sqlite_version,
        "sqlite_threadsafety": sqlite3.threadsafety,
        "sqlite_compile_options": sorted(options),
        "named_sequence_rejected": sequence_rejected,
        "wal_writer_lock": "busy_then_available",
        "readonly_uri": "read_then_write_refused",
    }


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--writer":
        print(writer_child(sys.argv[2]))
    elif len(sys.argv) == 1:
        print(json.dumps(probe(), sort_keys=True))
    else:
        raise SystemExit("usage: probe_python_compatibility.py")
