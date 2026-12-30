"""Explicit session versions only. Offline producer qualification is separate."""

SESSION_VERSIONS = ("8.0.10", "8.0.12")
SESSION_PRODUCERS = tuple(f"Zeek {version}, unqualified producer (#445)" for version in SESSION_VERSIONS)
