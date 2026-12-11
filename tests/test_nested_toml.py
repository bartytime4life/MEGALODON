"""TOML nested past Python's limit, or holding a number longer than Python reads, is refused as invalid, not a
traceback.

Python's TOML reader recurses: arrays or inline tables nested about 500 deep raise RecursionError, which is not
a TOMLDecodeError or a ValueError, so a reader that catches only those ended with a traceback. A whole number past
4300 digits raises a plain ValueError (Python will not turn it into an int), which is not a TOMLDecodeError either.
Commands given such a settings file are in test_exit_codes.py.
"""
from __future__ import annotations

import pytest

from megalodon import (companion_automation, config, dashboard_commands, enforcement, local_install,
                       response_engine, tamper)

DEEP = "x = " + "[" * 2000 + "]" * 2000 + "\n"
LONG = "x = " + "1" * 5000 + "\n"


@pytest.fixture(params=[DEEP, LONG], ids=["nested", "long-number"])
def document(request):
    return request.param


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o600)
    return path


def test_the_deep_document_is_past_pythons_limit():
    import tomllib
    with pytest.raises(RecursionError):
        tomllib.loads(DEEP)


def test_the_long_number_is_past_pythons_limit_and_is_no_toml_error():
    import tomllib
    with pytest.raises(ValueError) as caught:
        tomllib.loads(LONG)
    assert not isinstance(caught.value, tomllib.TOMLDecodeError)


def test_a_settings_file_is_a_settings_error(tmp_path, document):
    with pytest.raises(config.ValidationError, match="is not valid TOML"):
        config.load_settings(_write(tmp_path / "settings.toml", document))


def test_an_enforcement_policy_is_refused(tmp_path, document):
    with pytest.raises(enforcement.EnforcementError, match="is not valid TOML"):
        enforcement.load_policy(_write(tmp_path / "enforcement.toml", document))


def test_a_response_policy_is_refused(tmp_path, document):
    with pytest.raises(response_engine.ResponseError, match="is not valid TOML"):
        response_engine.load_policy(_write(tmp_path / "response.toml", document))


def test_a_companion_configuration_is_refused(tmp_path):
    # Nested only: its reader raises ValueError, its error, for a number longer than Python reads as it is.
    with pytest.raises(ValueError, match="companion configuration is not valid TOML"):
        companion_automation.load_config(_write(tmp_path / "companions.toml", DEEP))


def test_a_reviewed_source_pyproject_is_refused(tmp_path, document):
    checkout = tmp_path / "checkout"
    (checkout / "megalodon").mkdir(parents=True)
    (checkout / "megalodon" / "__init__.py").write_text("")
    _write(checkout / "pyproject.toml", document)
    with pytest.raises(local_install.InstallError, match="the source pyproject is invalid"):
        local_install._validated_source(checkout)


def test_a_checkout_pyproject_offers_no_source_reinstall(tmp_path, monkeypatch, document):
    checkout = tmp_path / "checkout"
    _write(checkout / "pyproject.toml", document)
    monkeypatch.setattr(dashboard_commands, "__file__", str(checkout / "megalodon" / "dashboard_commands.py"))
    assert dashboard_commands._source_checkout() is None


def test_tamper_reads_no_alert_destinations_from_it(tmp_path, document):
    assert tamper._alert_secrets(_write(tmp_path / "megalodon" / "settings.toml", document).parent) == {}
