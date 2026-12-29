"""Offline access log projections. Only server-side peer fields establish addresses."""
from datetime import datetime, timezone
import json
import re


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _stamp(text):
    if not isinstance(text, str) or len(text) > 48:
        raise ValueError
    when = datetime.fromisoformat(text)
    if when.tzinfo is None:
        raise ValueError
    return when.astimezone(timezone.utc)


def _json(text):
    obj = json.loads(text, object_pairs_hook=_unique)
    if not isinstance(obj, dict):
        raise ValueError
    if "request" in obj and isinstance(obj["request"], dict):
        req = obj["request"]
        if type(obj["ts"]) not in (int, float):
            raise ValueError
        return ("caddy-json", datetime.fromtimestamp(obj["ts"], timezone.utc), req["remote_ip"],
                req["method"], req["uri"], obj["status"], obj.get("size"))
    if "StartUTC" in obj:
        return ("traefik-json", _stamp(obj["StartUTC"]), obj["ClientHost"], obj["RequestMethod"],
                obj["RequestPath"], obj["DownstreamStatus"], obj.get("DownstreamContentSize"))
    return ("nginx-json", _stamp(obj["time_iso8601"]), obj["remote_addr"], obj["request_method"],
            obj["request_uri"], obj["status"], obj.get("body_bytes_sent"))


def _iis(text, fields):
    row = dict(zip(fields, text.split(), strict=True))
    return ("iis-w3c", _stamp(row["date"] + "T" + row["time"] + "Z"), row["c-ip"],
            row["cs-method"], row["cs-uri-stem"], row["sc-status"], row.get("sc-bytes"))


# HAProxy's standard field order with an explicit UTC offset in the accept date.
_HAPROXY = re.compile(
    r'^(?:[^"\r\n]{0,120}?haproxy(?:\[\d+\])?: )?(?P<ip>[a-fA-F0-9:.]+):[0-9]{1,5} '
    r'\[(?P<stamp>\d\d/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d)(?:\.\d+)? (?P<zone>[+-]\d{4})\] '
    r'\S+ \S+ \S+ (?P<status>\d{3}) (?P<size>\d+) [^"\r\n]*"(?P<method>[A-Z]+) (?P<uri>\S+) HTTP/[0-9.]+"$')


def _haproxy(text):
    match = _HAPROXY.fullmatch(text)
    if not match:
        raise ValueError
    when = datetime.strptime(match["stamp"] + match["zone"], "%d/%b/%Y:%H:%M:%S%z")
    return ("haproxy-http", when.astimezone(timezone.utc), match["ip"], match["method"],
            match["uri"], match["status"], match["size"])


def extra_request(text, fields):
    """Called only after the ordinary access log reader declines a bounded line."""
    try:
        if text.lstrip().startswith("{"):
            result = _json(text)
        elif fields and text[:1].isdigit() and text[4:5] == "-":
            result = _iis(text, fields)
        else:
            result = _haproxy(text)
        label, when, address, method, target, status, size = result
        if not re.fullmatch(r"[0-9a-fA-F.:]{2,45}", address) or not re.fullmatch("[A-Z]{1,16}", method):
            return None
        if not re.fullmatch(r"/[^\s\x00-\x1f\x7f-\x9f\ud800-\udfff]*", target):
            return None
        if not re.fullmatch("[1-5][0-9]{2}", str(status)):
            return None
        if size is not None and not re.fullmatch("[0-9]{1,15}", str(size)):
            return None
        return label, when, address, method, target, int(status), None if size is None else int(size)
    except (ValueError, KeyError, TypeError, OverflowError, OSError, RecursionError):
        return None
