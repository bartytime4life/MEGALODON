"""Background review updates retain browser-owned interaction state."""
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from megalodon import hardening_review
from megalodon.dashboard_assets import DASHBOARD_JS
from megalodon.dashboard_refresh import REVIEW_HELPERS_JS, TEXT_NODE_JS
from megalodon.dashboard_support_config import SUPPORT_CONFIG_JS


def test_review_refresh_retains_open_details_and_focus(tmp_path):
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node unavailable')
    payload = hardening_review.review(tmp_path, now=lambda: '2026-10-18T06:30:00Z')
    result = subprocess.run([node, str(Path(__file__).with_name('refresh_stability.cjs'))],
                            input=json.dumps(dict(code=SUPPORT_CONFIG_JS, payload=payload)),
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr


def test_dashboard_shares_text_node_helper():
    assert DASHBOARD_JS.count(TEXT_NODE_JS) == 1
    assert "const node=(tag,text)=>{const n=document.createElement(tag);n.textContent=text;return n;};" not in DASHBOARD_JS
    assert "element.textContent = text;" in TEXT_NODE_JS
    assert "innerHTML" not in TEXT_NODE_JS


def test_review_checks_load_once_before_their_consumers():
    assert DASHBOARD_JS.count(REVIEW_HELPERS_JS) == 1
    assert DASHBOARD_JS.index(REVIEW_HELPERS_JS) < DASHBOARD_JS.index("stamp=hudReviewStamp")
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node unavailable")
    subprocess.run([node, "-"], input=REVIEW_HELPERS_JS + r"""
const assert = require('node:assert/strict');
const text=hudReviewText, stamp=hudReviewStamp, count=hudReviewCount, keys=hudReviewKeys;
assert.ok(text('ab',2));
for (const value of ['', 'abc', 'a\n', '\x7f', null]) assert.ok(!text(value,2));
assert.ok(stamp('2026-01-02T03:04:05Z'));
for (const value of ['2026-01-02', '2026-13-02T03:04:05Z', null]) assert.ok(!stamp(value));
assert.ok(count(0) && count(Number.MAX_SAFE_INTEGER));
for (const value of [-1, 0.5, '1', 2**53]) assert.ok(!count(value));
assert.ok(keys({a:1,b:2}, ['b','a']));
for (const value of [null, [], {}, {a:1,b:2}]) assert.ok(!keys(value,['a']));
""", text=True, check=True, timeout=10)
