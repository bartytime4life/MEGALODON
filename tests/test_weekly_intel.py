"""Weekly exports consume projected counts, never text or row identities."""

import shutil
import subprocess

import pytest

from megalodon.dashboard_assets import DASHBOARD_JS, INDEX_HTML
from megalodon.dashboard_weekly_intel import WEEK_JS


def test_review_and_story_windows_stay_separate():
    node = shutil.which('node')
    if not node:
        pytest.skip('Node.js is needed to check the local digest')
    program = r"""
const assert=require('node:assert/strict');
const now=Date.parse('2026-12-16T09:00:00Z');
const row={id:'local-only',source_start:'2026-12-10T00:00:00.000000Z',end:'2026-12-10T01:00:00Z',
  feedback:null,analysis:{text:'local-only'},device:'local-only',facts:'local-only'};
const data={schema:'megalodon-intelligence-v1',token:'local-only',gaps:['local-only'],enabled:false,
  truncated:true,reviews:[row,{...row,id:'feedback',feedback:'Expected activity'},
    {...row,id:'prior',source_start:'2026-12-09T23:59:59.999999Z'}]};
const r=weeklyReviewTotals(data,now);
assert.equal(r.days.length,7);
assert.deepEqual(r.days.map(d=>d.reviews),[2,null,null,null,null,null,null]);
assert.equal(r.pending,1);assert.equal(r.returned,2);assert.equal(r.earlier,1);
assert.equal(r.truncated,true);assert.equal(r.learning,false);assert.equal(r.gapMessages,1);
assert(!JSON.stringify(r).includes('local-only'));
for(const fields of [{feedback:'new'}, {source_start:'2026-02-29T00:00:00Z'},
   {source_start:'2026-12-10T01:00:01Z'},{end:'2026-12-16T09:00:01Z'},{id:''}]){
  assert.equal(weeklyReviewTotals({...data,reviews:[{...row,...fields}]},now),null);
}
for(const reviews of [Array(65).fill(row),[row,row],[null],null]){
  assert.equal(weeklyReviewTotals({...data,reviews},now),null);
}
assert.equal(weeklyReviewTotals({...data,error:'stale'},now),null);
assert.equal(weeklyReviewTotals(null,now),null);
const t={start:now/1000-167*3600,end:now/1000,flows:5,names:2,changes:1,gaps:2};
assert.deepEqual(weeklyStoryTotals(t,now),t);
for(const delta of [{extra:1},{names:-1},{flows:1.2},{end:t.end+1},{start:t.start-3600}])
  assert.equal(weeklyStoryTotals({...t,...delta},now),null);
assert.equal(weeklyStoryTotals(t,now+300000),null);
assert.equal(weeklyStoryTotals(null,now),null);
"""
    subprocess.run([node, '-'], input=WEEK_JS+program, text=True, check=True, timeout=15)


def test_digest_uses_the_existing_reader_and_resets_on_error():
    assert 'weeklyIntelUpdate(patterns)' in DASHBOARD_JS
    assert 'weeklyIntelUpdate(null)' in DASHBOARD_JS
    assert INDEX_HTML.count('id="weekly-intel"') == 1
    assert 'id="week-save" disabled' in INDEX_HTML
    # The legacy pattern list is inert and hidden; link the active Findings workbench.
    assert 'id="weekly-intel"' in INDEX_HTML and 'href="#pattern-reviews-title"' not in INDEX_HTML
    assert 'href="#room-findings-title">Review activity' in INDEX_HTML.split('id="weekly-intel"', 1)[1]
    for fragment in ('fetch(', 'localStorage', 'innerHTML', 'setInterval', 'row.analysis', 'row.device'):
        assert fragment not in WEEK_JS
