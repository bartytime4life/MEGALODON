"""The receipt viewer consumes only bounded metadata and cannot make a request."""

import json
import shutil
import subprocess

import pytest

from megalodon import role_uses
from megalodon.dashboard_ai_security import SECURITY_CSS, SECURITY_JS, SECURITY_PANEL, _release_check
from megalodon.dashboard_assets import DASHBOARD_CSS, DASHBOARD_JS, INDEX_HTML


def test_assembled_viewer_embeds_only_a_fixed_held_receipt(monkeypatch):
    answer = role_uses.answer("manual", "model files", {})
    receipt = answer["activity_receipt"]
    assert receipt["reason"] == "OWNER_MODEL_BINDING_NOT_RECORDED"
    assert receipt["generation_attempted"] is receipt["request_sent"] is False
    assert json.dumps(receipt, sort_keys=True) in SECURITY_JS
    assert answer["written"] not in SECURITY_JS
    assert INDEX_HTML.count(SECURITY_PANEL) == 1
    assert DASHBOARD_CSS.count(SECURITY_CSS) == DASHBOARD_JS.count(SECURITY_JS) == 1
    for forbidden in ("fetch(", "XMLHttpRequest", "innerHTML", "localStorage", "sessionStorage",
                      "navigator.", "setInterval(", "setTimeout(", "/api/"):
        assert forbidden not in SECURITY_JS

    def fixed(use, subject, roles):
        assert (use, subject, roles) == ("manual", "model files", {})
        return answer

    monkeypatch.setattr(role_uses, "answer", fixed)
    assert _release_check() == receipt


def test_viewer_decisions_and_pending_reads():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required for the receipt viewer harness")
    fixtures = [role_uses.answer(use, subject, {})["activity_receipt"] for use, subject in (
        ("manual", "model files"), ("manual", "zzzzqqqq"), ("label", "green"), ("technique", "PORT_SCAN"),
        ("report", dict(section="findings", counts=dict(CRITICAL=0, HIGH=0, MEDIUM=1, LOW=0, INFO=2))),
    )]
    script = "const fixtures=" + json.dumps(fixtures) + ";\n" + r"""
const assert = require('node:assert/strict');
function node() {
  return {
    dataset:{}, children:[], text:'',
    get textContent(){return this.text+this.children.map(n=>n.textContent).join(' ');},
    set textContent(v){this.text=v;this.children=[];},
    setAttribute(k,v){this[k]=v;}, addEventListener(k,fn){this[k]=fn;},
    append(n){this.children.push(n);}, replaceChildren(...nodes){this.text='';this.children=nodes;}
  };
}
const nodes={}, get=id=>nodes[id]??=node(), el=id=>get('ais-'+id);
const file=el('file'), steps=el('steps'), status=el('status'), detail=el('detail'), win=node();
file.type='file';
require('node:vm').runInNewContext(require('node:fs').readFileSync(0,'utf8'), {
  document:{getElementById:get,createElement:node},window:win,TextDecoder
});
function pick(f){file.files=[f];return file.change();}
function raw(bytes){return pick({size:bytes.length,arrayBuffer:async()=>bytes});}
function load(r){return raw(Buffer.from(JSON.stringify(r)));}
function empty(){
  assert.equal(steps.children.length,0);
  assert.equal(detail.textContent,'');
  assert.equal(detail.hidden,true);
  assert.doesNotMatch(status.textContent,/private|Imported|ANSWER|DENY/);
}
function pending(){
  let finish;
  const bytes=Buffer.from(JSON.stringify(fixtures[0]));
  const read=pick({size:bytes.length,arrayBuffer:()=>new Promise(resolve=>{finish=()=>resolve(bytes);})});
  empty();
  return ()=>{finish();return read;};
}
(async()=>{
  assert.match(status.textContent,/Release check.*General AI is paused/);
  assert.match(steps.textContent,/No attempt.*No send.*Not read/);
  el('timeout').click();
  assert.match(status.textContent,/Simulated activity.*ERROR/);
  assert.match(steps.textContent,/Written.*Unknown.*Unknown.*Not run/);
  el('rejected').click();
  assert.match(steps.textContent,/Complete.*Rejected/);
  steps.children[6].click();
  assert.match(detail.textContent,/No host action/);
  assert.equal(el('order').children.length,0);
  for(const r of fixtures){
    await load(r);
    assert.match(status.textContent,/Imported receipt.*Unverified origin/);
    assert.ok(status.textContent.includes(r.reason));
    assert.equal(steps.children.length,7);
  }
  assert.equal(el('order').children.length,fixtures.length);
  assert.equal(el('totals').children.length,4);
  const held=fixtures[0];
  const accepted={...held,role_authorized:true,generation_attempted:true,request_sent:true,
    communication_confirmed:true,response_received:true,reply_validation:'accepted',decision:'ANSWER',reason:null};
  await load(accepted);
  assert.match(status.textContent,/Unverified origin.*ANSWER/);
  await load({...accepted,request_sent:null,communication_confirmed:null,response_received:null,role_authorized:null});
  assert.match(steps.textContent,/Unknown.*Attempted.*Unknown.*Unknown.*Unknown.*Accepted/);
  assert.match(el('order').children[0].textContent,/ANSWER/);
  const count=el('order').children.length;
  for(const patch of [{role:'explain'},{schema:'private'},{prompt:'private'},{action_state:'applied'},
      {action_verified:true},{grants_authority:true},{role_authorized:1},{decision:'ERROR'},
      {reply_validation:'accepted'},{reason:'private'},{request_sent:null},{use:'__proto__'}]){
    await load({...held,...patch});empty();
  }
  await load({...accepted,communication_confirmed:false});empty();
  await load({activity_receipt:held});empty();
  await raw(Buffer.from('{"reason":"private",'+JSON.stringify(held).slice(1)));empty();
  await raw(Buffer.from([255]));empty();
  let read=false;
  await pick({size:2049,arrayBuffer(){read=true;}});
  assert.equal(read,false);empty();
  assert.equal(el('order').children.length,count);
  assert.doesNotMatch(el('history').textContent+el('order').textContent,/private|OWNER_MODEL/);
  for(let i=0;i<13;i++)await load(held);
  assert.equal(el('order').children.length,12);
  assert.match(el('totals').textContent,/DENY 12 of 12/);
  let done=pending();
  await load(accepted);await done();
  assert.match(status.textContent,/ANSWER/);
  done=pending();el('clear').click();await done();empty();
  assert.equal(el('order').children.length,0);
  assert.equal(el('history').hidden,true);
  done=pending();el('timeout').click();await done();
  assert.match(status.textContent,/Simulated activity/);
  await load(accepted);
  done=pending();win.pagehide();await done();empty();
  assert.equal(el('order').children.length,0);
  assert.equal(el('totals').children.length,0);
  el('release').click();assert.match(status.textContent,/Release check/);
})().catch(error=>{console.error(error);process.exitCode=1;});
"""
    result = subprocess.run([node, "-e", script], input=SECURITY_JS, text=True,
                            capture_output=True, timeout=15, check=False)
    assert result.returncode == 0, result.stderr
