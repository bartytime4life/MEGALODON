"""Opening workspace over existing, validated HUD snapshots; no additional readers."""
from hashlib import sha256
from importlib.resources import files
import json

from .live_connections import SERVICE_LABELS


def night_map() -> bytes:
    """NASA Earth Observatory Black Marble 2016, 0.1° global raster. See docs/horizon.md."""
    try:
        with files('megalodon.assets').joinpath('black-marble-2016.jpg').open('rb') as source:
            data = source.read(779_638 + 1)
    except OSError:
        return b''
    if sha256(data).hexdigest() != 'd87de751a264e4f8ff69c68de5dab9606daee87a6f15ae743c93200743bd7ec1':
        return b''
    return data


HORIZON_HTML = r'''
<section id="horizon" class="hz" aria-label="Network overview" tabindex="-1" hidden>
  <div class="hz-scene">
    <div class="hz-stage">
      <canvas class="hz-earth" tabindex="0" role="img" aria-label="Approximate connection locations. Drag or use arrow keys to turn the globe."></canvas>
      <canvas class="hz-motion" aria-hidden="true"></canvas>
      <div class="hz-pins"></div>
      <div class="hz-bar">
        <div class="hz-switch" role="group" aria-label="View connections">
          <button type="button" data-hz="world" aria-pressed="true"><i data-hi="world"></i>Globe</button>
          <button type="button" data-hz="links" aria-pressed="false"><i data-hi="links"></i>Links</button>
        </div>
        <div class="hz-controls">
          <button type="button" data-hz="motion" aria-label="Pause motion" aria-describedby="live-motion-status"><i data-hi="pause"></i></button>
          <button type="button" data-hz="center" aria-label="Recenter view"><i data-hi="center"></i></button>
          <button type="button" data-hz="wide" aria-label="Expand map" aria-pressed="false"><i data-hi="wide"></i></button>
        </div>
      </div>
      <div class="hz-total">
        <div class="hz-stamp"><span></span><small data-hv="status">Waiting for a snapshot</small></div>
        <button type="button" data-hz="places"><b data-hv="count">—</b><span data-hv="noun">Connections</span></button>
        <button type="button" class="hz-break" data-hz="places"><i></i><span data-hv="mapped">Checking locations</span></button>
        <button type="button" class="hz-break" data-hz="unknown"><i></i><span data-hv="unmapped">Not yet mapped</span></button>
      </div>
      <div class="hz-nodata" hidden><b data-hv="empty"></b><span data-hv="reason"></span></div>
      <div class="hz-source">
        <span><i data-hi="pin"></i><span data-hv="origin">Exit location unavailable</span></span>
        <button type="button" data-hz="info" aria-label="About the locations and map"><i data-hi="info"></i><span>Approximate locations</span></button>
      </div>
      <details class="hz-camera">
        <summary>Camera</summary>
        <label>View<select id="live-globe-camera"><option value="follow">Follow activity</option><option value="world">World rotation</option><option value="manual">Manual view</option></select></label>
        <label>Scale<input id="live-globe-zoom" type="range" min="72" max="190" value="100" aria-label="Globe scale"></label>
        <p id="live-motion-status"></p>
        <p>Drag or use arrow keys to turn. Home resets the view.</p>
      </details>
      <div class="hz-zoom"><button type="button" data-hz="plus" aria-label="Zoom in">+</button><button type="button" data-hz="minus" aria-label="Zoom out">−</button></div>
    </div>
    <aside class="hz-side" aria-label="Assistant and places">
      <div class="hz-coach">
        <div class="hz-coachhead"><canvas width="130" height="130" aria-hidden="true"></canvas><strong>Local briefing</strong>
          <button type="button" data-hz="back" aria-label="Back to the briefing" hidden><i data-hi="back"></i></button>
          <a href="#ai-control" class="hz-ask" aria-label="Open AI command center"><i data-hi="chat"></i></a>
        </div>
        <h2 data-hv="title">Reading your network</h2>
        <p data-hv="description">The first snapshot will appear here.</p>
        <div class="hz-composition" hidden></div>
        <div class="hz-answers" hidden role="group" aria-label="About this recommendation">
          <button type="button" data-hz="proof">Evidence</button>
          <button type="button" data-hz="unknownLimit">What’s missing?</button>
        </div>
        <div class="hz-decide"><a href="#operations-title" class="hz-primary"><span data-hv="action">Live network</span><i data-hi="right"></i></a>
        <button type="button" data-hz="why">Why?</button></div>
      </div>
      <div class="hz-places">
        <div class="hz-listhead"><h3 data-hv="listTitle">Top locations</h3><button type="button" data-hz="places"><span data-hv="listAction">See all</span><i data-hi="right"></i></button></div>
        <div class="hz-rows"></div>
        <div class="hz-pages" hidden><button type="button" data-hz="prev" aria-label="Previous locations">‹</button><span data-hv="page"></span><button type="button" data-hz="next" aria-label="Next locations">›</button></div>
      </div>
      <a class="hz-daily" href="#room-reports-title"><i data-hi="book"></i>Daily briefing<i data-hi="right"></i></a>
    </aside>
  </div>
  <details class="hz-services" hidden>
    <summary><strong>Service hints</strong><span data-hv="leaders"></span><b data-hv="coverage"></b></summary>
    <p data-hv="services"></p>
    <p>Each pin shows the leading hint. A fraction shows how many connections at that location match.
      Hints come from requested TLS server names, which can be hidden or misleading.
      The optional TLS fingerprint setting is off by default. A port alone can’t identify an app.
      An Ollama hint refers to a requested Ollama domain. Local model activity stays unidentified.</p>
  </details>
  <div class="hz-pulse">
    <div class="hz-value">
      <span class="hz-pulse-title"><i data-hi="wave"></i><strong data-hv="chartName">Traffic</strong></span>
      <div><b data-hv="amount">—</b> <span data-hv="time">Waiting for readings</span></div>
      <span data-hv="difference">Five-second intervals</span>
    </div>
    <div class="hz-scope">
      <div class="hz-legend">
        <div class="hz-series"><span data-hv="rx"></span><span data-hv="tx"></span><span data-hv="other"></span></div>
        <div class="hz-actions"><button type="button" data-hz="peak" hidden>Follow peak</button>
          <button type="button" data-hz="units" aria-label="Switch to packet counts">Bytes<i data-hi="swap"></i></button></div>
      </div>
      <div class="hz-graph">
        <canvas aria-hidden="true"></canvas>
        <div role="group" aria-label="Select a five-second interval. Use arrows to move and Escape to follow peak."></div>
        <span data-hv="noChart">No usable readings in this window</span>
      </div>
      <div class="hz-axis"></div>
    </div>
    <div class="hz-sr" role="status"></div>
  </div>
  <div class="hz-bottom"><span data-hv="note">Locations are approximate, not device positions.</span><a href="#live-globe-title">Monitoring <i data-hi="down"></i></a></div>
</section>
'''


HORIZON_CSS = r'''
.hz-apps{display:none}
body:has(#horizon:not([hidden])){background:radial-gradient(ellipse at 20% 0,#0b1c2e,transparent 54%),#060d18}
.shell:has(#horizon:not([hidden])){
  padding-block:9px;gap:4px;--hz-fg:#eff6ff;--hz-muted:#aabad0;
  .topbar{display:grid;grid-template-columns:1fr max-content minmax(145px,auto);gap:7px 15px;align-items:center;margin-bottom:0}
  .brand{color:var(--hz-fg);gap:10px}
  .brand .mark{border:0;background:#74eed8;font-size:0;width:40px;height:38px;box-shadow:none;border-radius:0;
    clip-path:polygon(1% 78%,22% 62%,38% 30%,65% 0,62% 20%,67% 42%,91% 66%,70% 61%,54% 48%,44% 69%,28% 67%,23% 80%,55% 85%,100% 75%,64% 99%,35% 92%,7% 95%,22% 80%,18% 72%)}
  .brand-name{font-size:17px;font-weight:700;letter-spacing:.11em}
  .brand-subtitle{display:none}
  .hz-apps{display:inline-flex;align-items:center;justify-content:center;color:#c0d3eb;font-size:13px;min-height:44px;gap:8px;cursor:pointer;
    border:1px solid #30445a;background:#132233;padding:0 13px;border-radius:11px}
  .hz-apps:after{content:'⌄';font-size:17px;line-height:1}
  .hz-apps[aria-expanded=true]:after{transform:rotate(180deg)}
  .hz-apps[aria-expanded=false]+#app-rail{display:none}
  #app-rail{grid-column:1/-1;min-width:0;overflow:auto;margin:0;border-radius:12px}
  .section-nav{background:transparent;border:none;padding:0;gap:3px;min-width:0}
  .section-nav button{color:var(--hz-muted);font-size:14px;letter-spacing:0;font-weight:550;min-width:0}
  .section-nav button[aria-selected=true]{background:#19333e;color:#81f5e1;box-shadow:none;border-color:#31545f}
  .room-chrome{display:flex;align-items:center;flex-wrap:wrap;border-block:1px solid #1e3044;gap:2px 16px;min-width:0;padding-inline:4px;max-height:38vh}
  .room-status{display:flex;align-items:center;gap:0 16px;margin:0;flex-wrap:wrap}
  .room-status-headline{min-width:0;display:flex;background:transparent;border:0;padding:0;align-items:center;gap:9px}
  .room-status-headline span,.room-status-headline strong{margin:0;font-size:12px}
  .room-status-details{margin:0}
  .ops-range,.room-status-details{min-width:0}
  .room-status:has(.room-status-details[open]),.ops-range[open],.room-status-details[open]{width:100%}
  .room-status-details summary,.ops-range summary{font-size:12px;line-height:1.5;color:#b7c7da;cursor:pointer;padding:.7rem 0;min-height:42px}
  .ops-range summary{display:list-item}
  .room-notice{flex:1 1 230px;min-width:0;font-size:12px;line-height:1.35;margin:3px 0;color:#ffdd97}
  .room-notice:empty{display:none}
  .workspace-scroll{padding-top:6px}
  .hz{margin-bottom:8px}
  .hz .hz-scene{min-height:clamp(410px,52svh,515px)}
  .hz[data-wide=true] .hz-scene{min-height:min(83svh,940px)}
}
@media(min-width:1120px) and (min-height:680px){
 .shell:has(#horizon:not([hidden])){
  display:grid;grid-template-columns:210px minmax(0,1fr) auto minmax(190px,min(22vw,345px));column-gap:12px;
  grid-template-rows:auto auto auto minmax(0,1fr);
  .topbar{display:contents}.brand{grid-area:1/1;align-self:center}.section-nav{grid-area:1/2;align-self:center}
  .hz-apps{grid-area:1/3;align-self:center}.connection-state{grid-area:1/4;align-self:center}
  #app-rail{grid-area:2/1/3/-1}.room-chrome{grid-area:3/1/4/-1}.workspace-scroll{grid-area:4/1/5/-1}
 }
}
@media(max-width:780px){
 .shell:has(#horizon:not([hidden])){
  .topbar{grid-template-columns:minmax(0,1fr) max-content;gap:3px 8px}
  .connection-state{grid-column:1/-1;max-width:100%}
  .connection-state .connection,.connection-state>span{font-size:10px;white-space:normal;min-height:0;padding:3px}
  .connection-state .connection{max-width:50%;border-radius:5px;overflow-wrap:anywhere}
  .brand-name{font-size:15px}.brand .mark{width:32px;height:31px}
  .room-chrome{gap:0 12px;padding:4px}
  .room-status{gap:0 8px;flex:1}
  .room-status-headline{min-height:28px;max-width:none;flex-wrap:wrap;gap:3px 6px}
  .room-notice{flex:1 1 100%;order:-1}
  .ops-range{align-self:flex-end}
  .ops-range:not([open]) summary{font-size:0!important;list-style:none}
  .ops-range:not([open]) summary:before{content:"▸ Time range";font-size:12px}
  .ops-range summary,.room-status-details summary{font-size:12px!important;padding:6px 0}
  .room-status-details summary{font-size:0!important;list-style:none}
  .room-status-details summary:before{content:"▸ Status";font-size:12px}
  .room-status-details[open] summary:before{content:"▾ Status"}
  .section-nav{grid-template-columns:repeat(4,minmax(0,1fr))}
  .section-nav button{font-size:12px!important;padding:0 2px;min-height:35px}
  .hz .hz-scene{min-height:auto}
  .workspace-scroll{padding-inline:0;scrollbar-gutter:auto}
 }
}
@media(min-width:991px) and (max-height:850px){
 .hz .hz-coach{padding-block:14px}.hz-coach h2{margin:13px 0 6px;font-size:21px}
 .hz-decide{margin-top:12px}.hz .hz-row{min-height:38px}.hz .hz-daily{min-height:44px}
 .hz .hz-places{padding-block:5px}
 .hz .hz-pulse{margin-top:10px;padding-block:6px 10px}
 .hz .hz-graph{height:68px}
 .hz .hz-side{margin-block:10px}
}
.hz .hz-axis{overflow:clip}
.hz .hz-axis span{line-height:1.5}
@media(max-width:630px){
 .hz .hz-axis{overflow:visible}.hz .hz-axis span{font-size:11px}
 .hz .hz-axis span:nth-child(4n+1){grid-column:span 4;text-align:left}
 .hz .hz-axis span:not(:nth-child(4n+1)){display:none}
 .hz .hz-city{font-size:11px;max-width:116px;min-height:30px;padding:0 8px;gap:5px}
 .hz .hz-city b{font-size:11px}
 .hz .hz-legend{gap:9px}
 .hz .hz-switch button{min-height:37px}
}


.hz{--hz-fg:#f3f8ff;--hz-sub:#a5b7cb;--hz-ink:#08121f;--hz-line:#24354b;--hz-a:#65efdc;--hz-b:#ab9aff;--hz-gold:#ffd08c;
  --hz-side:clamp(320px,26vw,410px);color:var(--hz-fg);font:400 15px/1.45 Inter,"Segoe UI",Arial,sans-serif;
  font-variant-numeric:tabular-nums;letter-spacing:0;text-align:left;min-width:0;isolation:isolate}
.hz *{box-sizing:border-box;min-width:0}
.hz [hidden],.hz[hidden]{display:none!important}
.hz button,.hz a{display:inline-flex;align-items:center;justify-content:center;font:inherit;min-height:40px;
  padding:0;border:0;gap:8px;background:none;color:inherit;cursor:pointer;text-decoration:none;border-radius:8px;box-shadow:none}
.hz :is(a,button):hover{color:var(--hz-a)}
.hz :is(a,button,canvas):focus-visible{outline:3px solid #ffcd80;outline-offset:2px;z-index:6}
.hz button:disabled{opacity:.36;cursor:default}
.hz i{display:inline-flex;align-items:center;justify-content:center;flex:none;width:18px;height:18px;font-style:normal}
.hz i svg{width:100%;height:100%;display:block}
.hz-scene{position:relative;display:grid;grid-template-columns:minmax(0,1fr) var(--hz-side);min-height:410px;
  background:radial-gradient(ellipse at 42% 43%,#102844,#040c17 60%,#040b15);border:1px solid var(--hz-line);border-radius:15px;overflow:hidden}
.hz-stage{min-height:405px;position:relative;isolation:isolate}
.hz-earth,.hz-motion,.hz-pins{position:absolute;inset:0;height:100%;width:100%;display:block}
.hz-earth{touch-action:pan-y;cursor:grab;outline-offset:-5px!important}
.hz-earth:active{cursor:grabbing}.hz-motion,.hz-pins{pointer-events:none}
.hz-bar,.hz-source{position:absolute;z-index:2;inset:15px 14px auto 18px;display:flex;align-items:center;justify-content:space-between;gap:6px;pointer-events:none}
.hz-bar>*,.hz-source>*{pointer-events:auto}
.hz-switch,.hz-controls,.hz-zoom{display:flex;gap:4px}
.hz-switch,.hz-controls button,.hz-zoom{background:#0c192ad9;border:1px solid #35475e;backdrop-filter:blur(16px);border-radius:12px;color:#c0cddd}
.hz-switch{padding:4px;gap:2px}
.hz-switch button{padding:0 16px;font-weight:550;font-size:14px;min-height:37px}
.hz-switch [aria-pressed=true]{background:#194146;color:var(--hz-a);box-shadow:0 0 0 1px #38786f inset}
.hz-controls{gap:7px}.hz-controls button,.hz-zoom button{width:41px;height:41px}
.hz-camera{position:absolute;z-index:4;bottom:62px;left:20px;font-size:13px;color:#c1d9eb;background:#0c192aea;border:1px solid #344e65;border-radius:10px}
.hz-camera summary{padding:10px 13px;cursor:pointer;min-height:40px}
.hz-camera[open]{width:min(248px,85%);padding-bottom:8px;background:#0c192a}
.hz-camera label{display:flex;align-items:center;gap:8px;padding:4px 12px;justify-content:space-between}
.hz-camera :is(select,input){padding:4px;font:inherit;width:73%;min-height:40px;color:inherit;background:#132a40;accent-color:#63ebd1}
.hz-camera p{margin:4px 12px;line-height:1.45;color:#afc6d7}
.hz-camera :focus-visible{outline:2px solid #ffcd80}
.hz-zoom{flex-direction:column;position:absolute;bottom:76px;right:14px;gap:0}
.hz-zoom button{font-weight:300;font-size:22px}.hz-zoom button+button{border-top:1px solid #384b60;border-radius:0}
.hz-total{position:absolute;top:clamp(83px,22%,133px);left:30px;display:grid;justify-items:start;align-content:start;
  pointer-events:none;text-shadow:0 1px 7px #030915,0 1px 20px #030915}
.hz-total button{pointer-events:auto;text-shadow:inherit}
.hz-stamp,.hz-break{display:flex;align-items:center;gap:9px;color:#bdd1e4}
.hz-stamp small{font-size:12px;letter-spacing:.02em;font-weight:500}
.hz-stamp>span,.hz .hz-break i,.hz-series span:before,.hz-city:before{content:"";background:var(--hz-a);width:8px;height:8px;border-radius:50%;flex:none}
.hz-stamp>span{background:var(--hz-gold);box-shadow:0 0 10px #ffbd5555}
.hz[data-active=true] .hz-stamp>span{background:var(--hz-a);box-shadow:0 0 12px #65efdcaa}
.hz .hz-total button:first-of-type{display:grid;justify-items:start;gap:0;margin:13px 0 17px;text-align:left;line-height:1.12}
.hz-total b{font-size:clamp(42px,3.6vw,60px);letter-spacing:-.065em;font-weight:550;line-height:1.02}
.hz-total button:first-of-type span{font-size:clamp(17px,1.28vw,22px);margin-top:6px;letter-spacing:-.03em}
.hz .hz-break{font-size:14px;color:#d2e3f3;min-height:32px}
.hz .hz-break:last-child i{background:#91a1be}
.hz-source{top:auto;bottom:16px;left:28px;font-size:12px;color:#a9bfd2}
.hz-source>span,.hz-source button{display:flex;align-items:center;gap:6px;text-shadow:1px 1px 3px #06101e}
.hz .hz-source>span i{color:var(--hz-a)}
.hz-source>span span{max-width:min(30vw,350px);text-overflow:ellipsis;overflow:hidden;white-space:nowrap}
.hz .hz-source i{width:15px;height:15px}
.hz .hz-city{position:absolute;z-index:1;pointer-events:auto;color:#f2faff;transform:translate(-50%,-50%);min-height:34px;
  border-radius:19px;padding:0 12px 0 10px;gap:7px;font-size:13px;background:#091929eb;border:1px solid #536d88;
  box-shadow:0 3px 18px #01061273;max-width:174px;white-space:nowrap;backdrop-filter:blur(7px)}
.hz-city:before{background:var(--pin);width:7px;height:7px;box-shadow:0 0 9px var(--pin)}
.hz .hz-city span{text-overflow:ellipsis;overflow:hidden}
.hz .hz-city:has(small){border-radius:12px;padding-block:5px}
.hz .hz-city b{flex:none}
.hz .hz-caption{display:grid;text-align:left;line-height:1.3;gap:1px}
.hz-caption small{color:#aec3da;font-size:12px;overflow:hidden;text-overflow:ellipsis}
.hz-caption small.hz-hint{color:var(--pin);font-weight:600}
.hz-services{margin-top:8px;color:#bfd0e2;background:#0c192a;border:1px solid var(--hz-line);border-radius:12px;font-size:13px}
.hz-services summary{display:flex;align-items:center;gap:14px;cursor:pointer;min-height:42px;padding:6px 16px}
.hz-services summary:after{content:'⌄';color:var(--hz-a);font-size:17px}
.hz-services[open] summary:after{transform:rotate(180deg)}
.hz-services summary span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;flex:1}
.hz-services strong,.hz-services b{flex:none;font-weight:550;color:var(--hz-fg)}
.hz-services b{color:var(--hz-a)}
.hz-services p{margin:0 16px 10px;font:inherit;color:inherit}
.hz-services p:first-of-type{color:var(--hz-fg)}
@media(max-width:630px){
 .hz .hz-city:has(small){max-width:138px;padding-inline:7px;gap:4px}
 .hz-caption small{font-size:11px}.hz-services summary{gap:6px;padding-inline:10px}
 .hz-services summary span{display:none}.hz-services summary b{margin-left:auto}
}
.hz-city b{font-size:12px;color:var(--pin);font-weight:650}
.hz .hz-city[aria-pressed=true],.hz .hz-city:hover{color:#fff;border-color:var(--pin);background:#113042}
.hz-nodata{position:absolute;left:50%;top:55%;transform:translate(-50%,-50%);width:min(70%,360px);padding:17px;border-radius:14px;display:grid;gap:5px;
  text-align:center;font-size:14px;background:#071523e8;border:1px solid #2c455e;color:#bacfe0;pointer-events:none}
.hz-nodata b{color:#fff;font-size:17px}
.hz-side{display:flex;flex-direction:column;margin:10px 10px 10px 0;gap:0;align-self:stretch;border:1px solid #2f415a;border-radius:16px;overflow:hidden;
  background:radial-gradient(ellipse at 98% 0%,#25254b99,transparent 51%),linear-gradient(140deg,#122238f7,#0b1524fa 65%);box-shadow:0 10px 32px #02091554}
.hz-coach,.hz-places{padding:13px 17px}
.hz-coach{position:relative}
.hz-coachhead,.hz-listhead,.hz-decide,.hz-actions,.hz-pages,.hz-series,.hz-legend,.hz-pulse-title,.hz-bottom{display:flex;align-items:center;gap:9px}
.hz-coachhead{color:#c3d0ff;font-size:14px;letter-spacing:.01em}
.hz-coachhead canvas{width:51px;height:51px;margin:-6px 0 -6px -5px}
.hz-coachhead strong{margin-right:auto;font-weight:600}
.hz .hz-coachhead :is(button,a){width:38px;min-height:38px;color:#c9d9e9;border:1px solid #3d4d68;border-radius:11px}
.hz .hz-coachhead :is(button,a):hover{border-color:var(--hz-a);color:var(--hz-a)}
.hz-coach h2{color:#f8fbff;font:600 clamp(19px,1.4vw,23px)/1.16 Inter,"Segoe UI",Arial,sans-serif;letter-spacing:-.035em;margin:10px 0 7px;text-wrap:balance;overflow-wrap:anywhere}
.hz-coach p{font-size:14.5px;color:#bccce0;line-height:1.48;margin:0;overflow-wrap:anywhere}
.hz-decide{margin-top:12px;gap:13px}
.hz-answers{display:flex;gap:6px;margin-top:10px;flex-wrap:wrap}
.hz-answers button{font-size:13px;padding:0 10px;background:#162e41;color:#bcd6ee}
.hz-answers button[aria-pressed=true]{color:#82f2df;border:1px solid #5bdccb}
.hz .hz-primary{background:#76efd9;min-height:44px;padding:0 16px;color:#05201f;font-weight:650;font-size:14px;line-height:1.2;text-align:left;flex:1;justify-content:space-between;gap:6px;border-radius:11px}
.hz .hz-primary:hover{background:#9dfcea;color:#061922}
.hz .hz-decide button{font-size:14px;color:#b5c6dc;padding:0 6px}
.hz-composition{margin-top:12px;display:flex;height:8px;gap:3px;overflow:hidden;border-radius:5px}
.hz-composition span{background:var(--hz-a)}.hz-composition span+span{background:var(--hz-b)}
.hz-places{border-top:1px solid #26384e;flex:1;display:flex;flex-direction:column;padding-block:4px}
.hz-listhead,.hz-pages,.hz-legend,.hz-bottom{justify-content:space-between}
.hz-listhead h3{font-size:15px;letter-spacing:-.01em;font-weight:550;margin:0;color:var(--hz-fg)}
.hz .hz-listhead button{font-size:13px;color:var(--hz-a);gap:5px}
.hz-listhead button i{width:15px}
.hz-rows{display:grid;align-content:start;flex:1;gap:1px}
.hz .hz-row{display:grid;position:relative;grid-template-columns:10px minmax(0,1fr) minmax(54px,29%) auto;gap:11px;
  align-items:center;text-align:left;justify-content:start;min-height:43px;width:100%;font-size:14px;padding-inline:2px}
.hz-row span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.hz .hz-row i{width:8px;height:8px;border-radius:50%;background:var(--pin)}
.hz .hz-row b{font-size:14px;min-width:20px;text-align:right;font-weight:600}
.hz-row em{display:block;border-radius:5px;background:#26364a;height:5px}
.hz-row em span{display:block;height:100%;background:var(--pin);border-radius:5px}
.hz-row[aria-pressed=true]{color:var(--hz-a)}
.hz .hz-row:hover{background:#162839}
.hz .hz-pages button{width:40px;font-size:22px;border:1px solid var(--hz-line)}
.hz-pages{font-size:13px;color:#b9cce2}
.hz .hz-daily{border-top:1px solid var(--hz-line);padding:0 22px;justify-content:flex-start;color:#ddedff;min-height:44px;font-size:14px;gap:10px;border-radius:0}
.hz-daily i{color:#87bafc}.hz-daily i:last-child{margin-left:auto;color:#9cabc1}
.hz-pulse{display:grid;grid-template-columns:minmax(240px,23%) 1fr;align-items:center;gap:26px;padding:11px 24px 16px;
  border:1px solid var(--hz-line);background:linear-gradient(106deg,#0d1d2d,#0b1422 65%);border-radius:17px;margin-top:14px}
.hz-value{border-right:1px solid #253a4c;display:grid;gap:9px;align-content:center;min-height:129px;padding-right:18px}
.hz-value>div{display:flex;align-items:baseline;gap:10px;flex-wrap:wrap}
.hz-value b{font-size:clamp(25px,2.15vw,34px);letter-spacing:-.035em;line-height:1.15;font-weight:550}
.hz-value [data-hv=time],.hz-value [data-hv=difference]{font-size:13px;color:var(--hz-sub)}
.hz-pulse-title{font-size:15px;color:#e0edfa}.hz-pulse-title i{color:var(--hz-a)}
.hz-series{column-gap:21px;flex-wrap:wrap;font-size:13px;row-gap:3px}
.hz-series span{display:inline-flex;align-items:center;gap:6px}
.hz-series span:before{width:7px;height:7px}.hz-series span:nth-child(2):before{background:var(--hz-b)}
.hz-series span:nth-child(3):before{background:var(--hz-gold)}
.hz-actions{flex:none}
.hz-actions button{font-size:13px;color:#c6d5e8}
.hz-actions [data-hz=units]{border:1px solid #31455a;padding:0 11px;min-height:35px}
.hz-actions [data-hz=peak]{color:var(--hz-a)}
.hz-graph{position:relative;margin:7px 0;height:85px}
.hz-graph canvas,.hz-graph>div{width:100%;height:100%;position:absolute;inset:0}
.hz-graph>div,.hz-axis{display:grid;grid-template-columns:repeat(12,minmax(0,1fr))}
.hz-graph>div button{height:100%;border-radius:4px}
.hz-graph>div button:hover{background:#86baff14}
.hz-graph>span{display:grid;height:100%;align-items:center;text-align:center;font-size:14px;color:var(--hz-sub)}
.hz-axis span{text-align:center;color:var(--hz-sub);font-size:12px;white-space:nowrap}
.hz-bottom{color:var(--hz-sub);padding:0 6px;font-size:12px;line-height:1.4}
.hz-bottom a{color:#bcd4ea;font-size:13px;flex:none}.hz-bottom i{width:15px}
.hz-sr{position:absolute;width:1px;height:1px;clip-path:inset(50%);overflow:hidden}
.hz[data-wide=true] .hz-scene{grid-template-columns:1fr;min-height:min(86vh,1100px)}
.hz[data-wide=true] .hz-side,.hz[data-wide=true] .hz-pulse{display:none}
@media(max-width:1199px){
 .hz{--hz-side:309px}.hz-coach,.hz-places{padding-inline:16px}.hz-total{left:19px}.hz-bar,.hz-source{left:16px}
 .hz-total b{font-size:49px}.hz .hz-break{font-size:13px}
 .hz .hz-primary{font-size:13px}.hz-pulse{gap:16px;padding-inline:16px}
}
@media(max-width:990px){
 .hz-scene{grid-template-columns:1fr}.hz-stage{height:clamp(360px,52vw,470px);min-height:0}
 .hz-side{margin:0 12px 12px;display:grid;grid-template-columns:1fr 1fr}
 .hz-coach{grid-row:1/3}.hz-places,.hz .hz-daily{border-left:1px solid var(--hz-line);border-top:0}
 .hz .hz-daily{min-height:44px;border-top:1px solid var(--hz-line)}
 .hz .hz-row{min-height:36px}.hz-legend{align-items:start}.hz-series{gap:6px 12px}
 .hz-value{border-right:0;border-bottom:1px solid var(--hz-line);min-height:auto;padding-bottom:13px;display:flex;align-items:center;gap:16px;flex-wrap:wrap}
 .hz-pulse{grid-template-columns:1fr;gap:10px;padding-top:16px}.hz-axis span:nth-child(2n){visibility:hidden}
 .hz[data-wide=true] .hz-stage{height:80svh}
}
@media(max-width:630px){
 .hz-scene{border-radius:14px}.hz-stage{height:clamp(365px,99vw,445px)}
 .hz-bar{left:10px;top:10px;right:10px}.hz .hz-controls{gap:4px}
 .hz .hz-controls button{width:35px;height:37px;min-height:36px;border-radius:9px}.hz .hz-switch{padding:2px;gap:1px}
 .hz .hz-switch button{padding:0 9px;font-size:13px;gap:6px;min-height:35px}
 .hz-camera{left:10px;bottom:48px}.hz-zoom{right:10px;bottom:48px}.hz-zoom button{width:34px;height:36px;min-height:36px}
 .hz-total{top:61px;left:15px;display:flex;align-items:center;gap:5px 12px;flex-wrap:wrap;width:calc(100% - 30px)}
 .hz-total .hz-stamp{flex-basis:100%}
 .hz-total .hz-stamp small{font-size:11px}
 .hz .hz-total button:first-of-type{margin:0;display:flex;align-items:baseline;gap:6px}
 .hz-total b{font-size:27px}.hz-total button:first-of-type span{font-size:15px;margin:0}
 .hz .hz-break{font-size:12px;gap:5px}.hz .hz-break i{width:6px;height:6px}
 .hz .hz-break:last-child{display:none}
 .hz-side{grid-template-columns:1fr;margin:0 7px 7px;border-radius:12px}
 .hz-coach{grid-row:auto;padding:16px}.hz-coach h2{margin-top:11px;font-size:21px}.hz-coach p{font-size:14px}
 .hz-places{border-top:1px solid var(--hz-line);border-left:0}.hz .hz-row{min-height:43px}
 .hz-source{bottom:2px;left:13px;right:12px;font-size:11px}.hz-source button span{display:none}
 .hz-source>span span{max-width:66vw}.hz .hz-source button{width:37px}
 .hz-pulse{padding:14px 12px}.hz-value{gap:4px 12px;padding-right:0}.hz-value b{font-size:22px}
 .hz-value [data-hv=difference]{width:100%}.hz-value [data-hv=time]{font-size:12px}
 .hz-series{font-size:12px}.hz-axis span:nth-child(3),.hz-axis span:nth-child(7),.hz-axis span:nth-child(11){visibility:hidden}
 .hz-axis span:nth-child(1){text-align:left}.hz-legend{flex-wrap:wrap;gap:5px}
 .hz-actions{width:100%;justify-content:flex-end}.hz .hz-actions button{min-height:37px}
 .hz-bottom{padding:4px 2px;gap:15px}
 .hz-nodata{top:60%;font-size:13px}
}
@media(max-width:369px){.hz-switch i{display:none}.hz-controls button{width:34px}.hz-stamp small{font-size:11px}.hz .hz-zoom{display:none}}
@media print{.hz{display:none!important}}
'''


HORIZON_FACTORY = r'''
// Only the fixed vocabulary from the backend can be displayed as a TLS hint.
const horizonServiceLabels=new Set(__SERVICE_LABELS__);
function horizonService(f,p){
  if((p.recording_mode!==undefined&&p.recording_mode!=='packet_metadata')||
     f.a.local===f.b.local||!['TCP','UDP'].includes(f.protocol)||!f.a.port||!f.b.port||
     !(f.a.local?f.a_to_b:f.b_to_a).packets||!horizonServiceLabels.has(f.service_hint))return null;
  return f.service_hint;
}
function horizonBreakdown(counts,total){
  const entries=Array.from(counts).sort(([a,x],[b,y])=>y-x||a.localeCompare(b));
  const matched=entries.reduce((sum,[,n])=>sum+n,0);
  const parts=entries.map(([name,n])=>name+' '+n);
  const leaders=parts.slice(0,3).join(' · ');
  if(total>matched)parts.push('Unknown '+(total-matched));
  const top=entries[0];
  return {matched,leaders,detail:parts.join(' · '),
    caption:top?top[0]+(top[1]===total?'':' '+top[1]+'/'+total):''};
}
// Group by location, never by service. A connection needs exactly one local end.
function horizonPlaces(p, directions){
  const places=new Map(), anchor=p.geography.anchor;
  const services=new Map(),unplaced=new Map();
  const add=(counts,name)=>{if(name)counts.set(name,(counts.get(name)||0)+1);};
  let placed=0;
  for(const f of p.connections){
    const hint=horizonService(f,p),remote=f.a.local?f.b:f.a;
    add(services,hint);
    const peer=remote.location;
    if(!anchor||f.a.local===f.b.local||!peer){add(unplaced,hint);continue;}
    const key=[peer.latitude,peer.longitude,peer.label].join('|');
    if(!places.has(key))places.set(key,{key,lat:peer.latitude,lon:peer.longitude,name:peer.label.split(',')[0].trim()||peer.country||'Approximate location',
      label:peer.label,count:0,rx:0,tx:0,received:false,sent:false,hints:new Map()});
    const g=places.get(key);
    add(g.hints,hint);
    const transport=(f.protocol||'Unknown')+(remote.port!==null&&remote.port!==undefined?' '+remote.port:'');
    g.transport=g.count&&g.transport!==transport?'Mixed traffic':transport;
    const inbound=f.a.local?'b_to_a':'a_to_b',outbound=f.a.local?'a_to_b':'b_to_a';
    const lanes=directions(f);
    if(lanes.includes(inbound)){
      g.received=true;g.inAt=Math.max(g.inAt||0,Date.parse(f[inbound].last_seen)||0);
    }
    if(lanes.includes(outbound)){
      g.sent=true;g.outAt=Math.max(g.outAt||0,Date.parse(f[outbound].last_seen)||0);
    }
    g.rx+=f[inbound].bytes;g.tx+=f[outbound].bytes;g.count++;placed++;
  }
  const groups=Array.from(places.values()).sort((a,b)=>b.count-a.count||a.label.localeCompare(b.label));
  const count=p.connections.length,missing=count-placed;
  for(const g of groups)g.hints=horizonBreakdown(g.hints,g.count);
  return {groups,placed,count,missing,limited:p.totals.truncated,
    hints:horizonBreakdown(services,count),unplaced:horizonBreakdown(unplaced,missing),
    origin:anchor?{lat:anchor.latitude,lon:anchor.longitude,name:anchor.label.split(',')[0]||'Exit',label:anchor.label,key:'home'}:null};
}

function createHorizon(root,loadTexture,land){
  if(!root||typeof root.querySelector!=='function'||!root.querySelector('.hz-stage'))return null;
  const $=s=>root.querySelector(s),all=s=>[...root.querySelectorAll(s)],control=s=>$('[data-hz="'+s+'"]');
  const write=(k,t)=>{const el=$('[data-hv="'+k+'"]');if(el.textContent!==t)el.textContent=t;};
  const tag=(name,s)=>{const e=document.createElement(name);if(s!==undefined)e.textContent=s;return e;};
  const art={
    world:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M2 12h20M12 2C6 7 6 17 12 22 18 17 18 7 12 2Z',
    links:'M14.5 5a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0M7 18a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0M22 18a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0M6 15l5-8m2 0 5 8m-10 3h8',
    pause:'M8 5v14M16 5v14',play:'M7 4v16l12-8Z',wide:'M4 9V4h5m6 0h5v5M4 15v5h5m6 0h5v-5',
    close:'M5 5l14 14M5 19 19 5',center:'M19.5 12a7.5 7.5 0 1 1-15 0 7.5 7.5 0 1 1 15 0M12 2v5m0 10v5M2 12h5m10 0h5',
    info:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 11v6m0-10v.2',pin:'M20 10c0 5-8 12-8 12S4 15 4 10a8 8 0 1 1 16 0M15 10a3 3 0 1 1-6 0 3 3 0 1 1 6 0',
    right:'M4 12h16m-6-6 6 6-6 6',back:'M20 12H4m6 6-6-6 6-6',down:'M12 4v16m6-6-6 6-6-6',
    book:'M4 4a2 2 0 0 1 2-2h9l5 5v13a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V4Zm10-2v6h6M8 12h8m-8 4h6',
    wave:'M2 12h4l3-9 5 18 4-12 2 3h2',swap:'M3 8h17l-4-4M21 16H4l4 4',
    chat:'M20 16a3 3 0 0 1-3 3H9l-6 3V6a3 3 0 0 1 3-3h11a3 3 0 0 1 3 3v10M8 9h7m-7 4h4'
  };
  function icon(e,k){
    const ns='http://www.w3.org/2000/svg',s=document.createElementNS(ns,'svg'),p=document.createElementNS(ns,'path');
    for(const [a,v] of Object.entries({viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','stroke-width':k==='pause'?2.6:1.7,
      'stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':'true'}))s.setAttribute(a,v);
    p.setAttribute('d',art[k]);s.append(p);e.replaceChildren(s);
  }
  all('[data-hi]').forEach(e=>icon(e,e.dataset.hi));
  {
    const glyphs=['wave','chat','links','play','book','center'];
    document.querySelectorAll('#workspace-setup .settings-overview>a').forEach((a,i)=>{
      const glyph=document.createElement('i');icon(glyph,glyphs[i]||'right');a.prepend(glyph.firstChild);
    });
  }
  const earth=$('.hz-earth'),motion=$('.hz-motion'),stage=$('.hz-stage'),chart=$('.hz-graph canvas');
  const cap=(n,a,b)=>Math.min(b,Math.max(a,n)),pi=Math.PI,rad=pi/180;
  const num=n=>Number.isSafeInteger(n)&&n>=0?n.toLocaleString():'—';
  const size=n=>{
    if(!Number.isSafeInteger(n)||n<0)return '—';
    let i=0;while(n>=1024&&i<4){n/=1024;i++;}
    return (i&&n<10?n.toFixed(1):Math.round(n))+' '+['B','KiB','MiB','GiB','TiB'][i];
  };
  const reduced=window.matchMedia('(prefers-reduced-motion: reduce)');
  const colors=['#71edda','#86bbff','#c1adff','#57d2ec','#ffbe87','#87d0ff','#8be7b0','#cdaced'];
  let model=null,live=false,stamp='',mode='world',showAll=false,page=0,focus='',advice=null,away=false;
  const camera=$('#live-globe-camera'),scale=$('#live-globe-zoom');
  let scenes=[],region=0,changed=0,lastTurn=0;
  let lat=28,lon=-53,zoom=1,wide=false,moving=!reduced.matches;
  let w=0,h=0,dpr=1,cx=0,cy=0,r=0,drag=null,active=true,disposed=false;
  let raster=null,cacheKey='',markerKey='',rowKey='',arcs=[],anim=0,paintJob=0,last=0;
  let current=null,hold=null,slot=null,usePackets=false,condition='',finger=null;
  const tile=document.createElement('canvas'),back=document.createElement('canvas');
  const circle=(c,x,y,rr,fill)=>{c.beginPath();c.arc(x,y,rr,0,pi*2);if(fill){c.fillStyle=fill;c.fill();}};
  const stroke=(c,style,width)=>{c.lineWidth=width;c.strokeStyle=style;c.stroke();};
  function context(canvas,x,y,scale){
    const a=Math.round(x*scale),b=Math.round(y*scale);
    if(canvas.width!==a||canvas.height!==b){canvas.width=a;canvas.height=b;}
    const c=canvas.getContext('2d');c.setTransform(scale,0,0,scale,0,0);c.clearRect(0,0,x,y);return c;
  }
  function aura(c,x,y,a,b,stops){
    const g=c.createRadialGradient(x,y,a,x,y,b);
    stops.forEach(([t,color])=>g.addColorStop(t,color));circle(c,x,y,b,g);
  }
  function assistant(){
    const c=$('.hz-coachhead canvas').getContext('2d');
    c.save();c.translate(65,65);
    aura(c,0,0,7,63,[[0,'#5391ff45'],[.8,'#366ff724'],[1,'#487aff00']]);
    const gradient=c.createLinearGradient(-44,-26,46,32);
    ['#53ffcb','#72dcff','#8390ff','#c197ff'].forEach((v,i)=>gradient.addColorStop(i/3,v));
    c.globalCompositeOperation='lighter';c.rotate(-.38);
    for(let j=0;j<33;j++){
      c.beginPath();
      for(let i=0;i<=112;i++){
        const a=2*pi*i/112,k=j/33*2*pi,l=43+5*Math.cos(3*a+k);
        c.lineTo(l*Math.cos(a),l*Math.sin(a)*(.7+.28*Math.cos(k))+7*Math.sin(3*a+k));
      }
      c.globalAlpha=.26;stroke(c,gradient,1.4);
    }
    c.restore();
  }
  // Inverse orthographic projection. Cache the expensive raster; a poll only redraws pins.
  function sphere(){
    if(loadTexture && typeof createImageBitmap==='function'){
      const load=loadTexture;
      loadTexture=null;
      applyTexture(load).catch(()=>{}); // Keep the land mask on failure.
    }
    const spinning=moving&&camera.value==='world';
    const n=Math.ceil(Math.min((drag?.active||spinning)?320:880,r*2*dpr));
    const key=[lat,lon,n,!!raster].join(':');
    if(key===cacheKey)return;
    cacheKey=key;tile.width=n;tile.height=n;
    const c=tile.getContext('2d'),out=c.createImageData(n,n),pixels=out.data;
    const s=Math.sin(lat*rad),q=Math.cos(lat*rad);
    for(let j=0;j<n;j++){
      const v=1-(j+.5)*2/n,t=1-v*v;
      for(let i=0;i<n;i++){
        const u=(i+.5)*2/n-1,det=t-u*u;if(det<0)continue;
        const z=Math.sqrt(det),phi=Math.asin(cap(v*q+z*s,-1,1)),theta=Math.atan2(u,q*z-s*v);
        const x=(((theta/rad+lon)%360+540)%360)*10|0,y=cap((90-phi/rad)*10|0,0,1799);
        const k=4*(j*n+i),pos=4*((y>>1)*1800+(x>>1));
        const bit=Math.floor(y/5)*720+Math.floor(x/5);
        const on=land&&(land[bit>>3]&(1<<(bit&7)));
        const l=raster?raster[pos]:0,g=raster?raster[pos+1]:0,b=raster?raster[pos+2]:0;
        const light=Math.max(0,l-26),albedo=raster?Math.max(0,Math.min(b,72)-14)+(on?9:0):(on?32:0);
        const sun=.68+.36*z+.2*v-.16*u,edge=Math.pow(1-z,4),glint=(.73+.27*v)*edge;
        pixels[k]=(3+albedo*.23)*sun+light*.95+glint*24;
        pixels[k+1]=(14+albedo*.95)*sun+Math.max(0,g-35)*1.15+glint*115;
        pixels[k+2]=(30+albedo*1.33)*sun+light*.27+glint*216;
        pixels[k+3]=255;
      }
    }
    c.putImageData(out,0,0);
  }
  function project(a){
    const d=(a.lon-lon)*rad,f=a.lat*rad,t=Math.cos(f)*Math.cos(d),z=Math.sin(f),s=Math.sin(lat*rad),q=Math.cos(lat*rad);
    return {x:cx+r*Math.cos(f)*Math.sin(d),y:cy-r*(q*z-s*t),front:z*s+q*t};
  }
  function home(){
    zoom=1;camera.value='follow';region=0;changed=performance.now();
    if(scenes.length){frameScene(scenes[0]);return;}
    if(model?.origin){
      const a=model.origin;
      const peers=model.groups;
      let x=0,y=0;
      for(const p of [a,...peers]){x+=Math.cos(p.lon*rad);y+=Math.sin(p.lon*rad);}
      lon=Math.atan2(y,x)/rad;lat=cap((a.lat+peers.reduce((s,p)=>s+p.lat,0))/(peers.length+1)+7,-70,70);
      if(project(a).front<.16){lat=a.lat;lon=a.lon;}
    }else{lat=24;lon=-38;}
    renderMap();
  }
  function frameScene(scene){
    lat=scene.latitude;lon=scene.longitude;zoom=scene.zoom;renderMap();
  }
  function manual(){camera.value='manual';renderMap();}
  function resizeZoom(value){zoom=cap(value,.72,1.9);manual();}
  camera.addEventListener('change',()=>{
    if(camera.value==='follow')home();
    lastTurn=0;renderMap();play();
  });
  scale.addEventListener('input',()=>resizeZoom(Number(scale.value)/100));
  function background(){
    scale.value=String(Math.round(zoom*100));
    const compact=w<600;
    cx=w*(compact?.5:.56);cy=h*(compact?.608:.5);
    r=Math.min(w*(compact?.445:.395),h*(compact?.325:.443))*zoom;
    const key=[w,h,dpr,mode,lat,lon,zoom,Boolean(raster),!!drag?.active,moving&&camera.value==='world'].join('|');
    if(back.key===key)return;
    back.key=key;
    const c=context(back,w,h,dpr);
    let seed=33;
    function star(){seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed/4294967296;}
    for(let j=1;j<125;j++){
      const x=w*star(),y=h*star();
      circle(c,x,y,.23+.76*(j%7)/7,j%7?'#5686b650':'#e2f8ff8a');
    }
    if(mode==='links'){
      const rr=Math.min(w*.34,h*.38);
      aura(c,cx,cy,0,rr*1.36,[[0,'#0daaa82b'],[1,'#08172500']]);
      for(const n of [.54,.8,1,1.22]){circle(c,cx,cy,rr*n);c.setLineDash([3,6]);stroke(c,'#2e6a814a',1);}
      c.setLineDash([]);return;
    }
    aura(c,cx,cy,r*.92,r*1.31,[[0,'#48dcf753'],[.25,'#2484fd2a'],[1,'#126ad000']]);
    sphere();c.drawImage(tile,cx-r,cy-r,2*r,2*r);
    const tint=c.createLinearGradient(cx-r*.69,cy-r,cx+r*.6,cy+r);
    tint.addColorStop(0,'#96fdff');tint.addColorStop(.47,'#4bb2e8');tint.addColorStop(1,'#1b497c55');
    c.shadowColor='#4ebeff';c.shadowBlur=6;circle(c,cx,cy,r);stroke(c,tint,1);c.shadowBlur=0;
    c.save();circle(c,cx,cy,r);c.clip();
    const grid=(axis,v)=>{
      c.beginPath();let visible=false;
      for(let j=-180;j<=180;j+=3){
        const p=project(axis?{lat:v,lon:j}:{lat:j/2,lon:v});
        if(p.front>0){if(visible)c.lineTo(p.x,p.y);else c.moveTo(p.x,p.y);}
        visible=p.front>0;
      }
      stroke(c,'#71c0ef28',.75);
    };
    for(let j=-60;j<=60;j+=30)grid(true,j);
    for(let j=-180;j<180;j+=30)grid(false,j);
    c.restore();
  }
  function plot(c,a,b,p){
    if(!live||(!p.sent&&!p.received))return;
    const d=Math.hypot(b.x-a.x,b.y-a.y),high=Math.min(d*.41,r*.53);
    const x=(a.x+b.x)/2+(mode==='links'?(b.y-a.y)*.095:high*.19);
    const y=(a.y+b.y)/2-(mode==='links'?(b.x-a.x)*.095:high);
    const selected=focus===p.key,hot=!focus||selected||focus==='home';
    const color=selected?'#f6fbff':p.ink;
    c.beginPath();c.moveTo(a.x,a.y);c.quadraticCurveTo(x,y,b.x,b.y);
    c.globalAlpha=hot?.94:.19;c.shadowBlur=hot?8:0;c.shadowColor=color;
    stroke(c,color,selected?2.8:hot?1.65:1.1);c.shadowBlur=0;c.globalAlpha=1;
    if(hot&&live){
      if(p.sent)arcs.push({a,b,x,y,color:'#72e7e2',reverse:false,seen:p.outAt});
      if(p.received)arcs.push({a,b,x,y,color:'#c7b0fc',reverse:true,seen:p.inAt});
    }
  }
  function bead(c,a,p){
    const home=p.key==='home',active=home||p.key===focus,rr=active?7.5:4.6;
    aura(c,a.x,a.y,0,rr*4,[[0,p.ink+'ba'],[1,p.ink+'00']]);
    circle(c,a.x,a.y,rr*1.9,p.ink+'25');stroke(c,p.ink+'bb',1);
    circle(c,a.x,a.y,rr,p.ink);stroke(c,'#f9ffff',1.5);
    if(active)circle(c,a.x,a.y,rr*.49,'#f6ffff');
  }
  function particles(t=0){
    const c=context(motion,w,h,dpr);
    if(!live)return;
    const now=Date.now();
    arcs.forEach(({a,b,x,y,color,reverse,seen},i)=>{
      const strength=cap(1-(now-seen)/15000,0,1);
      if(!strength)return;
      if(reverse){
        const phase=moving?(t/2500+i*.13)%1:.32;
        c.globalAlpha=strength*(1-phase)*.8;
        circle(c,b.x,b.y,8+phase*13);stroke(c,color,1.5);c.globalAlpha=1;
      }
      if(!moving)return;
      let u=(t/5200+i*.174)%1;
      if(reverse)u=1-u;
      for(let n=5;n>=0;n--){
        const v=cap(u+(reverse?1:-1)*n*.009,0,1),s=1-v;
        const ax=s*s*a.x+2*s*v*x+v*v*b.x,ay=s*s*a.y+2*s*v*y+v*v*b.y;
        c.globalAlpha=(1-n*.16)*(.4+.6*strength);c.shadowColor=color;c.shadowBlur=n===0?9:0;
        circle(c,ax,ay,n===0?2.45:1.55,n===0?'#fff':color);
      }
      c.globalAlpha=1;c.shadowBlur=0;
    });
  }
  function stopMotion(){cancelAnimationFrame(anim);anim=0;}
  function play(){
    if(!active||disposed||away||!moving||document.hidden||anim)return;
    const touring=()=>mode==='world'&&(camera.value==='world'||(live&&camera.value==='follow'&&scenes.length>1));
    function step(t){
      anim=0;if(!active||away||disposed||!moving||document.hidden)return;
      if(touring()&&!drag){
        if(camera.value==='world'&&t-lastTurn>110){
          lon=(lon+Math.min(180,t-lastTurn)*.003+540)%360-180;lastTurn=t;renderMap();
        }else if(camera.value==='follow'&&t-changed>16000){
          changed=t;region=(region+1)%scenes.length;frameScene(scenes[region]);
        }
      }
      if(!paintJob&&live&&arcs.length&&t-last>40){particles(t);last=t;}
      play();
    }
    if(touring()||(live&&arcs.length))anim=requestAnimationFrame(step);
  }
  function caption(p){
    const name=tag('span'),line=tag('small',p.hints.caption||p.transport);
    if(p.hints.caption)line.className='hz-hint';
    name.className='hz-caption';name.append(tag('span',p.name),line);
    return name;
  }
  function placeLabel(p){
    return p.label+' · '+num(p.count)+(p.count===1?' connection':' connections')+
      (p.hints.matched?' · TLS hints · '+p.hints.detail:' · '+p.transport+' · Service unknown');
  }
  function pin(p){
    const e=tag('button');e.type='button';e.className='hz-city';
    const home=p.key==='home';
    if(home)e.append(tag('span','Your exit'));
    else e.append(caption(p),tag('b',num(p.count)));
    e.title=home?p.label:placeLabel(p);
    e.setAttribute('aria-label',home?'Your approximate internet exit':e.title);
    e.style.setProperty('--pin',p.ink);
    e.onclick=()=>choose(p.key);
    e.dataset.place=p.key;return e;
  }
  function arrange(c,dots){
    const container=$('.hz-pins');
    const key=JSON.stringify(dots.map(d=>[d.p.key,d.p.label,d.p.count,d.p.ink,d.p.hints?.detail,d.p.transport]));
    if(markerKey!==key){
      const before=document.activeElement?.dataset?.place;
      markerKey=key;container.replaceChildren(...dots.map(d=>pin(d.p)));
      if(before&&dots.some(d=>d.p.key===before)){
        const same=[...container.children].find(e=>e.dataset.place===before);same?.focus({preventScroll:true});
      }
    }
    const small=w<600, boxes=[];
    if(!small)boxes.push([0,0,193,h*.22+202]);
    boxes.push([0,h-111,128,h]);
    dots.forEach(({at,p},i)=>{
      const label=container.children[i],home=p.key==='home';
      label.setAttribute('aria-pressed',String(focus===p.key));
      label.hidden=false;
      const sw=label.offsetWidth||90,sh=label.offsetHeight||35;
      let picked=null;
      for(const [dx,dy] of (home?[[0,-1],[-1,0],[0,1],[1,0]]:
        [[at.x>cx?1:-1,0],[0,-1],[0,1],[at.x>cx?-1:1,0],[1,-1],[-1,1]])){
        const x=at.x+dx*(sw/2+15),y=at.y+dy*(sh/2+(home?24:16));
        const b=[x-sw/2,y-sh/2,x+sw/2,y+sh/2];
        if(b[0]<5||b[2]>w-5||b[1]<(small?120:79)||b[3]>h-(small?40:55)||(b[2]>w-60&&b[3]>h-171))continue;
        if(boxes.some(z=>b[0]<z[2]+5&&b[2]>z[0]-5&&b[1]<z[3]+5&&b[3]>z[1]-5))continue;
        if(dots.some(d=>d.p!==p&&d.at.x>b[0]-7&&d.at.x<b[2]+7&&d.at.y>b[1]-7&&d.at.y<b[3]+7))continue;
        picked=[x,y];boxes.push(b);break;
      }
      if(!picked){label.hidden=true;return;}
      label.style.left=picked[0]+'px';label.style.top=picked[1]+'px';
      c.beginPath();c.moveTo(at.x,at.y);c.lineTo(...picked);stroke(c,p.ink+'99',1);
    });
  }
  function renderMap(){
    if(disposed||paintJob||!active||away||document.hidden)return;
    paintJob=requestAnimationFrame(()=>{
      paintJob=0;if(disposed||away||!active||document.hidden)return;
      w=stage.clientWidth;h=stage.clientHeight;
      if(!w||!h)return;
      dpr=Math.min(cap(window.devicePixelRatio||1,1,2),2600/w,1800/h);
      background();
      const c=context(earth,w,h,dpr);
      c.drawImage(back,0,0,w,h);arcs=[];
      const dots=[],center=model?.origin;
      let shown=0;
      if(center){
        const from=mode==='links'?{x:cx,y:cy,front:1}:project(center);
        const top=model.groups.slice(0,mode==='world'?30:12);
        const picked=model.groups.find(g=>g.key===focus);
        if(picked&&!top.includes(picked))top[top.length-1]=picked;
        const rr=Math.min(w*(w<600?.334:.322),h*(w<600?.287:.359));
        top.forEach((p,i)=>{
          const a=(i/top.length)*pi*2-.25*pi;
          const at=mode==='world'?project(p):{x:cx+rr*Math.cos(a),y:cy+rr*Math.sin(a),front:1};
          if(at.front<.018||at.x<0||at.y<0||at.x>w||at.y>h)return;
          if(from.front>.018)plot(c,from,at,p);
          shown++;
          dots.push({at,p});
        });
        if(from.front>.018)dots.unshift({at:from,p:{...center,ink:'#63ffe0'}});
      }
      const priority=d=>d.p.key===focus?0:d.p.key==='home'?1:2;
      dots.sort((a,b)=>priority(a)-priority(b));
      arrange(c,dots.slice(0,mode==='links'?12:wide?8:w<600?2:4));dots.reverse().forEach(d=>bead(c,d.at,d.p));
      particles(performance.now());play();
      if(model)write('note',(model.limited?'Partial view · ':'')+num(shown)+' of '+num(model.groups.length)+
        ' locations in view · Paths are illustrative.'+(model.flow?' Sensor summary updates, not packet times.':''));
    });
  }
  function selectMode(next){
    mode=next;
    for(const key of ['world','links'])control(key).setAttribute('aria-pressed',String(key===mode));
    $('.hz-camera').hidden=$('.hz-zoom').hidden=mode!=='world';
    earth.setAttribute('aria-label',mode==='world'?'Approximate locations. Drag or use arrows to rotate.':'Connections grouped by location. Use the list to select a place.');
    earth.tabIndex=mode==='world'?0:-1;renderMap();
  }
  function expand(b){
    wide=b;root.dataset.wide=String(b);
    const e=control('wide');e.setAttribute('aria-pressed',String(b));
    e.setAttribute('aria-label',b?'Restore map':'Expand map');icon(e.firstElementChild,b?'close':'wide');
    renderMap();
  }
  function toggle(){
    control('motion').setAttribute('aria-label',moving?'Pause motion':'Play motion');
    $('#live-motion-status').textContent=moving?'Map motion on':
      reduced.matches?'Reduced motion · static map':'Map motion paused';
    icon(control('motion').firstElementChild,moving?'pause':'play');
    if(moving)play();else stopMotion();
    renderMap();
  }
  function selectScene(key){
    focus=key;
    if(wide&&key)expand(false);
    updateSide();renderMap();
    if(w<600&&key) $('.hz-coach').scrollIntoView({block:'nearest'});
  }
  function choose(key){
    const p=key==='home'?model?.origin:model?.groups.find(g=>g.key===key);
    if(!p)return;
    if(mode==='world'&&(project(p).front<.35||zoom>1.05)){
      zoom=1;lon=p.lon;lat=cap(p.lat,-75,75);manual();
    }
    selectScene(key);
  }
  function updateRows(){
    const groups=model?.groups||[];
    const pages=Math.max(1,Math.ceil(groups.length/4));
    page=showAll?Math.min(pages-1,page):0;
    const group=groups.slice(page*4,page*4+4);
    const key=JSON.stringify(group.map(p=>[p.key,p.count,p.ink,p.hints.detail,p.transport]))+':'+num(groups[0]?.count);
    if(key!==rowKey){
      rowKey=key;
      const rows=group.map(p=>{
        const e=tag('button'),bar=tag('em'),fill=tag('span');
        e.type='button';e.className='hz-row';e.title=placeLabel(p);e.dataset.key=p.key;
        e.setAttribute('aria-label',e.title);
        e.style.setProperty('--pin',p.ink);fill.style.width=100*p.count/groups[0].count+'%';
        bar.append(fill);e.append(tag('i'),caption(p),bar,tag('b',num(p.count)));
        e.onclick=()=>choose(p.key);
        return e;
      });
      if(!rows.length)rows.push(tag('p','No mapped connections in this snapshot.'));
      const before=document.activeElement?.dataset?.key;
      $('.hz-rows').replaceChildren(...rows);
      if(before)rows.find(e=>e.dataset.key===before)?.focus({preventScroll:true});
    }
    all('.hz-row').forEach(e=>e.setAttribute('aria-pressed',String(focus===e.dataset.key)));
    $('.hz-pages').hidden=!showAll||pages<=1;
    control('prev').disabled=page===0;control('next').disabled=page+1>=pages;
    write('page',(page+1)+' / '+pages);write('listTitle',showAll?'Locations':'Top locations');
    write('listAction',showAll?'Top four':'See all');
    $('.hz-listhead button').hidden=pages<=1;
  }
  function updateSide(){
    const g=model?.groups.find(d=>d.key===focus);
    let title=advice?.title||'Reading your network',text=advice?.message||'Waiting for the latest snapshot.',
      action=advice?.action||'View details',target=advice?.target||'#operations-title';
    const mix=$('.hz-composition');mix.hidden=true;
    if(g){
      title=g.name;
      const share=Math.round(g.count*100/model.placed);
      text=num(g.count)+' of '+num(model.placed)+' mapped connections ('+share+'%). '+size(g.rx)+' received and '+size(g.tx)+' sent.';
      text+=g.hints.matched?' TLS hints · '+g.hints.detail+'.':' No recognized TLS server name.';
      action='View connections';target='#live-connection-table';
      if(g.rx+g.tx>0&&Number.isSafeInteger(g.rx+g.tx)){
        const a=tag('span'),b=tag('span');
        a.style.flex=String(g.rx);b.style.flex=String(g.tx);mix.replaceChildren(a,b);mix.hidden=false;
      }
    }else if(focus==='home'&&model?.origin){
      title='Your internet exit';text=model.origin.label+' is the approximate public exit for this network. It isn’t a precise device location.';
      target='#live-globe-title';action='See location details';
    }else if(focus==='missing'&&model){
      title=num(model.missing)+' without a map location';
      text='These connections lack a mapped exit and peer pair. Local traffic can be included. An unknown location is not a warning by itself.';
      if(model.unplaced.matched)text+=' TLS hints · '+model.unplaced.detail+'.';
      target='#live-connection-table';action='Review connections';
    }else if(focus==='info'){
      title='Reading the map';
      text='Pins mark approximate internet locations, not people. Curves link grouped observations, not physical routes. City lights are a 2016 NASA map, not network activity.';
      target='#live-globe-title';action='Map details';
    }else if(['why','proof','unknown'].includes(focus)){
      title={why:'What to check first',proof:'What we observed',unknown:'What we can’t tell'}[focus];
      text=advice?.answers?.[focus]||'The network view shows only available readings. Check the timing and coverage before drawing conclusions.';
      target=advice?.target||'#operations-title';action=advice?.action||'View details';
    }else if(focus==='overview'&&model){
      title=num(model.placed)+' mapped connections';
      text='The map groups connections by approximate location. '+num(model.missing)+' others can’t be placed. Select a location for its share of mapped connections.';
      action='Review connections';target='#ops-lens-title';
    }
    $('.hz-answers').hidden=!advice?.answers||!['why','proof','unknown'].includes(focus);
    control('proof').setAttribute('aria-pressed',String(focus==='proof'));
    control('unknownLimit').setAttribute('aria-pressed',String(focus==='unknown'));
    write('title',title);write('description',text);write('action',action.replace(/\s*→$/,''));
    $('.hz-primary').setAttribute('href',target);
    control('back').hidden=!focus;control('why').textContent=focus?'Briefing':'Why?';
    updateRows();
  }
  const actions={
    world:()=>selectMode('world'),links:()=>selectMode('links'),wide:()=>expand(!wide),
    plus:()=>resizeZoom(zoom+.18),minus:()=>resizeZoom(zoom-.18),
    motion:()=>{moving=!moving;toggle();},center:()=>{focus='';home();updateSide();},
    places:()=>{showAll=!showAll;page=0;selectScene(showAll?'overview':'');},
    prev:()=>{page--;updateRows();},next:()=>{page++;updateRows();},
    info:()=>selectScene(focus==='info'?'':'info'),unknown:()=>selectScene(focus==='missing'?'':'missing'),
    proof:()=>selectScene(focus==='proof'?'why':'proof'),unknownLimit:()=>selectScene(focus==='unknown'?'why':'unknown'),
    why:()=>selectScene(focus?'':'why'),back:()=>selectScene(''),
    units:()=>{usePackets=!usePackets;drawChart(true);},
    peak:()=>release()
  };
  all('[data-hz]').forEach(e=>e.addEventListener('click',actions[e.dataset.hz]));
  earth.addEventListener('pointerdown',e=>{
    if(mode!=='world'||e.button!==0||e.isPrimary===false)return;
    drag={x:e.clientX,y:e.clientY,lon,lat,id:e.pointerId,active:false};
  });
  earth.addEventListener('pointermove',e=>{
    if(!drag||drag.id!==e.pointerId)return;
    if(!e.buttons){endDrag();return;}
    const dx=e.clientX-drag.x,dy=e.clientY-drag.y;
    if(!drag.active){
      if(Math.hypot(dx,dy)<6||(e.pointerType==='touch'&&Math.abs(dy)>=Math.abs(dx)))return;
      drag.active=true;earth.setPointerCapture(e.pointerId);
    }
    lon=drag.lon-dx*.31;lat=cap(drag.lat+dy*.29,-85,85);manual();
  });
  function endDrag(){drag=null;renderMap();}
  for(const name of ['pointerup','pointercancel','lostpointercapture'])earth.addEventListener(name,endDrag);
  earth.addEventListener('keydown',e=>{
    const d={ArrowRight:[12,0],ArrowLeft:[-12,0],ArrowUp:[0,12],ArrowDown:[0,-12]}[e.key];
    if(mode==='world'&&d){e.preventDefault();lon+=d[0];lat=cap(lat+d[1],-85,85);manual();}
    if(mode==='world'&&e.key==='Home'){e.preventDefault();home();}
  });
  root.addEventListener('keydown',e=>{if(e.key==='Escape'&&wide)expand(false);});

  const cells=Array.from({length:12},(_,i)=>{
    const e=tag('button');e.type='button';
    const pick=j=>{if(!current&&!hold)return;hold=hold||current;slot=j;drawChart(true);};
    e.onpointerdown=()=>{finger=hold||current;};
    e.onpointercancel=()=>{finger=null;};
    e.onclick=event=>{if(event.detail&&finger)hold=finger;finger=null;pick(i);};
    e.onkeydown=event=>{
      const j={ArrowLeft:Math.max(0,i-1),ArrowRight:Math.min(11,i+1),Home:0,End:11}[event.key];
      if(event.key==='Escape'){release();return;}
      if(Number.isInteger(j)){event.preventDefault();pick(j);cells[j].focus();}
    };
    return e;
  });
  $('.hz-graph>div').replaceChildren(...cells);
  const labels=cells.map(()=>tag('span'));$('.hz-axis').replaceChildren(...labels);
  const utc=t=>new Date(t).toISOString().slice(11,19);
  function release(){
    hold=null;finger=null;slot=null;drawChart(true);
    cells.find(b=>b.tabIndex===0&&!b.disabled)?.focus({preventScroll:true});
  }
  function drawChart(announce=false){
    if(away||disposed||document.hidden)return;
    const f=hold||current,rows=f?.rows||Array(12).fill(null);
    const data=rows.map(p=>p?(usePackets?p.packets:p.total):-1);
    const peak=Math.max(...data),i=slot??data.lastIndexOf(peak),v=data[i];
    const clock=j=>utc(f.start+j*5000);
    const unit=n=>!usePackets?size(n):num(n)+(n===1?' packet':' packets');
    const empty=peak<0;
    control('units').firstChild.nodeValue=usePackets?'Packets':'Bytes';
    control('units').setAttribute('aria-label',usePackets?'Switch to bytes':'Switch to packet counts');
    write('chartName',hold?'Held interval':empty?'Traffic':
      condition!=='Recent'?condition+' · peak':f.flow?'Summary update peak':'Traffic peak');
    write('amount',empty?'—':v<0?'No reading':unit(v));
    write('time',empty?'':clock(i)+' UTC');
    const diff=i>0&&data[i-1]>=0&&v>=0?v-data[i-1]:null;
    const change=empty?'No measurements':v<0?'A missing reading isn’t zero.':i===11?'Newest interval may be partial.':
      diff===null?'No previous reading to compare.':!diff?'Same as the previous interval.':unit(Math.abs(diff))+(diff>0?' more':' less')+' than 5s earlier.';
    write('difference',change);
    if(announce)$('.hz-sr').textContent=(hold?'Held: ':'Peak: ')+(empty?'No measurements':clock(i)+' UTC, '+(v<0?'no reading':unit(v))+'. '+change);
    ['rx','tx','other'].forEach((key,k)=>{
      const e=$('[data-hv="'+key+'"]');
      e.hidden=empty||(usePackets&&k>0);
      const n=rows[i]?.lanes[k];
      e.textContent=usePackets?'Packet count':['Received','Sent','Unknown direction'][k]+(n===undefined?'':'  '+size(n));
    });
    control('peak').hidden=!hold;control('units').disabled=empty;
    $('[data-hv=noChart]').hidden=!empty;
    cells.forEach((b,j)=>{
      const name=empty?'No readings':clock(j)+' UTC · '+(data[j]<0?'No reading':unit(data[j]))+(j===11?' · possibly partial':'');
      b.title=name;b.setAttribute('aria-label',name);b.disabled=empty;b.tabIndex=j===i?0:-1;b.setAttribute('aria-pressed',String(j===i&&!empty));
      labels[j].textContent=empty?'':clock(j);
    });
    const width=chart.clientWidth,height=chart.clientHeight;
    if(!width||!height)return;
    const c=context(chart,width,height,Math.min(2,devicePixelRatio||1));
    if(empty)return;
    const dx=width/12,x=j=>(j+.5)*dx,base=height-5,colors=['#67efdd','#ae9aff','#ffca77'];
    const lines=usePackets?[data]:[0,1,2].map(k=>rows.map(d=>d?d.lanes[k]:-1));
    const max=Math.max(1,...lines.flat()),y=n=>base-n/max*(base-9);
    for(let j=0;j<4;j++){c.beginPath();c.moveTo(0,y(max*j/3));c.lineTo(width,y(max*j/3));stroke(c,'#6685ae30',1);}
    for(let j=0;j<12;j++){
      if(data[j]>=0)continue;
      c.save();c.beginPath();c.rect(j*dx,0,dx,base);c.clip();
      c.beginPath();for(let a=-height;a<dx;a+=7){c.moveTo(a+j*dx,base);c.lineTo(a+j*dx+height,0);}stroke(c,'#627b9b52',1);c.restore();
    }
    lines.forEach((values,k)=>{
      const color=colors[k];
      let a=0;
      while(a<12){
        if(values[a]<0){a++;continue;}
        let b=a;while(b<11&&values[b+1]>=0)b++;
        const grad=c.createLinearGradient(0,0,0,base);
        grad.addColorStop(0,color+'61');grad.addColorStop(1,color+'04');
        c.beginPath();c.moveTo(x(a)-dx*.45,y(values[a]));
        for(let j=a;j<=b;j++)c.lineTo(x(j),y(values[j]));
        c.lineTo(x(b)+dx*.45,y(values[b]));stroke(c,color,1.9);
        c.lineTo(x(b)+dx*.45,base);c.lineTo(x(a)-dx*.45,base);c.closePath();c.fillStyle=grad;c.fill();
        for(let j=a;j<=b;j++)circle(c,x(j),y(values[j]),2.2,color);
        a=b+1;
      }
    });
    c.fillStyle='#6fbbff10';c.fillRect(i*dx,0,dx,height);
    c.beginPath();c.moveTo(x(i),0);c.lineTo(x(i),height);stroke(c,'#d2edffb8',1);
    if(v>=0)lines.forEach((l,k)=>{circle(c,x(i),y(l[i]),4.1,colors[k]);stroke(c,'#e9fbff',1.4);});
  }
  function clearMap(){
    scenes=[];model=null;live=false;stopMotion();focus='';stamp='';
    root.dataset.active='false';write('count','—');write('mapped','Not available');write('unmapped','No current map');
    write('status','Waiting for a fresh snapshot');write('origin','Exit location unavailable');
    write('note','No current location data.');$('.hz-nodata').hidden=false;
    $('.hz-services').hidden=true;
    for(const key of ['leaders','coverage','services'])write(key,'');
    write('empty','No current snapshot');write('reason','Open Live network for recording status.');
    updateSide();renderMap();
  }
  function showMap(p,fresh,directions,views=[]){
    if(disposed)return;
    if(!p||!fresh){clearMap();return;}
    const previous=scenes[region]?.key;
    scenes=views;
    const next=views.findIndex(v=>v.key===previous);
    region=Math.max(0,next);
    const old=model?.origin;
    model=horizonPlaces(p,directions);
    model.flow=p.recording_mode==='connection_summaries';
    model.groups.forEach((g,i)=>g.ink=colors[i%colors.length]);
    live=p.capture.state==='running';root.dataset.active=String(live);
    stamp=utc(Date.parse(p.generated_at));
    write('status',(live?'Snapshot':'Retained')+' · '+stamp+' UTC');
    write('count',num(model.count));write('noun',(model.limited?'Shown connections':'Connections'));
    $('.hz-services').hidden=!model.count;
    write('leaders',model.hints.leaders||'No matching TLS names in this snapshot');
    write('coverage',num(model.hints.matched)+' of '+num(model.count)+' labeled');
    write('services','All shown connections · '+model.hints.detail+
      (model.missing?' — Unplaced subset · '+model.unplaced.detail:''));
    write('mapped',num(model.placed)+' mapped');write('unmapped',num(model.missing)+' unplaced');
    write('origin',model.origin?'Exit near '+model.origin.label:'Exit location unavailable');
    const empty=model.count===0||!model.placed;
    $('.hz-nodata').hidden=!empty;
    if(empty){
      write('empty',model.count?'Locations unavailable':'No connections to plot');
      write('reason',model.count?'The readings don’t include both ends of a mapped connection.':'The current snapshot has no connection records.');
    }
    if(focus&&!['home','info','why','proof','unknown','overview','missing'].includes(focus)&&!model.groups.some(g=>g.key===focus))focus='';
    if(camera.value==='follow'&&(!old||old.lat!==model.origin?.lat||old.lon!==model.origin?.lon||(next<0&&views.length)))home();
    updateSide();renderMap();
  }
  function guide(value,f,state){
    if(disposed)return;
    if(advice&&(advice.title!==value.title||advice.target!==value.target))focus='';
    if(!value.answers&&['proof','unknown'].includes(focus))focus='';
    advice=value;
    if(current?.flow!==f?.flow){slot=null;hold=null;finger=null;}
    if(current?.at!==f?.at||condition!==state){current=f;condition=state;drawChart();}
    updateSide();
  }
  function refresh(){
    if(disposed||document.hidden||away||!active){stopMotion();return;}
    renderMap();drawChart();play();
  }
  // View-only preferences for this page. No settings write, capture, or model request.
  const prefs=document.querySelector('#workspace-setup .settings-overview');
  const screens=[];
  function syncView(){
    for(const item of screens){
      item.choices.forEach((b,i)=>b.setAttribute('aria-pressed',String(item.index()===i)));
    }
  }
  if(prefs){
    const box=tag('div');box.className='hz-display';
    const options=[
      ['HUD view','world',['Globe','Links'],()=>Number(mode==='links'),i=>selectMode(i?'links':'world')],
      ['Traffic chart','wave',['Bytes','Packets'],()=>Number(usePackets),i=>{usePackets=!!i;drawChart();}],
      ['Map motion','play',['On','Paused'],()=>Number(!moving),i=>{moving=!i;toggle();}]
    ];
    for(const [name,glyph,labels,index,select] of options){
      const group=tag('div'),head=tag('strong'),i=tag('i');
      icon(i,glyph);head.append(i,tag('span',name));group.append(head);
      group.setAttribute('role','group');group.setAttribute('aria-label',name+' for this tab');
      const choices=labels.map((label,j)=>{
        const b=tag('button',label);b.type='button';
        b.addEventListener('click',()=>{select(j);syncView();});group.append(b);return b;
      });
      screens.push({choices,index});box.append(group);
    }
    const sub=tag('div');sub.className='hz-prefhead';
    const link=tag('a','See HUD →');link.href='#horizon';
    sub.append(tag('strong','Display for this tab'),link);prefs.before(sub,box);
    syncView();root.addEventListener('click',syncView);
  }
  function preference(){moving=!reduced.matches;toggle();syncView();}
  const observer=typeof ResizeObserver==='function'?new ResizeObserver(refresh):null;
  const visibility=typeof IntersectionObserver==='function'?new IntersectionObserver(items=>{
    active=items.some(item=>item.isIntersecting);refresh();
  }):null;
  const apps=document.getElementById('hz-apps-toggle');
  if(apps)apps.addEventListener('click',()=>{
    apps.setAttribute('aria-expanded',String(apps.getAttribute('aria-expanded')!=='true'));
  });
  root.hidden=false;observer?.observe(stage);observer?.observe(chart);visibility?.observe(root);
  document.addEventListener('visibilitychange',refresh);
  reduced.addEventListener?.('change',preference);
  toggle();assistant();updateRows();drawChart();renderMap();
  async function applyTexture(load){
    const blob=await load();
    if(disposed||!blob)return;
    const bitmap=await createImageBitmap(blob);
    try{
      if(disposed||bitmap.width!==3600||bitmap.height!==1800)return;
      const raw=document.createElement('canvas');raw.width=1800;raw.height=900;
      const c=raw.getContext('2d');c.drawImage(bitmap,0,0,1800,900);
      raster=c.getImageData(0,0,1800,900).data;
      raw.width=0;renderMap();
    }finally{bitmap.close();}
  }
  return {guide,showMap,clearMap,setAway(x){away=x;refresh();},dispose(){
    disposed=true;cancelAnimationFrame(paintJob);stopMotion();observer?.disconnect();visibility?.disconnect();
    document.removeEventListener('visibilitychange',refresh);reduced.removeEventListener?.('change',preference);
    raster=null;tile.width=0;back.width=0;
  }};
}
'''.replace('__SERVICE_LABELS__', json.dumps(SERVICE_LABELS))

HORIZON_JS = HORIZON_FACTORY + """
async function loadNightMap(){
  const response=await fetch('/assets/black-marble-2016.jpg',{mode:'same-origin',redirect:'error'});
  if(!response.ok||response.headers.get('Content-Type')!=='image/jpeg')return null;
  return response.blob();
}
const horizonDesk = typeof localHudLaunch!=='undefined' && document.getElementById('horizon')
  ? createHorizon(document.getElementById('horizon'), loadNightMap, globeMask()) : null;
"""
