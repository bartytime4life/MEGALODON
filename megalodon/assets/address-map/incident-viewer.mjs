import * as maplibregl from './maplibre-gl.mjs';

// Counts per country arrive from the INTEL tab. This document reads only its own bundled assets.
const status=document.getElementById('map-status'),tip=document.getElementById('map-tip'),legend=document.getElementById('map-legend'),caption=document.getElementById('map-caption');
const calm=window.matchMedia('(prefers-reduced-motion: reduce)').matches;
const buttons=['zoom-in','zoom-out','reset'].map(id=>document.getElementById(id));
const world=[[-165,-50],[175,72]],ramp=['#2c5a6b','#4f8a8b','#e9c46a','#f4a261','#e76f51','#ff3b3b'];
let map=null,loaded=false,polygons=new Set(),latest=null,counts=new Map(),beat=0,headline='';
const empty={type:'FeatureCollection',features:[]};
const code=v=>typeof v==='string'&&/^[A-Z]{2}$/.test(v);
const finite=(v,min,max)=>typeof v==='number'&&Number.isFinite(v)&&v>=min&&v<=max;
const label=v=>typeof v==='string'&&v.length>0&&v.length<=80&&!/[\x00-\x1f\x7f]/.test(v);
function mix(a,b,t){const p=h=>[1,3,5].map(i=>parseInt(h.slice(i,i+2),16));const x=p(a),y=p(b);return '#'+x.map((v,i)=>Math.round(v+(y[i]-v)*t).toString(16).padStart(2,'0')).join('');}
function colour(count,max){const t=Math.sqrt(count/max)*(ramp.length-1),i=Math.min(ramp.length-2,Math.floor(t));return mix(ramp[i],ramp[i+1],t-i);}
function failed(){for(const button of buttons)button.disabled=true;tip.hidden=true;status.textContent='Map graphics unavailable. Country counts remain listed beside the map.';const prior=map;map=null;loaded=false;if(prior)prior.remove();}
function reset(){if(map)map.fitBounds(world,{animate:false,padding:8});}
function checked(value){
  if(!value||!Array.isArray(value.points)||value.points.length>300||typeof value.caption!=='string'||value.caption.length>40
    ||/[\x00-\x1f\x7f]/.test(value.caption))return null;
  const seen=new Set();
  for(const p of value.points){
    if(!p||typeof p!=='object'||!code(p.code)||seen.has(p.code)||!label(p.name)||!finite(p.longitude,-180,180)||!finite(p.latitude,-85,85)
      ||!Number.isSafeInteger(p.count)||p.count<1||p.count>1000000||typeof p.selected!=='boolean'||typeof p.pulse!=='boolean'
      ||!Number.isSafeInteger(p.share)||p.share<0||p.share>100||!Number.isSafeInteger(p.recent)||p.recent<0||p.recent>p.count
      ||!(p.top===''||label(p.top)))return null;
    seen.add(p.code);
  }
  return value.points;
}
function pulse(now){
  // One expanding ring every 1.8 s on countries with fresh reports; a still ring when reduced motion is preferred.
  beat=0;
  if(!map||!loaded)return;
  const t=(now%1800)/1800;
  map.setPaintProperty('pulse','circle-radius',6+t*20);
  map.setPaintProperty('pulse','circle-stroke-opacity',.95*(1-t));
  beat=requestAnimationFrame(pulse);
}
function apply(){
  // Counts that arrive before the style loads wait in `latest` and are applied on load.
  if(!loaded||!latest)return;
  const points=latest,max=Math.max(1,...points.map(p=>p.count)),fill=['match',['get','c']];
  for(const p of points)if(polygons.has(p.code))fill.push(p.code,colour(p.count,max));
  map.setPaintProperty('shade','fill-color',fill.length>2?[...fill,'rgba(0,0,0,0)']:'rgba(0,0,0,0)');
  const selected=points.filter(p=>p.selected).map(p=>p.code);
  map.setFilter('selected',['in',['get','c'],['literal',selected]]);
  map.getSource('small').setData({type:'FeatureCollection',features:points.filter(p=>!polygons.has(p.code)).map(p=>({type:'Feature',
    properties:{c:p.code,color:colour(p.count,max),selected:p.selected},geometry:{type:'Point',coordinates:[p.longitude,p.latitude]}}))});
  counts=new Map(points.map(p=>[p.code,p]));
  const ringed=points.filter(p=>p.pulse);
  map.getSource('pulse').setData({type:'FeatureCollection',features:ringed.map(p=>({type:'Feature',properties:{c:p.code},
    geometry:{type:'Point',coordinates:[p.longitude,p.latitude]}}))});
  if(ringed.length&&!calm&&!beat)beat=requestAnimationFrame(pulse);
  if((!ringed.length||calm)&&beat){cancelAnimationFrame(beat);beat=0;}
  if(calm){map.setPaintProperty('pulse','circle-radius',11);map.setPaintProperty('pulse','circle-stroke-opacity',.8);}
  caption.textContent=headline;caption.hidden=!headline;
  legend.replaceChildren(...[...new Set([1,Math.ceil(max/8),Math.ceil(max/2),max])].map(v=>{
    const item=document.createElement('span'),swatch=document.createElement('i');swatch.style.background=colour(v,max);item.append(swatch,document.createTextNode(String(v)));return item;}));
  legend.hidden=!points.length;
  status.textContent=points.length?`${points.length} countries shaded by incident count${ringed.length?`; ${ringed.length} ringed for reports in the last 3 days`:''}. Hover for totals; select a country to filter.`:'No mapped countries in the current selection.';
}
function hover(event){
  const value=event.features?.[0]?.properties?.c,p=code(value)?counts.get(value):null;
  if(!p){tip.hidden=true;map.getCanvas().style.cursor='';return;}
  map.getCanvas().style.cursor='pointer';
  tip.textContent=[`${p.name} · ${p.count.toLocaleString('en')} incident${p.count===1?'':'s'} (${p.share}% of the selection)`,
    p.top?`Most active: ${p.top}`:'',p.recent?`${p.recent} reported in the last 3 days`:''].filter(Boolean).join('\n');
  tip.hidden=false;
  tip.style.left=Math.max(4,Math.min(event.point.x+12,map.getCanvas().clientWidth-tip.offsetWidth-4))+'px';tip.style.top=(event.point.y+12)+'px';
}
function leave(){tip.hidden=true;if(map)map.getCanvas().style.cursor='';}
function pick(event){const value=event.features?.[0]?.properties?.c;if(code(value)&&counts.has(value))parent.postMessage({type:'megalodon:incident-country',code:value},window.location.origin);}
async function draw(){
  const response=await fetch('/assets/address-map/country-shapes.geojson',{credentials:'same-origin',redirect:'error'});
  if(!response.ok)throw Error('Shapes unavailable');
  const shapes=await response.json();
  polygons=new Set(shapes.features.map(f=>f.properties?.c).filter(code));
  maplibregl.setWorkerUrl('/assets/address-map/maplibre-gl-worker.mjs');maplibregl.setWorkerCount(1);
  map=new maplibregl.Map({container:'map',bounds:world,fitBoundsOptions:{padding:8},minZoom:0,maxZoom:5,renderWorldCopies:false,
    attributionControl:false,scrollZoom:false,dragRotate:false,pitchWithRotate:false,fadeDuration:0,
    style:{version:8,sources:{land:{type:'geojson',data:'/assets/address-map/land.geojson'},shapes:{type:'geojson',data:shapes},small:{type:'geojson',data:empty},
      pulse:{type:'geojson',data:empty}},
      layers:[{id:'ocean',type:'background',paint:{'background-color':'#0b2230'}},
        {id:'land',type:'fill',source:'land',paint:{'fill-color':'#1d3843'}},
        {id:'shade',type:'fill',source:'shapes',paint:{'fill-color':'rgba(0,0,0,0)','fill-opacity':.92}},
        {id:'borders',type:'line',source:'shapes',paint:{'line-color':'#5f7f8b','line-width':.6,'line-opacity':.7}},
        {id:'selected',type:'line',source:'shapes',filter:['==',['get','c'],''],paint:{'line-color':'#ffffff','line-width':2.4}},
        {id:'small',type:'circle',source:'small',paint:{'circle-radius':5,'circle-color':['get','color'],
          'circle-stroke-color':['case',['get','selected'],'#ffffff','#0b2230'],'circle-stroke-width':['case',['get','selected'],2.4,1]}},
        {id:'pulse',type:'circle',source:'pulse',paint:{'circle-radius':6,'circle-color':'rgba(0,0,0,0)','circle-stroke-color':'#ffd166',
          'circle-stroke-width':2,'circle-stroke-opacity':.9}}]}});
  map.touchZoomRotate.disableRotation();map.on('error',failed);map.on('webglcontextlost',failed);
  map.on('load',()=>{loaded=true;apply();for(const button of buttons)button.disabled=false;});
  for(const layer of ['shade','small']){map.on('mousemove',layer,hover);map.on('click',layer,pick);map.on('mouseleave',layer,leave);}
}
window.addEventListener('message',event=>{
  if(event.source!==parent||event.origin!==window.location.origin||event.data?.type!=='megalodon:incident-points')return;
  const points=checked(event.data);
  if(!points)return;
  const first=!latest;latest=points;headline=event.data.caption;
  if(first)draw().catch(failed);else apply();
});
buttons[0].addEventListener('click',()=>{if(map)map.jumpTo({zoom:Math.min(5,map.getZoom()+1)});});
buttons[1].addEventListener('click',()=>{if(map)map.jumpTo({zoom:Math.max(0,map.getZoom()-1)});});
buttons[2].addEventListener('click',reset);
window.addEventListener('pagehide',()=>{if(beat)cancelAnimationFrame(beat);beat=0;if(map)map.remove();map=null;loaded=false;});
parent.postMessage({type:'megalodon:incident-map-ready'},window.location.origin);
