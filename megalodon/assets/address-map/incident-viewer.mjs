import * as maplibregl from './maplibre-gl.mjs';

// Counts per country arrive from the INTEL tab. This document never reads files or the network beyond its own assets.
const status=document.getElementById('map-status'),buttons=['zoom-in','zoom-out','reset'].map(id=>document.getElementById(id));
let map=null,loaded=false,data={type:'FeatureCollection',features:[]};
const code=v=>typeof v==='string'&&/^[A-Z]{2}$/.test(v);
const finite=(v,min,max)=>typeof v==='number'&&Number.isFinite(v)&&v>=min&&v<=max;
const label=v=>typeof v==='string'&&v.length>0&&v.length<=80&&!/[\x00-\x1f\x7f]/.test(v);
function failed(){for(const button of buttons)button.disabled=true;status.textContent='Map graphics unavailable. Country counts remain listed beside the map.';const prior=map;map=null;loaded=false;if(prior)prior.remove();}
const world=[[-165,-50],[175,72]];
function reset(){if(map)map.fitBounds(world,{animate:false,padding:8});}
function features(points){
  if(!Array.isArray(points)||points.length>300)return null;
  const seen=new Set(),rows=[];
  for(const p of points){
    if(!p||typeof p!=='object'||!code(p.code)||seen.has(p.code)||!label(p.name)||!finite(p.longitude,-180,180)||!finite(p.latitude,-85,85)
      ||!Number.isSafeInteger(p.count)||p.count<1||p.count>100000||typeof p.selected!=='boolean')return null;
    seen.add(p.code);
    rows.push({type:'Feature',properties:{code:p.code,name:p.name,count:p.count,selected:p.selected},geometry:{type:'Point',coordinates:[p.longitude,p.latitude]}});
  }
  return {type:'FeatureCollection',features:rows};
}
function draw(){
  maplibregl.setWorkerUrl('/assets/address-map/maplibre-gl-worker.mjs');maplibregl.setWorkerCount(1);
  map=new maplibregl.Map({container:'map',bounds:world,fitBoundsOptions:{padding:8},minZoom:0,maxZoom:5,renderWorldCopies:false,
    attributionControl:false,scrollZoom:false,dragRotate:false,pitchWithRotate:false,fadeDuration:0,
    style:{version:8,sources:{land:{type:'geojson',data:'/assets/address-map/land.geojson'},countries:{type:'geojson',data:'/assets/address-map/countries.geojson'},incidents:{type:'geojson',data}},
      layers:[{id:'ocean',type:'background',paint:{'background-color':'#102a38'}},
        {id:'land',type:'fill',source:'land',paint:{'fill-color':'#35525e','fill-outline-color':'#6a8793'}},
        {id:'countries',type:'line',source:'countries',paint:{'line-color':'#aac2cb','line-width':.7,'line-opacity':.45}},
        {id:'incidents',type:'circle',source:'incidents',paint:{
          'circle-radius':['interpolate',['linear'],['sqrt',['get','count']],1,5,10,18,40,34],
          'circle-color':['case',['get','selected'],'#ffdc96','#ff7a6b'],'circle-opacity':.72,
          'circle-stroke-color':['case',['get','selected'],'#ffffff','#ffd0c8'],'circle-stroke-width':['case',['get','selected'],2.5,1]}}]}});
  map.touchZoomRotate.disableRotation();map.on('error',failed);map.on('webglcontextlost',failed);
  // Counts that arrive before the style loads wait in `data` and are applied here.
  map.on('load',()=>{loaded=true;map.getSource('incidents').setData(data);for(const button of buttons)button.disabled=false;});
  map.on('click','incidents',event=>{const value=event.features?.[0]?.properties?.code;if(code(value))parent.postMessage({type:'megalodon:incident-country',code:value},window.location.origin);});
  map.on('mouseenter','incidents',()=>{map.getCanvas().style.cursor='pointer';});
  map.on('mouseleave','incidents',()=>{map.getCanvas().style.cursor='';});
}
window.addEventListener('message',event=>{
  if(event.source!==parent||event.origin!==window.location.origin||event.data?.type!=='megalodon:incident-points')return;
  const next=features(event.data.points);
  if(!next)return;
  data=next;
  status.textContent=next.features.length?`${next.features.length} countries mapped. Circle area follows each country's incident count, so an incident naming two countries counts in both. Select a circle to filter the list.`:'No mapped countries in the current selection.';
  try{if(!map)draw();else if(loaded)map.getSource('incidents').setData(data);}catch(_){failed();}
});
buttons[0].addEventListener('click',()=>{if(map)map.jumpTo({zoom:Math.min(5,map.getZoom()+1)});});
buttons[1].addEventListener('click',()=>{if(map)map.jumpTo({zoom:Math.max(0,map.getZoom()-1)});});
buttons[2].addEventListener('click',reset);
window.addEventListener('pagehide',()=>{if(map)map.remove();map=null;loaded=false;});
parent.postMessage({type:'megalodon:incident-map-ready'},window.location.origin);
