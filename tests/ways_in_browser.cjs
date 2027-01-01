const assert=require('node:assert/strict'),vm=require('node:vm');let input='';process.stdin.on('data',x=>input+=x);process.stdin.on('end',()=>{
 const {code,models,elsewhere,pending}=JSON.parse(input);
 function element(tag=''){const n={tag,textContent:'',children:[],dataset:{},style:{},attrs:{},hidden:false,setAttribute(k,v){this.attrs[k]=String(v);},append(...x){this.children.push(...x);},replaceChildren(...x){this.children=x;}};Object.defineProperty(n,'innerHTML',{set(){throw Error('unsafe HTML sink')}});return n;}
 // No fetch in this context: the loader stays idle and only the renderer runs.
 const context={document:{createElement:element,createElementNS:(space,tag)=>element(tag)}};vm.runInNewContext(code,context);
 const text=n=>n.textContent+' '+n.children.map(text).join(' '),all=(n,f)=>[...(f(n)?[n]:[]),...n.children.flatMap(c=>all(c,f))];
 const render=value=>{const at={};for(const k of ['said','map','picture','table','read'])at[k]=element('div');context.renderWaysIn(at,value);return at;};
 const copy=v=>JSON.parse(JSON.stringify(v));
 for(const model of [...models,elsewhere]){
  assert.equal(context.validWaysIn(model),true,JSON.stringify(model).slice(0,300));
  const at=render(model);assert.equal(at.said.textContent,model.headline+'.');assert.equal(at.map.hidden,model.ways.length===0);
  // The table has a row for each way, and every word a box shows is in it too, apart from the network's own box.
  const rows=all(at.table,n=>n.tag==='tr').slice(1),table=text(at.table);assert.equal(rows.length,model.ways.length);
  for(const row of rows)assert.ok(row.children.length===6&&row.children.every(c=>c.dataset.label));
  for(const box of model.boxes.slice(1))assert.ok(table.includes(box.title),box.title);
  assert.equal(all(at.picture,n=>n.className==='ways-box').length,model.boxes.length);
  assert.equal(all(at.picture,n=>n.tag==='path').length,model.lines.length);
  if(model.ways.length)assert.equal(at.picture.children[0].attrs['aria-hidden'],'true');
 }
 const gone=render(elsewhere);assert.match(text(gone.read),/sudo megalodon report --format html --output report\.html/);assert.doesNotMatch(text(gone.read),/Never ran/);
 assert.match(render(pending).said.textContent,/Reading/);assert.match(render({local_only:true}).said.textContent,/local HUD/);
 const base=models.find(m=>m.ways.length>1&&!m.gaps),mutate=f=>{const v=copy(base);f(v);return v;};
 const forged=[null,[],{...base,action_authority:'block'},{...base,schema:'x'},{...base,extra:1},{...base,command:'rm -rf ~'},{...base,slots:99},{...base,more:-1},
  mutate(v=>{v.ways[0].level='safe';}),mutate(v=>{v.ways.at(-1).root.gap=true;}),mutate(v=>{v.boxes[0].span=50;}),mutate(v=>{v.boxes[1].column=6;}),
  mutate(v=>{v.lines[0].b=40;}),mutate(v=>{v.boxes[1].title='a\u0007b';}),mutate(v=>{v.boxes[1].text='y'.repeat(200);}),mutate(v=>{v.read[0].state='old';}),
  mutate(v=>{v.read.pop();}),mutate(v=>{v.ways[0].root=undefined;})];
 for(const bad of forged){const at=render(bad);assert.match(at.said.textContent,/could not be read/,JSON.stringify(bad)?.slice(0,200));assert.equal(at.picture.children.length+at.table.children.length,0);assert.equal(at.map.hidden,true);}
 const hostile=copy(base);hostile.ways[0].account.text='<img src=x onerror=alert(1)>';assert.match(text(render(hostile).table),/<img src=x/);
});
