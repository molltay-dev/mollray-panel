const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { JSDOM } = require('jsdom');

const source = fs.readFileSync('frontend/app.js', 'utf8');
const html = fs.readFileSync('frontend/index.html', 'utf8');
const config = {
 inbounds: [{tag:'test',protocol:'vless',port:8443,listen:'0.0.0.0',
 settings:{decryption:'none',clients:[{id:'00000000-0000-4000-8000-000000000001',email:'alice',level:5}]},
 streamSettings:{network:'ws',security:'none',wsSettings:{path:'/old',headers:{Host:'example.com'}}}}],
 outbounds:[{protocol:'freedom',tag:'direct'}],
 routing:{rules:[]}
};
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
async function waitFor(fn){
 for(let i=0;i<100;i++){const value=fn();if(value)return value;await sleep(10)}
 throw Error('UI timeout');
}
async function setup(input=config){
 const dom=new JSDOM(html,{url:'https://panel.example.com:52791/a/b/',runScripts:'outside-only'});
 const w=dom.window, d=w.document, calls=[];
 w.confirm=()=>true;
 w.HTMLElement.prototype.scrollIntoView=function(){};
 w.TextEncoder=TextEncoder;
 w.fetch=async (url,options)=>{
   calls.push({url,options});
   let data={ok:true};
   if(url==='api/session')data.csrf='test';
   if(url==='api/status')Object.assign(data,{services:{xray:'active'},site_exists:true,xray_config_exists:true});
   if(url==='api/xray')data.content=JSON.stringify(input);
   return {ok:true,status:200,json:async()=>data};
 };
 w.eval(source);
 const button=label=>Array.from(d.querySelectorAll('button')).find(b=>b.textContent===label);
 const field=label=>Array.from(d.querySelectorAll('label')).find(e=>e.querySelector('span')?.textContent===label)?.querySelector('input,select');
 const change=(input,value)=>{input.value=value;input.dispatchEvent(new w.Event('change',{bubbles:true}))};
 await waitFor(()=>button('Подключения'));
 button('Подключения').click();
 await waitFor(()=>button('Правка'));
 return {dom,w,d,calls,button,field,change};
}
test('inbound forms render only relevant options and retain untouched fields',async()=>{
 const {dom,d,button,field,change,calls}=await setup();
 try{
 button('Правка').click();
 assert.equal(field('Path').value,'/old');
 assert.equal(field('MTU'),undefined);
 assert.equal(field('Private key'),undefined);
 change(field('Тип'),'kcp');
 assert.equal(field('Path'),undefined);
 assert.equal(field('MTU').value,'1350');
 change(field('Тип'),'ws');
 assert.equal(field('Path').value,'/old');
 change(field('Режим'),'tls');
 assert.ok(field('Сертификат'));
 assert.equal(field('Private key'),undefined);
 change(field('Режим'),'reality');
 assert.ok(field('Private key'));
 assert.equal(field('Сертификат'),undefined);
 change(field('Режим'),'none');
 change(field('Протокол'),'shadowsocks');
 assert.ok(field('Метод'));
 assert.equal(field('UUID'),undefined);
 change(field('Протокол'),'vless');
 assert.equal(field('UUID').value,config.inbounds[0].settings.clients[0].id);
 button('Сохранить в черновик').click();
 button('Применить').click();
 const call=await waitFor(()=>calls.find(c=>c.url==='api/xray/apply'));
 const saved=JSON.parse(JSON.parse(call.options.body).content);
 assert.deepEqual(saved.outbounds,config.outbounds);
 assert.deepEqual(saved.routing,config.routing);
 assert.equal(saved.inbounds[0].settings.clients[0].level,5);
 assert.equal(saved.inbounds[0].streamSettings.wsSettings.path,'/old');
 assert.equal(saved.inbounds[0].streamSettings.kcpSettings,undefined);
 await waitFor(()=>d.querySelector('#alert').textContent==='Готово');
 }finally{dom.window.close()}
});
test('connection URI is generated from current inbound including WS host',async()=>{
 const {dom,d,button}=await setup();
 try{
 button('Ссылки').click();
 const value=await waitFor(()=>d.querySelector('textarea.link')?.value);
 const url=new URL(value);
 assert.equal(url.protocol,'vless:');
 assert.equal(url.hostname,'panel.example.com');
 assert.equal(url.port,'8443');
 assert.equal(url.searchParams.get('host'),'example.com');
 assert.equal(url.searchParams.get('path'),'/old');
 }finally{dom.window.close()}
});

test('empty outbounds receive a visible direct-route draft',async()=>{
 const {dom,d,button,calls}=await setup({...config,outbounds:[]});
 try{
 assert.match(d.querySelector('#view').textContent,/отсутствовал исходящий маршрут/);
 button('Применить').click();
 const call=await waitFor(()=>calls.find(c=>c.url==='api/xray/apply'));
 const saved=JSON.parse(JSON.parse(call.options.body).content);
 assert.deepEqual(saved.outbounds,[{protocol:'freedom',tag:'direct',settings:{}}]);
 await waitFor(()=>d.querySelector('#alert').textContent==='Готово');
 }finally{dom.window.close()}
});
