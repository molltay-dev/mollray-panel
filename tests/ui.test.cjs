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
async function setup(input=config, responses={}, startPage='Подключения'){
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
   if(responses[url])data=typeof responses[url]==='function'?responses[url](options):responses[url];
   return {ok:true,status:200,json:async()=>data};
 };
 w.eval(source);
 const button=label=>Array.from(d.querySelectorAll('button')).find(b=>b.textContent===label);
 const field=label=>Array.from(d.querySelectorAll('label')).find(e=>e.querySelector('span')?.textContent===label)?.querySelector('input,select');
 const change=(input,value)=>{input.value=value;input.dispatchEvent(new w.Event('change',{bubbles:true}))};
 await waitFor(()=>button('Подключения'));
 if(startPage!=='Обзор')button(startPage).click();
 if(startPage==='Подключения')await waitFor(()=>button('Правка'));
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
 assert.equal(Array.from(field('Режим').options).some(o=>o.value==='reality'),false);
 change(field('Тип'),'tcp');
 change(field('Режим'),'reality');
 assert.ok(field('Private key'));
 assert.equal(field('Сертификат'),undefined);
 change(field('Режим'),'none');
 change(field('Тип'),'ws');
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

test('security choices follow transport; no silent downgrade, Vision disabled on mKCP',async()=>{
 const input=JSON.parse(JSON.stringify(config));
 input.inbounds[0].streamSettings={network:'tcp',security:'reality',realitySettings:{target:'example.com:443',serverNames:['example.com'],privateKey:'A'.repeat(43),shortIds:['1234']}};
 input.inbounds[0].settings.clients[0].flow='xtls-rprx-vision';
 const {dom,d,button,field,change}=await setup(input);
 try{
 button('Правка').click();
 assert.equal(field('Режим').value,'reality');
 change(field('Тип'),'kcp');
 assert.equal(field('Режим').value,'');
 assert.deepEqual(Array.from(field('Режим').options).map(o=>o.value),['','none','tls']);
 assert.equal(field('Private key'),undefined);
 assert.ok(field('Cwnd multiplier'));
 assert.equal(field('Seed'),undefined);
 button('Сохранить в черновик').click();
 assert.match(d.querySelector('#alert').textContent,/совместимый режим/);
 change(field('Режим'),'tls');
 assert.equal(field('Flow').querySelector('[value="xtls-rprx-vision"]').disabled,true);
 assert.ok(field('Сертификат'));
 button('Сохранить в черновик').click();
 assert.match(d.querySelector('#alert').textContent,/Vision Flow/);
 change(field('Flow'),'');
 assert.equal(field('Flow').querySelector('[value="xtls-rprx-vision"]'),null);
 change(field('Тип'),'xhttp');
 assert.ok(Array.from(field('Режим').options).some(o=>o.value==='reality'));
 }finally{dom.window.close()}
});
const goodTarget={host:'example.com',ok:true,reason:'TLS 1.3, h2, сертификат проверен',latencyMs:25,target:'example.com:443',serverName:'example.com'};
test('custom REALITY site fills target and SNI and generates missing keys',async()=>{
 const {dom,d,button,field,change,calls}=await setup(config,{
 'api/reality/scan':{ok:true,results:[goodTarget],selected:goodTarget,message:'Проверено 1, подходят 1.'},
 'api/reality/keypair':{ok:true,privateKey:'A'.repeat(43),publicKey:'B'.repeat(43),shortId:'abcdef0123456789'}
 });
 try{
 button('Правка').click();change(field('Тип'),'tcp');change(field('Режим'),'reality');
 field('Свой HTTPS-сайт').value='https://example.com/';
 button('Проверить свой сайт').click();
 await waitFor(()=>field('Private key').value==='A'.repeat(43));
 assert.equal(field('Target').value,'example.com:443');
 assert.equal(field('Server names').value,'example.com');
 assert.equal(field('Public key').value,'B'.repeat(43));
 assert.equal(field('Short IDs').value,'abcdef0123456789');
 const scan=calls.find(c=>c.url==='api/reality/scan');
 assert.deepEqual(JSON.parse(scan.options.body),{mode:'custom',host:'https://example.com/'});
 assert.match(d.querySelector('.reality-results').textContent,/example.com/);
 }finally{dom.window.close()}
});
test('auto scan preserves existing REALITY keys and short ids',async()=>{
 const input=JSON.parse(JSON.stringify(config));
 input.inbounds[0].streamSettings={network:'tcp',security:'reality',realitySettings:{target:'old.com:443',serverNames:['old.com'],privateKey:'C'.repeat(43),shortIds:['abcd']}};
 const {dom,button,field,calls}=await setup(input,{
 'api/reality/scan':{ok:true,results:[goodTarget],selected:goodTarget,message:'Проверено 15, подходят 1.'},
 'api/reality/public':{ok:true,publicKey:'D'.repeat(43)}
 });
 try{
 button('Правка').click();button('Автоподбор (15 сайтов)').click();
 await waitFor(()=>field('Target').value==='example.com:443');
 assert.equal(field('Private key').value,'C'.repeat(43));
 assert.equal(field('Short IDs').value,'abcd');
 assert.equal(field('Public key').value,'D'.repeat(43));
 assert.equal(calls.some(c=>c.url==='api/reality/keypair'),false);
 }finally{dom.window.close()}
});
test('failed custom scan leaves existing target and keys unchanged',async()=>{
 const input=JSON.parse(JSON.stringify(config));
 input.inbounds[0].streamSettings={network:'tcp',security:'reality',realitySettings:{target:'old.com:443',serverNames:['old.com'],privateKey:'C'.repeat(43),shortIds:['abcd']}};
 const {dom,d,button,field,calls}=await setup(input,{
 'api/reality/scan':{ok:true,results:[{host:'example.com',ok:false,reason:'HTTP/2 отсутствует',latencyMs:25}],selected:null,message:'Проверено 1, подходят 0.'}
 });
 try{
 button('Правка').click();field('Свой HTTPS-сайт').value='example.com';button('Проверить свой сайт').click();
 await waitFor(()=>d.querySelector('.reality-assistant').textContent.includes('Подходящая цель не найдена'));
 assert.equal(field('Target').value,'old.com:443');
 assert.equal(field('Private key').value,'C'.repeat(43));
 assert.equal(calls.some(c=>c.url==='api/reality/keypair'),false);
 }finally{dom.window.close()}
});

const subscriptionInfo={ok:true,domain:'panel.example.com',inbounds:[{tag:'test',protocol:'vless',port:8443,network:'tcp',security:'reality'}],subscriptions:[]};
test('subscription form sends selected inbound and custom path, not client secrets',async()=>{
 const saved={...subscriptionInfo,subscriptions:[{id:'one',uuid:'new-uuid',name:'Test',path:'/custom/abcdefghijklmn',url:'https://panel.example.com/custom/abcdefghijklmn',enabled:true,tags:['test'],count:1,missing:[]}]};
 const {dom,d,button,field,calls}=await setup(config,{'api/subscriptions':subscriptionInfo,'api/subscription/save':saved},'Подписки');
 try{
 await waitFor(()=>button('+ Создать подписку'));button('+ Создать подписку').click();
 field('Имя').value='Test';field('Публичный путь').value='/custom/abcdefghijklmn';
 d.querySelector('.subscription-choice input').checked=true;
 button('Сохранить подписку').click();
 await waitFor(()=>button('Ссылки'));
 const call=calls.find(c=>c.url==='api/subscription/save');
 assert.deepEqual(JSON.parse(call.options.body),{operation:'create',name:'Test',path:'/custom/abcdefghijklmn',enabled:true,tags:['test']});
 button('Ссылки').click();
 assert.equal(d.querySelector('textarea.link').value,saved.subscriptions[0].url);
 }finally{dom.window.close()}
});
test('update UI gates installation on CI and sends only exact SHA',async()=>{
 const sha='a'.repeat(40);
 const {dom,button,calls}=await setup(config,{'api/update/status':{ok:true,installed:'b'.repeat(40),job:{state:'idle'},active:false},'api/update/check':{ok:true,installed:'b'.repeat(40),latest:sha,ci:'success',installable:true,message:'Test'},'api/update/start':{ok:true,message:'queued'}},'Обновления');
 try{
 await waitFor(()=>button('Проверить GitHub'));
 assert.equal(button('Установить обновление').disabled,true);
 button('Проверить GitHub').click();
 await waitFor(()=>!button('Установить обновление').disabled);
 button('Установить обновление').click();
 const call=await waitFor(()=>calls.find(c=>c.url==='api/update/start'));
 assert.deepEqual(JSON.parse(call.options.body),{sha});
 await waitFor(()=>button('Установить обновление').disabled);
 }finally{dom.window.close()}
});
test('dashboard renders actual server values and a network-only graph',async()=>{
 const sample={ok:true,timestamp:Date.now(),hostname:'test-host',os:'Ubuntu',kernel:'7.0',architecture:'x86_64',cpuModel:'Test CPU',cores:2,cpuPercent:17.2,load:[0.1,0.2,0.3],memory:{total:1073741824,used:536870912,percent:50,swapUsed:0,swapTotal:0},disk:{total:10737418240,used:1073741824},uptime:3600,defaultInterface:'eth0',network:{eth0:{rxBytes:1000,txBytes:2000,rxBps:1000000,txBps:500000}}};
 const {dom,d}=await setup(config,{'api/metrics':sample,'api/status':{ok:true,services:{xray:'active'},components:{'mollray-panel':'active','mollray-agent':'active'},site_exists:true,xray_config_exists:true}},'Обзор');
 try{
 await waitFor(()=>d.querySelector('#view').textContent.includes('17.2%'));
 assert.match(d.querySelector('#view').textContent,/test-host/);
 assert.match(d.querySelector('#view').textContent,/50%/);
 assert.match(d.querySelector('#view').textContent,/8.00 Мбит/);
 assert.equal(d.querySelectorAll('#view svg').length,1);
 assert.ok(d.querySelector('.network-rx'));
 assert.ok(d.querySelector('.network-tx'));
 }finally{dom.window.close()}
});
