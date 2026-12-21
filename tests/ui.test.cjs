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
 w.confirm=()=>{throw Error('Native confirm must not be used')};
 let snapshot=JSON.parse(JSON.stringify(input)),revision='initial';
 w.HTMLElement.prototype.scrollIntoView=function(){};
 w.TextEncoder=TextEncoder;
 w.fetch=async (url,options)=>{
   calls.push({url,options});
   let data={ok:true};
   if(url==='api/session')data.csrf='test';
   if(url==='api/status')Object.assign(data,{services:{xray:'active'},site_exists:true,xray_config_exists:true});
   if(url==='api/xray'){data.content=JSON.stringify(snapshot);data.revision=revision}
   if(url==='api/xray/apply'&&!responses[url]){snapshot=JSON.parse(JSON.parse(options.body).content);revision='updated';data.revision=revision}
   if(responses[url])data=typeof responses[url]==='function'?responses[url](options):responses[url];
   return {ok:true,status:200,json:async()=>data};
 };
 w.eval(source);
 const button=label=>Array.from(d.querySelectorAll('button')).find(b=>b.textContent===label);
 const field=label=>Array.from(d.querySelectorAll('label')).find(e=>e.querySelector('span')?.textContent===label)?.querySelector('input,select');
 const change=(input,value)=>{input.value=value;input.dispatchEvent(new w.Event('change',{bubbles:true}))};
 await waitFor(()=>button('Подключения'));
 if(startPage==='DNS'||startPage==='Psiphon'||startPage==='WEB Proxy'){
 button('Дополнительные компоненты').click();
 if(startPage==='WEB Proxy'){button('Открыть Telegram Proxy').click();button('WEB Proxy').click()}else button('Открыть '+startPage).click();
 }else if(startPage!=='Обзор')button(startPage).click();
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
 assert.equal(field('UUID'),undefined);
 assert.match(d.querySelector('#view').textContent,/Клиенты назначаются в разделе/);
 button('Сохранить').click();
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

test('empty outbounds receive a direct route on the next explicit save',async()=>{
 const {dom,d,button,calls}=await setup({...config,outbounds:[]});
 try{
 assert.match(d.querySelector('#view').textContent,/отсутствовал исходящий маршрут/);
 assert.equal(button('Применить'),undefined);
 button('Правка').click();button('Сохранить').click();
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
 button('Сохранить').click();
 assert.match(d.querySelector('#alert').textContent,/совместимый режим/);
 change(field('Режим'),'tls');
 assert.equal(field('Flow'),undefined);
 assert.ok(field('Сертификат'));
 button('Сохранить').click();
 assert.match(d.querySelector('#alert').textContent,/Vision Flow/);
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
 assert.deepEqual(JSON.parse(call.options.body),{operation:'create',name:'Test',path:'/custom/abcdefghijklmn',enabled:true,tags:['test'],trafficGb:0,expires:'',hwidLimit:0,ipLimit:0});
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


test('per-inbound JSON editor preserves other inbounds, outbounds and routing',async()=>{
 const input=JSON.parse(JSON.stringify(config));
 input.inbounds.push({...JSON.parse(JSON.stringify(input.inbounds[0])),tag:'second',port:9443});
 const {dom,d,button,calls}=await setup(input);
 try{
 assert.equal(Array.from(d.querySelectorAll('#nav button')).some(b=>b.textContent==='Xray JSON'),false);
 assert.ok(button('Полный config.json'));
 button('JSON').click();
 const editor=d.querySelector('[aria-label="JSON inbound"]');
 const obj=JSON.parse(editor.value);obj.port=10443;obj.sniffing={enabled:true,destOverride:['http','tls']};
 editor.value=JSON.stringify(obj);
 button('Проверить JSON ядром').click();
 const checked=await waitFor(()=>calls.find(c=>c.url==='api/xray/validate'));
 const candidate=JSON.parse(JSON.parse(checked.options.body).content);
 assert.equal(candidate.inbounds[0].port,10443);
 assert.deepEqual(candidate.inbounds[1],input.inbounds[1]);
 await waitFor(()=>d.querySelector('#alert').textContent==='Готово');
 button('Сохранить JSON').click();
 const saved=await waitFor(()=>calls.find(c=>c.url==='api/xray/apply'));
 const applied=JSON.parse(JSON.parse(saved.options.body).content);
 assert.deepEqual(applied.inbounds[0],obj);
 assert.deepEqual(applied.inbounds[1],input.inbounds[1]);
 assert.deepEqual(applied.outbounds,input.outbounds);
 assert.deepEqual(applied.routing,input.routing);
 await waitFor(()=>d.querySelector('.inbound-form').hidden);
 assert.equal(d.querySelector('#alert').textContent,'Готово');
 }finally{dom.window.close()}
});
test('subscription picker shows all rows, selects every compatible row across search and clears selection',async()=>{
 const inboundRows=Array.from({length:42},(_,i)=>({tag:'node-'+i,protocol:'vless',port:8443+i,network:'tcp',security:'reality',eligible:true}));
 inboundRows.push({tag:'unsupported',protocol:'socks',port:1080,network:'tcp',security:'none',eligible:false,reason:'Протокол пока не поддерживается подписками'});
 const info={...subscriptionInfo,inbounds:inboundRows};
 const {dom,d,button,field,calls}=await setup(config,{'api/subscriptions':info,'api/subscription/save':info},'Подписки');
 try{
 await waitFor(()=>button('+ Создать подписку'));button('+ Создать подписку').click();
 assert.equal(d.querySelectorAll('.subscription-choice').length,43);
 assert.equal(d.querySelectorAll('.subscription-choice input:disabled').length,1);
 assert.match(d.querySelector('.subscription-choice.unavailable').textContent,/Протокол пока не поддерживается/);
 const search=field('Поиск inbound');search.value='node-41';search.dispatchEvent(new dom.window.Event('input'));
 assert.equal(d.querySelectorAll('.subscription-choice:not([hidden])').length,1);
 button('Выбрать все').click();
 assert.equal(d.querySelectorAll('.subscription-choice input:checked').length,42);
 assert.match(d.querySelector('.subscription-select-toolbar').textContent,/Выбрано 42 из 42/);
 button('Снять все').click();assert.equal(d.querySelectorAll('.subscription-choice input:checked').length,0);
 button('Выбрать все').click();field('Имя').value='Bulk';
 button('Сохранить подписку').click();
 const call=await waitFor(()=>calls.find(c=>c.url==='api/subscription/save'));
 assert.deepEqual(JSON.parse(call.options.body).tags,inboundRows.slice(0,42).map(r=>r.tag));
 await waitFor(()=>d.querySelector('#alert').textContent==='Готово');
 }finally{dom.window.close()}
});
test('JSON subscription URL can be exported through INCY and switched back to Base64',async()=>{
 const record={id:'one',uuid:'new-uuid',name:'Test',path:'/custom/abcdefghijklmn',url:'https://panel.example.com/custom/abcdefghijklmn',enabled:true,tags:['test'],count:1,missing:[]};
 const {dom,d,button,field,change,calls}=await setup(config,{'api/subscriptions':{...subscriptionInfo,subscriptions:[record]},'api/subscription/crypto':{ok:true,link:'incy://crypt1/test'}},'Подписки');
 try{
 await waitFor(()=>button('Ссылки'));button('Ссылки').click();
 button('JSON подписка').click();
 assert.equal(d.querySelector('textarea.link').value,record.url+'?format=json');
 button('INCY crypt1').click();
 await waitFor(()=>d.querySelector('textarea.link').value==='incy://crypt1/test');
 const call=calls.find(c=>c.url==='api/subscription/crypto');
 assert.deepEqual(JSON.parse(call.options.body),{id:'one',provider:'incy',format:'json'});
 change(field('Формат содержимого'),'links');
 assert.equal(d.querySelector('textarea.link').value,record.url);
 }finally{dom.window.close()}
});

test('new VLESS/Trojan inbound has no manually generated client',async()=>{
 const {dom,d,button,field,change,calls}=await setup();
 try{
 button('+ Добавить inbound').click();
 assert.equal(field('UUID'),undefined);
 assert.equal(button('+ Клиент'),undefined);
 change(field('Протокол'),'trojan');
 assert.equal(button('+ Клиент'),undefined);
 assert.equal(field('Пароль'),undefined);
 button('Сохранить').click();
 const call=await waitFor(()=>calls.find(c=>c.url==='api/xray/apply'));
 const applied=JSON.parse(JSON.parse(call.options.body).content);
 assert.deepEqual(applied.inbounds.at(-1).settings.clients,[]);
 assert.deepEqual(applied.inbounds[0],config.inbounds[0]);
 await waitFor(()=>d.querySelector('#alert').textContent==='Готово');
 }finally{dom.window.close()}
});
test('subscription form saves limits and local Happ fallback requests selected format',async()=>{
 const record={id:'one',uuid:'new-uuid',name:'Test',path:'/custom/abcdefghijklmn',url:'https://panel.example.com/custom/abcdefghijklmn',enabled:true,tags:['test'],count:1,missing:[],trafficGb:50,expires:'2099-12-31',hwidLimit:2,ipLimit:3};
 const info={...subscriptionInfo,subscriptions:[record]};
 const {dom,d,button,field,calls}=await setup(config,{'api/subscriptions':info,'api/subscription/save':info,'api/subscription/crypto':{ok:true,link:'happ://crypt4/test'}},'Подписки');
 try{
 await waitFor(()=>button('Правка'));button('Правка').click();
 assert.equal(field('Трафик, ГБ (0 = без лимита)').value,'50');
 field('Трафик, ГБ (0 = без лимита)').value='100';
 field('HWID (0 = без лимита)').value='4';
 button('Сохранить подписку').click();
 const call=await waitFor(()=>calls.find(c=>c.url==='api/subscription/save'));
 const saved=JSON.parse(call.options.body);
 assert.equal(saved.trafficGb,100);assert.equal(saved.hwidLimit,4);assert.equal(saved.ipLimit,3);assert.equal(saved.expires,'2099-12-31');
 await waitFor(()=>d.querySelector('#alert').textContent==='Готово');
 button('Ссылки').click();button('JSON подписка').click();button('Happ crypt4 (локально)').click();
 await waitFor(()=>d.querySelector('textarea.link').value==='happ://crypt4/test');
 assert.deepEqual(JSON.parse(calls.find(c=>c.url==='api/subscription/crypto').options.body),{id:'one',provider:'happ4',format:'json'});
 }finally{dom.window.close()}
});


test('DNS and Psiphon screens preserve each other’s saved inbound tags',async()=>{
 const data={ok:true,revision:'abc',servers:['1.1.1.1'],dnsTags:['test'],psiphonTags:['other'],inbounds:['test','other'],psiphon:{configured:true,state:'active',outbound:{settings:{servers:[{address:'127.0.0.1',port:1080}]}}},provision:{active:false,components:{}}};
 const {dom,d,button,field,change,calls}=await setup(config,{'api/egress':data},'DNS');
 try{
 await waitFor(()=>button('Сохранить DNS'));
 const editor=d.querySelector('[aria-label="DNS серверы"]');editor.value='https://dns.google/dns-query';
 change(field('Изменить глобальный DNS'),'true');
 assert.equal(d.querySelectorAll('fieldset').length,1);
 button('Сохранить DNS').click();
 const call=await waitFor(()=>calls.find(c=>c.url==='api/egress/apply'));
 assert.deepEqual(JSON.parse(call.options.body),{revision:'abc',servers:['https://dns.google/dns-query'],replaceDns:true,dnsTags:['test'],psiphonTags:['other']});
 await waitFor(()=>d.querySelector('#alert').textContent==='Готово');
 }finally{dom.window.close()}
});
test('WEB tab shows real provisioning failure and offers retry',async()=>{
 const data={ok:true,telemtWeb:{configured:false},provision:{active:false,components:{web:{state:'failed',message:'DNS error'}}}};
 const {dom,d,button,calls}=await setup(config,{'api/integrations':data},'WEB Proxy');
 try{
 await waitFor(()=>button('Установить / восстановить компоненты'));
 assert.match(d.querySelector('#view').textContent,/DNS error/);
 button('Установить / восстановить компоненты').click();
 const call=await waitFor(()=>calls.find(c=>c.url==='api/integrations/start'));
 assert.deepEqual(JSON.parse(call.options.body),{});
 await waitFor(()=>d.querySelector('#alert').textContent==='Готово');
 }finally{dom.window.close()}
});


test('editor replaces list, one save applies and client count is compact',async()=>{
 const {dom,d,button,field,calls}=await setup();
 try{
 assert.equal(d.querySelectorAll('.connection-table tbody tr').length,1);
 assert.equal(d.querySelector('.client-count').textContent,'1');
 assert.equal(d.querySelector('.connection-table details'),null);
 assert.equal(button('Применить'),undefined);
 button('Правка').click();
 assert.equal(d.querySelector('.connection-table').closest('.box').hidden,true);
 assert.equal(d.querySelector('.inbound-form').hidden,false);
 field('Порт').value='10443';
 button('Сохранить').click();
 await waitFor(()=>d.querySelector('.inbound-form').hidden);
 assert.equal(calls.filter(c=>c.url==='api/xray/apply').length,1);
 assert.match(d.querySelector('.connection-table').textContent,/10443/);
 }finally{dom.window.close()}
});
test('failed save keeps editor visible and previous table intact',async()=>{
 const {dom,d,button,field,calls}=await setup(config,{'api/xray/apply':{ok:false,error:'Конфигурация отклонена'}});
 try{
 button('Правка').click();field('Порт').value='10443';button('Сохранить').click();
 await waitFor(()=>d.querySelector('#alert').textContent.includes('отклонена'));
 assert.equal(d.querySelector('.inbound-form').hidden,false);
 assert.equal(field('Порт').value,'10443');
 assert.equal(calls.filter(c=>c.url==='api/xray/apply').length,1);
 button('Отмена').click();
 assert.match(d.querySelector('.connection-table').textContent,/8443/);
 }finally{dom.window.close()}
});


test('split routing editor builds, reorders, validates and saves scoped rules',async()=>{
 const existing={type:'field',ruleTag:'mollray-split-rule-1',outboundTag:'direct',port:'443'};
 const data={ok:true,revision:'initial',inbounds:['test','other'],targets:[{tag:'direct',protocol:'freedom'},{tag:'mollray-egress-psiphon',protocol:'socks'}],rules:[existing],domainStrategy:'AsIs',manual:[],default:{tag:'direct',protocol:'freedom'}};
 const {dom,d,button,field,calls}=await setup(config,{'api/routing':data,'api/routing/validate':{ok:true,message:'Проверено'},'api/routing/apply':{ok:true,message:'Сохранено'}},'Маршрутизация');
 try{
 await waitFor(()=>button('+ Добавить правило'));
 button('+ Добавить правило').click();
 assert.equal(d.querySelector('.routing-page').hidden,true);
 field('Исходящий маршрут').value='mollray-split-block';
 const inputs=d.querySelectorAll('.routing-input');inputs[0].value='example.com\nfull:example.org';
 const checks=d.querySelectorAll('.routing-form input[type=checkbox]');checks[1].checked=true;
 button('Готово').click();
 assert.equal(d.querySelectorAll('.routing-rule').length,2);
 d.querySelectorAll('.routing-rule')[1].querySelector('button').click();
 assert.match(d.querySelector('.routing-rule-heading').textContent,/Блокировать/);
 field('Стратегия доменов').value='IPOnDemand';
 button('Проверить правила').click();
 await waitFor(()=>d.querySelector('#alert').textContent==='Проверено');
 assert.equal(calls.filter(c=>c.url==='api/routing/apply').length,0);
 button('Сохранить правила').click();
 const saved=await waitFor(()=>calls.find(c=>c.url==='api/routing/apply'));
 const body=JSON.parse(saved.options.body);
 assert.equal(body.revision,'initial');
 assert.equal(body.domainStrategy,'IPOnDemand');
 assert.deepEqual(body.rules,[{outboundTag:'mollray-split-block',domain:['example.com','full:example.org'],inboundTag:['other']},existing]);
 await waitFor(()=>d.querySelectorAll('.routing-rule').length===1);
 }finally{dom.window.close()}
});


test('subscription sets shared profile and per-config override',async()=>{
 const info={...subscriptionInfo,routeProfiles:[{id:'ru',name:'RU'},{id:'ch',name:'CH'}]};
 const {dom,d,button,field,calls}=await setup(config,{'api/subscriptions':info,'api/subscription/save':info},'Подписки');
 try{
 await waitFor(()=>button('+ Создать подписку'));button('+ Создать подписку').click();
 field('Имя').value='Test';
 field('Маршрутизация подписки').value='ru';
 field('Маршрут этого конфига').value='ch';
 d.querySelector('.subscription-choice input').checked=true;
 button('Сохранить подписку').click();
 const call=await waitFor(()=>calls.find(c=>c.url==='api/subscription/save'));
 const saved=JSON.parse(call.options.body);
 assert.equal(saved.routeProfile,'ru');assert.deepEqual(saved.routeOverrides,{test:'ch'});
 await waitFor(()=>d.querySelector('#alert').textContent==='Готово');
 }finally{dom.window.close()}
});
test('components menu contains exactly three component destinations',async()=>{
 const {dom,d,button}=await setup(config,{},'Дополнительные компоненты');
 try{
 assert.equal(d.querySelector('#nav').textContent.includes('WEB Proxy'),false);
 assert.ok(button('Открыть Telegram Proxy'));assert.ok(button('Открыть DNS'));assert.ok(button('Открыть Psiphon'));
 button('Открыть Telegram Proxy').click();assert.ok(button('WEB Proxy'));assert.ok(button('MTProto / Telemt'));
 }finally{dom.window.close()}
});
test('personal routing editor saves a copied preset with explicit redirect action',async()=>{
 const preset={id:'ru',name:'RU',default:'Proxy',builtin:true,rules:[{action:'Direct',domains:['domain:example.org'],ips:[]}]};
 const {dom,d,button,field,calls}=await setup(config,{'api/routing':{ok:true,inbounds:[],targets:[],rules:[],default:{tag:'direct',protocol:'freedom'}},'api/profiles':{ok:true,profiles:[preset]},'api/profiles/save':{ok:true,profiles:[preset]}},'Маршрутизация');
 try{
 await waitFor(()=>button('Персональные маршруты'));button('Персональные маршруты').click();
 await waitFor(()=>button('Копировать в свой профиль'));button('Копировать в свой профиль').click();
 field('Действие').value='Redirect';field('Redirect: host:port').value='example.net:443';
 button('Сохранить профиль').click();
 const call=await waitFor(()=>calls.find(c=>c.url==='api/profiles/save'));
 const payload=JSON.parse(call.options.body);
 assert.equal(payload.operation,'create');assert.equal(payload.rules[0].target,'example.net:443');
 await waitFor(()=>d.querySelector('#alert').textContent==='Готово');
 }finally{dom.window.close()}
});


test('VPN protocol page creates a WireGuard peer and shows one-time export',async()=>{
 const state={ok:true,revision:'initial',xray:[],native:[]};
 const {dom,d,button,field,calls}=await setup(config,{'api/vpn':state,'api/vpn/action':{ok:true,export:{filename:'alice.conf',content:'[Interface]\nPrivateKey = synthetic-test-key',once:true}}});
 try{
 button('VPN-протоколы').click();await waitFor(()=>button('Создать экземпляр'));
 field('Имя клиента').value='alice';field('Порт').value='51820';
 button('Создать экземпляр').click();
 const call=await waitFor(()=>calls.find(c=>c.url==='api/vpn/action'));
 assert.deepEqual(JSON.parse(call.options.body),{kind:'wireguard',operation:'create',revision:'initial',name:'alice',port:51820});
 await waitFor(()=>button('Скачать конфиг'));
 assert.match(d.querySelector('#view').textContent,/приватный ключ не хранится/);
 assert.equal(d.querySelector('textarea.editor').value,'[Interface]\nPrivateKey = synthetic-test-key');
 }finally{dom.window.close()}
});
test('routing workspace adds outbound and validates section without editing inbounds',async()=>{
 const data={ok:true,revision:'test-revision',outbounds:[{tag:'direct',protocol:'freedom'}],balancers:[],routing:{rules:[]}};
 const {dom,d,button,calls}=await setup(config,{'api/routing':{ok:true,inbounds:[],rules:[],targets:[]},'api/routing/workspace':data,'api/routing/workspace/validate':{ok:true}},'Маршрутизация');
 try{
 await waitFor(()=>button('Outbounds'));button('Outbounds').click();await waitFor(()=>button('+ Outbound'));
 button('+ Outbound').click();
 d.querySelector('textarea.editor').value=JSON.stringify({tag:'second',protocol:'blackhole'});
 button('Готово').click();
 button('Проверить секцию').click();
 const call=await waitFor(()=>calls.find(c=>c.url==='api/routing/workspace/validate'));
 assert.deepEqual(JSON.parse(call.options.body),{section:'outbounds',items:[{tag:'direct',protocol:'freedom'},{tag:'second',protocol:'blackhole'}],revision:'test-revision'});
 assert.equal(calls.some(c=>c.url==='api/xray/apply'),false);
 await waitFor(()=>d.querySelector('#alert').textContent==='Готово');
 }finally{dom.window.close()}
});


test('AmneziaWG version and custom profile are submitted to the native engine',async()=>{
 const state={ok:true,revision:'original',xray:[],native:[{kind:'amneziawg',installed:true,configured:false,active:false,clients:[]}]};
 const {dom,d,button,field,change,calls}=await setup(config,{'api/vpn':state,'api/vpn/action':options=>{
 const payload=JSON.parse(options.body);
 return payload.operation==='profile_defaults'
 ? {ok:true,profile:{version:payload.version,params:{Jc:'3',Jmin:'40',Jmax:'90',S1:'16',S2:'16',S3:'16',S4:'16',H1:'1',H2:'2',H3:'3',H4:'4'}}}
 : {ok:true,message:'Сохранено.'}
 }});
 try{
 button('VPN-протоколы').click();await waitFor(()=>button('AmneziaWG'));button('AmneziaWG').click();
 assert.ok(field('Версия AmneziaWG'));
 change(field('Версия AmneziaWG'),'3.1');
 d.querySelector('.vpn-engine details').open=true;
 button('Сгенерировать шаблон').click();
 await waitFor(()=>d.querySelector('textarea[aria-label="Параметры AmneziaWG JSON"]')?.value.includes('"Jc"'));
 const editor=d.querySelector('textarea[aria-label="Параметры AmneziaWG JSON"]');
 const profile=JSON.parse(editor.value);profile.Jc='4';editor.value=JSON.stringify(profile);
 field('Имя клиента').value='alice';
 button('Создать экземпляр').click();
 const saved=await waitFor(()=>calls.find(c=>c.url==='api/vpn/action'&&JSON.parse(c.options.body).operation==='create'));
 const payload=JSON.parse(saved.options.body);
 assert.equal(payload.version,'3.1');assert.equal(payload.params.Jc,'4');
 assert.equal(payload.name,'alice');assert.equal(payload.port,51821);
 await waitFor(()=>d.querySelector('#alert').textContent==='Сохранено.');
 }finally{dom.window.close()}
});

test('AmneziaWG profile editor hides header key and guards active clients',async()=>{
 const state={ok:true,revision:'original',xray:[],native:[{kind:'amneziawg',installed:true,configured:true,active:true,
   port:51821,clients:[{name:'alice',address:'10.79.0.2/32',lastHandshake:1700000000,rxBytes:1048576,txBytes:2097152}],
   profile:{version:'3.1',params:{Jc:'3',Jmin:'40',Jmax:'90',S1:'16',S2:'16',S3:'16',S4:'16',
      H1:'1',H2:'2',H3:'3',H4:'4',HeaderProtectionKey:'(скрыт)'}}}]};
 const {dom,d,button}=await setup(config,{'api/vpn':state});
 try{
 button('VPN-протоколы').click();await waitFor(()=>button('AmneziaWG'));button('AmneziaWG').click();
 assert.ok(button('Применить профиль').disabled);
 const editor=d.querySelector('textarea[aria-label="Редактор параметров AmneziaWG"]');
 assert.ok(editor);assert.doesNotMatch(editor.value,/HeaderProtectionKey/);
 assert.match(d.querySelector('.vpn-engine').textContent,/отзовите всех клиентов/i);
 assert.match(d.querySelector('.vpn-engine').textContent,/Handshake/);
 assert.match(d.querySelector('.vpn-engine').textContent,/МиБ/);
 }finally{dom.window.close()}
});

test('AmneziaWG polls the installer and copies the failed build log as text',async()=>{
 let state={kind:'amneziawg',installed:false,clients:[]},copied='',poll;
 const {dom,w,d,button}=await setup(config,{'api/vpn':()=>({ok:true,native:[state]}),'api/vpn/action':()=>({ok:true})});
 try{
 w.navigator.clipboard={writeText:async value=>{copied=value}};
 const timer=w.setTimeout.bind(w);
 w.setTimeout=(fn,ms,...args)=>ms===2500?(poll=fn,12345):timer(fn,ms,...args);
 button('VPN-протоколы').click();await waitFor(()=>button('AmneziaWG'));button('AmneziaWG').click();
 button('Установить движок').click();await waitFor(()=>poll);
 state={...state,install:{state:'running',log:'go build'}};
 await poll();
 assert.equal(d.querySelector('.awg-install-log').textContent,'go build');
 assert.equal(button('Установить движок'),undefined);
 state={...state,install:{state:'failed',log:'error: <img src=x>'}};
 await poll();
 assert.ok(button('Установить движок'));
 assert.equal(d.querySelector('.awg-install-log img'),null);
 button('Копировать журнал').click();
 await waitFor(()=>d.getElementById('alert').textContent==='Журнал скопирован.');
 assert.equal(copied,state.install.log);
 }finally{dom.window.close()}
});

test('TrustTunnel client can export tt://, render local QR and switch to TOML',async()=>{
 const state={ok:true,native:[{kind:'trusttunnel',active:true,installed:true,configured:true,clients:[{name:'alice'}]}]};
 const {dom,d,button,calls}=await setup(config,{'api/vpn':state,'api/vpn/action':options=>{
 const payload=JSON.parse(options.body);
 return {ok:true,export:payload.operation==='export_link'?{type:'tt',content:'tt://?abc'}:{filename:'alice.toml',content:'server'}}
 },'api/qr':{ok:true,image:'data:image/svg+xml;base64,QQ=='}});
 try{
 button('VPN-протоколы').click();await waitFor(()=>button('TrustTunnel'));button('TrustTunnel').click();
 button('Ссылка tt://').click();await waitFor(()=>button('Показать QR-код'));
 assert.equal(d.querySelector('textarea').value,'tt://?abc');
 assert.equal(JSON.parse(calls.find(c=>c.url==='api/vpn/action').options.body).name,'alice');
 button('Показать QR-код').click();await waitFor(()=>d.querySelector('.trust-qr')?.src);
 assert.equal(JSON.parse(calls.find(c=>c.url==='api/qr').options.body).value,'tt://?abc');
 button('Конфиг .toml').click();await waitFor(()=>button('Скачать конфиг'));
 assert.equal(d.querySelector('.trust-qr'),null);
 assert.equal(d.querySelector('textarea').value,'server');
 }finally{dom.window.close()}
});

test('Psiphon v1 migration submits an explicit mode without touching WEB or routing',async()=>{
 const data={ok:true,revision:'r',inbounds:['test'],psiphonTags:['test'],psiphon:{configured:true,version:'1.9',mode:'legacy',targetVersion:'2.2',outbound:{settings:{servers:[{address:'127.0.0.1',port:31080}]}}}};
 const {dom,d,button,field,change,calls}=await setup(config,{'api/egress':data},'Psiphon');
 try{
 await waitFor(()=>button('Обновить Psiphon'));
 assert.equal(field('Режим Psiphon').value,'socks');
 change(field('Режим Psiphon'),'packet');
 button('Обновить Psiphon').click();
 const call=await waitFor(()=>calls.find(c=>c.url==='api/integrations/start'));
 assert.deepEqual(JSON.parse(call.options.body),{psiphonMode:'packet'});
 await waitFor(()=>d.querySelector('#alert').textContent==='Готово');
 assert.equal(calls.some(c=>c.url==='api/egress/apply'),false);
 }finally{dom.window.close()}
});

test('Psiphon 2.2 packet interface renders without a SOCKS listener and preserves selected inbounds',async()=>{
 const data={ok:true,revision:'r',inbounds:['test'],psiphonTags:['test'],psiphon:{configured:true,state:'active',version:'2.2',targetVersion:'2.2',mode:'packet',region:'DE',outbound:{protocol:'freedom',streamSettings:{sockopt:{interface:'vps-psiphon',domainStrategy:'ForceIPv4v6'}}}}};
 const {dom,d,button,field,calls}=await setup(config,{'api/egress':data},'Psiphon');
 try{
 await waitFor(()=>button('Сохранить Psiphon'));
 assert.match(d.querySelector('#view').textContent,/vps-psiphon · IPv4 \/ IPv6/);
 assert.equal(field('Режим Psiphon'),undefined);
 button('Сохранить Psiphon').click();
 const call=await waitFor(()=>calls.find(c=>c.url==='api/egress/apply'));
 assert.deepEqual(JSON.parse(call.options.body).psiphonTags,['test']);
 await waitFor(()=>d.querySelector('#alert').textContent==='Готово'&&button('Сохранить Psiphon'));
 }finally{dom.window.close()}
});

test('Security lists sessions as text and revokes another device using its public id',async()=>{
 const state={ok:true,sessions:[{current:true,id:'current',ip:'127.0.0.1',created:1,last:1,expires:2},{current:false,id:'remote',device:'<img src=x>',ip:'192.0.2.1',created:1,last:1,expires:2}],events:[{time:1,code:303,event:'login',ip:'127.0.0.1'}]};
 const {dom,d,button,calls}=await setup(config,{'api/security':state,'api/security/revoke':()=>{state.sessions.pop();return {ok:true}}},'Безопасность');
 try{
 await waitFor(()=>button('Завершить сессию'));
 assert.equal(d.querySelectorAll('.session-entry').length,2);
 assert.equal(d.querySelector('.session-entry img'),null);
 assert.match(d.querySelector('.audit-entry').textContent,/Вход/);
 button('Завершить сессию').click();
 await waitFor(()=>d.querySelectorAll('.session-entry').length===1);
 assert.deepEqual(JSON.parse(calls.find(c=>c.url==='api/security/revoke').options.body),{id:'remote'});
 assert.equal(button('Завершить остальные'),undefined);
 }finally{dom.window.close()}
});
