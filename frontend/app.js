'use strict';
let leaveGuard=null;
const routes={overview:'Обзор',inbounds:'Подключения',vpn:'VPN-протоколы',subscriptions:'Подписки',updates:'Обновления',components:'Дополнительные компоненты',telemt:'Telegram Proxy',integrations:'WEB Proxy',egress:'DNS',psiphon:'Psiphon',routing:'Маршрутизация',outbounds:'Исходящие соединения',balancers:'Балансировщики',routingJson:'Routing JSON',profiles:'Персональные маршруты',xray:'Xray JSON',services:'Службы',website:'Сайт Nginx',logs:'Журналы',security:'Безопасность',about:'О проекте'};
const names={nginx:'Nginx',xray:'Xray Core',telemt:'Telemt','mollray-panel':'mollray UI','mollray-agent':'Локальный агент','certbot.timer':'Certbot / таймер'};
const $=id=>document.getElementById(id);
const create=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n};
const button=(label,handler,cls)=>{const n=create('button',label,cls);n.addEventListener('click',handler);return n};
let page='overview',csrf='',busy=false;
let flashTimer;
function flash(message,error=false){clearTimeout(flashTimer);const box=$('alert');box.textContent=message;box.className=error?'alert error':'alert';box.hidden=false;if(!error)flashTimer=setTimeout(()=>{box.hidden=true},4500)}
function clearFlash(){clearTimeout(flashTimer);$('alert').hidden=true}
async function request(route,method='GET',payload){const headers={'Accept':'application/json'};if(method!=='GET'){headers['Content-Type']='application/json';headers['X-MollRay-CSRF']=csrf}const response=await fetch('api/'+route,{method,headers,body:payload===undefined?undefined:JSON.stringify(payload),cache:'no-store',credentials:'same-origin'});let data;try{data=await response.json()}catch{throw new Error('Сервер вернул некорректный ответ.')}if(!response.ok||!data.ok){if(response.status===401){location.reload();throw new Error('Сессия завершена.')}throw new Error(data.error||data.message||'Ошибка сервера.')}return data}
async function act(fn,success){if(busy)return;busy=true;clearFlash();try{const result=await fn();flash(result.message||success||'Готово');return result}catch(error){flash(error.message,true)}finally{busy=false}}
function loading(){return create('p','Загрузка данных с VPS…','muted')}
function root(){const view=create('div');view.append(loading());$('view').replaceChildren(view);return view}
function selectPage(next){if(busy||!routes[next])return;if(leaveGuard&&!leaveGuard())return;leaveGuard=null;page=next;clearFlash();render()}
function navigation(){const nav=$('nav');nav.replaceChildren();for(const [key,label] of Object.entries(routes)){if(['xray','vpn','telemt','integrations','egress','psiphon','profiles','outbounds','balancers','routingJson'].includes(key))continue;nav.append(button(label,()=>selectPage(key),page===key||(['xray','vpn'].includes(page)&&key==='inbounds')||(key==='components'&&['telemt','integrations','egress','psiphon'].includes(page))||(key==='routing'&&['profiles','outbounds','balancers','routingJson'].includes(page))?'active':''))}}
function bytes(value){
 if(!Number.isFinite(value))return '—';
 let i=0,n=value;const units=['Б','КиБ','МиБ','ГиБ','ТиБ'];
 while(n>=1024&&i<units.length-1){n/=1024;i++}
 return n.toFixed(i?1:0)+' '+units[i]
}
function speed(value){return Number.isFinite(value)?(value*8/1e6).toFixed(2)+' Мбит/с':'—'}
function uptime(value){if(!Number.isFinite(value))return '—';const m=Math.floor(value/60);return Math.floor(m/1440)+' д '+Math.floor(m%1440/60)+' ч '+m%60+' мин'}
function svgNode(tag,attrs={},value){
 const node=document.createElementNS('http://www.w3.org/2000/svg',tag);
 for(const [key,val] of Object.entries(attrs))node.setAttribute(key,String(val));
 if(value!==undefined)node.textContent=value;
 return node
}
function drawNetwork(svg,points){
 svg.replaceChildren();
 const width=720,height=220,left=66,right=14,top=15,bottom=28,w=width-left-right,h=height-top-bottom;
 const max=Math.max(1,...points.flatMap(p=>[p.rx,p.tx]).filter(Number.isFinite));
 const ceiling=Math.max(1,Math.ceil(max*8/1e6))*1e6/8;
 for(let i=0;i<=4;i++){
 const y=top+h*i/4;
 svg.append(svgNode('line',{x1:left,x2:width-right,y1:y,y2:y,class:'network-grid'}));
 svg.append(svgNode('text',{x:left-7,y:y+4,'text-anchor':'end',class:'network-axis'},(ceiling*(1-i/4)*8/1e6).toFixed(1)));
 }
 svg.append(svgNode('text',{x:8,y:12,class:'network-axis'},'Мбит/с'));
 if(points.length){
 const end=points.at(-1).time,start=Math.min(points[0].time,end-120000),span=Math.max(1,end-start);
 const x=t=>left+(t-start)/span*w;
 for(const [key,cls] of [['rx','network-rx'],['tx','network-tx']]){
 let path='',started=false;
 for(const p of points){if(!Number.isFinite(p[key])){started=false;continue}path+=(started?'L':'M')+x(p.time).toFixed(1)+' '+(top+h*(1-p[key]/ceiling)).toFixed(1)+' ';started=true}
 svg.append(svgNode('path',{d:path,class:cls,fill:'none'}));
 }
 svg.append(svgNode('text',{x:left,y:height-6,class:'network-axis'},'−120 с'),svgNode('text',{x:width-right,y:height-6,'text-anchor':'end',class:'network-axis'},'сейчас'));
 }
}
async function overview(){
 const view=root(),statusBox=create('section',undefined,'box'),hardware=create('section',undefined,'box'),cards=create('div',undefined,'cards'),network=create('section',undefined,'box');
 const cpu=create('strong','—','value'),ram=create('strong','—','value'),disk=create('strong','—','value');
 function metricCard(label,value){const c=create('article',undefined,'card');c.append(create('span',label,'muted'),value);return c}
 cards.append(metricCard('CPU',cpu),metricCard('ОЗУ',ram),metricCard('Диск /',disk));
 const details=create('dl',undefined,'server-details'),interfaceSelect=create('select'),rates=create('p','Ожидание двух измерений…'),notice=create('p','','muted');
 const svg=svgNode('svg',{viewBox:'0 0 720 220',role:'img','aria-label':'Скорость входящего и исходящего трафика'});
 const legend=create('div',undefined,'network-legend');legend.append(create('span','● Входящий','rx-label'),create('span','● Исходящий','tx-label'));
 hardware.append(create('h2','Характеристики сервера'),details);
 network.append(create('h2','Сеть · последние 2 минуты'),create('p','Скорость по счётчикам интерфейса Linux; это весь трафик VPS, не только VPN.','muted'),interfaceSelect,rates,legend,svg,notice);
 statusBox.append(create('h2','Компоненты mollray'),loading());
 view.replaceChildren(cards,hardware,network,statusBox);
 let points=[],selected='',lastStatus=0,stopped=false;
 function reset(){points=[];drawNetwork(svg,points)}
 interfaceSelect.onchange=()=>{selected=interfaceSelect.value;reset()};
 async function refreshStatus(){
 try{
 const state=await request('status');if(!view.isConnected)return;
 const table=create('div',undefined,'component-list');
 for(const [name,value] of Object.entries({...state.services,...state.components})){
 const row=create('div',undefined,'row');row.append(create('strong',names[name]||name),create('span',value==='active'?'Работает':value==='inactive'?'Остановлен':value,value==='active'?'pill up':'pill down'));table.append(row)
 }
 statusBox.replaceChildren(create('h2','Компоненты mollray'),table,create('p','Xray config: '+(state.xray_config_exists?'найден':'нет')+' · HTML: '+(state.site_exists?'найден':'нет'),'muted'));
 }catch(e){if(view.isConnected)statusBox.replaceChildren(create('h2','Компоненты mollray'),create('p','Агент недоступен: '+e.message,'notice'))}
 }
 async function tick(){
 if(!view.isConnected||stopped)return;
 if(Date.now()-lastStatus>10000){lastStatus=Date.now();refreshStatus()}
 try{
 const m=await request('metrics');if(!view.isConnected||stopped)return;
 if(!m.memory||!m.disk||!m.network)throw Error('Метрики недоступны');
 cpu.textContent=m.cpuPercent===null?'Измерение…':m.cpuPercent+'%';
 ram.textContent=m.memory.percent+'% · '+bytes(m.memory.used)+' / '+bytes(m.memory.total);
 disk.textContent=bytes(m.disk.used)+' / '+bytes(m.disk.total);
 details.replaceChildren();
 for(const [k,v] of [['Хост',m.hostname],['ОС',m.os],['Ядро',m.kernel],['Архитектура',m.architecture],['Процессор',m.cpuModel],['Логические CPU',m.cores],['Load average',m.load.map(x=>x.toFixed(2)).join(' / ')],['Uptime',uptime(m.uptime)],['Swap',bytes(m.memory.swapUsed)+' / '+bytes(m.memory.swapTotal)]]){
 details.append(create('dt',k),create('dd',String(v??'—')))
 }
 const available=Object.keys(m.network);
 if(!selected||!available.includes(selected)){selected=m.defaultInterface||available[0]||'';reset()}
 if(Array.from(interfaceSelect.options,o=>o.value).join('|')!==available.join('|')){
 interfaceSelect.replaceChildren();for(const name of available){const option=create('option',name);option.value=name;interfaceSelect.append(option)}
 }
 interfaceSelect.value=selected;
 const net=m.network[selected];
 if(net){
 points.push({time:m.timestamp,rx:net.rxBps,tx:net.txBps});points=points.filter(p=>p.time>=m.timestamp-120000).slice(-61);
 rates.textContent='↓ '+speed(net.rxBps)+'    ↑ '+speed(net.txBps)+' · Всего ↓ '+bytes(net.rxBytes)+' / ↑ '+bytes(net.txBytes);
 drawNetwork(svg,points);notice.textContent='Обновление каждые 2 секунды. История хранится только до закрытия страницы.';
 }else{rates.textContent='Нет доступных интерфейсов';reset()}
 }catch(e){if(view.isConnected)notice.textContent='Метрики: '+e.message}
 if(view.isConnected&&!stopped)setTimeout(tick,2000)
 }
 await tick();
}
async function xray(){const view=root();try{const data=await request('xray');const box=create('section',undefined,'box');box.append(button('← Подключения',()=>selectPage('inbounds')),create('h2','Полный config.json'),create('p','Изменения сохраняются на VPS только после проверки ядром. Перед записью создаётся резервная копия, при ошибке запуска выполняется откат.','muted'));let revision=data.revision,saved=data.content;const editor=create('textarea',undefined,'editor');editor.value=data.content;leaveGuard=()=>{if(editor.value===saved)return true;flash('Сохраните полный JSON или нажмите «Отмена изменений».',true);return false};editor.spellcheck=false;editor.setAttribute('aria-label','Xray config.json');const controls=create('div',undefined,'toolbar');const output=create('div','Правки пока не применены.','log');output.setAttribute('aria-live','polite');const test=button('✓ Проверить конфиг',async()=>{const result=await act(()=>request('xray/validate','POST',{content:editor.value}));if(result)output.textContent=result.message||'Xray: конфигурация корректна.'});const apply=button('Сохранить JSON',async()=>{const result=await act(()=>request('xray/apply','POST',{content:editor.value,revision}));if(result){revision=result.revision;saved=editor.value;output.textContent=result.message}},'primary');controls.append(test,apply,button('Отмена изменений',()=>{editor.value=saved;clearFlash()}));box.append(editor,controls,output);view.replaceChildren(box)}catch(error){view.replaceChildren(create('div',error.message,'notice'))}}
async function services(){const view=root();try{const data=await request('status');const box=create('section',undefined,'box');box.append(create('h2','Управление службами'),create('p','Разрешены только Nginx, Xray и Telemt. Для Nginx доступна исключительно безопасная перезагрузка после nginx -t.','muted'));for(const [name,status] of Object.entries(data.services)){const row=create('div',undefined,'row');row.append(create('strong',names[name]||name),create('span',status,status==='active'?'pill up':'pill down'));const actions=create('div',undefined,'actions');const cmds=name==='nginx'?['reload']:['start','restart','stop'];for(const cmd of cmds){const labels={start:'Запустить',restart:'Перезапустить',stop:'Остановить',reload:'Проверить и перечитать'};actions.append(button(labels[cmd],async()=>{const result=await act(()=>request('service','POST',{name,operation:cmd}));if(result)services()},cmd==='stop'?'danger':''))}row.append(actions);box.append(row)}view.replaceChildren(box)}catch(error){view.replaceChildren(create('div',error.message,'notice'))}}
async function website(){const view=root();try{const data=await request('site');const box=create('section',undefined,'box');box.append(create('div','Nginx / статический сайт','tag'),create('h2','Редактор index.html'),create('p','Редактируется только /var/www/mollray/index.html. Системная конфигурация Nginx из браузера пока недоступна.','muted'));const editor=create('textarea',undefined,'editor');editor.value=data.content;editor.spellcheck=false;const controls=create('div',undefined,'toolbar');controls.append(button('Проверить Nginx',()=>act(()=>request('nginx/test','POST',{}))),button('Сохранить HTML',async()=>{await act(()=>request('site/save','POST',{content:editor.value}))},'primary'));box.append(editor,controls);view.replaceChildren(box)}catch(error){view.replaceChildren(create('div',error.message,'notice'))}}
async function logs(){const view=root();const box=create('section',undefined,'box');const controls=create('div',undefined,'toolbar');const select=create('select');for(const s of ['nginx','xray','telemt','mollray-panel','mollray-agent']){const opt=create('option',s);opt.value=s;select.append(opt)}const output=create('pre','', 'log');const refresh=async()=>{output.textContent='Получение журнала…';try{const result=await request('logs?service='+encodeURIComponent(select.value));output.textContent=result.content||'Журнал пуст.'}catch(error){output.textContent=error.message}};controls.append(select,button('↻ Обновить журнал',refresh));select.onchange=refresh;box.append(create('h2','Журналы сервисов'),create('p','Последние 75 строк. Секреты могут встречаться в журналах сторонних сервисов — не публикуйте их.','muted'),controls,output);view.replaceChildren(box);await refresh()}
function about(){const view=$('view');const box=create('section',undefined,'box');box.append(create('h2','Developer MVP'),create('p','Этот выпуск обеспечивает реальные статусы, управление разрешёнными службами, редактирование Xray JSON и HTML сайта, диагностику Nginx и просмотр журналов.','muted'),create('p','Developer v0.5: подписки, мастер REALITY, метрики сервера и обновления панели. WireGuard/AmneziaWG, DNS, маршрутизация, мультихопы и multi-VPS пока не реализованы.','muted'),create('p','Безопасность: веб-процесс работает без root, операции выполняет ограниченный агент через локальный Unix-сокет. Панель доступна только после входа.','muted'));view.replaceChildren(box)}
async function render(){navigation();$('title').textContent=routes[page];const current=page;switch(current){case 'overview':return overview();case 'inbounds':return inbounds();case 'vpn':return vpnPage();case 'subscriptions':return subscriptionPage();case 'updates':return updatePage();case 'components':return componentsPage();case 'telemt':return telegramPage();case 'integrations':return integrationsPage();case 'egress':return egressPage('dns');case 'psiphon':return egressPage('psiphon');case 'routing':return routingPage();case 'outbounds':return workspacePage('outbounds');case 'balancers':return workspacePage('balancers');case 'routingJson':return workspacePage('routing');case 'profiles':return profilesPage();case 'xray':return xray();case 'services':return services();case 'website':return website();case 'logs':return logs();case 'security':return securityPage();default:return about()}}
$('refresh').onclick=()=>{if(busy)return;if(leaveGuard&&!leaveGuard())return;leaveGuard=null;render()};(async()=>{try{const res=await request('session');csrf=res.csrf;await render()}catch(error){flash(error.message,true)}})();

function field(parent,label,value='',options=null,type='text'){
 const wrap=create('label',undefined,'field');wrap.append(create('span',label));
 const input=create(options?'select':'input');if(options){for(const v of options){const o=create('option',v);o.value=v;input.append(o)}}else input.type=type;
 input.value=value;wrap.append(input);parent.append(wrap);return input;
}
function hexSecret(){return Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,'0')).join('')}
async function subscriptionPage(){
 const view=root();
 try{
 let data=await request('subscriptions');
 if(!view.isConnected)return;
 const box=create('section',undefined,'box'),list=create('div'),form=create('section',undefined,'box');
 const top=create('div',undefined,'toolbar');
 top.append(button('+ Создать подписку',()=>edit(null),'primary'),create('span','Публичный домен: '+data.domain,'muted'));
 box.append(create('h2','Подписки'),create('p','Одна подписка — отдельный UUID и пароль Trojan. Клиенты добавляются в выбранные inbound после проверки Xray. Применение перезапускает Xray.','muted'),top,list);
 form.hidden=true;view.replaceChildren(box,form);
 let editing=false;
 leaveGuard=()=>{if(!editing)return true;flash('Сохраните подписку или нажмите «Отмена».',true);return false};
 function draw(){
 list.replaceChildren();
 if(!data.subscriptions.length){list.append(create('p','Подписок пока нет.','muted'));return}
 const table=create('table',undefined,'inbound-table'),head=create('tr');
 for(const label of ['Имя','Статус','UUID','Inbound','Действия'])head.append(create('th',label));table.append(head);
 for(const record of data.subscriptions){
 const row=create('tr'),actions=create('td'),status=record.limitReason?'🚨 '+record.limitReason:record.enabled?(record.count?'Активна':'Нет доступных ключей'):'Отключена';
 const state=create('td',status+(record.missing?.length?' · отсутствуют: '+record.missing.join(', '):''));
 state.append(create('p','Трафик: '+(((record.usageUp||0)+(record.usageDown||0))/1e9).toFixed(2)+' / '+(record.trafficGb||'∞')+' ГБ','small'));
 if(record.expires)state.append(create('p','До '+record.expires+' UTC','small'));
 if(record.hwidLimit)state.append(create('p','HWID: '+(record.deviceCount||0)+' / '+record.hwidLimit,'small'));
 if(record.ipLimit)state.append(create('p','IP: '+(record.onlineIps??'—')+' / '+record.ipLimit,'small'));
 if((record.trafficGb||record.ipLimit)&&record.statsAvailable!==true)state.append(create('p','🚨 Статистика пока недоступна: лимит трафика/IP не гарантирован.','small'));
 row.append(create('td',record.name),state,create('td',record.uuid),create('td',record.tags.join(', ')));
 actions.append(button('Правка',()=>edit(record)),button('Ссылки',()=>exports(record)),button('Сброс лимитов',async()=>{
 
 const result=await act(()=>request('subscription/save','POST',{operation:'reset_limits',id:record.id}));
 if(result&&view.isConnected){data=result;draw()}
 }),button('Удалить',async()=>{
 
 const result=await act(()=>request('subscription/save','POST',{operation:'delete',id:record.id}));
 if(result&&view.isConnected){data=result;draw()}
 },'danger'));
 row.append(actions);table.append(row)
 }
 list.append(table);
 }
 function edit(record){
 if(editing)return;
 editing=true;form.hidden=false;form.replaceChildren(create('h2',record?'Редактирование подписки':'Новая подписка'));
 const grid=create('div',undefined,'grid2');
 const name=field(grid,'Имя',record?.name||'');
 const path=field(grid,'Публичный путь',record?.path||'');path.placeholder='/v2/api/случайные 15 символов';
 const enabled=field(grid,'Состояние',String(record?.enabled??true),['true','false']);
 enabled.options[0].textContent='Включена';enabled.options[1].textContent='Отключена';
 form.append(grid,create('p','Пустой путь создаёт случайный адрес /v2/api/…; можно задать собственный полный путь, последний сегмент 10–64 латинских символа/цифры. Не используйте предсказуемые токены.','muted'));
 const limits=create('fieldset');limits.append(create('legend','Лимиты подписки'));
 const limitsGrid=create('div',undefined,'grid2');
 const trafficGb=field(limitsGrid,'Трафик, ГБ (0 = без лимита)',record?.trafficGb||0,null,'number');
 const expires=field(limitsGrid,'Действует по дату (UTC)',record?.expires||'',null,'date');
 const hwidLimit=field(limitsGrid,'HWID (0 = без лимита)',record?.hwidLimit||0,null,'number');
 const ipLimit=field(limitsGrid,'Активные IP (0 = без лимита)',record?.ipLimit||0,null,'number');
 for(const [input,max] of [[trafficGb,1000000],[hwidLimit,100],[ipLimit,100]]){input.min='0';input.max=String(max);input.step='1'}
 limits.append(limitsGrid,create('p','Трафик и IP измеряются Xray примерно каждые 15 секунд. При превышении отключаются ключи подписки; для HWID ограничивается выдача новым устройствам. HWID передаёт сам клиент, это не криптографическая привязка.','muted'));
 form.append(limits);
 const availableProfiles=data.routeProfiles||[];
 const routeOptions=['',...availableProfiles.map(p=>p.id)];
 const profile=field(form,'Маршрутизация подписки',record?.routeProfile||'',routeOptions);
 for(const o of profile.options)o.textContent=o.value?availableProfiles.find(p=>p.id===o.value)?.name||o.value:'Без профиля';
 form.append(create('p','В JSON можно выбрать отдельный профиль для каждого подключения. Обычная подписка поддерживает один профиль без Redirect и Block по умолчанию; разные профили экспортируйте отдельными ссылками по подключениям либо одним JSON.','small muted'));
 const overrideInputs=[];
 const picker=create('div',undefined,'subscription-picker');
 const search=field(picker,'Поиск inbound','');search.placeholder='Название, протокол, порт, транспорт';
 const selectControls=create('div',undefined,'subscription-select-toolbar');
 const count=create('strong','','muted');
 const checks=create('div',undefined,'subscription-checks');checks.setAttribute('role','group');checks.setAttribute('aria-label','Входящие подключения');
 const selected=new Set(record?.tags||[]),rows=[];
 for(const inbound of data.inbounds){
 const label=create('div',undefined,'subscription-choice'),input=create('input');input.type='checkbox';input.value=inbound.tag;input.setAttribute('aria-label',inbound.tag);
 input.disabled=inbound.eligible===false;input.checked=!input.disabled&&selected.has(inbound.tag);
 const description=create('div',undefined,'subscription-description');
 const title=(inbound.tag||'Без тега')+' · '+inbound.protocol+' / '+inbound.network+' / '+inbound.security+' :'+inbound.port;
 description.append(create('span',title));
 if(input.disabled){label.classList.add('unavailable');description.append(create('small',inbound.reason||'Не подходит для подписки','muted'))}
 label.append(input,description);checks.append(label);
 if(!input.disabled&&availableProfiles.length){const override=field(description,'Маршрут этого конфига',record?.routeOverrides?.[inbound.tag]??'inherit',['inherit','',...availableProfiles.map(p=>p.id)]);for(const o of override.options)o.textContent=o.value==='inherit'?'Наследовать подписку':o.value?availableProfiles.find(p=>p.id===o.value)?.name||o.value:'Без профиля';overrideInputs.push({tag:inbound.tag,override});}
 rows.push({label,input,text:(title+' '+(inbound.reason||'')).toLowerCase()});
 input.addEventListener('change',updateCount);
 }
 const compatible=rows.filter(row=>!row.input.disabled);
 function updateCount(){
 count.textContent='Выбрано '+compatible.filter(row=>row.input.checked).length+' из '+compatible.length+' доступных · всего '+rows.length;
 }
 selectControls.append(button('Выбрать все',()=>{for(const row of compatible)row.input.checked=true;updateCount()}),
 button('Снять все',()=>{for(const row of compatible)row.input.checked=false;updateCount()}),count);
 search.oninput=()=>{const q=search.value.trim().toLowerCase();for(const row of rows)row.label.hidden=!!q&&!row.text.includes(q)};
 picker.append(selectControls,checks);
 if(!rows.length)checks.append(create('p','В Xray пока нет входящих подключений. Создайте и примените inbound.','notice'));
 else if(!compatible.length)picker.append(create('p','Ни один inbound не подходит для текущих форматов подписки. Причины указаны в списке.','notice'));
 const missing=Array.from(selected).filter(tag=>!compatible.some(row=>row.input.value===tag));
 if(missing.length)picker.append(create('p','При сохранении будут исключены недоступные inbound: '+missing.join(', '),'notice'));
 updateCount();
 form.append(create('h3','Входящие подключения'),picker,create('p','VLESS TCP/RAW + TLS/REALITY получает xtls-rprx-vision. На других транспортах Flow не добавляется.','muted'));
 const footer=create('div',undefined,'toolbar');
 footer.append(button('Сохранить подписку',async()=>{
 const tags=compatible.filter(row=>row.input.checked).map(row=>row.input.value);
 if(!name.value.trim()||!tags.length){flash('Введите имя и выберите хотя бы один inbound.',true);return}
 
 const quota={trafficGb:Number(trafficGb.value),expires:expires.value,hwidLimit:Number(hwidLimit.value),ipLimit:Number(ipLimit.value)};
 if(![[quota.trafficGb,1000000],[quota.hwidLimit,100],[quota.ipLimit,100]].every(([v,max])=>Number.isInteger(v)&&v>=0&&v<=max)){flash('Проверьте числовые лимиты.',true);return}
 const result=await act(()=>request('subscription/save','POST',{operation:record?'edit':'create',id:record?.id,name:name.value.trim(),path:path.value.trim(),enabled:enabled.value==='true',tags,...quota,...(availableProfiles.length?{routeProfile:profile.value,routeOverrides:Object.fromEntries(overrideInputs.filter(x=>tags.includes(x.tag)&&x.override.value!=='inherit').map(x=>[x.tag,x.override.value]))}:{})}));
 if(result&&view.isConnected){data=result;editing=false;form.hidden=true;draw()}
 },'primary'),button('Отмена',()=>{editing=false;form.hidden=true}));
 form.append(footer);form.scrollIntoView({block:'start'});
 }
 function exports(record){
 const panel=create('section',undefined,'box');panel.append(create('h2','Ссылки — '+record.name));
 if(record.limitReason||!record.count)panel.append(create('p','Подписка не выдаёт действующих ключей: '+(record.limitReason||'нет доступных подключений'),'notice'));
 const output=create('textarea',undefined,'link');output.readOnly=true;output.value=record.url;
 const qr=create('img',undefined,'qr-code');qr.alt='QR подписки';qr.hidden=true;
 let format='links';
 const formatBox=create('div',undefined,'grid2'),formatInput=field(formatBox,'Формат содержимого','links',['links','json']);
 formatInput.options[0].textContent='Base64 / обычные ссылки';formatInput.options[1].textContent='Xray JSON';
 const node=field(formatBox,'Подключение для экспорта','',['',...record.tags]);node.options[0].textContent='Все подключения';for(const o of Array.from(node.options).slice(1))o.textContent=o.value;
 const url=()=>{const q=new URLSearchParams();if(format==='json')q.set('format','json');if(node.value)q.set('node',node.value);return record.url+(q.size?'?'+q.toString():'')};
 function set(value){output.value=value;qr.hidden=true;qr.removeAttribute('src')}
 formatInput.onchange=()=>{format=formatInput.value;set(url())};node.onchange=()=>set(url());
 const controls=create('div',undefined,'toolbar');
 controls.append(button('Обычный HTTPS',()=>set(url())),button('JSON подписка',()=>{formatInput.value='json';format='json';set(url())}),button('Happ crypt5 (отправить URL в Happ)',async()=>{
 
 const result=await act(()=>request('subscription/crypto','POST',{id:record.id,provider:'happ',format,...(node.value?{node:node.value}:{}),consent:true}));
 if(result&&panel.isConnected)set(result.link)
 }),button('Happ crypt4 (локально)',async()=>{
 const result=await act(()=>request('subscription/crypto','POST',{id:record.id,provider:'happ4',format,...(node.value?{node:node.value}:{})}));
 if(result&&panel.isConnected)set(result.link)
 }),button('INCY crypt1',async()=>{
 const result=await act(()=>request('subscription/crypto','POST',{id:record.id,provider:'incy',format,...(node.value?{node:node.value}:{})}));
 if(result&&panel.isConnected)set(result.link)
 }),button('Копировать',()=>navigator.clipboard.writeText(output.value).catch(e=>flash(e.message,true))),button('QR-код',async()=>{
 const result=await act(()=>request('qr','POST',{value:output.value}));if(result&&panel.isConnected){qr.src=result.image;qr.hidden=false}
 }));
 panel.append(create('p','Ссылка — секрет доступа. Кнопка Happ crypt5 отправляет URL внешнему сервису Happ. INCY crypt1 скрывает URL, но не обеспечивает самостоятельной защиты от извлечения.','muted'),formatBox,output,controls,qr,button('Закрыть',()=>panel.remove()));view.append(panel);panel.scrollIntoView({block:'start'});
 }
 draw();
 }catch(e){if(view.isConnected)view.replaceChildren(create('p',e.message,'notice'))}
}
async function securityPage(){
 const view=root();
 try{
 const data=await request('security');
 if(!view.isConnected)return;
 const sessions=create('section',undefined,'box'),events=create('section',undefined,'box');
 const when=t=>new Date(t*1000).toLocaleString('ru-RU');
 const revoke=async id=>{
 const result=await act(()=>request('security/revoke','POST',{id}));
 if(result&&view.isConnected)await securityPage()
 };
 sessions.append(create('h2','Активные сессии'),create('p','Сессии действуют 8 часов. Перезапуск панели завершает все сессии.','muted'));
 if(data.packages?.length)sessions.append(create('p','При последнем обновлении панели APT показывал доступные обновления для пакетов '+data.packages.join(', ')+'.','notice'));
 const bar=create('div',undefined,'toolbar');
 bar.append(button('Обновить',securityPage));
 if(data.sessions.some(s=>!s.current))bar.append(button('Завершить остальные',()=>revoke('others'),'danger'));
 sessions.append(bar);
 for(const s of data.sessions){
 const row=create('article',undefined,'session-entry');
 row.append(create('strong',(s.current?'Текущая сессия · ':'')+s.ip),create('p',s.device||'Браузер неизвестен','muted'),
 create('p','Вход '+when(s.created)+' · Активность '+when(s.last)+' · До '+when(s.expires),'small'));
 if(!s.current)row.append(button('Завершить сессию',()=>revoke(s.id),'danger'));
 sessions.append(row)
 }
 events.append(create('h2','Журнал действий'),create('p','Последние 100 событий. Код показывает результат HTTP-запроса. Для фоновых задач проверьте итог в разделе компонента.','muted'));
 if(data.warning)events.append(create('p',data.warning,'notice'));
 const labels={login:'Вход',logout:'Выход',request:'Запрос API',revoke_others:'Завершение остальных сессий',revoke_session:'Отзыв сессии',service:'Управление службой',site_write:'Изменение сайта',xray_apply:'Изменение Xray',update_start:'Запуск обновления',telemt_apply:'Настройка Telemt',subscription_save:'Изменение подписки',subscription_crypto:'Экспорт подписки',integrations_start:'Проверка компонентов',egress_apply:'Настройка DNS / Psiphon',routing_apply:'Сохранение маршрутов',qr:'Создание QR-кода'};
 for(const event of data.events){
 const row=create('div',undefined,'audit-entry');
 row.append(create('span',when(event.time)),create('strong',labels[event.event]||event.event),create('span',event.ip),create('span',String(event.code),event.code>=400?'pill down':'pill up'));
 events.append(row)
 }
 view.replaceChildren(sessions,events)
 }catch(e){if(view.isConnected)view.replaceChildren(create('p',e.message,'notice'))}
}
async function updatePage(){
 const view=root(),box=create('section',undefined,'box'),status=create('p','Получение состояния…'),available=create('p','Проверка ещё не выполнена.'),controls=create('div',undefined,'toolbar');
 let candidate=null;
 const install=button('Установить обновление',async()=>{
 if(!candidate?.installable)return;
 
 const result=await act(()=>request('update/start','POST',{sha:candidate.latest}));
 if(result){install.disabled=true;status.textContent=result.message;candidate=null}
 },'primary');install.disabled=true;
 const check=button('Проверить GitHub',async()=>{
 const result=await act(()=>request('update/check'));
 if(!result||!view.isConnected)return;
 candidate=result;available.textContent='Установлено: '+(result.installed?.slice(0,12)||'неизвестно')+' · GitHub: '+result.latest.slice(0,12)+' · CI: '+result.ci+' · '+result.message;
 install.disabled=!result.installable;
 });
 controls.append(check,install);
 box.append(create('h2','Обновление mollray'),create('p','Только основная ветка официального репозитория, точный SHA и успешная CI. Нажатие «Установить обновление» разрешает запуск доверенного кода с root-правами. Обновление запускается отдельной службой, проверяет исходники и создаёт резервную копию. Xray Core и Telemt этой кнопкой не обновляются.','muted'),status,available,controls);
 view.replaceChildren(box);
 async function poll(){
 if(!view.isConnected)return;
 try{
 const data=await request('update/status');if(!view.isConnected)return;
 const job=data.job||{};status.textContent='Версия: '+(data.installed?.slice(0,12)||'неизвестно')+' · '+(job.state||'idle')+(job.message?' — '+job.message:'');
 if(data.active){install.disabled=true;check.disabled=true}else{check.disabled=false;if(candidate)install.disabled=!candidate.installable}
 }catch(e){if(view.isConnected)status.textContent='Связь с панелью временно недоступна: '+e.message}
 if(view.isConnected)setTimeout(poll,3000)
 }
 await poll();
}

async function vpnPage(){
 const view=root();
 const labels={wireguard:'WireGuard · Xray', 'outline-compatible':'Shadowsocks · совместимый с Outline', openvpn:'OpenVPN',amneziawg:'AmneziaWG',trusttunnel:'TrustTunnel',outline:'Outline Server · официальный API'};
 const descriptions={
 wireguard:'Входящий WireGuard в Xray. Маршрутизация ядра работает для его трафика; системный TUN и изменение firewall не нужны.',
 'outline-compatible':'Совместимый с приложением Outline ключ ss://, обслуживаемый Xray, а не официальным Outline Server.',
 openvpn:'Отдельная служба, собственный CA, индивидуальные сертификаты, TLS Crypt v2, AEAD и CRL. На этом этапе — частная сеть 10.78.0.0/24, без автоматического интернет-шлюза.',
 amneziawg:'AmneziaWG 1.0 / 1.5 / 2.0 / 3.0 / 3.1: отдельный awg-quick, персональные ключи, редактируемые параметры и экспорт синхронных конфигов. Нужен совместимый движок. Частная сеть 10.79.0.0/24, без NAT.',
 trusttunnel:'Отдельная служба HTTPS/HTTP2, сертификат существующего домена, собственные учётные записи, доступ к приватной сети сервера отключён.',
 outline:'Управление уже установленным Outline Server через локальный HTTPS API с проверкой SHA256 сертификата. Автоматической установки shadowbox нет.'
 };
 try{
 const data=await request('vpn');if(!view.isConnected)return;
 const header=create('section',undefined,'box'),results=create('section',undefined,'box');results.hidden=true;
 header.append(button('← Подключения',()=>selectPage('inbounds')),create('h2','VPN-протоколы'),create('p','Отдельные движки и клиенты. Операции сохраняются сразу. Порты и firewall хостинга контролируются отдельно; активная служба не гарантирует передачу трафика.','muted'));
 const pages=create('div',undefined,'toolbar');
 const kinds=['wireguard','outline-compatible','openvpn','amneziawg','trusttunnel','outline'];
 let selected='wireguard';
 const body=create('section',undefined,'box vpn-engine');
 function showExport(value,kind,name){
 if(!value?.content)return;
 const link=value.type==='tt';
 results.hidden=false;results.replaceChildren(create('h2',link?'TrustTunnel · '+name:value.filename||'Ключ доступа'),create('p',value.once?'Сохраните сейчас: приватный ключ не хранится на сервере.':'Секрет доступа — не публикуйте.','notice'));
 const text=create('textarea',undefined,'editor');text.readOnly=true;text.value=value.content;
 const bar=create('div',undefined,'toolbar');bar.append(button('Копировать',()=>navigator.clipboard.writeText(text.value).catch(e=>flash(e.message,true))));
 if(kind==='trusttunnel'){
 bar.append(button(link?'Конфиг .toml':'Ссылка tt://',()=>operate(kind,link?'export_peer':'export_link',{name})));
 if(link){
 const qr=create('img',undefined,'trust-qr');qr.hidden=true;qr.alt='QR-код TrustTunnel';
 bar.append(button('Показать QR-код',async()=>{
 const result=await act(()=>request('qr','POST',{value:text.value}));
 if(result&&qr.isConnected){qr.src=result.image;qr.hidden=false}
 }));results.append(qr)
 }
 }
 if(value.filename)bar.append(button('Скачать конфиг',()=>{const url=URL.createObjectURL(new Blob([text.value],{type:'text/plain'}));const a=create('a');a.href=url;a.download=value.filename;a.click();setTimeout(()=>URL.revokeObjectURL(url),2000)},'primary'));
 bar.append(button('Закрыть',()=>{results.replaceChildren();results.hidden=true}));results.append(text,bar);results.scrollIntoView({block:'start'})
 }
 let snapshot=data;
 let pollTimer,starting=false;
 async function refreshInstall(marker){
 if(!marker.isConnected)return;
 try{
 const next=await request('vpn');
 if(!marker.isConnected)return;
 starting=false;snapshot=next;draw()
 }catch(e){if(marker.isConnected){starting=false;flash(e.message,true);draw(false)}}
 }
 async function operate(kind,operation,extra={}){
 const result=await act(()=>request('vpn/action','POST',{kind,operation,revision:snapshot.revision,...extra}));
 if(!result||!view.isConnected)return;
 if(result.export)showExport(result.export,kind,extra.name);
 if(kind==='amneziawg'&&operation==='install'&&selected===kind){starting=true;draw();return}
 if(kind==='trusttunnel'&&['revoke_peer','stop'].includes(operation)){results.replaceChildren();results.hidden=true}
 try{snapshot=await request('vpn');if(view.isConnected)draw()}catch(e){flash('Операция завершена, перечитать состояние не удалось: '+e.message,true)}
 }
 function clientForm(parent,kind,operation,tag,withPort=false){
 const form=create('fieldset');form.append(create('legend',withPort?'Создать экземпляр и первого клиента':'Новый клиент'));
 const name=field(form,'Имя клиента','');
 const port=withPort?field(form,'Порт',({wireguard:51820,'outline-compatible':8388,openvpn:1194,amneziawg:51821,trusttunnel:24443})[kind],null,'number'):null;
 if(port){port.min='1024';port.max='65535'}
 let version=null,advanced=null;
 if(withPort&&kind==='amneziawg'){
 version=field(form,'Версия AmneziaWG','3.1',['1.0','1.5','2.0','3.0','3.1']);
 const details=create('details');details.append(create('summary','Дополнительные параметры AmneziaWG'));
 details.append(create('p','Стандартные параметры генерируются на сервере. Для ручной настройки нажмите «Сгенерировать шаблон», измените только нужные значения JSON. Ключ HeaderProtectionKey не публикуйте.','muted'));
 const preview=button('Сгенерировать шаблон',async()=>{
 const result=await act(()=>request('vpn/action','POST',{kind,operation:'profile_defaults',version:version.value}));
 if(result&&preview.isConnected)advanced.value=JSON.stringify(result.profile.params,null,2)
 });
 version.onchange=()=>{if(advanced)advanced.value=''};
 details.append(preview);
 advanced=create('textarea',undefined,'editor');advanced.setAttribute('aria-label','Параметры AmneziaWG JSON');advanced.spellcheck=false;advanced.placeholder='Пусто — стандартный профиль. Заполнено — точный JSON-объект.';
 details.append(advanced);form.append(details)
 }
 form.append(button(withPort?'Создать экземпляр':'Добавить клиента',()=>{
 const extra={name:name.value.trim()};if(tag)extra.tag=tag;if(port)extra.port=Number(port.value);
 if(version)extra.version=version.value;
 if(advanced?.value.trim()){try{extra.params=JSON.parse(advanced.value)}catch(e){flash('Неправильный JSON: '+e.message,true);return}}
 if(!extra.name){flash('Введите имя клиента.',true);return}
 operate(kind,operation,extra)
 },'primary'));parent.append(form)
 }
 function clients(parent,kind,rows,tag){
 const table=create('table',undefined,'vpn-client-table'),head=create('tr');
 for(const label of ['Клиент','Адрес / срок','Действия'])head.append(create('th',label));table.append(head);
 for(const row of rows||[]){
 const tr=create('tr'),actions=create('td'),name=row.id??row.name;
 tr.append(create('td',row.label?row.label+' · '+name:name),create('td',[row.address,row.expires,row.port,row.lastHandshake?'Handshake: '+new Date(row.lastHandshake*1000).toLocaleString('ru-RU'):null,Number.isFinite(row.rxBytes)?'↓ '+(row.rxBytes/1048576).toFixed(2)+' МиБ':null,Number.isFinite(row.txBytes)?'↑ '+(row.txBytes/1048576).toFixed(2)+' МиБ':null].filter(Boolean).join(' · ')||'—'));
 if(kind==='trusttunnel')actions.append(button('Ссылка tt://',()=>operate(kind,'export_link',{name})),button('Конфиг .toml',()=>operate(kind,'export_peer',{name})));
 if(['outline-compatible','outline'].includes(kind))actions.append(button('Ключ',()=>operate(kind,kind==='outline'?'export':'export_peer',{name,...(tag?{tag}:{})})));
 actions.append(button('Отозвать',()=>operate(kind,kind==='outline'?'revoke':'revoke_peer',{name,...(tag?{tag}:{})}),'danger'));tr.append(actions);table.append(tr)
 }
 if(rows?.length)parent.append(table);else parent.append(create('p','Клиентов пока нет.','muted'));
 }
 function draw(auto=true){
 clearTimeout(pollTimer);
 pages.replaceChildren();for(const kind of kinds)pages.append(button(labels[kind],()=>{if(selected==='trusttunnel'&&kind!==selected){results.replaceChildren();results.hidden=true}selected=kind;draw()},kind===selected?'primary':''));
 body.replaceChildren(create('h2',labels[selected]),create('p',descriptions[selected],'muted'));
 if(['wireguard','outline-compatible'].includes(selected)){
 for(const instance of (snapshot.xray||[]).filter(x=>x.kind===selected)){
 const card=create('article',undefined,'box');card.append(create('h3',instance.tag+' · '+instance.port));
 clients(card,selected,instance.clients,instance.tag);clientForm(card,selected,'add_peer',instance.tag);
 card.append(button('Удалить экземпляр',()=>operate(selected,'delete',{tag:instance.tag}),'danger'));body.append(card)
 }
 clientForm(body,selected,'create',null,true);return
 }
 const info=(snapshot.native||[]).find(x=>x.kind===selected)||{};
 if(selected==='outline'){
 body.append(create('p',info.active?'API подключён':info.configured?'API недоступен':'Не подключён',info.active?'pill up':'pill down'));
 if(info.error)body.append(create('p',info.error,'notice'));
 const panel=create('fieldset'),url=field(panel,'apiUrl',''),pin=field(panel,'certSha256','');url.type='password';url.autocomplete='off';
 panel.append(button('Подключить локальный Outline',()=>operate('outline','configure',{url:url.value.trim(),fingerprint:pin.value.trim()}),'primary'));body.append(panel);
 if(info.active){clients(body,selected,info.clients);clientForm(body,selected,'create')};return
 }
 body.append(create('p',info.active?'Служба активна':info.configured?'Настроена, остановлена':info.installed?'Движок установлен':'Движок не установлен',info.active?'pill up':'pill down'));
 if(info.install?.message&&!(selected==='amneziawg'&&starting))body.append(create('p',info.install.message,info.install.state==='failed'?'notice':'muted'));
 if(selected==='amneziawg'){
 const running=starting||info.install?.state==='running';
 const log=starting?'Запуск установки…':info.install?.log;
 const bar=create('div',undefined,'toolbar');
 if(log){
 const output=create('pre',log,'awg-install-log');
 body.append(create('h3','Временный журнал установки'),output);
 output.scrollTop=output.scrollHeight;
 bar.append(button('Копировать журнал',async()=>{
 try{await navigator.clipboard.writeText(log);flash('Журнал скопирован.')}
 catch{flash('Не удалось скопировать. Выделите текст журнала вручную.',true)}
 }))
 }
 bar.append(button('Обновить статус',()=>refreshInstall(bar)));body.append(bar);
 if(running){
 if(auto)pollTimer=setTimeout(()=>refreshInstall(bar),2500);
 return
 }
 if(info.toolsVersion)body.append(create('p','Установленные инструменты: '+info.toolsVersion,'muted'));
 if(info.compatibilityError)body.append(create('p',info.compatibilityError,'notice'));
 if(info.profile){
 const profile=info.profile;
 const panel=create('fieldset');panel.append(create('legend','Протокол AmneziaWG · '+profile.version));
 const versions=field(panel,'Версия протокола',profile.version,['1.0','1.5','2.0','3.0','3.1']);
 const note=create('p','Параметры сервера и клиентов должны совпадать. После смены версии или параметров старые конфиги недействительны. Сначала отзовите всех клиентов, затем создайте новые подключения.','notice');panel.append(note);
 const textarea=create('textarea',undefined,'editor');textarea.setAttribute('aria-label','Редактор параметров AmneziaWG');textarea.spellcheck=false;
 const visible=Object.fromEntries(Object.entries(profile.params||{}).filter(([k,v])=>k!=='HeaderProtectionKey'&&v!=='(скрыт)'));
 textarea.value=JSON.stringify(visible,null,2);
 const hiddenNote=create('p','HeaderProtectionKey скрыт в панели и сохраняется на сервере; полный набор параметров входит только в новые клиентские конфиги. Для генерации нового ключа переключите версию после удаления клиентов.','muted');
 const refresh=()=>{textarea.hidden=versions.value!==profile.version;hiddenNote.hidden=versions.value!==profile.version};
 versions.onchange=refresh;refresh();
 const disabled=info.clients?.length>0;
 if(disabled)panel.append(create('p','Настройки заблокированы: есть действующие клиенты. Отзовите их перед изменением профиля.','notice'));
 panel.append(textarea,hiddenNote);
 const save=button('Применить профиль',()=>{
 let extra={version:versions.value};
 if(versions.value===profile.version){try{extra.params=JSON.parse(textarea.value)}catch(e){flash('Неправильный JSON: '+e.message,true);return}}
 operate('amneziawg','profile',extra)
 },'primary');
 save.disabled=disabled;panel.append(save);body.append(panel)
 }else if(info.configured){
 body.append(create('p','Профиль отсутствует (старый экземпляр). Для обновления сначала отзовите всех клиентов, затем выберите версию.','notice'));
 const panel=create('fieldset'),version=field(panel,'Перевести экземпляр на версию','3.1',['1.0','1.5','2.0','3.0','3.1']);
 const buttonProfile=button('Создать новый профиль',()=>operate('amneziawg','profile',{version:version.value}),'primary');buttonProfile.disabled=(info.clients||[]).length>0;panel.append(buttonProfile);body.append(panel)
 }
 }
 if(!info.installed)body.append(button('Установить движок',()=>operate(selected,'install'),'primary'));
 if(info.installed&&!info.configured)clientForm(body,selected,'create',null,true);
 if(info.configured){
 body.append(create('p','Порт: '+info.port),button(info.active?'Остановить службу':'Запустить службу',()=>operate(selected,info.active?'stop':'start')));
 clients(body,selected,info.clients);clientForm(body,selected,'add_peer')
 }
 }
 header.append(pages);view.replaceChildren(header,results,body);draw()
 }catch(e){if(view.isConnected)view.replaceChildren(create('p',e.message,'notice'))}
}
async function inbounds(){
 const view=root();
 try{
 const data=await request('xray');if(!view.isConnected)return;
 let config=JSON.parse(data.content);
 if(config.inbounds===undefined)config.inbounds=[];
 if(!Array.isArray(config.inbounds))throw Error('inbounds должен быть массивом');
 const clone=x=>JSON.parse(JSON.stringify(x));
 let editing=false,saving=false,stale=false;
 const missingOutbound=config.outbounds===undefined||(Array.isArray(config.outbounds)&&!config.outbounds.length);
 leaveGuard=()=>{if(editing||busy||saving){flash('Сохраните изменения или нажмите «Отмена».',true);return false}return true};
 const box=create('section',undefined,'box'),list=create('div'),form=create('section',undefined,'box inbound-form');
 const summary=create('p','','muted');
 const top=create('div',undefined,'toolbar inbound-toolbar');
 top.append(button('+ Добавить inbound',()=>edit(-1),'primary'),button('VPN-протоколы',()=>selectPage('vpn')),button('+ Inbound JSON',()=>editJson(-1)),button('Полный config.json',()=>selectPage('xray')));
 box.append(top,summary);
 const outboundNotice=create('p','В конфигурации отсутствовал исходящий маршрут. При следующем сохранении будет добавлен direct (freedom).','notice');
 if(missingOutbound)box.append(outboundNotice);
 box.append(list);
 let revision=data.revision;
 function candidateConfig(){
 const next=clone(config);
 if(next.outbounds===undefined||(Array.isArray(next.outbounds)&&!next.outbounds.length))next.outbounds=[{protocol:'freedom',tag:'direct',settings:{}}];
 return next
 }
 function payload(next=config){return {content:JSON.stringify(next,null,2),revision}}
 const check=button('Проверить конфигурацию',()=>act(()=>request('xray/validate','POST',payload(candidateConfig()))));
 box.append(check,button('Диагностика портов',async()=>{
 const result=await act(()=>request('xray/health'));if(!result||!view.isConnected)return;
 const panel=create('section',undefined,'box');panel.append(create('h2','Диагностика Xray'),create('p','Служба: '+result.state+' · Проверка слушающих сокетов, не проверка клиентского туннеля.','muted'));
 for(const row of result.inbounds||[])panel.append(create('p',row.tag+' · '+row.protocol+' · '+row.port+' · '+row.result));
 panel.append(button('Закрыть',()=>panel.remove()));view.append(panel);panel.scrollIntoView({block:'start'});
 }));
 function openEditor(){
 if(busy||editing||saving||stale)return false;
 editing=true;box.hidden=true;form.hidden=false;clearFlash();return true
 }
 function finish(){
 if(busy||saving)return;
 editing=false;form.hidden=true;box.hidden=false;box.scrollIntoView({block:'start'})
 }
 async function save(next){
 if(busy||saving||stale)return false;
 saving=true;
 const result=await act(()=>request('xray/apply','POST',payload(next)));
 if(!result){saving=false;return false}
 // The agent may normalize the config and add policy/managed stats fields.
 // Reload the authoritative snapshot before allowing another edit.
 config=next;revision=result.revision;
 try{const actual=await request('xray');config=JSON.parse(actual.content);revision=actual.revision;if(!Array.isArray(config.inbounds))config.inbounds=[]}
 catch(e){stale=true;flash('Изменения сохранены, но перечитать конфигурацию не удалось. Обновите страницу.',true)}
 saving=false;finish();draw();return true
 }
 function draw(){
 outboundNotice.hidden=Array.isArray(config.outbounds)&&config.outbounds.length>0;
 summary.textContent=config.inbounds.length+' подключений · Конфигурация VPS';
 list.replaceChildren();
 const table=create('table',undefined,'inbound-table connection-table');
 const head=create('tr');for(const label of ['Название','Протокол','Порт','Транспорт','Защита','Действия'])head.append(create('th',label));
 const thead=create('thead');thead.append(head);table.append(thead);
 const body=create('tbody');
 config.inbounds.forEach((v,i)=>{
 const row=create('tr'),st=v.streamSettings||{},clients=v.settings?.clients||v.settings?.users||v.settings?.accounts||v.settings?.peers||[];
 const name=create('td',undefined,'connection-name');
 name.append(create('strong',v.tag||'—'));
 const badge=create('span',String(clients.length),'client-count');badge.title='Количество клиентов';badge.setAttribute('aria-label','Клиентов: '+clients.length);name.append(badge);row.append(name);
 for(const [label,value] of [['Протокол',v.protocol],['Порт',v.port],['Транспорт',v.protocol==='wireguard'?'udp':st.network||'tcp'],['Защита',st.security||'none']]){
 const cell=create('td',String(value??'—'));cell.dataset.label=label;row.append(cell)
 }
 const actions=create('td',undefined,'connection-actions');
 if(/^mollray-vpn-(wg|ss)-[0-9a-f]{12}$/.test(v.tag||'')||v.protocol==='wireguard'){
 actions.append(button('VPN-протоколы',()=>selectPage('vpn')),button('JSON',()=>editJson(i)));row.append(actions);body.append(row);return;
 }
 actions.append(button('Правка',()=>edit(i)),button('JSON',()=>editJson(i)),button('Ссылки',()=>showLinks(v)),button('Копия',()=>{
 if(busy||editing||saving||stale)return;const copy=clone(v);let n=1;while(config.inbounds.some(x=>x.tag===(v.tag||'inbound')+'-copy-'+n))n++;
 copy.tag=(v.tag||'inbound')+'-copy-'+n;for(const key of ['clients','users','accounts'])if(Array.isArray(copy.settings?.[key]))copy.settings[key]=[];edit(-1,copy)
 }),button('Удалить',async()=>{if(busy||editing||saving||stale)return;const next=candidateConfig();next.inbounds.splice(i,1);await save(next)},'danger'));
 row.append(actions);body.append(row);
 });
 table.append(body);list.append(table);
 if(!config.inbounds.length)list.append(create('p','Нет входящих подключений.','muted'));
 }
 function editJson(i){
 if(!openEditor())return;
 const initial=i<0?{tag:'inbound-'+(config.inbounds.length+1),listen:'0.0.0.0',port:8443,protocol:'vless',settings:{decryption:'none',clients:[]},streamSettings:{network:'tcp',security:'none'}}:clone(config.inbounds[i]);
 const editor=create('textarea',undefined,'editor inbound-json-editor');
 editor.value=JSON.stringify(initial,null,2);editor.spellcheck=false;
 editor.setAttribute('aria-label','JSON inbound');editor.setAttribute('autocapitalize','off');editor.setAttribute('autocomplete','off');
 const output=create('pre','Проверка ещё не выполнялась.','log');
 form.replaceChildren(create('h2',i<0?'Новый inbound — JSON':'JSON · '+(initial.tag||'inbound '+(i+1))),
 create('p','Редактируется только один inbound. Outbounds, routing и остальные подключения сохраняются. Изменение тега может отвязать его от существующих подписок или правил маршрутизации. JSON может содержать секретные серверные ключи.','muted'),editor);
 function parsed(){
 const item=JSON.parse(editor.value);
 if(!item||typeof item!=='object'||Array.isArray(item))throw Error('Нужен один JSON-объект inbound, а не весь config.json или массив.');
 if(typeof item.protocol!=='string'||!item.protocol.trim())throw Error('Укажите protocol.');
 if(item.tag!==undefined&&(typeof item.tag!=='string'||!item.tag.trim()))throw Error('Тег должен быть непустой строкой.');
 if(item.tag&&config.inbounds.some((v,j)=>j!==i&&v.tag===item.tag))throw Error('Тег уже используется другим inbound.');
 if('inbounds' in item||'outbounds' in item||'routing' in item)throw Error('Вставьте один inbound, а не полный конфиг.');
 return item
 }
 function candidate(){
 const draft=candidateConfig(),item=parsed();
 if(i<0)draft.inbounds.push(item);else draft.inbounds[i]=item;
 return draft
 }
 const footer=create('div',undefined,'toolbar');
 footer.append(button('Форматировать',()=>{try{editor.value=JSON.stringify(parsed(),null,2)}catch(e){output.textContent=e.message;flash(e.message,true)}}),
 button('Проверить JSON ядром',async()=>{
 try{const content=JSON.stringify(candidate(),null,2);const result=await act(()=>request('xray/validate','POST',{content,revision}));if(result&&editor.isConnected)output.textContent=result.message||'Конфигурация корректна.'}
 catch(e){output.textContent=e.message;flash(e.message,true)}
 }),
 button('Сохранить JSON',async()=>{
 if(busy)return;
 try{await save(candidate())}catch(e){output.textContent=e.message;flash(e.message,true)}
 },'primary'),button('Отмена',finish));
 form.append(footer,output);form.scrollIntoView({block:'start'});
 }
 function edit(i,copy=null){
 if(!openEditor())return;
 form.replaceChildren(create('h2',i<0?'Добавление inbound':'Редактирование inbound'));
 const old=clone(copy||config.inbounds[i]||{}),stream=old.streamSettings||{},settings=old.settings||{};
 const basic=create('div',undefined,'grid2');form.append(basic);
 const tag=field(basic,'Название',old.tag||'inbound-'+(config.inbounds.length+1));
 const protocols=['vless','vmess','trojan','shadowsocks','socks','http','dokodemo-door'];
 if(old.protocol&&!protocols.includes(old.protocol))protocols.push(old.protocol);
 const proto=field(basic,'Протокол',old.protocol||'vless',protocols);
 const port=field(basic,'Порт',old.port||8443,null,'number'),listen=field(basic,'Listen',old.listen||'0.0.0.0');
 const protocolBox=create('fieldset'),clientBox=create('div'),clientTitle=create('legend','Настройки протокола');protocolBox.append(clientTitle,clientBox);form.append(protocolBox);
 const networkBox=create('fieldset');networkBox.append(create('legend','Транспорт'));form.append(networkBox);
 const networks=['tcp','raw','kcp','ws','grpc','httpupgrade','xhttp'];
 if(stream.network&&!networks.includes(stream.network))networks.push(stream.network);
 const net=field(networkBox,'Тип',stream.network||'tcp',networks);
 for(const option of net.options)if(['kcp','mkcp'].includes(option.value))option.textContent='mKCP (UDP)';
 const networkFields=create('div',undefined,'grid2');networkBox.append(networkFields);
 const tlsBox=create('fieldset');tlsBox.append(create('legend','Безопасность'));form.append(tlsBox);
 const sec=field(tlsBox,'Режим',stream.security||'none',['none','tls','reality']);
 const compatibilityNote=create('p','','muted');tlsBox.append(compatibilityNote);
 const securityFields=create('div',undefined,'grid2');tlsBox.append(securityFields);
 let protocolDrafts={}, networkDrafts={},securityDrafts={};
 let readProtocol=()=>({}),readNetwork=()=>({}),readSecurity=()=>({});
 let lastProto=proto.value,lastNet=net.value,lastSec=sec.value,preferredSecurity=sec.value;
 let flowControls=[];
 const supportedReality=new Set(['tcp','raw','grpc','xhttp','splithttp']);
 const rawNetwork=()=>['tcp','raw'].includes(net.value);
 const visionAllowed=()=>rawNetwork()&&['tls','reality'].includes(sec.value);
 function refreshFlows(){
 for(const {input,record} of flowControls){
 const existing=record.flow||'';
 input.replaceChildren();
 const empty=create('option','Без Flow');empty.value='';input.append(empty);
 if(visionAllowed()||existing==='xtls-rprx-vision'){
 const vision=create('option','xtls-rprx-vision');vision.value='xtls-rprx-vision';vision.disabled=!visionAllowed();input.append(vision);
 }
 if(existing&&!['','xtls-rprx-vision'].includes(existing)){const o=create('option',existing);o.value=existing;input.append(o)}
 input.value=existing;
 }
 }
 function updateSecurityChoices(){
 const modes=['none','tls',...(supportedReality.has(net.value)?['reality']:[])];
 const desired=preferredSecurity;
 const valid=modes.includes(desired);
 sec.replaceChildren();
 if(!valid){const o=create('option','Выберите допустимый режим');o.value='';sec.append(o)}
 for(const value of modes){const o=create('option',value==='none'?'none — без транспортного шифрования':value==='tls'?'TLS':'REALITY');o.value=value;sec.append(o)}
 sec.value=valid?desired:'';
 const note=supportedReality.has(net.value)?'REALITY поддерживается этим транспортом.':'REALITY для этого транспорта не поддерживается ядром.';
 compatibilityNote.textContent=note+(['kcp','mkcp'].includes(net.value)?' mKCP использует UDP; Xray поддерживает TLS, но поддержка зависит от клиентского приложения.':'')+(!valid?' Выберите режим вручную; защита не будет автоматически отключена.':'')+(!visionAllowed()?' Vision в визуальном редакторе доступен только на TCP/RAW с TLS или REALITY.':'');
 lastSec=sec.value;
 }
 function renderProtocol(){
 clientBox.replaceChildren();flowControls=[];const p=proto.value;
 const original=protocolDrafts[p]||(old.protocol===p?clone(settings):{});
 const grid=create('div',undefined,'grid2');clientBox.append(grid);
 if(p==='shadowsocks'){
 const method=field(grid,'Метод',original.method||'aes-256-gcm',['aes-256-gcm','aes-128-gcm','chacha20-poly1305']);
 const pass=field(grid,'Пароль',original.password||hexSecret());
 grid.append(button('Генерировать пароль',()=>pass.value=hexSecret()));
 readProtocol=()=>({...original,method:method.value,password:pass.value});return
 }
 if(p==='dokodemo-door'){
 const addr=field(grid,'Адрес назначения',original.address||'127.0.0.1'),destPort=field(grid,'Порт назначения',original.port||80,null,'number'),transport=field(grid,'Сеть',original.network||'tcp',['tcp','udp','tcp,udp']);
 readProtocol=()=>({...original,address:addr.value,port:Number(destPort.value),network:transport.value});return
 }
 if(!['vless','vmess','trojan','socks','http'].includes(p)){
 clientBox.append(create('p','Для этого протокола используйте JSON; исходные настройки сохранены.','muted'));readProtocol=()=>original;return
 }
 if(['vless','vmess','trojan'].includes(p)){
 const key='users' in original&&!('clients' in original)?'users':'clients';
 const records=clone(original[key]||[]);
 clientBox.append(create('p','Клиенты назначаются в разделе «Подписки». Существующие клиенты: '+records.length+'.','muted'));
 readProtocol=()=>{const out={...original,[key]:clone(records)};
 if(p==='vless')out.decryption=original.decryption??'none';
 return out};
 return
 }
 const accounts=['socks','http'].includes(p), key='accounts';
 const records=clone(original[key]||[]);
 if(p==='vless'&&original.flow)for(const record of records)record.flow=record.flow||original.flow;
 if(!records.length&&!accounts)records.push(p==='trojan'?{password:hexSecret()}:{id:crypto.randomUUID()});
 const rows=create('div');clientBox.append(rows);
 function drawClients(){
 rows.replaceChildren();flowControls=[];
 records.forEach((c,j)=>{
 const row=create('div',undefined,'client-edit'),g=create('div',undefined,'grid2');
 if(accounts){
 const user=field(g,'Имя',c.user||''),pass=field(g,'Пароль',c.pass||'');
 user.oninput=()=>c.user=user.value;pass.oninput=()=>c.pass=pass.value;
 g.append(button('Новый пароль',()=>{pass.value=hexSecret();c.pass=pass.value}));
 }else{
 const email=field(g,'Метка',c.email||'');email.oninput=()=>c.email=email.value;
 const k=p==='trojan'?'password':'id',value=field(g,k==='id'?'UUID':'Пароль',c[k]||'');value.oninput=()=>c[k]=value.value;
 g.append(button('Генерировать',()=>{value.value=k==='id'?crypto.randomUUID():hexSecret();c[k]=value.value}));
 if(p==='vless'){const flow=field(g,'Flow',c.flow||'',['','xtls-rprx-vision']);flowControls.push({input:flow,record:c});flow.onchange=()=>{c.flow=flow.value;refreshFlows()}}
 }
 row.append(g,button('Удалить клиента',()=>{records.splice(j,1);drawClients()},'danger'));rows.append(row)
 });refreshFlows();
 }
 drawClients();clientBox.append(button('+ Клиент',()=>{records.push(accounts?{user:'user'+(records.length+1),pass:hexSecret()}:p==='trojan'?{password:hexSecret()}:{id:crypto.randomUUID()});drawClients()}));
 readProtocol=()=>{const out={...original,[key]:clone(records)};if(p==='vless'){out.decryption=original.decryption??'none';if(original.flow)delete out.flow;}if(p==='socks')out.auth=records.length?'password':'noauth';return out};
 }
 const transportKeys={tcp:'tcpSettings',raw:'rawSettings',kcp:'kcpSettings',mkcp:'kcpSettings',ws:'wsSettings',websocket:'wsSettings',grpc:'grpcSettings',httpupgrade:'httpupgradeSettings',xhttp:'xhttpSettings',splithttp:'xhttpSettings'};
 function renderNetwork(){
 networkFields.replaceChildren();const n=net.value,k=transportKeys[n],base=networkDrafts[n]||clone(stream[k]||(n==='raw'?stream.tcpSettings:n==='tcp'?stream.rawSettings:n==='splithttp'||n==='xhttp'?stream.splitHttpSettings||stream.splithttpSettings:null)||{});
 if(n==='kcp'||n==='mkcp'){
 const nums={};
 for(const [key,label,def,min,max] of [['mtu','MTU',1350,21,65507],['tti','TTI',50,10,1000],['uplinkCapacity','Uplink',5,1,100000],['downlinkCapacity','Downlink',20,1,100000],['cwndMultiplier','Cwnd multiplier',1,1,1000],['maxSendingWindow','Max sending window (байты)',2097152,21,4294967295]]){
 const input=field(networkFields,label,base[key]??def,null,'number');input.min=min;input.max=max;input.step=1;nums[key]=input;
 }
 networkFields.append(create('p','mKCP: UDP. Поля Seed, Header и старые буферы в Xray 26.11.9 не используются ядром; существующие значения сохранены в JSON.','muted'));
 readNetwork=()=>({...base,...Object.fromEntries(Object.entries(nums).map(([k,v])=>[k,Number(v.value)]))});
 return
 }
 if(n==='grpc'){const service=field(networkFields,'Service name',base.serviceName||''),multi=field(networkFields,'Multi mode',String(base.multiMode??false),['false','true']);readNetwork=()=>({...base,serviceName:service.value,multiMode:multi.value==='true'});return}
 if(['ws','websocket','httpupgrade','xhttp','splithttp'].includes(n)){
 const path=field(networkFields,'Path',base.path||'/'),host=field(networkFields,'Host',base.host||base.headers?.Host||'');
 const mode=['xhttp','splithttp'].includes(n)?field(networkFields,'Mode',base.mode||'auto',['auto','packet-up','stream-up','stream-one']):null;
 readNetwork=()=>{const out={...base,path:path.value};if(n==='ws'||n==='websocket'){out.headers={...base.headers};if(host.value)out.headers.Host=host.value;else delete out.headers.Host}else out.host=host.value;if(mode)out.mode=mode.value;return out};return
 }
 networkFields.append(create('p',n==='tcp'||n==='raw'?'Обычное TCP-подключение. Дополнительные заголовки доступны в JSON.':'Дополнительные настройки сохранены из JSON.','muted'));readNetwork=()=>base;
 }
 function renderSecurity(){
 securityFields.replaceChildren();const mode=sec.value,base=securityDrafts[mode]||clone(stream[mode+'Settings']||{});
 if(mode==='tls'){
 const domain=field(securityFields,'SNI',base.serverName||location.hostname),cert=field(securityFields,'Сертификат',base.certificates?.[0]?.certificateFile||''),key=field(securityFields,'Ключ',base.certificates?.[0]?.keyFile||''),alpn=field(securityFields,'ALPN через запятую',(base.alpn||['h2','http/1.1']).join(','));
 const certPicker=field(securityFields,'Сертификаты VPS','',['']);
 const loaded=button('Загрузить сертификаты',async()=>{const result=await act(()=>request('certificates'));if(!result)return;certPicker.replaceChildren();for(const item of result.certificates){const option=create('option',item.name+' ('+item.expires+')');option.value=item.name;option.dataset.sni=item.domains[0]||item.name;certPicker.append(option)}if(Array.from(certPicker.options).some(o=>o.value===location.hostname))certPicker.value=location.hostname;if(!result.certificates.length)flash('Сертификаты Certbot не найдены.',true)});
 const prepare=button('Подставить выбранный',async()=>{if(!certPicker.value){flash('Сначала загрузите и выберите сертификат.',true);return}const result=await act(()=>request('certificate/prepare','POST',{name:certPicker.value}));if(result){domain.value=certPicker.selectedOptions[0]?.dataset.sni||certPicker.value;cert.value=result.certificateFile;key.value=result.keyFile}});
 securityFields.append(loaded,prepare);
 readSecurity=()=>({...base,serverName:domain.value,alpn:alpn.value.split(',').map(x=>x.trim()).filter(Boolean),certificates:[{...base.certificates?.[0],certificateFile:cert.value,keyFile:key.value},...(base.certificates||[]).slice(1)]});return
 }
 if(mode==='reality'){
 const helper=create('fieldset',undefined,'reality-assistant');
 helper.append(create('legend','Подбор и проверка TLS-цели'));
 helper.append(create('p','Автоподбор проверяет 15 сайтов с VPS. Можно проверить собственный HTTPS-сайт или выбрать конкретный успешный результат. Проверяются DNS, сертификат, TLS 1.3 и h2. Это не тест готового туннеля.','muted'));
 const helperGrid=create('div',undefined,'grid2');helper.append(helperGrid);
 const custom=field(helperGrid,'Свой HTTPS-сайт',base.serverNames?.[0]||'');
 custom.placeholder='example.com или https://example.com/';
 const resultsBox=create('div',undefined,'reality-results');
 const scanStatus=create('p','Цели ещё не проверялись.','muted');
 const target=field(securityFields,'Target',base.target||base.dest||''),sni=field(securityFields,'Server names',(base.serverNames||[]).join(','));
 const privateKey=field(securityFields,'Private key',base.privateKey||''),publicKey=field(securityFields,'Public key',''),short=field(securityFields,'Short IDs',(base.shortIds||[]).join(','));
 publicKey.readOnly=true;publicKey.placeholder='Получить из приватного ключа';
 let shortExplicit=Array.isArray(base.shortIds)&&base.shortIds.length>0;
 short.oninput=()=>shortExplicit=true;
 function invalidatePublic(){publicKey.value=''}
 privateKey.oninput=invalidatePublic;
 let checkedTarget='';
 for(const input of [target,sni])input.addEventListener('input',()=>{if(checkedTarget){scanStatus.textContent='Цель или SNI изменены вручную после проверки.';checkedTarget=''}});
 async function obtainKeys(rotate=false){
 if(privateKey.value.trim()&&!rotate){
 const result=await request('reality/public','POST',{privateKey:privateKey.value.trim()});
 return {privateKey:privateKey.value.trim(),publicKey:result.publicKey,shortId:short.value||hexSecret().slice(0,16)};
 }
 return request('reality/keypair','POST',{});
 }
 function setKeys(keys,rotate=false){
 privateKey.value=keys.privateKey;publicKey.value=keys.publicKey;
 if(rotate||!shortExplicit){short.value=keys.shortId;shortExplicit=true;}
 }
 async function useCandidate(candidate){
 if(!candidate?.ok||!helper.isConnected)return;
 const keys=await act(()=>obtainKeys(),'Ключи готовы');
 if(!keys||!helper.isConnected)return;
 target.value=candidate.target;sni.value=candidate.serverName;setKeys(keys);
 checkedTarget=candidate.host;
 scanStatus.textContent='Выбрано: '+candidate.host+' · TLS 1.3 / h2 · '+candidate.latencyMs+' мс. Существующие ключи сохранены, если были заданы. При смене SNI заново экспортируйте клиентские ссылки.';
 }
 function drawResults(items){
 resultsBox.replaceChildren();
 const table=create('table',undefined,'inbound-table');
 const head=create('tr');for(const label of ['Сайт','Проверка','Время','Действие'])head.append(create('th',label));table.append(head);
 for(const item of items){
 const row=create('tr');row.append(create('td',item.host),create('td',(item.ok?'OK: ':'Ошибка: ')+item.reason),create('td',item.latencyMs+' мс'));
 const actions=create('td');if(item.ok)actions.append(button('Выбрать',()=>useCandidate(item)));row.append(actions);table.append(row)
 }
 resultsBox.append(table);
 }
 async function scan(mode){
 if(busy)return;
 scanStatus.textContent='Проверяем TLS-цели с VPS…';
 const result=await act(()=>request('reality/scan','POST',mode==='custom'?{mode,host:custom.value}:{mode}));
 if(!helper.isConnected)return;
 if(!result){scanStatus.textContent='Проверка не выполнена. См. сообщение об ошибке.';return}
 drawResults(result.results);
 scanStatus.textContent=result.message;
 if(result.selected)await useCandidate(result.selected);
 else{scanStatus.textContent='Подходящая цель не найдена. Текущие параметры не изменены.';flash(scanStatus.textContent,true)}
 }
 const controls=create('div',undefined,'toolbar');
 controls.append(button('Автоподбор (15 сайтов)',()=>scan('auto'),'primary'),button('Проверить свой сайт',()=>scan('custom')));
 helper.append(controls,scanStatus,resultsBox);
 securityFields.prepend(helper);
 const keyControls=create('div',undefined,'toolbar');
 keyControls.append(button('Получить публичный ключ',async()=>{
 if(!privateKey.value.trim()){flash('Сначала создайте ключи.',true);return}
 const keys=await act(()=>obtainKeys(),'Публичный ключ получен');if(keys&&helper.isConnected)publicKey.value=keys.publicKey;
 }),button('Новая пара ключей',async()=>{
 
 const keys=await act(()=>obtainKeys(true),'Новая пара создана');if(keys&&helper.isConnected)setKeys(keys,true);
 }),button('Новый Short ID',()=>{
 
 short.value=hexSecret().slice(0,16);shortExplicit=true;
 }));
 securityFields.append(keyControls);
 readSecurity=()=>{const out={...base,target:target.value.trim(),serverNames:sni.value.split(',').map(x=>x.trim()).filter(Boolean),privateKey:privateKey.value.trim(),shortIds:shortExplicit?short.value.split(',').map(x=>x.trim()):[]};delete out.dest;return out};return
 }
 readSecurity=()=>({});
 }
 proto.onchange=()=>{protocolDrafts[lastProto]=readProtocol();lastProto=proto.value;renderProtocol()};
 net.onchange=()=>{
 networkDrafts[lastNet]=readNetwork();if(lastSec)securityDrafts[lastSec]=readSecurity();
 lastNet=net.value;renderNetwork();updateSecurityChoices();renderSecurity();refreshFlows();
 };
 sec.onchange=()=>{
 if(lastSec)securityDrafts[lastSec]=readSecurity();
 preferredSecurity=sec.value;updateSecurityChoices();renderSecurity();refreshFlows();
 };
 updateSecurityChoices();renderProtocol();renderNetwork();renderSecurity();refreshFlows();
 const footer=create('div',undefined,'toolbar');
 footer.append(button('Сохранить',async()=>{
 if(busy)return;
 try{
 const number=Number(port.value);if(!Number.isInteger(number)||number<1||number>65535)throw Error('Порт должен быть от 1 до 65535');
 if(!tag.value.trim()||config.inbounds.some((v,j)=>j!==i&&v.tag===tag.value))throw Error('Название должно быть уникальным');
 if(!sec.value)throw Error('Выберите совместимый режим безопасности');
 if(sec.value==='reality'&&!supportedReality.has(net.value))throw Error('REALITY не поддерживается выбранным транспортом');
 const protocolSettings=readProtocol();
 if(proto.value==='vless'){
 const clients=protocolSettings.clients||protocolSettings.users||[];
 if(clients.some(c=>/^sub-[0-9a-f]{32}$/.test(c.email||''))){
 for(const c of clients)if(/^sub-[0-9a-f]{32}$/.test(c.email||''))c.flow=visionAllowed()?'xtls-rprx-vision':'';
 }
 if(!visionAllowed()&&(protocolSettings.flow==='xtls-rprx-vision'||clients.some(c=>c.flow==='xtls-rprx-vision')))throw Error('У существующего клиента Vision Flow. Выберите TCP/RAW с TLS/REALITY или измените legacy-клиента через JSON.');
 }
 const networkSettings=readNetwork();
 if(['kcp','mkcp'].includes(net.value)){
 const ranges={mtu:[21,65507],tti:[10,1000],uplinkCapacity:[1,100000],downlinkCapacity:[1,100000],cwndMultiplier:[1,1000],maxSendingWindow:[21,4294967295]};
 for(const [name,[min,max]] of Object.entries(ranges)){const val=networkSettings[name];if(!Number.isInteger(val)||val<min||val>max)throw Error('mKCP: '+name+' вне диапазона '+min+'–'+max)}
 if(networkSettings.maxSendingWindow<networkSettings.mtu)throw Error('mKCP: окно отправки должно быть не меньше MTU');
 }
 const securitySettings=readSecurity();
 if(sec.value==='reality'){
 if(!securitySettings.target||!securitySettings.serverNames.length)throw Error('Укажите Target и SNI либо воспользуйтесь подбором цели');
 if(!/^[A-Za-z0-9_-]{43}$/.test(securitySettings.privateKey))throw Error('Создайте корректный private key REALITY');
 if(!securitySettings.shortIds.length||securitySettings.shortIds.some(id=>!/^(?:[0-9a-f]{2}){0,8}$/i.test(id)))throw Error('Short ID: от 0 до 16 hex-символов, чётное количество');
 }
 if(sec.value==='tls'&&securitySettings.certificates?.some(c=>!c.certificateFile||!c.keyFile)&&!securitySettings.certificates?.some(c=>Array.isArray(c.certificate)&&Array.isArray(c.key)))throw Error('Выберите сертификат и ключ TLS');
 const ss={...stream,network:net.value,security:sec.value};
 for(const k of Object.values(transportKeys))delete ss[k];delete ss.splitHttpSettings;delete ss.splithttpSettings;
 delete ss.tlsSettings;delete ss.realitySettings;
 if(transportKeys[net.value])ss[transportKeys[net.value]]=networkSettings;
 else if(net.value===stream.network)Object.assign(ss,stream,{security:sec.value});
 if(sec.value!=='none')ss[sec.value+'Settings']=securitySettings;
 const item={...old,tag:tag.value,port:number,listen:listen.value,protocol:proto.value,settings:protocolSettings,streamSettings:ss};
 const next=candidateConfig();if(i<0)next.inbounds.push(item);else next.inbounds[i]=item;
 await save(next);
 }catch(e){flash(e.message,true)}
 },'primary'),button('Отмена',finish));
 form.append(footer);form.scrollIntoView({block:'start'});
 }
 draw();form.hidden=true;view.replaceChildren(box,form);
 }catch(e){view.replaceChildren(create('div',e.message,'notice'))}
}
function provisionStatus(box,data,key,onReady){
 const status=create('div',undefined,'provision-status');
 box.append(status);
 const names={queued:'В очереди',running:'Проверяется',success:'Успешно',failed:'Ошибка',interrupted:'Прервано'};
 function draw(job){
 status.replaceChildren();
 const item=job.components?.[key];
 if(item){
 status.append(create('p',(names[item.state]||item.state)+' — '+item.message,item.state==='failed'?'notice':'muted'));
 if(item.updated)status.append(create('p','Последняя проверка: '+new Date(item.updated*1000).toLocaleString('ru-RU'),'small muted'));
 }
 if(job.active){
 status.append(create('p','Статус обновляется автоматически.','small muted'));
 return
 }
 let title='Установить / восстановить компоненты',choice;
 if(key==='psiphon'){
 const p=data.psiphon||{};
 title=!p.configured?'Установить Psiphon':p.version===p.targetVersion?'Проверить / восстановить Psiphon':'Обновить Psiphon';
 if(!p.configured||p.mode==='legacy'){
 const old=p.mode==='legacy';
 choice=field(status,'Режим Psiphon',old?'socks':'auto',old?['socks','packet']:['auto','packet','socks']);
 for(const option of choice.options)option.textContent={auto:'Авто (TUN, при отсутствии поддержки SOCKS5)',packet:'Пакетный (TUN)',socks:'SOCKS5'}[option.value];
 status.append(create('p',old?'После обновления останется один режим. Сохраните SOCKS5 для прежних подключений mollray. Для TUN проверьте, что другие приложения не используют старый прокси.':'TUN требует Linux 5.7+ и /dev/net/tun. SOCKS5 работает без TUN и слушает только 127.0.0.1.','muted'));
 }
 }
 status.append(button(title,async()=>{
 const result=await act(()=>request('integrations/start','POST',key==='psiphon'?{psiphonMode:choice?.value||'auto'}:{}));
 if(result&&status.isConnected){draw({active:true,components:{[key]:{state:'queued',message:'Задача запущена.'}}});setTimeout(()=>poll(true),2000)}
 },'primary'));
 }
 async function poll(wasActive){
 if(!status.isConnected)return;
 try{
 const current=await request('integrations');if(!status.isConnected)return;
 const job=current.provision||{};draw(job);
 if(wasActive&&!job.active&&onReady){onReady();return}
 if(job.active)setTimeout(()=>poll(true),2500);
 }catch(e){if(status.isConnected){status.replaceChildren(create('p','Статус недоступен: '+e.message,'notice'));setTimeout(()=>poll(wasActive),5000)}}
 }
 const job=data.provision||{};draw(job);
 if(job.active)setTimeout(()=>poll(true),2500)
}
function componentNav(parent){const bar=create('div',undefined,'toolbar');bar.append(button('← Дополнительные компоненты',()=>selectPage('components')));parent.append(bar)}
function componentsPage(){const view=root(),box=create('section',undefined,'box');box.append(create('h2','Дополнительные компоненты'));for(const [key,label,desc] of [['telemt','Telegram Proxy','MTProto и WEB Proxy'],['psiphon','Psiphon','Состояние и исходящие маршруты'],['egress','DNS','Резолверы и перехват DNS']]){const card=create('article',undefined,'routing-rule');card.append(create('h3',label),create('p',desc,'muted'),button('Открыть '+label,()=>selectPage(key),'primary'));box.append(card)}view.replaceChildren(box)}
function telegramPage(){const view=root(),box=create('section',undefined,'box');componentNav(box);box.append(create('h2','Telegram Proxy'),button('MTProto / Telemt',()=>telemt()),button('WEB Proxy',()=>selectPage('integrations')));view.replaceChildren(box)}
async function integrationsPage(){
 const view=root();
 try{
 const data=await request('integrations');if(!view.isConnected)return;
 const web=create('section',undefined,'box'),w=data.telemtWeb;
 web.append(create('h2','Telegram WEB Proxy'),create('p','Отдельный экземпляр Telemt WEB, HTTPS через существующий Nginx:443. Native MTProto остаётся без изменений.','muted'),
 create('p',w.active?'Служба WEB работает':w.configured?'WEB настроен, состояние проверьте':'WEB не настроен',w.active?'pill up':'pill down'));
 if(w.error)web.append(create('p',w.error,'notice'));
 provisionStatus(web,data,'web',()=>{if(view.isConnected)integrationsPage()});
 for(const item of w.listeners||[])web.append(create('p','Приватный listener: '+item.ip+':'+item.port));
 for(const vhost of w.vhosts||[]){
 const row=create('div',undefined,'box');row.append(create('h3',vhost.host+(vhost.path?'/'+vhost.path:'')));
 for(const link of vhost.links||[]){
 const input=create('textarea',undefined,'link');input.value=link.url;input.readOnly=true;
 row.append(create('p',link.user),input,button('Копировать WEB-ссылку',()=>navigator.clipboard.writeText(input.value).catch(e=>flash(e.message,true))));
 }
 web.append(row)
 }
 web.append(create('p','Для автоматической настройки требуется прямой публичный IPv4 VPS в A-записи домена. Проверка службы не заменяет проверку в Telegram.','muted'));
 const nav=create('section',undefined,'box');nav.append(button('← Telegram Proxy',()=>selectPage('telemt')));view.replaceChildren(nav,web);
 }catch(e){if(view.isConnected)view.replaceChildren(create('p',e.message,'notice'))}
}
async function egressPage(mode='dns'){
 const view=root();
 try{
 const data=await request('egress');if(!view.isConnected)return;
 const ps=create('section',undefined,'box'),dns=create('section',undefined,'box'),routesBox=create('section',undefined,'box');
 function showPsiphon(current){
 const p=current.psiphon||{};
 ps.replaceChildren(create('h2','Psiphon / Chara-Freedom'),create('p',p.state==='active'?'Служба Psiphon активна':p.configured?'Psiphon установлен, но не активен':'Psiphon не установлен',p.state==='active'?'pill up':'pill down'));
 ps.append(create('p','Версия в панели '+(p.targetVersion||'—')+(p.configured?' · Установлена '+(p.version||'—')+' · Регион '+(p.region||'авто'):'')));
 if(p.error)ps.append(create('p',p.error,'notice'));
 const server=p.outbound?.settings?.servers?.[0];
 if(server)ps.append(create('p','SOCKS5 · '+server.address+':'+server.port));
 if(p.mode==='packet')ps.append(create('p','Пакетный режим (TUN) · vps-psiphon · '+(p.outbound?.streamSettings?'IPv4 / IPv6':'IPv4')),create('p','После перехода на 2.2 нажмите «Сохранить Psiphon», чтобы обновить привязку Xray к интерфейсу. Доступность IPv6 зависит от сервера выхода.','muted'));
 provisionStatus(ps,current,'psiphon',async()=>{
 try{const next=await request('integrations');if(ps.isConnected)showPsiphon(next)}
 catch(e){if(ps.isConnected)flash(e.message,true)}
 })
 }
 if(mode==='psiphon')showPsiphon(data);
 dns.append(create('h2','DNS Xray'),create('p','Один IP или URL DoH/DoQ/TCP на строку. Системный DNS VPS не меняется. Список DNS глобален для Xray; перехват обычных A/AAAA запросов на порт 53 включается только для отмеченных inbound. Другие типы DNS-запросов отклоняются.','muted'));
 const input=create('textarea',undefined,'editor');input.value=(data.servers||[]).join('\n');input.placeholder='1.1.1.1\nhttps://dns.google/dns-query';input.setAttribute('aria-label','DNS серверы');input.style.minHeight='130px';
 dns.append(input);
 const replace=field(dns,'Изменить глобальный DNS','false',['false','true']);
 replace.options[0].textContent='Нет';replace.options[1].textContent='Да';
 if(data.customDns){input.disabled=true;replace.disabled=true;dns.append(create('p','Расширенный DNS настроен вручную: редактируйте полный JSON.','notice'))}
 routesBox.append(create('h2','Применение к inbound'),create('p','Ручные правила и перехват DNS сохраняют приоритет. Для отмеченных подключений Psiphon панель направляет TCP через выбранный режим и блокирует UDP, если не сработало более раннее правило.','muted'));
 const groups={dns:[],psiphon:[]};
 for(const [key,title,selected] of [['dns','DNS: перехват порта 53',data.dnsTags],['psiphon','Psiphon: исходящий TCP',data.psiphonTags]]){
 if(key!==mode)continue;
 const group=create('fieldset'),list=create('div',undefined,'subscription-checks');
 group.append(create('legend',title));
 for(const tag of data.inbounds||[]){
 const label=create('label',undefined,'subscription-choice'),checkbox=create('input');checkbox.type='checkbox';checkbox.value=tag;checkbox.checked=(selected||[]).includes(tag);
 label.append(checkbox,create('span',tag));list.append(label);groups[key].push(checkbox);
 }
 group.append(button('Выбрать все',()=>groups[key].forEach(c=>c.checked=true)),button('Снять все',()=>groups[key].forEach(c=>c.checked=false)),list);routesBox.append(group);
 }
 const chosen=key=>groups[key].filter(c=>c.checked).map(c=>c.value);
 routesBox.append(button(mode==='dns'?'Сохранить DNS':'Сохранить Psiphon',async()=>{
 
 const result=await act(()=>request('egress/apply','POST',{revision:data.revision,servers:input.value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean),replaceDns:mode==='dns'&&replace.value==='true',dnsTags:mode==='dns'?chosen('dns'):(data.dnsTags||[]),psiphonTags:mode==='psiphon'?chosen('psiphon'):(data.psiphonTags||[])}));
 if(result&&view.isConnected)await egressPage(mode);
 },'primary'));
 const nav=create('section',undefined,'box');componentNav(nav);view.replaceChildren(nav,mode==='dns'?dns:ps,routesBox);
 }catch(e){if(view.isConnected)view.replaceChildren(create('p',e.message,'notice'))}
}
async function profilesPage(){
 const view=root();
 try{
 let data=await request('profiles');if(!view.isConnected)return;
 const box=create('section',undefined,'box'),list=create('div'),form=create('section',undefined,'box routing-form');let editing=false;
 box.append(button('← Серверные правила',()=>selectPage('routing')),create('h2','Персональные маршруты'),create('p','Профили для клиентских подписок. RU и CH — региональные шаблоны, не результат замеров скорости. CH означает Швейцарию, CN — Китай. Direct отправляет выбранный трафик вне туннеля. Direct — соединение с устройства, Proxy — выбранный сервер, Block — отказ, Redirect — смена назначения (только JSON).','muted'),button('+ Создать профиль',()=>edit(null),'primary'),list);
 leaveGuard=()=>{if(editing){flash('Сохраните профиль или отмените форму.',true);return false}return true};
 function draw(){
 list.replaceChildren();
 for(const p of data.profiles||[]){
 const card=create('article',undefined,'routing-rule'),title=create('div',undefined,'routing-rule-heading');
 title.append(create('strong',p.name+(p.builtin?' · пресет':'')));
 const body=create('div',undefined,'routing-conditions');body.append(create('p','По умолчанию: '+p.default));
 for(const r of p.rules)body.append(create('p',r.action+' · '+[...r.domains,...r.ips].join(', ')+(r.target?' → '+r.target:'')));
 const bar=create('div',undefined,'toolbar');bar.append(button('Копировать в свой профиль',()=>edit(p,true)));
 if(!p.builtin)bar.append(button('Правка',()=>edit(p)),button('Удалить',async()=>{const result=await act(()=>request('profiles/save','POST',{operation:'delete',id:p.id}));if(result&&view.isConnected){data=result;draw()}},'danger'));
 card.append(title,body,bar);list.append(card)
 }
 }
 function edit(old,copy=false){
 if(editing||busy)return;editing=true;box.hidden=true;form.hidden=false;form.replaceChildren(create('h2',old&&!copy?'Редактирование профиля':'Новый профиль'));
 const name=field(form,'Название',old?(old.name+(copy?' — копия':'')):'');
 const fallback=field(form,'По умолчанию',old?.default||'Proxy',['Proxy','Direct','Block']);for(const o of fallback.options)o.textContent=o.value;
 const rules=create('div'),entries=[];form.append(create('p','Правила JSON проверяются сверху вниз. В Happ/INCY обычные профили группируются по действиям; избегайте пересекающихся условий.','muted'),rules);
 function lines(parent,label,values){const wrap=create('label',undefined,'field'),input=create('textarea',undefined,'routing-input');input.value=(values||[]).join('\n');wrap.append(create('span',label),input);parent.append(wrap);return input}
 function add(row={}){
 const block=create('fieldset');block.append(create('legend','Правило'));
 const action=field(block,'Действие',row.action||'Proxy',['Direct','Block','Redirect','Proxy']);for(const o of action.options)o.textContent=o.value;
 const domains=lines(block,'Домены (по строке)',row.domains),ips=lines(block,'IP/CIDR (по строке)',row.ips),target=field(block,'Redirect: host:port',row.target||'');
 const refresh=()=>{target.closest('label').hidden=action.value!=='Redirect'};action.onchange=refresh;refresh();
 const entry={block,action,domains,ips,target};entries.push(entry);
 block.append(button('Удалить правило',()=>{entries.splice(entries.indexOf(entry),1);block.remove()},'danger'));rules.append(block)
 }
 for(const r of old?.rules||[])add(r);
 const close=()=>{editing=false;form.hidden=true;box.hidden=false};
 const split=x=>x.value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
 form.append(button('+ Правило',()=>add()),button('Сохранить профиль',async()=>{
 const payload={operation:old&&!copy?'edit':'create',id:old&&!copy?old.id:undefined,name:name.value.trim(),default:fallback.value,rules:entries.map(x=>({action:x.action.value,domains:split(x.domains),ips:split(x.ips),...(x.action.value==='Redirect'?{target:x.target.value.trim()}:{} )}))};
 const result=await act(()=>request('profiles/save','POST',payload));if(result&&view.isConnected){data=result;close();draw()}
 },'primary'),button('Отмена',close));form.scrollIntoView({block:'start'})
 }
 draw();form.hidden=true;view.replaceChildren(box,form)
 }catch(e){if(view.isConnected)view.replaceChildren(create('p',e.message,'notice'))}
}
function routingTabs(parent,current){
 const bar=create('div',undefined,'toolbar routing-tabs');
 for(const [key,label] of [['routing','Правила'],['outbounds','Outbounds'],['balancers','Балансировщики'],['profiles','Персональные маршруты'],['routingJson','Routing JSON']]){
 const item=button(label,()=>selectPage(key),key===current?'primary':'');bar.append(item)
 }
 parent.append(bar)
}
async function workspacePage(section){
 const view=root();
 try{
 const data=await request('routing/workspace');if(!view.isConnected)return;
 const box=create('section',undefined,'box'),list=create('div'),form=create('section',undefined,'box routing-form');let editing=false,dirty=false;
 let rows=JSON.parse(JSON.stringify(data[section]));
 routingTabs(box,section==='routing'?'routingJson':section);
 box.append(create('h2',section==='outbounds'?'Исходящие соединения':section==='balancers'?'Балансировщики':'Routing JSON'),
 create('p','Работа только с выбранной секцией Xray. Применение проверяется ядром, сохраняет остальные секции и выполняет откат при ошибке. Защищённые маршруты DNS/Psiphon редактируются в своих разделах.','muted'));
 const submit=(items,validate=false)=>act(()=>request('routing/workspace/'+(validate?'validate':'apply'),'POST',{section,items,revision:data.revision}));
 leaveGuard=()=>{if(editing||dirty){flash('Сохраните изменения или отмените форму.',true);return false}return true};
 if(section==='routing'){
 const input=create('textarea',undefined,'editor');input.value=JSON.stringify(rows,null,2);input.setAttribute('aria-label','Routing JSON');input.spellcheck=false;input.oninput=()=>{dirty=true};
 const parse=()=>{try{return JSON.parse(input.value)}catch(e){flash(e.message,true);return null}};
 box.append(input,button('Проверить JSON',()=>{const parsed=parse();if(parsed)submit(parsed,true)}),button('Сохранить JSON',async()=>{const parsed=parse();if(!parsed)return;const result=await submit(parsed);if(result&&view.isConnected){dirty=false;await workspacePage(section)}},'primary'),button('Отмена изменений',()=>{input.value=JSON.stringify(rows,null,2);dirty=false}));view.replaceChildren(box);return
 }
 const save=button('Сохранить секцию',async()=>{if(!dirty||editing||busy)return;const result=await submit(rows);if(result&&view.isConnected){dirty=false;await workspacePage(section)}},'primary');
 const status=create('p','','muted');
 const top=create('div',undefined,'toolbar');
 top.append(button(section==='outbounds'?'+ Outbound':'+ Балансировщик',()=>edit(-1),'primary'),button('Проверить секцию',()=>submit(rows,true)),save,button('Отмена изменений',()=>{rows=JSON.parse(JSON.stringify(data[section]));dirty=false;draw()}));
 box.append(top,status,list);
 if(section==='balancers')box.append(create('p','Стратегии leastPing/leastLoad требуют observatory или burstObservatory в полном конфиге Xray. Наличие: '+(data.observatory||data.burstObservatory?'да':'нет')+'.','muted'));
 function protectedRow(item,i){return section==='outbounds'&&(i===0||/^mollray-(split|egress)-/.test(item.tag||''))}
 function draw(){
 list.replaceChildren();save.disabled=!dirty;status.textContent=rows.length+' записей'+(dirty?' · Не сохранено':' · Сохранено');
 const table=create('table',undefined,'routing-table'),head=create('tr');for(const col of ['Тег','Тип / стратегия','Действия'])head.append(create('th',col));table.append(head);
 rows.forEach((item,i)=>{
 const tr=create('tr'),actions=create('td'),guard=protectedRow(item,i);
 tr.append(create('td',item.tag||'—'),create('td',section==='outbounds'?item.protocol||'—':item.strategy?.type||'random'));
 actions.append(button(guard?'Просмотр':'Правка JSON',()=>edit(i)));
 if(!guard)actions.append(button('Удалить',()=>{rows.splice(i,1);dirty=true;draw()},'danger'));
 tr.append(actions);table.append(tr)
 });list.append(table);
 }
 function edit(i){
 if(busy||editing)return;editing=true;box.hidden=true;form.hidden=false;form.replaceChildren(create('h2',i<0?'Создать запись':'Редактировать '+(rows[i].tag||'JSON')));
 const initial=i<0?(section==='outbounds'?{tag:'outbound-'+(rows.length+1),protocol:'freedom',settings:{}}:{tag:'balancer-'+(rows.length+1),selector:[data.outbounds.find(x=>x.tag)?.tag||'direct'],strategy:{type:'random'}}):rows[i];
 const input=create('textarea',undefined,'editor');input.value=JSON.stringify(initial,null,2);input.spellcheck=false;input.readOnly=i>=0&&protectedRow(rows[i],i);
 const end=create('div',undefined,'toolbar');const close=()=>{editing=false;form.hidden=true;box.hidden=false};
 if(!input.readOnly)end.append(button('Готово',()=>{try{const item=JSON.parse(input.value);if(!item||typeof item!=='object'||Array.isArray(item))throw Error('Нужен JSON-объект.');if(i<0)rows.push(item);else rows[i]=item;dirty=true;close();draw()}catch(e){flash(e.message,true)}},'primary'));
 end.append(button('Закрыть',close));form.append(input,end);form.scrollIntoView({block:'start'})
 }
 draw();form.hidden=true;view.replaceChildren(box,form);
 }catch(e){if(view.isConnected)view.replaceChildren(create('p',e.message,'notice'))}
}
async function routingPage(){
 const view=root();
 try{
 const data=await request('routing');if(!view.isConnected)return;
 const box=create('section',undefined,'box routing-page'),list=create('div'),form=create('section',undefined,'box routing-form'),controls=create('div',undefined,'toolbar');
 const clone=x=>JSON.parse(JSON.stringify(x));
 let rows=clone(data.rules||[]),editing=false,dirty=false;
 const direct='mollray-split-direct',block='mollray-split-block',psiphon='mollray-egress-psiphon';
 const targets=new Map([[direct,'Напрямую (Freedom)'],[block,'Блокировать (Blackhole)']]);
 for(const x of data.targets||[])targets.set(x.tag,x.tag===psiphon?(x.protocol==='freedom'?'Psiphon (TUN)':'Psiphon (SOCKS5)'):x.tag+' · '+x.protocol);
 for(const tag of data.balancers||[])targets.set('balancer:'+tag,'Балансировщик · '+tag);
 const label=t=>targets.get(t)||t+' (недоступен)';
 const ruleTarget=r=>r.balancerTag?'balancer:'+r.balancerTag:r.outboundTag;
 const status=create('p','','muted');
 routingTabs(box,'routing');box.append(create('h2','Серверные правила'),create('p','Правила проверяются сверху вниз. Первое совпадение определяет исходящий маршрут. Внутри одного правила разные поля объединяются условием И, значения одного поля — ИЛИ.','muted'));
 const d=data.default||{};
 box.append(create('p','По умолчанию: '+(d.tag||'без тега')+' · '+(d.protocol||'freedom')+'. Этот маршрут не изменяется.','notice'));
 const strategy=field(box,'Стратегия доменов',data.domainStrategy||'AsIs',['AsIs','IPIfNonMatch','IPOnDemand']);
 strategy.title='AsIs — без дополнительного разрешения домена; IPIfNonMatch — повторная проверка IP при отсутствии совпадения; IPOnDemand — разрешение IP по необходимости.';
 strategy.onchange=()=>{dirty=true;draw()};
 if(data.script){box.append(create('p','В Xray используется собственный routing script. Редактируйте его только через полный JSON.','notice'));strategy.disabled=true;view.replaceChildren(box);return}
 box.append(create('p','Приоритет: ручные правила JSON → DNS-перехват → правила этого раздела → общий Psiphon для inbound → исходящий маршрут по умолчанию.','muted'));
 if(data.manual?.length){
 const manual=create('details');manual.append(create('summary','Существующие правила JSON: '+data.manual.length));
 for(const [i,r] of data.manual.entries())manual.append(create('p',(i+1)+'. '+(r.tag||'Без тега')+' → '+r.target+' · '+(r.conditions||[]).join(', '),'small muted'));
 box.append(manual,create('p','Ручные правила имеют приоритет и могут перехватить соединение раньше правил ниже.','muted'));
 }
 if(data.dnsRule||data.psiphonFallback)box.append(create('p','Активные управляемые маршруты: '+[data.dnsRule?'DNS':null,data.psiphonFallback?'Psiphon по inbound':null].filter(Boolean).join(', '),'muted'));
 if(!targets.has(psiphon))box.append(create('p','Psiphon пока не доступен для выбора. Проверить его можно в DNS / Psiphon.','small muted'));
 const add=button('+ Добавить правило',()=>edit(-1),'primary');
 const search=field(box,'Поиск правил','');search.oninput=()=>draw();
 box.append(add,button('Пресет: только домены Telegram',()=>telegramPreset()),status,list,controls);
 const payload=()=>({revision:data.revision,rules:rows,domainStrategy:strategy.value});
 const validate=button('Проверить правила',()=>act(()=>request('routing/validate','POST',payload())));
 const save=button('Сохранить правила',async()=>{
 if(!dirty||editing||busy)return;
 const result=await act(()=>request('routing/apply','POST',payload()));
 if(result&&view.isConnected){dirty=false;leaveGuard=null;await routingPage()}
 },'primary');
 const cancel=button('Отменить изменения',()=>{rows=clone(data.rules||[]);strategy.value=data.domainStrategy||'AsIs';dirty=false;draw()});
 controls.append(validate,save,cancel);
 leaveGuard=()=>{if(editing||dirty){flash('Сохраните правила или отмените изменения.',true);return false}return true};
 function draw(){
 status.textContent=rows.length+' правил'+(dirty?' · Есть несохранённые изменения':' · Сохранено на VPS');
 save.disabled=!dirty;cancel.disabled=!dirty;list.replaceChildren();
 if(!rows.length){list.append(create('p','Правил пока нет.','muted'));return}
 const table=create('table',undefined,'routing-table'),head=create('tr');for(const col of ['Приоритет / маршрут','Условия','Действия'])head.append(create('th',col));table.append(head);
 rows.forEach((rule,i)=>{
 if(search.value.trim()&&!JSON.stringify(rule).toLowerCase().includes(search.value.trim().toLowerCase())&&!label(ruleTarget(rule)).toLowerCase().includes(search.value.trim().toLowerCase()))return;
 const card=create('tr',undefined,'routing-rule');
 const heading=create('td',undefined,'routing-rule-heading');heading.append(create('strong',(i+1)+'. '+label(ruleTarget(rule))));if(rule.comment)heading.append(create('p',rule.comment,'muted'));
 const actions=create('td',undefined,'routing-actions');
 const up=button('↑',()=>move(i,-1));up.title='Выше';up.disabled=i===0;
 const down=button('↓',()=>move(i,1));down.title='Ниже';down.disabled=i===rows.length-1;
 actions.append(up,down,button('Правка',()=>edit(i)),button('Копия',()=>{rows.splice(i+1,0,clone(rule));dirty=true;draw()}),button('Удалить',()=>{rows.splice(i,1);dirty=true;draw()},'danger'));
 const conditions=create('td',undefined,'routing-conditions');
 for(const [key,name] of [['domain','Домены'],['ip','IP'],['port','Порты'],['network','Сеть'],['inboundTag','Inbound'],['sourceIP','IP источника'],['sourcePort','Порт источника'],['user','Пользователи'],['protocol','Протоколы']]){
 const value=rule[key];if(value?.length)conditions.append(create('p',name+': '+(Array.isArray(value)?value.join(', '):value)));
 }
 card.append(heading,conditions,actions);table.append(card);
 });list.append(table);
 }
 function telegramPreset(){
 if(editing||busy)return;
 if(!(data.inbounds||[]).length){flash('Сначала создайте inbound с уникальным тегом.',true);return}
 editing=true;box.hidden=true;form.hidden=false;form.replaceChildren(create('h2','Пресет: только домены Telegram'));
 const inbound=field(form,'Ограничить inbound',data.inbounds[0],data.inbounds);
 form.append(create('p','Будут добавлены два правила: разрешить перечисленные домены и блокировать остальные назначения выбранного inbound. Ручные правила JSON и DNS сохраняют приоритет. Telegram может подключаться по IP без имени: это строгий доменный список, а не гарантированно рабочий полноценный Telegram.','notice'));
 const close=()=>{editing=false;form.hidden=true;box.hidden=false};
 form.append(button('Добавить правила',()=>{
 const scope=[inbound.value];
 rows.unshift({outboundTag:direct,domain:['domain:telegram.org','domain:t.me','domain:telegram.me','domain:telegra.ph','domain:telesco.pe'],inboundTag:scope},
 {outboundTag:block,inboundTag:scope});
 dirty=true;close();draw()
 },'primary'),button('Отмена',close));
 }
 function move(i,n){const j=i+n;if(j<0||j>=rows.length)return;[rows[i],rows[j]]=[rows[j],rows[i]];dirty=true;draw()}
 function edit(i){
 if(editing||busy)return;editing=true;box.hidden=true;form.hidden=false;form.replaceChildren();
 const old=rows[i]||{},grid=create('div',undefined,'grid2');
 form.append(create('h2',i<0?'Новое правило':'Правило '+(i+1)),grid);
 const existing=ruleTarget(old);const choices=[...targets.keys()];if(existing&&!choices.includes(existing))choices.push(existing);
 const target=field(grid,'Исходящий маршрут',existing||direct,choices);
 const comment=field(grid,'Описание правила',old.comment||'');
 for(const o of target.options)o.textContent=label(o.value);
 const network=field(grid,'Сеть',old.network||'',['','tcp','udp','tcp,udp']);
 network.options[0].textContent='Любая (без условия)';
 function targetChanged(){if(target.value===psiphon){network.value='tcp';network.disabled=true}else network.disabled=false}
 target.onchange=targetChanged;targetChanged();
 const ports=field(grid,'Порты назначения',old.port||'');ports.placeholder='443,8000-8100';
 function lines(title,value,placeholder){
 const wrap=create('label',undefined,'field'),input=create('textarea',undefined,'routing-input');
 input.value=(value||[]).join('\n');input.placeholder=placeholder;wrap.append(create('span',title),input);form.append(wrap);return input
 }
 const domains=lines('Домены (по одному на строку)',old.domain,'example.com\nfull:example.org');
 const ips=lines('IP / CIDR (по одному на строку)',old.ip,'192.0.2.0/24\n2001:db8::/32');
 const advanced=create('details');advanced.append(create('summary','Дополнительные условия'));
 const sourcePort=field(advanced,'Порт источника',old.sourcePort||'');
 const source=field(advanced,'IP источника',(old.sourceIP||[]).join(', '));
 const users=field(advanced,'Email пользователей',(old.user||[]).join(', '));
 const sniff=field(advanced,'Протоколы sniffing',(old.protocol||[]).join(', '));sniff.placeholder='http,tls,quic,bittorrent';
 form.append(advanced);
 form.append(create('p','Обычный домен включает его поддомены. Для точного имени используйте full:, для подстроки keyword:. Доменные правила работают только если Xray знает имя назначения. Psiphon — только TCP; UDP обрабатывается следующими правилами. GeoSite/GeoIP требуют соответствующих файлов ядра.','small muted'));
 const picker=create('fieldset'),checks=create('div',undefined,'subscription-checks'),selected=[];
 picker.append(create('legend','Входящие подключения'),create('p','Ничего не выбрано — все inbound.','small muted'));
 const available=[...new Set([...(data.inbounds||[]),...(old.inboundTag||[])])];
 for(const tag of available){
 const wrap=create('label',undefined,'subscription-choice'),check=create('input');check.type='checkbox';check.value=tag;check.checked=(old.inboundTag||[]).includes(tag);
 wrap.append(check,create('span',tag+((data.inbounds||[]).includes(tag)?'':' (удалён)')));checks.append(wrap);selected.push(check);
 }
 picker.append(button('Выбрать все',()=>selected.forEach(c=>c.checked=(data.inbounds||[]).includes(c.value))),button('Снять все',()=>selected.forEach(c=>c.checked=false)),checks);form.append(picker);
 const end=create('div',undefined,'toolbar');
 const close=()=>{editing=false;form.hidden=true;box.hidden=false;box.scrollIntoView({block:'start'})};
 const split=x=>x.value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
 end.append(button('Готово',()=>{
 const row=target.value.startsWith('balancer:')?{balancerTag:target.value.slice(9)}:{outboundTag:target.value};const d=split(domains),p=split(ips),tags=selected.filter(c=>c.checked).map(c=>c.value);
 const csv=x=>x.value.split(',').map(v=>v.trim()).filter(Boolean);
 for(const [key,input] of [['sourceIP',source],['user',users],['protocol',sniff]]){const values=csv(input);if(values.length)row[key]=values}
 if(sourcePort.value.trim())row.sourcePort=sourcePort.value.trim();
 if(d.length)row.domain=d;if(p.length)row.ip=p;if(ports.value.trim())row.port=ports.value.trim();if(network.value)row.network=network.value;if(tags.length)row.inboundTag=tags;
 if(Object.keys(row).length===1){flash('Укажите хотя бы одно условие.',true);return}
 if(comment.value.trim())row.comment=comment.value.trim();
 if(i<0)rows.push(row);else rows[i]=row;
 dirty=true;close();draw();
 },'primary'),button('Отмена',close));
 form.append(end);form.scrollIntoView({block:'start'});
 }
 draw();form.hidden=true;view.replaceChildren(box,form);
 }catch(e){if(view.isConnected)view.replaceChildren(create('p',e.message,'notice'))}
}

async function telemt(){
 const view=root();
 try{
 const data=await request('telemt'),box=create('section',undefined,'box'),grid=create('div',undefined,'grid2');
 box.append(button('← Telegram Proxy',()=>selectPage('telemt')),create('h2','MTProto / Telemt'),grid);
 const domain=field(grid,'TLS-домен маскировки',data.domain),port=field(grid,'Порт',data.port,null,'number'),host=field(grid,'Адрес подключения (для экспорта)',location.hostname);
 const rows=create('div'),records=Object.entries(data.users).map(([name,secret])=>({name,secret}));
 let dirty=false;
 leaveGuard=()=>{if(!dirty)return true;flash('Сохраните настройки Telemt или обновите страницу браузера для отмены.',true);return false};
 function linkFor(record){
 const encoded=Array.from(new TextEncoder().encode(domain.value),b=>b.toString(16).padStart(2,'0')).join('');
 return 'tg://proxy?server='+encodeURIComponent(host.value)+'&port='+encodeURIComponent(port.value)+'&secret=ee'+record.secret+encoded;
 }
 for(const f of [domain,port])f.oninput=()=>dirty=true;
 function draw(){
 rows.replaceChildren();
 const table=create('table',undefined,'inbound-table'),head=create('tr');
 for(const label of ['Пользователь','Секрет','Действия'])head.append(create('th',label));
 table.append(head);
 for(const [i,record] of records.entries()){
 const row=create('tr'),nameCell=create('td'),secretCell=create('td'),actions=create('td');
 const name=field(nameCell,'',record.name),secret=field(secretCell,'',record.secret);
 name.oninput=()=>{record.name=name.value;dirty=true};secret.oninput=()=>{record.secret=secret.value;dirty=true};
 actions.append(button('Новый секрет',()=>{record.secret=hexSecret();dirty=true;draw()}),button('Ссылка',()=>{const link=linkFor(record),panel=create('section',undefined,'box'),input=create('textarea',undefined,'link');input.value=link;input.readOnly=true;
 panel.append(create('h3',record.name),input,button('Копировать',()=>navigator.clipboard.writeText(link).catch(e=>flash(e.message,true))),button('Закрыть',()=>panel.remove()));view.append(panel);panel.scrollIntoView()}),button('Удалить',()=>{records.splice(i,1);dirty=true;draw()},'danger'));
 row.append(nameCell,secretCell,actions);table.append(row)
 }
 rows.append(table);
 }
 box.append(create('h3','Пользователи'),rows,button('+ Добавить',()=>{let i=1;while(records.some(r=>r.name==='user'+i))i++;records.push({name:'user'+i,secret:hexSecret()});dirty=true;draw()}),button('Сохранить и перезапустить',async()=>{
 const users=Object.create(null);
 for(const r of records){if(!/^[A-Za-z0-9_-]{1,64}$/.test(r.name)||!/^[0-9a-f]{32}$/i.test(r.secret)||Object.hasOwn(users,r.name)){flash('Проверьте имена и секреты пользователей.',true);return}users[r.name]=r.secret}
 if(!records.length){flash('Нужен хотя бы один пользователь.',true);return}
 
 const result=await act(()=>request('telemt/apply','POST',{domain:domain.value,port:Number(port.value),users}));
 if(result)dirty=false;
 },'primary'));
 draw();view.replaceChildren(box);
 }catch(e){view.replaceChildren(create('div',e.message,'notice'))}
}

async function showLinks(v){
 try{
 const st=v.streamSettings||{}, proto=v.protocol, host=location.hostname, network=st.network||'tcp', net=({raw:'tcp',mkcp:'kcp',websocket:'ws',splithttp:'xhttp'})[network]||network, sec=st.security||'none';
 const q=new URLSearchParams({type:net,security:sec});
 if(net==='ws'){q.set('path',st.wsSettings?.path||'/');if(st.wsSettings?.headers?.Host)q.set('host',st.wsSettings.headers.Host)}
 if(net==='grpc'){q.set('serviceName',st.grpcSettings?.serviceName||'');q.set('mode',st.grpcSettings?.multiMode?'multi':'gun');if(st.grpcSettings?.authority)q.set('authority',st.grpcSettings.authority)}
 if(net==='xhttp'){const xs=st.xhttpSettings||st.splitHttpSettings||st.splithttpSettings||{};q.set('path',xs.path||'/');if(xs.host)q.set('host',xs.host);q.set('mode',xs.mode||'auto')}
 if(net==='httpupgrade'){q.set('path',st.httpupgradeSettings?.path||'/');if(st.httpupgradeSettings?.host)q.set('host',st.httpupgradeSettings.host)}
 if(net==='kcp')q.set('headerType','none'); // Xray 26.11.9 ignores legacy KCP header and seed.
 if(sec==='tls'){q.set('sni',st.tlsSettings?.serverName||host);if(st.tlsSettings?.alpn?.length)q.set('alpn',st.tlsSettings.alpn.join(','));if(net!=='kcp')q.set('fp','chrome')}
 if(sec==='reality'){const r=st.realitySettings||{};const keys=await request('reality/public','POST',{privateKey:r.privateKey});q.set('pbk',keys.publicKey);q.set('sni',r.serverNames?.[0]||'');q.set('sid',r.shortIds?.[0]||'');q.set('fp','chrome')}
 const b64=x=>btoa(String.fromCharCode(...new TextEncoder().encode(x)));
 const links=[];
 for(const c of v.settings?.clients||v.settings?.users||[]){
 const name=encodeURIComponent(c.email||v.tag||proto);
 if(proto==='vless'||proto==='trojan'){const p=new URLSearchParams(q);if(proto==='vless'){p.set('encryption','none');if(c.flow||v.settings?.flow)p.set('flow',c.flow||v.settings.flow)}links.push(proto+'://'+encodeURIComponent(proto==='vless'?c.id:c.password)+'@'+host+':'+v.port+'?'+p+'#'+name)}
 if(proto==='vmess'&&sec!=='reality')links.push('vmess://'+b64(JSON.stringify({v:'2',ps:c.email||v.tag,add:host,port:String(v.port),id:c.id,aid:'0',scy:'auto',net,type:net==='grpc'?q.get('mode'):'none',host:q.get('host')||'',path:q.get('path')||q.get('serviceName')||'',tls:sec==='tls'?'tls':'',sni:q.get('sni')||'',alpn:q.get('alpn')||'',fp:q.get('fp')||'',...(net==='grpc'&&q.get('authority')?{authority:q.get('authority')}:{}),...(net==='xhttp'?{mode:q.get('mode')}:{} )})));
 }
 if(proto==='shadowsocks')links.push('ss://'+b64(v.settings.method+':'+v.settings.password).replace(/=+$/,'').replace(/\+/g,'-').replace(/\//g,'_')+'@'+host+':'+v.port+'#'+encodeURIComponent(v.tag||proto));
 if(!links.length)throw Error('Для этого подключения нет поддерживаемых ссылок.');
 const box=create('section',undefined,'box');box.append(create('h2','Ссылки подключения'),create('p','Адрес: '+host+'. Ссылка сформирована из сохранённой конфигурации; доступность туннеля ещё нужно проверить.','muted'));if(net==='kcp')box.append(create('p','mKCP требует открытого UDP-порта и совместимого клиента. TLS поверх mKCP поддерживается не всеми приложениями.','notice'));
 for(const link of links){const input=create('textarea',undefined,'link');input.value=link;input.readOnly=true;const qr=create('img',undefined,'qr-code');qr.alt='QR-код подключения';qr.hidden=true;box.append(input,button('Копировать',()=>navigator.clipboard.writeText(link).catch(e=>flash(e.message,true))),button('QR-код',async()=>{if(!qr.hidden){qr.hidden=true;return}const result=await act(()=>request('qr','POST',{value:link}));if(result){qr.src=result.image;qr.hidden=false}}),qr)}
 box.append(button('Закрыть',()=>box.remove()));$('view').append(box);box.scrollIntoView();
 }catch(e){flash(e.message,true)}
}
