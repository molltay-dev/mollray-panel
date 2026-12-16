'use strict';
let leaveGuard=null;
const routes={overview:'Обзор',inbounds:'Подключения',telemt:'Telegram Proxy',xray:'Xray JSON',services:'Службы',website:'Сайт Nginx',logs:'Журналы',about:'О проекте'};
const names={nginx:'Nginx',xray:'Xray Core',telemt:'Telemt'};
const $=id=>document.getElementById(id);
const create=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n};
const button=(label,handler,cls)=>{const n=create('button',label,cls);n.addEventListener('click',handler);return n};
let page='overview',csrf='',busy=false;
function flash(message,error=false){const box=$('alert');box.textContent=message;box.className=error?'alert error':'alert';box.hidden=false}
function clearFlash(){$('alert').hidden=true}
async function request(route,method='GET',payload){const headers={'Accept':'application/json'};if(method!=='GET'){headers['Content-Type']='application/json';headers['X-MollRay-CSRF']=csrf}const response=await fetch('api/'+route,{method,headers,body:payload===undefined?undefined:JSON.stringify(payload),cache:'no-store',credentials:'same-origin'});let data;try{data=await response.json()}catch{throw new Error('Сервер вернул некорректный ответ.')}if(!response.ok||!data.ok){if(response.status===401){location.reload();throw new Error('Сессия завершена.')}throw new Error(data.error||data.message||'Ошибка сервера.')}return data}
async function act(fn,success){if(busy)return;busy=true;clearFlash();try{const result=await fn();flash(result.message||success||'Готово');return result}catch(error){flash(error.message,true)}finally{busy=false}}
function loading(){return create('p','Загрузка данных с VPS…','muted')}
function root(){const view=create('div');view.append(loading());$('view').replaceChildren(view);return view}
function selectPage(next){if(!routes[next])return;if(leaveGuard&&!leaveGuard())return;leaveGuard=null;page=next;clearFlash();render()}
function navigation(){const nav=$('nav');nav.replaceChildren();for(const [key,label] of Object.entries(routes))nav.append(button(label,()=>selectPage(key),page===key?'active':''))}
async function overview(){const view=root();try{const state=await request('status');const cards=create('div',undefined,'cards');for(const [name,status] of Object.entries(state.services)){const c=create('article',undefined,'card');c.append(create('span',names[name]||name,'muted'),create('strong',status==='active'?'● Работает':status==='inactive'?'○ Остановлен':status,'value'));cards.append(c)}const box=create('section',undefined,'box');box.append(create('h2','Текущее состояние'),create('p','Это реальные статусы служб на VPS, полученные через локальный агент.','muted'));box.append(create('p','Конфиг Xray: '+(state.xray_config_exists?'найден':'не найден')),create('p','HTML сайта: '+(state.site_exists?'найден':'не найден')));const actions=create('div',undefined,'actions');actions.append(button('Открыть Xray JSON',()=>selectPage('xray'),'primary'),button('Управление службами',()=>selectPage('services')));box.append(actions);view.replaceChildren(cards,box)}catch(error){view.replaceChildren(create('div','Не удалось получить состояние VPS: '+error.message,'notice'))}}
async function xray(){const view=root();try{const data=await request('xray');const box=create('section',undefined,'box');box.append(create('div','Xray Core / конфигурация','tag'),create('h2','Редактор config.json'),create('p','Изменения сохраняются на VPS только после проверки ядром. Перед записью создаётся резервная копия, при ошибке запуска выполняется откат.','muted'));let revision=data.revision;const editor=create('textarea',undefined,'editor');editor.value=data.content;editor.spellcheck=false;editor.setAttribute('aria-label','Xray config.json');const controls=create('div',undefined,'toolbar');const output=create('div','Правки пока не применены.','log');output.setAttribute('aria-live','polite');const test=button('✓ Проверить конфиг',async()=>{const result=await act(()=>request('xray/validate','POST',{content:editor.value}));if(result)output.textContent=result.message||'Xray: конфигурация корректна.'});const apply=button('Применить и перезапустить',async()=>{if(!confirm('Применить изменённый Xray JSON и перезапустить Xray? Активные соединения могут оборваться.'))return;const result=await act(()=>request('xray/apply','POST',{content:editor.value,revision}));if(result){revision=result.revision;output.textContent=result.message}},'primary');controls.append(test,apply);box.append(editor,controls,output);view.replaceChildren(box)}catch(error){view.replaceChildren(create('div',error.message,'notice'))}}
async function services(){const view=root();try{const data=await request('status');const box=create('section',undefined,'box');box.append(create('h2','Управление службами'),create('p','Разрешены только Nginx, Xray и Telemt. Для Nginx доступна исключительно безопасная перезагрузка после nginx -t.','muted'));for(const [name,status] of Object.entries(data.services)){const row=create('div',undefined,'row');row.append(create('strong',names[name]||name),create('span',status,status==='active'?'pill up':'pill down'));const actions=create('div',undefined,'actions');const cmds=name==='nginx'?['reload']:['start','restart','stop'];for(const cmd of cmds){const labels={start:'Запустить',restart:'Перезапустить',stop:'Остановить',reload:'Проверить и перечитать'};actions.append(button(labels[cmd],async()=>{if(!confirm(labels[cmd]+' '+(names[name]||name)+'?'))return;const result=await act(()=>request('service','POST',{name,operation:cmd}));if(result)services()},cmd==='stop'?'danger':''))}row.append(actions);box.append(row)}view.replaceChildren(box)}catch(error){view.replaceChildren(create('div',error.message,'notice'))}}
async function website(){const view=root();try{const data=await request('site');const box=create('section',undefined,'box');box.append(create('div','Nginx / статический сайт','tag'),create('h2','Редактор index.html'),create('p','Редактируется только /var/www/mollray/index.html. Системная конфигурация Nginx из браузера пока недоступна.','muted'));const editor=create('textarea',undefined,'editor');editor.value=data.content;editor.spellcheck=false;const controls=create('div',undefined,'toolbar');controls.append(button('Проверить Nginx',()=>act(()=>request('nginx/test','POST',{}))),button('Сохранить HTML',async()=>{if(!confirm('Перезаписать HTML сайта на VPS?'))return;await act(()=>request('site/save','POST',{content:editor.value}))},'primary'));box.append(editor,controls);view.replaceChildren(box)}catch(error){view.replaceChildren(create('div',error.message,'notice'))}}
async function logs(){const view=root();const box=create('section',undefined,'box');const controls=create('div',undefined,'toolbar');const select=create('select');for(const s of ['nginx','xray','telemt','mollray-panel','mollray-agent']){const opt=create('option',s);opt.value=s;select.append(opt)}const output=create('pre','', 'log');const refresh=async()=>{output.textContent='Получение журнала…';try{const result=await request('logs?service='+encodeURIComponent(select.value));output.textContent=result.content||'Журнал пуст.'}catch(error){output.textContent=error.message}};controls.append(select,button('↻ Обновить журнал',refresh));select.onchange=refresh;box.append(create('h2','Журналы сервисов'),create('p','Последние 75 строк. Секреты могут встречаться в журналах сторонних сервисов — не публикуйте их.','muted'),controls,output);view.replaceChildren(box);await refresh()}
function about(){const view=$('view');const box=create('section',undefined,'box');box.append(create('h2','Developer MVP'),create('p','Этот выпуск обеспечивает реальные статусы, управление разрешёнными службами, редактирование Xray JSON и HTML сайта, диагностику Nginx и просмотр журналов.','muted'),create('p','Пока не реализованы: автоматическая генерация VLESS/REALITY, WireGuard/AmneziaWG, DNS, маршрутизация, подписки, мультихопы и multi-VPS. Все будущие функции появятся поэтапно.','muted'),create('p','Безопасность: веб-процесс работает без root, операции выполняет ограниченный агент через локальный Unix-сокет. Панель доступна только после входа.','muted'));view.replaceChildren(box)}
async function render(){navigation();$('title').textContent=routes[page];const current=page;switch(current){case 'overview':return overview();case 'inbounds':return inbounds();case 'telemt':return telemt();case 'xray':return xray();case 'services':return services();case 'website':return website();case 'logs':return logs();default:return about()}}
$('refresh').onclick=()=>{if(leaveGuard&&!leaveGuard())return;leaveGuard=null;render()};(async()=>{try{const res=await request('session');csrf=res.csrf;await render()}catch(error){flash(error.message,true)}})();

function field(parent,label,value='',options=null,type='text'){
 const wrap=create('label',undefined,'field');wrap.append(create('span',label));
 const input=create(options?'select':'input');if(options){for(const v of options){const o=create('option',v);o.value=v;input.append(o)}}else input.type=type;
 input.value=value;wrap.append(input);parent.append(wrap);return input;
}
function hexSecret(){return Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,'0')).join('')}
async function inbounds(){
 const view=root();
 try{
 const data=await request('xray');
 const config=JSON.parse(data.content);
 if(config.inbounds===undefined)config.inbounds=[];
 if(!Array.isArray(config.inbounds))throw Error('inbounds должен быть массивом');
 const clone=x=>JSON.parse(JSON.stringify(x));
 let dirty=false,editing=false;
 const missingOutbound=config.outbounds===undefined||(Array.isArray(config.outbounds)&&!config.outbounds.length);
 if(missingOutbound){config.outbounds=[{protocol:'freedom',tag:'direct',settings:{}}];dirty=true;}
 leaveGuard=()=>!(dirty||editing)||confirm('Есть несохранённые изменения. Покинуть страницу?');
 const box=create('section',undefined,'box'), list=create('div'), form=create('section',undefined,'box');
 const summary=create('span','','muted');
 const top=create('div',undefined,'toolbar');
 top.append(button('+ Добавить inbound',()=>edit(-1),'primary'),summary);
 box.append(top);
 if(missingOutbound)box.append(create('p','В конфигурации отсутствовал исходящий маршрут. В черновик добавлен direct (freedom). Нажмите «Применить», чтобы сохранить его.','notice'));
 box.append(list);
 const controls=create('div',undefined,'toolbar');
 let revision=data.revision;
 const payload=()=>({content:JSON.stringify(config,null,2),revision});
 const check=button('Проверить',()=>act(()=>request('xray/validate','POST',payload())));
 const apply=button('Применить',async()=>{
 if(editing){flash('Сначала сохраните или закройте форму.',true);return}
 if(!confirm('Перезапустить Xray с этой конфигурацией?'))return;
 const result=await act(()=>request('xray/apply','POST',payload()));
 if(result){revision=result.revision;dirty=false;draw()}
 },'primary');
 controls.append(check,apply);
 box.append(controls);
 function draw(){
 summary.textContent=config.inbounds.length+' подключений'+(dirty?' · Есть несохранённые изменения':' · Конфигурация VPS');
 list.replaceChildren();
 const table=create('table',undefined,'inbound-table');
 const head=create('tr');for(const label of ['Название','Протокол','Порт','Транспорт','Защита','Клиенты','Действия'])head.append(create('th',label));
 const thead=create('thead');thead.append(head);table.append(thead);
 const body=create('tbody');
 config.inbounds.forEach((v,i)=>{
 const row=create('tr'), st=v.streamSettings||{}, clients=v.settings?.clients||v.settings?.accounts||[];
 for(const value of [v.tag||'—',v.protocol,v.port,st.network||'tcp',st.security||'none',clients.length])row.append(create('td',String(value??'—')));
 const actions=create('td');actions.append(button('Правка',()=>edit(i)),button('Ссылки',()=>showLinks(v)),button('Копия',()=>{if(editing)return;const copy=clone(v);copy.tag=(v.tag||'inbound')+'-copy';config.inbounds.push(copy);dirty=true;draw();edit(config.inbounds.length-1)}),button('×',()=>{if(editing)return;if(confirm('Удалить inbound '+(v.tag||i+1)+'?')){config.inbounds.splice(i,1);dirty=true;draw()}},'danger'));row.append(actions);body.append(row);
 if(clients.length){const detail=create('tr'),cell=create('td');cell.colSpan=7;const exp=create('details');exp.append(create('summary','Клиенты: '+clients.length));for(const c of clients){const line=create('div',undefined,'client-line');line.append(create('span',c.email||c.user||c.id||'Без имени'));if(v.settings?.clients)line.append(button('Ссылка',()=>showLinks({...v,settings:{...v.settings,clients:[c]}})));exp.append(line)}cell.append(exp);detail.append(cell);body.append(detail)}
 });
 table.append(body);list.append(table);
 if(!config.inbounds.length)list.append(create('p','Нет входящих подключений.','muted'));
 }
 function edit(i){
 if(editing&&!confirm('Закрыть текущую форму без сохранения?'))return;
 editing=true;form.hidden=false;form.replaceChildren(create('h2',i<0?'Добавление inbound':'Редактирование inbound'));
 const old=clone(config.inbounds[i]||{}),stream=old.streamSettings||{},settings=old.settings||{};
 const basic=create('div',undefined,'grid2');form.append(basic);
 const tag=field(basic,'Название',old.tag||'inbound-'+(config.inbounds.length+1));
 const protocols=['vless','vmess','trojan','shadowsocks','socks','http','dokodemo-door'];
 if(old.protocol&&!protocols.includes(old.protocol))protocols.push(old.protocol);
 const proto=field(basic,'Протокол',old.protocol||'vless',protocols);
 const port=field(basic,'Порт',old.port||8443,null,'number'),listen=field(basic,'Listen',old.listen||'0.0.0.0');
 const protocolBox=create('fieldset'),clientBox=create('div'),clientTitle=create('legend','Протокол и клиенты');protocolBox.append(clientTitle,clientBox);form.append(protocolBox);
 const networkBox=create('fieldset');networkBox.append(create('legend','Транспорт'));form.append(networkBox);
 const networks=['tcp','raw','kcp','ws','grpc','httpupgrade','xhttp'];
 if(stream.network&&!networks.includes(stream.network))networks.push(stream.network);
 const net=field(networkBox,'Тип',stream.network||'tcp',networks);
 const networkFields=create('div',undefined,'grid2');networkBox.append(networkFields);
 const tlsBox=create('fieldset');tlsBox.append(create('legend','Безопасность'));form.append(tlsBox);
 const sec=field(tlsBox,'Режим',stream.security||'none',['none','tls','reality']);
 const securityFields=create('div',undefined,'grid2');tlsBox.append(securityFields);
 let protocolDrafts={}, networkDrafts={},securityDrafts={};
 let readProtocol=()=>({}),readNetwork=()=>({}),readSecurity=()=>({});
 let lastProto=proto.value,lastNet=net.value,lastSec=sec.value;
 function renderProtocol(){
 clientBox.replaceChildren();const p=proto.value;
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
 const accounts=['socks','http'].includes(p), key=accounts?'accounts':'clients';
 const records=clone(original[key]||[]);
 if(!records.length&&!accounts)records.push(p==='trojan'?{password:hexSecret()}:{id:crypto.randomUUID()});
 const rows=create('div');clientBox.append(rows);
 function drawClients(){
 rows.replaceChildren();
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
 if(p==='vless'){const flow=field(g,'Flow',c.flow||'',['','xtls-rprx-vision']);flow.onchange=()=>c.flow=flow.value}
 }
 row.append(g,button('Удалить клиента',()=>{records.splice(j,1);drawClients()},'danger'));rows.append(row)
 });
 }
 drawClients();clientBox.append(button('+ Клиент',()=>{records.push(accounts?{user:'user'+(records.length+1),pass:hexSecret()}:p==='trojan'?{password:hexSecret()}:{id:crypto.randomUUID()});drawClients()}));
 readProtocol=()=>{const out={...original,[key]:clone(records)};if(p==='vless')out.decryption='none';if(p==='socks')out.auth=records.length?'password':'noauth';return out};
 }
 const transportKeys={tcp:'tcpSettings',raw:'rawSettings',kcp:'kcpSettings',ws:'wsSettings',grpc:'grpcSettings',httpupgrade:'httpupgradeSettings',xhttp:'xhttpSettings'};
 function renderNetwork(){
 networkFields.replaceChildren();const n=net.value,k=transportKeys[n],base=networkDrafts[n]||clone(stream[k]||{});
 if(n==='kcp'){
 const nums={};for(const [key,label,def] of [['mtu','MTU',1350],['tti','TTI',50],['uplinkCapacity','Uplink',5],['downlinkCapacity','Downlink',20],['readBufferSize','Буфер чтения',2],['writeBufferSize','Буфер записи',2]])nums[key]=field(networkFields,label,base[key]??def,null,'number');
 const seed=field(networkFields,'Seed',base.seed||''),head=field(networkFields,'Header',base.header?.type||'none',['none','srtp','utp','wechat-video','dtls','wireguard']),congestion=field(networkFields,'Congestion',String(base.congestion??false),['false','true']);
 readNetwork=()=>({...base,...Object.fromEntries(Object.entries(nums).map(([k,v])=>[k,Number(v.value)])),seed:seed.value,header:{...base.header,type:head.value},congestion:congestion.value==='true'});return
 }
 if(n==='grpc'){const service=field(networkFields,'Service name',base.serviceName||''),multi=field(networkFields,'Multi mode',String(base.multiMode??false),['false','true']);readNetwork=()=>({...base,serviceName:service.value,multiMode:multi.value==='true'});return}
 if(['ws','httpupgrade','xhttp'].includes(n)){
 const path=field(networkFields,'Path',base.path||'/'),host=field(networkFields,'Host',base.host||base.headers?.Host||'');
 const mode=n==='xhttp'?field(networkFields,'Mode',base.mode||'auto',['auto','packet-up','stream-up','stream-one']):null;
 readNetwork=()=>{const out={...base,path:path.value};if(n==='ws'){out.headers={...base.headers};if(host.value)out.headers.Host=host.value;else delete out.headers.Host}else out.host=host.value;if(mode)out.mode=mode.value;return out};return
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
 const target=field(securityFields,'Target',base.target||base.dest||''),sni=field(securityFields,'Server names',(base.serverNames||[]).join(',')),privateKey=field(securityFields,'Private key',base.privateKey||''),short=field(securityFields,'Short IDs',(base.shortIds||[]).join(','));
 securityFields.append(button('Подобрать цель и создать ключи',async()=>{const result=await act(()=>request('reality/generate','POST',{}));if(result){target.value=result.target;sni.value=result.serverName;privateKey.value=result.privateKey;short.value=result.shortId}}));
 readSecurity=()=>{const out={...base,target:target.value,serverNames:sni.value.split(',').map(x=>x.trim()).filter(Boolean),privateKey:privateKey.value,shortIds:short.value.split(',').map(x=>x.trim())};delete out.dest;return out};return
 }
 readSecurity=()=>({});
 }
 proto.onchange=()=>{protocolDrafts[lastProto]=readProtocol();lastProto=proto.value;renderProtocol()};
 net.onchange=()=>{networkDrafts[lastNet]=readNetwork();lastNet=net.value;renderNetwork()};
 sec.onchange=()=>{securityDrafts[lastSec]=readSecurity();lastSec=sec.value;renderSecurity()};
 renderProtocol();renderNetwork();renderSecurity();
 const finish=()=>{editing=false;form.hidden=true};
 const footer=create('div',undefined,'toolbar');
 footer.append(button('Сохранить в черновик',()=>{
 try{
 const number=Number(port.value);if(!Number.isInteger(number)||number<1||number>65535)throw Error('Порт должен быть от 1 до 65535');
 if(!tag.value.trim()||config.inbounds.some((v,j)=>j!==i&&v.tag===tag.value))throw Error('Название должно быть уникальным');
 const ss={...stream,network:net.value,security:sec.value};
 for(const k of Object.values(transportKeys))delete ss[k];
 delete ss.tlsSettings;delete ss.realitySettings;
 if(transportKeys[net.value])ss[transportKeys[net.value]]=readNetwork();
 else if(net.value===stream.network)Object.assign(ss,stream,{security:sec.value});
 if(sec.value!=='none')ss[sec.value+'Settings']=readSecurity();
 const item={...old,tag:tag.value,port:number,listen:listen.value,protocol:proto.value,settings:readProtocol(),streamSettings:ss};
 if(i<0)config.inbounds.push(item);else config.inbounds[i]=item;
 dirty=true;finish();draw();flash('Черновик сохранён. Нажмите «Применить».');
 }catch(e){flash(e.message,true)}
 },'primary'),button('Отмена',finish));
 form.append(footer);form.scrollIntoView({block:'start'});
 }
 draw();form.hidden=true;view.replaceChildren(box,form);
 }catch(e){view.replaceChildren(create('div',e.message,'notice'))}
}
async function telemt(){
 const view=root();
 try{
 const data=await request('telemt'),box=create('section',undefined,'box'),grid=create('div',undefined,'grid2');
 box.append(create('h2','MTProto / Telemt'),grid);
 const domain=field(grid,'TLS-домен маскировки',data.domain),port=field(grid,'Порт',data.port,null,'number'),host=field(grid,'Адрес подключения (для экспорта)',location.hostname);
 const rows=create('div'),records=Object.entries(data.users).map(([name,secret])=>({name,secret}));
 let dirty=false;
 leaveGuard=()=>!dirty||confirm('Покинуть страницу без сохранения настроек Telemt?');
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
 actions.append(button('Новый секрет',()=>{if(confirm('Изменить секрет пользователя? Старые ссылки перестанут работать после сохранения.')){record.secret=hexSecret();dirty=true;draw()}}),button('Ссылка',()=>{const link=linkFor(record),panel=create('section',undefined,'box'),input=create('textarea',undefined,'link');input.value=link;input.readOnly=true;
 panel.append(create('h3',record.name),input,button('Копировать',()=>navigator.clipboard.writeText(link).catch(e=>flash(e.message,true))),button('Закрыть',()=>panel.remove()));view.append(panel);panel.scrollIntoView()}),button('Удалить',()=>{if(confirm('Удалить пользователя?')){records.splice(i,1);dirty=true;draw()}},'danger'));
 row.append(nameCell,secretCell,actions);table.append(row)
 }
 rows.append(table);
 }
 box.append(create('h3','Пользователи'),rows,button('+ Добавить',()=>{let i=1;while(records.some(r=>r.name==='user'+i))i++;records.push({name:'user'+i,secret:hexSecret()});dirty=true;draw()}),button('Сохранить и перезапустить',async()=>{
 const users=Object.create(null);
 for(const r of records){if(!/^[A-Za-z0-9_-]{1,64}$/.test(r.name)||!/^[0-9a-f]{32}$/i.test(r.secret)||Object.hasOwn(users,r.name)){flash('Проверьте имена и секреты пользователей.',true);return}users[r.name]=r.secret}
 if(!records.length){flash('Нужен хотя бы один пользователь.',true);return}
 if(!confirm('Сохранить настройки Telemt и перезапустить службу?'))return;
 const result=await act(()=>request('telemt/apply','POST',{domain:domain.value,port:Number(port.value),users}));
 if(result)dirty=false;
 },'primary'));
 draw();view.replaceChildren(box);
 }catch(e){view.replaceChildren(create('div',e.message,'notice'))}
}

async function showLinks(v){
 try{
 const st=v.streamSettings||{}, proto=v.protocol, host=location.hostname, net=st.network||'tcp', sec=st.security||'none';
 const q=new URLSearchParams({type:net,security:sec});
 if(net==='ws'){q.set('path',st.wsSettings?.path||'/');if(st.wsSettings?.headers?.Host)q.set('host',st.wsSettings.headers.Host)}
 if(net==='grpc'){q.set('serviceName',st.grpcSettings?.serviceName||'');q.set('mode',st.grpcSettings?.multiMode?'multi':'gun')}
 if(net==='xhttp'){q.set('path',st.xhttpSettings?.path||'/');if(st.xhttpSettings?.host)q.set('host',st.xhttpSettings.host);q.set('mode',st.xhttpSettings?.mode||'auto')}
 if(net==='httpupgrade'){q.set('path',st.httpupgradeSettings?.path||'/');if(st.httpupgradeSettings?.host)q.set('host',st.httpupgradeSettings.host)}
 if(net==='kcp'){q.set('headerType',st.kcpSettings?.header?.type||'none');if(st.kcpSettings?.seed)q.set('seed',st.kcpSettings.seed)}
 if(sec==='tls'){q.set('sni',st.tlsSettings?.serverName||host);if(st.tlsSettings?.alpn?.length)q.set('alpn',st.tlsSettings.alpn.join(','));q.set('fp','chrome')}
 if(sec==='reality'){const r=st.realitySettings||{};const keys=await request('reality/public','POST',{privateKey:r.privateKey});q.set('pbk',keys.publicKey);q.set('sni',r.serverNames?.[0]||'');q.set('sid',r.shortIds?.[0]||'');q.set('fp','chrome')}
 const b64=x=>btoa(String.fromCharCode(...new TextEncoder().encode(x)));
 const links=[];
 for(const c of v.settings?.clients||[]){
 const name=encodeURIComponent(c.email||v.tag||proto);
 if(proto==='vless'||proto==='trojan'){const p=new URLSearchParams(q);if(proto==='vless'){p.set('encryption','none');if(c.flow)p.set('flow',c.flow)}links.push(proto+'://'+encodeURIComponent(proto==='vless'?c.id:c.password)+'@'+host+':'+v.port+'?'+p+'#'+name)}
 if(proto==='vmess'&&sec!=='reality')links.push('vmess://'+b64(JSON.stringify({v:'2',ps:c.email||v.tag,add:host,port:String(v.port),id:c.id,aid:'0',scy:'auto',net,type:st.kcpSettings?.header?.type||'none',host:q.get('host')||'',path:q.get('path')||q.get('serviceName')||q.get('seed')||'',tls:sec==='tls'?'tls':'',sni:q.get('sni')||''})));
 }
 if(proto==='shadowsocks')links.push('ss://'+b64(v.settings.method+':'+v.settings.password).replace(/=+$/,'').replace(/\+/g,'-').replace(/\//g,'_')+'@'+host+':'+v.port+'#'+encodeURIComponent(v.tag||proto));
 if(!links.length)throw Error('Для этого подключения нет поддерживаемых ссылок.');
 const box=create('section',undefined,'box');box.append(create('h2','Ссылки подключения'),create('p','Адрес: '+host+'. Убедитесь, что черновик применён и порт доступен.','muted'));
 for(const link of links){const input=create('textarea',undefined,'link');input.value=link;input.readOnly=true;const qr=create('img',undefined,'qr-code');qr.alt='QR-код подключения';qr.hidden=true;box.append(input,button('Копировать',()=>navigator.clipboard.writeText(link).catch(e=>flash(e.message,true))),button('QR-код',async()=>{if(!qr.hidden){qr.hidden=true;return}const result=await act(()=>request('qr','POST',{value:link}));if(result){qr.src=result.image;qr.hidden=false}}),qr)}
 box.append(button('Закрыть',()=>box.remove()));$('view').append(box);box.scrollIntoView();
 }catch(e){flash(e.message,true)}
}
