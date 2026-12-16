'use strict';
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
function root(){const view=$('view');view.replaceChildren(loading());return view}
function selectPage(next){if(!routes[next])return;page=next;clearFlash();render()}
function navigation(){const nav=$('nav');nav.replaceChildren();for(const [key,label] of Object.entries(routes))nav.append(button(label,()=>selectPage(key),page===key?'active':''))}
async function overview(){const view=root();try{const state=await request('status');const cards=create('div',undefined,'cards');for(const [name,status] of Object.entries(state.services)){const c=create('article',undefined,'card');c.append(create('span',names[name]||name,'muted'),create('strong',status==='active'?'● Работает':status==='inactive'?'○ Остановлен':status,'value'));cards.append(c)}const box=create('section',undefined,'box');box.append(create('h2','Текущее состояние'),create('p','Это реальные статусы служб на VPS, полученные через локальный агент.','muted'));box.append(create('p','Конфиг Xray: '+(state.xray_config_exists?'найден':'не найден')),create('p','HTML сайта: '+(state.site_exists?'найден':'не найден')));const actions=create('div',undefined,'actions');actions.append(button('Открыть Xray JSON',()=>selectPage('xray'),'primary'),button('Управление службами',()=>selectPage('services')));box.append(actions);view.replaceChildren(cards,box)}catch(error){view.replaceChildren(create('div','Не удалось получить состояние VPS: '+error.message,'notice'))}}
async function xray(){const view=root();try{const data=await request('xray');const box=create('section',undefined,'box');box.append(create('div','Xray Core / конфигурация','tag'),create('h2','Редактор config.json'),create('p','Изменения сохраняются на VPS только после проверки ядром. Перед записью создаётся резервная копия, при ошибке запуска выполняется откат.','muted'));const editor=create('textarea',undefined,'editor');editor.value=data.content;editor.spellcheck=false;editor.setAttribute('aria-label','Xray config.json');const controls=create('div',undefined,'toolbar');const output=create('div','Правки пока не применены.','log');output.setAttribute('aria-live','polite');const test=button('✓ Проверить конфиг',async()=>{const result=await act(()=>request('xray/validate','POST',{content:editor.value}));if(result)output.textContent=result.message||'Xray: конфигурация корректна.'});const apply=button('Применить и перезапустить',async()=>{if(!confirm('Применить изменённый Xray JSON и перезапустить Xray? Активные соединения могут оборваться.'))return;const result=await act(()=>request('xray/apply','POST',{content:editor.value}));if(result)output.textContent=result.message},'primary');controls.append(test,apply);box.append(editor,controls,output);view.replaceChildren(box)}catch(error){view.replaceChildren(create('div',error.message,'notice'))}}
async function services(){const view=root();try{const data=await request('status');const box=create('section',undefined,'box');box.append(create('h2','Управление службами'),create('p','Разрешены только Nginx, Xray и Telemt. Для Nginx доступна исключительно безопасная перезагрузка после nginx -t.','muted'));for(const [name,status] of Object.entries(data.services)){const row=create('div',undefined,'row');row.append(create('strong',names[name]||name),create('span',status,status==='active'?'pill up':'pill down'));const actions=create('div',undefined,'actions');const cmds=name==='nginx'?['reload']:['start','restart','stop'];for(const cmd of cmds){const labels={start:'Запустить',restart:'Перезапустить',stop:'Остановить',reload:'Проверить и перечитать'};actions.append(button(labels[cmd],async()=>{if(!confirm(labels[cmd]+' '+(names[name]||name)+'?'))return;const result=await act(()=>request('service','POST',{name,operation:cmd}));if(result)services()},cmd==='stop'?'danger':''))}row.append(actions);box.append(row)}view.replaceChildren(box)}catch(error){view.replaceChildren(create('div',error.message,'notice'))}}
async function website(){const view=root();try{const data=await request('site');const box=create('section',undefined,'box');box.append(create('div','Nginx / статический сайт','tag'),create('h2','Редактор index.html'),create('p','Редактируется только /var/www/mollray/index.html. Системная конфигурация Nginx из браузера пока недоступна.','muted'));const editor=create('textarea',undefined,'editor');editor.value=data.content;editor.spellcheck=false;const controls=create('div',undefined,'toolbar');controls.append(button('Проверить Nginx',()=>act(()=>request('nginx/test','POST',{}))),button('Сохранить HTML',async()=>{if(!confirm('Перезаписать HTML сайта на VPS?'))return;await act(()=>request('site/save','POST',{content:editor.value}))},'primary'));box.append(editor,controls);view.replaceChildren(box)}catch(error){view.replaceChildren(create('div',error.message,'notice'))}}
async function logs(){const view=root();const box=create('section',undefined,'box');const controls=create('div',undefined,'toolbar');const select=create('select');for(const s of ['nginx','xray','telemt','mollray-panel','mollray-agent']){const opt=create('option',s);opt.value=s;select.append(opt)}const output=create('pre','', 'log');const refresh=async()=>{output.textContent='Получение журнала…';try{const result=await request('logs?service='+encodeURIComponent(select.value));output.textContent=result.content||'Журнал пуст.'}catch(error){output.textContent=error.message}};controls.append(select,button('↻ Обновить журнал',refresh));select.onchange=refresh;box.append(create('h2','Журналы сервисов'),create('p','Последние 75 строк. Секреты могут встречаться в журналах сторонних сервисов — не публикуйте их.','muted'),controls,output);view.replaceChildren(box);await refresh()}
function about(){const view=$('view');const box=create('section',undefined,'box');box.append(create('h2','Developer MVP'),create('p','Этот выпуск обеспечивает реальные статусы, управление разрешёнными службами, редактирование Xray JSON и HTML сайта, диагностику Nginx и просмотр журналов.','muted'),create('p','Пока не реализованы: автоматическая генерация VLESS/REALITY, WireGuard/AmneziaWG, DNS, маршрутизация, подписки, мультихопы и multi-VPS. Все будущие функции появятся поэтапно.','muted'),create('p','Безопасность: веб-процесс работает без root, операции выполняет ограниченный агент через локальный Unix-сокет. Панель доступна только после входа.','muted'));view.replaceChildren(box)}
async function render(){navigation();$('title').textContent=routes[page];const current=page;switch(current){case 'overview':return overview();case 'inbounds':return inbounds();case 'telemt':return telemt();case 'xray':return xray();case 'services':return services();case 'website':return website();case 'logs':return logs();default:return about()}}
$('refresh').onclick=()=>render();(async()=>{try{const res=await request('session');csrf=res.csrf;await render()}catch(error){flash(error.message,true)}})();

function field(parent,label,value='',options=null,type='text'){
 const wrap=create('label',undefined,'field');wrap.append(create('span',label));
 const input=create(options?'select':'input');if(options){for(const v of options){const o=create('option',v);o.value=v;input.append(o)}}else input.type=type;
 input.value=value;wrap.append(input);parent.append(wrap);return input;
}
function hexSecret(){return Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,'0')).join('')}
async function inbounds(){
 const view=root();
 try{
 const data=await request('xray'), config=JSON.parse(data.content);
 if(!Array.isArray(config.inbounds))config.inbounds=[];
 const box=create('section',undefined,'box'), list=create('div'), form=create('div',undefined,'box');
 box.append(create('h2','Входящие подключения'),button('+ Добавить',()=>edit(-1),'primary'),list);
 const save=async()=>{if(!confirm('Сохранить конфигурацию и перезапустить Xray?'))return;await act(()=>request('xray/apply','POST',{content:JSON.stringify(config,null,2)}))};
 function draw(){list.replaceChildren();config.inbounds.forEach((v,i)=>{
 const row=create('div',undefined,'row');row.append(create('strong',v.tag||'Inbound '+(i+1)),create('span',v.protocol+' / '+v.port+' / '+(v.streamSettings?.network||'tcp')),button('Изменить',()=>edit(i)),button('Ссылки',()=>showLinks(v)),button('Удалить',()=>{if(confirm('Удалить подключение из черновика?')){config.inbounds.splice(i,1);form.hidden=true;draw()}},'danger'));list.append(row)});if(!config.inbounds.length)list.append(create('p','Нет подключений.','muted'))}
 function edit(i){
 form.hidden=false;form.replaceChildren(create('h2',i<0?'Новое подключение':'Изменение подключения'));
 const old=config.inbounds[i]||{}, stream=old.streamSettings||{}, settings=old.settings||{};
 const grid=create('div',undefined,'grid2');form.append(grid);
 const tag=field(grid,'Название',old.tag||'inbound-'+(config.inbounds.length+1));
 const protocol=field(grid,'Протокол',old.protocol||'vless',['vless','vmess','trojan','shadowsocks','socks','http',...(!['vless','vmess','trojan','shadowsocks','socks','http',undefined].includes(old.protocol)?[old.protocol]:[])]);
 const port=field(grid,'Порт',old.port||8443,null,'number'), listen=field(grid,'Listen',old.listen||'0.0.0.0');
 const network=field(grid,'Транспорт',stream.network||'tcp',['tcp','raw','kcp','ws','grpc','httpupgrade','xhttp',...(!['tcp','raw','kcp','ws','grpc','httpupgrade','xhttp',undefined].includes(stream.network)?[stream.network]:[])]);
 const security=field(grid,'Безопасность',stream.security||'none',['none','tls','reality']);
 const path=field(grid,'Путь / gRPC serviceName',stream.wsSettings?.path||stream.grpcSettings?.serviceName||stream.httpupgradeSettings?.path||stream.xhttpSettings?.path||'/');
 const domain=field(grid,'TLS SNI / домен',stream.tlsSettings?.serverName||'');
 const cert=field(grid,'TLS: файл сертификата',stream.tlsSettings?.certificates?.[0]?.certificateFile||'');
 const key=field(grid,'TLS: файл ключа',stream.tlsSettings?.certificates?.[0]?.keyFile||'');
 const dest=field(grid,'REALITY: target',stream.realitySettings?.target||stream.realitySettings?.dest||'');
 const sni=field(grid,'REALITY: serverNames через запятую',(stream.realitySettings?.serverNames||[]).join(','));
 const privateKey=field(grid,'REALITY: privateKey',stream.realitySettings?.privateKey||'');
 const short=field(grid,'REALITY: shortIds через запятую',(stream.realitySettings?.shortIds||[]).join(','));
 const kcp=stream.kcpSettings||{};
 const mtu=field(grid,'mKCP MTU',kcp.mtu||1350,null,'number'),tti=field(grid,'mKCP TTI',kcp.tti||50,null,'number'),up=field(grid,'mKCP uplink capacity',kcp.uplinkCapacity||5,null,'number'),down=field(grid,'mKCP downlink capacity',kcp.downlinkCapacity||20,null,'number'),seed=field(grid,'mKCP seed',kcp.seed||''),header=field(grid,'mKCP header',kcp.header?.type||'none',['none','srtp','utp','wechat-video','dtls','wireguard']);
 const tlsAuto=button('Сертификат панели',()=>{domain.value=location.hostname;cert.value='/etc/letsencrypt/live/'+location.hostname+'/fullchain.pem';key.value='/etc/letsencrypt/live/'+location.hostname+'/privkey.pem'});
 const realityAuto=button('Заполнить REALITY',async()=>{const result=await act(()=>request('reality/generate','POST',{}));if(result){privateKey.value=result.privateKey;short.value=result.shortId;dest.value=result.target;sni.value=result.serverName;flash('Ключи созданы; цель проверена TLS-соединением.')}});
 grid.append(tlsAuto,realityAuto);
 const clients=create('div');form.append(create('h3','Клиенты / учётные данные'),clients);
 let records=structuredClone(settings.clients||settings.accounts||[]);
 if(!records.length&&i<0)records=[{}];
 function drawClients(){clients.replaceChildren();records.forEach((c,j)=>{const row=create('div',undefined,'grid2');const id=field(row,'UUID / пользователь',c.id||c.user||'');const pw=field(row,'Пароль',c.password||c.pass||'');const email=field(row,'Метка',c.email||'');const flow=field(row,'Flow',c.flow||'',['','xtls-rprx-vision']);id.oninput=()=>{c.id=id.value;c.user=id.value};pw.oninput=()=>{c.password=pw.value;c.pass=pw.value};email.oninput=()=>c.email=email.value;flow.onchange=()=>c.flow=flow.value;row.append(button('UUID',()=>{id.value=crypto.randomUUID();id.oninput()}),button('Пароль',()=>{pw.value=hexSecret();pw.oninput()}),button('Удалить клиента',()=>{records.splice(j,1);drawClients()}));clients.append(row)})}
 drawClients();form.append(button('+ Клиент',()=>{records.push({});drawClients()}));
 const method=field(grid,'Shadowsocks cipher',settings.method||'aes-256-gcm',['aes-256-gcm','aes-128-gcm','chacha20-poly1305']);
 const ssPassword=field(grid,'Shadowsocks пароль',settings.password||'');
 function visibility(){
 const show=(inputs,yes)=>inputs.forEach(x=>x.parentElement.hidden=!yes);
 show([path],['ws','grpc','httpupgrade','xhttp'].includes(network.value));
 show([mtu,tti,up,down,seed,header],network.value==='kcp');
 show([domain,cert,key],security.value==='tls');tlsAuto.hidden=security.value!=='tls';
 show([dest,sni,privateKey,short],security.value==='reality');realityAuto.hidden=security.value!=='reality';
 show([method,ssPassword],protocol.value==='shadowsocks');
 clients.hidden=protocol.value==='shadowsocks';
 }
 for(const f of [network,security,protocol])f.addEventListener('change',visibility);visibility();
 form.append(button('Сохранить в черновик',()=>{try{
 const p=Number(port.value);if(!Number.isInteger(p)||p<1||p>65535)throw Error('Некорректный порт');
 const proto=protocol.value;if(!['vless','vmess','trojan','shadowsocks','socks','http'].includes(proto))throw Error('Этот протокол редактируется через JSON');
 let st=old.protocol===proto?{...settings}:{};
 if(['vless','vmess'].includes(proto)){st.clients=records.map(c=>({id:c.id||'',email:c.email||'',...(proto==='vless'&&c.flow?{flow:c.flow}:{})}));if(st.clients.some(c=>!c.id))throw Error('Укажите UUID клиентов');if(proto==='vless')st.decryption='none'}
 if(proto==='trojan')st.clients=records.map(c=>({password:c.password||'',email:c.email||''}));
 if(proto==='shadowsocks'){st.method=method.value;st.password=ssPassword.value}
 if(['socks','http'].includes(proto)){st.accounts=records.filter(c=>c.user||c.id).map(c=>({user:c.user||c.id,pass:c.pass||c.password||''}));if(proto==='socks')st.auth=st.accounts.length?'password':'noauth'}
 const ss={...stream,network:network.value,security:security.value};
 if(network.value==='kcp')ss.kcpSettings={...kcp,mtu:Number(mtu.value),tti:Number(tti.value),uplinkCapacity:Number(up.value),downlinkCapacity:Number(down.value),seed:seed.value,header:{type:header.value}};
 const transportKeys={ws:'wsSettings',grpc:'grpcSettings',httpupgrade:'httpupgradeSettings',xhttp:'xhttpSettings'};
 if(transportKeys[network.value]){const k=transportKeys[network.value];ss[k]={...ss[k],[network.value==='grpc'?'serviceName':'path']:path.value}}
 if(security.value==='tls'){if(!cert.value||!key.value)throw Error('Укажите файлы TLS');ss.tlsSettings={...stream.tlsSettings,serverName:domain.value,certificates:[{certificateFile:cert.value,keyFile:key.value}]}}
 if(security.value==='reality'){if(!dest.value||!privateKey.value||!sni.value)throw Error('Заполните REALITY');ss.realitySettings={...stream.realitySettings,target:dest.value,privateKey:privateKey.value,serverNames:sni.value.split(',').map(x=>x.trim()),shortIds:short.value.split(',').map(x=>x.trim())}}
 const item={...old,tag:tag.value,listen:listen.value,port:p,protocol:proto,settings:st,streamSettings:ss};if(i<0)config.inbounds.push(item);else config.inbounds[i]=item;form.hidden=true;draw();flash('Черновик изменён. Проверьте и примените конфигурацию.');
 }catch(e){flash(e.message,true)}},'primary'),button('Отмена',()=>form.hidden=true));
 }
 draw();form.hidden=true;const tools=create('div',undefined,'toolbar');tools.append(button('Проверить',()=>act(()=>request('xray/validate','POST',{content:JSON.stringify(config,null,2)}))),button('Применить',save,'primary'));box.append(tools);view.replaceChildren(box,form);
 }catch(e){view.replaceChildren(create('div',e.message,'notice'))}
}
async function telemt(){
 const view=root();try{const data=await request('telemt');const box=create('section',undefined,'box');box.append(create('h2','MTProto / Telemt'),create('p','TLS-домен маскировки и адрес подключения — разные параметры. Изменения применяются к установленному Telemt.','muted'));
 const grid=create('div',undefined,'grid2');box.append(grid);const domain=field(grid,'TLS-домен маскировки',data.domain),port=field(grid,'Порт',data.port,null,'number'),secret=field(grid,'Секрет пользователя hello',data.users.hello||''),host=field(grid,'Публичный адрес VPS',location.hostname);
 const link=create('input');link.readOnly=true;link.className='full';const update=()=>{const encoded=Array.from(new TextEncoder().encode(domain.value),b=>b.toString(16).padStart(2,'0')).join('');link.value='tg://proxy?server='+encodeURIComponent(host.value)+'&port='+encodeURIComponent(port.value)+'&secret=ee'+secret.value+encoded};for(const f of [domain,port,secret,host])f.oninput=update;update();
 box.append(button('Новый секрет',()=>{secret.value=hexSecret();update()}),create('h3','Ссылка подключения (по текущим полям)'),link,button('Копировать',()=>navigator.clipboard.writeText(link.value).catch(e=>flash(e.message,true))),button('Сохранить и перезапустить',async()=>{if(confirm('Применить настройки Telemt?'))await act(()=>request('telemt/apply','POST',{domain:domain.value,port:Number(port.value),secret:secret.value}))},'primary'));view.replaceChildren(box);
 }catch(e){view.replaceChildren(create('div',e.message,'notice'))}
}

async function showLinks(v){
 try{
 const st=v.streamSettings||{}, proto=v.protocol, host=location.hostname, net=st.network||'tcp', sec=st.security||'none';
 const q=new URLSearchParams({type:net,security:sec});
 if(net==='ws')q.set('path',st.wsSettings?.path||'/');
 if(net==='grpc')q.set('serviceName',st.grpcSettings?.serviceName||'');
 if(net==='xhttp')q.set('path',st.xhttpSettings?.path||'/');
 if(net==='httpupgrade')q.set('path',st.httpupgradeSettings?.path||'/');
 if(net==='kcp'){q.set('headerType',st.kcpSettings?.header?.type||'none');if(st.kcpSettings?.seed)q.set('seed',st.kcpSettings.seed)}
 if(sec==='tls')q.set('sni',st.tlsSettings?.serverName||host);
 if(sec==='reality'){const r=st.realitySettings||{};const keys=await request('reality/public','POST',{privateKey:r.privateKey});q.set('pbk',keys.publicKey);q.set('sni',r.serverNames?.[0]||'');q.set('sid',r.shortIds?.[0]||'');q.set('fp','chrome')}
 const b64=x=>btoa(String.fromCharCode(...new TextEncoder().encode(x)));
 const links=[];
 for(const c of v.settings?.clients||[]){
 const name=encodeURIComponent(c.email||v.tag||proto);
 if(proto==='vless'||proto==='trojan'){const p=new URLSearchParams(q);if(proto==='vless'){p.set('encryption','none');if(c.flow)p.set('flow',c.flow)}links.push(proto+'://'+encodeURIComponent(proto==='vless'?c.id:c.password)+'@'+host+':'+v.port+'?'+p+'#'+name)}
 if(proto==='vmess'&&sec!=='reality')links.push('vmess://'+b64(JSON.stringify({v:'2',ps:c.email||v.tag,add:host,port:String(v.port),id:c.id,aid:'0',scy:'auto',net,type:st.kcpSettings?.header?.type||'none',path:q.get('path')||q.get('serviceName')||q.get('seed')||'',tls:sec==='tls'?'tls':'',sni:q.get('sni')||''})));
 }
 if(proto==='shadowsocks')links.push('ss://'+b64(v.settings.method+':'+v.settings.password).replace(/=+$/,'').replace(/\+/g,'-').replace(/\//g,'_')+'@'+host+':'+v.port+'#'+encodeURIComponent(v.tag||proto));
 if(!links.length)throw Error('Для этого подключения нет поддерживаемых ссылок.');
 const box=create('section',undefined,'box');box.append(create('h2','Ссылки подключения'),create('p','Адрес: '+host+'. Убедитесь, что черновик применён и порт доступен.','muted'));
 for(const link of links){const input=create('textarea',undefined,'link');input.value=link;input.readOnly=true;box.append(input,button('Копировать',()=>navigator.clipboard.writeText(link).catch(e=>flash(e.message,true))))}
 box.append(button('Закрыть',()=>box.remove()));$('view').append(box);box.scrollIntoView();
 }catch(e){flash(e.message,true)}
}
