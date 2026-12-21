"""Local subscription registry and sanitized public feed projection.

The registry is readable by the unprivileged panel, never by nginx directly.
Only the public feed bytes and optional profile title leave the public endpoint.
"""
import base64
import grp
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import string
import tempfile
import urllib.parse
import uuid
import vault
from datetime import datetime, timezone
import time

STATE = Path('/var/lib/mollray-subscriptions/feeds.json')
ENV = Path('/etc/mollray/panel.env')
WEB = Path('/var/www/mollray')
MAX_RECORDS = 100
NETWORK_ALIASES = {'raw':'tcp','mkcp':'kcp','websocket':'ws','splithttp':'xhttp'}
NETWORKS = {'tcp','ws','grpc','xhttp','httpupgrade','kcp'}
PROTOCOLS = {'vless','vmess','trojan'}

class SubscriptionError(ValueError):
    pass

def site_settings():
    env = {}
    for line in ENV.read_text().splitlines():
        if '=' in line:
            key,value=line.split('=',1)
            env[key]=value
    domain=env.get('MOLLRAY_SITE_DOMAIN','')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}',domain) or '.' not in domain:
        raise SubscriptionError('Не настроен публичный домен панели.')
    return domain,env.get('MOLLRAY_PANEL_PATH','')

def new_path():
    return '/v2/api/'+''.join(secrets.choice(string.ascii_letters+string.digits) for _ in range(15))

def validate_path(path, panel_path=''):
    if not isinstance(path,str) or len(path)>180 or not re.fullmatch(r'/(?:[A-Za-z0-9_-]{1,48}/){0,5}[A-Za-z0-9_-]{10,64}',path):
        raise SubscriptionError('Путь: 1–6 сегментов из букв, цифр, _ и -, последний сегмент 10–64 символа.')
    if path=='/mollray-web' or path.startswith('/mollray-web/'):
        raise SubscriptionError('Префикс зарезервирован для WEB Proxy.')
    if panel_path and (path.startswith(panel_path) or panel_path.startswith(path+'/')):
        raise SubscriptionError('Путь пересекается с адресом управления.')
    if (WEB/path.lstrip('/')).exists():
        raise SubscriptionError('Этот путь уже занят файлом или каталогом сайта.')
    return path

def load():
    if not STATE.exists():
        return []
    value=json.loads(vault.unseal(STATE.read_bytes(),STATE.name))
    if not isinstance(value,list) or len(value)>MAX_RECORDS:
        raise SubscriptionError('Повреждён реестр подписок.')
    return value

def publish(records, path=None):
    """Atomic replacement: no partial feeds or private Xray keys."""
    path=STATE if path is None else path
    data=json.dumps(records,ensure_ascii=False,separators=(',',':')).encode()
    if len(data)>2_000_000:
        raise SubscriptionError('Реестр подписок слишком велик.')
    group=grp.getgrnam('mollray').gr_gid
    path.parent.mkdir(mode=0o750,parents=True,exist_ok=True)
    os.chown(path.parent,0,group)
    os.chmod(path.parent,0o750)
    fd,tmp=tempfile.mkstemp(prefix='.feeds-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write(vault.seal(data,path.name))
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(tmp,0,group)
        os.chmod(tmp,0o640)
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def find_public(path):
    if not isinstance(path,str) or len(path)>180:
        return None
    for record in load():
        if secrets.compare_digest(record['path'],path) and (record.get('feed') or limit_reason(record) or not record.get('enabled',True)):
            return record
    return None

def network(inbound):
    stream=inbound.get('streamSettings') or {}
    n=stream.get('network') or 'tcp'
    return NETWORK_ALIASES.get(n,n)

def client_key(inbound):
    settings=inbound.get('settings') or {}
    return 'users' if 'users' in settings and 'clients' not in settings else 'clients'

def eligibility_reason(inbound):
    if not isinstance(inbound,dict):
        return 'Некорректный inbound'
    proto=inbound.get('protocol')
    stream=inbound.get('streamSettings') or {}
    sec=stream.get('security') or 'none'
    settings=inbound.get('settings') or {}
    port=inbound.get('port')
    if not inbound.get('tag'):
        return 'Нет уникального тега'
    if proto not in PROTOCOLS:
        return 'Протокол пока не поддерживается подписками'
    if network(inbound) not in NETWORKS:
        return 'Транспорт не поддерживается экспортом'
    if type(port) is not int or not 1<=port<=65535:
        return 'Нужен один числовой порт'
    if inbound.get('listen') in ('127.0.0.1','::1','localhost'):
        return 'Только локальный адрес'
    if sec not in ('none','tls','reality'):
        return 'Неподдерживаемый режим защиты'
    if proto in ('vless','trojan') and sec=='none':
        return 'Xray 26.11.9 требует защиту для публичного VLESS/Trojan'
    if sec=='reality' and (proto=='vmess' or network(inbound) not in ('tcp','grpc','xhttp')):
        return 'Несовместимый REALITY'
    if proto=='vless':
        if settings.get('decryption','none') not in ('none',''):
            return 'Расширенное VLESS encryption не поддерживается экспортом'
        if settings.get('flow') not in (None,'','xtls-rprx-vision'):
            return 'Неподдерживаемый Flow'
        if settings.get('flow') and not (network(inbound)=='tcp' and sec in ('tls','reality')):
            return 'Несовместимый Vision Flow'
    if stream.get('finalmask'):
        return 'Нестандартный finalmask не поддерживается экспортом'
    if not isinstance(settings.get(client_key(inbound),[]),list):
        return 'Некорректный список клиентов'
    return None

def eligible(inbound):
    return eligibility_reason(inbound) is None

def inventory_all(config):
    inbounds=[i for i in config.get('inbounds') or [] if isinstance(i,dict)]
    counts={}
    for i in inbounds:
        tag=i.get('tag')
        counts[tag]=counts.get(tag,0)+1
    result=[]
    for i in inbounds:
        reason=eligibility_reason(i)
        if i.get('tag') and counts[i.get('tag')]>1:
            reason='Повторяющийся тег'
        result.append(dict(tag=i.get('tag') or '',protocol=i.get('protocol','?'),port=i.get('port','?'),
                           network=network(i),security=(i.get('streamSettings') or {}).get('security') or 'none',
                           eligible=reason is None,reason=reason))
    return result

def inventory(config):
    return [dict(tag=i['tag'],protocol=i['protocol'],port=i['port'],network=i['network'],security=i['security'])
            for i in inventory_all(config) if i['eligible']]

def credential(record,proto):
    return record['password'] if proto=='trojan' else record['uuid']

def client_matches(client,record,proto):
    if not isinstance(client,dict) or proto not in PROTOCOLS:
        return False
    return client.get('password' if proto=='trojan' else 'id')==credential(record,proto)

def remove_clients(config,record):
    for inbound in config.get('inbounds') or []:
        proto=inbound.get('protocol')
        settings=inbound.get('settings') or {}
        key=client_key(inbound)
        if isinstance(settings.get(key),list):
            settings[key]=[c for c in settings[key] if not client_matches(c,record,proto)]

def attach_clients(config,record):
    targets=set(record['tags'])
    allowed={i['tag'] for i in inventory(config)}
    if not targets or not targets<=allowed:
        raise SubscriptionError('Выберите существующие совместимые inbound с уникальными тегами.')
    for inbound in config.get('inbounds') or []:
        if inbound.get('tag') not in targets:
            continue
        proto=inbound['protocol']
        settings=inbound.setdefault('settings',{})
        key=client_key(inbound)
        sec=(inbound.get('streamSettings') or {}).get('security','none')
        client={'email':'sub-'+record['id']}
        if proto=='trojan':
            client['password']=record['password']
        else:
            client['id']=record['uuid']
            if proto=='vless':
                client['flow']='xtls-rprx-vision' if network(inbound)=='tcp' and sec in ('tls','reality') else ''
        settings.setdefault(key,[]).append(client)

# Limits are additive to older registry records. Zero means unlimited.
LIMIT_FIELDS=('trafficGb','expires','hwidLimit','ipLimit')

def limits_for(request,old=None):
    old=old or {}
    result={}
    for key,maximum in [('trafficGb',1000000),('hwidLimit',100),('ipLimit',100)]:
        value=request.get(key,old.get(key,0))
        if type(value) is not int or not 0<=value<=maximum:
            raise SubscriptionError(f'{key}: целое число 0–{maximum}.')
        result[key]=value
    expiry=request.get('expires',old.get('expires',''))
    if expiry:
        if not isinstance(expiry,str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}',expiry):
            raise SubscriptionError('Дата: ГГГГ-ММ-ДД.')
        try: datetime.strptime(expiry,'%Y-%m-%d')
        except ValueError as error: raise SubscriptionError('Некорректная дата.') from error
    elif expiry!='':
        raise SubscriptionError('Некорректная дата.')
    result['expires']=expiry
    return result

def expiry_timestamp(record):
    expiry=record.get('expires','')
    return int(datetime.strptime(expiry,'%Y-%m-%d').replace(tzinfo=timezone.utc).timestamp())+86400 if expiry else 0

def limit_reason(record,now=None):
    if not record.get('enabled',True):
        return 'Подписка отключена'
    now=time.time() if now is None else now
    expiry=expiry_timestamp(record)
    if expiry and now>=expiry: return 'Срок подписки истёк'
    traffic=record.get('trafficGb',0)
    if traffic and record.get('usageUp',0)+record.get('usageDown',0)>=traffic*1000000000:
        return 'Лимит трафика исчерпан'
    ips=record.get('ipLimit',0)
    if ips and record.get('ipPeakViolation',0)>ips:
        return 'Превышен лимит IP'
    return None

def authorize_device(record,hwid,head=False):
    """HWID is client-reported; this controls feed downloads, not tunnel authentication."""
    limit=record.get('hwidLimit',0)
    if not limit: return None,False
    if not isinstance(hwid,str) or not re.fullmatch(r'[\x21-\x7e]{1,256}',hwid):
        return 'Клиент не передал HWID',False
    token=hashlib.sha256((record['id']+'\0'+hwid).encode()).hexdigest()
    devices=record.setdefault('devices',[])
    if token in devices: return None,False
    if len(devices)>=limit: return 'Превышен лимит HWID',False
    if not head: devices.append(token)
    return None,not head

def warning_feed(reason,json_format=False):
    # No real credential or actual server address is disclosed.
    label='🚨 '+reason
    if json_format:
        profile={'remarks':label,'log':{'loglevel':'warning'},
                 'inbounds':[{'tag':'socks','listen':'127.0.0.1','port':10808,'protocol':'socks'}],
                 'outbounds':[{'tag':'blocked','protocol':'blackhole'}]}
        return json.dumps([profile],ensure_ascii=False,separators=(',',':')).encode()
    obj={'v':'2','ps':label,'add':'0.0.0.0','port':'1','id':'00000000-0000-4000-8000-000000000000',
         'aid':'0','scy':'auto','net':'tcp','type':'none','host':'','path':'','tls':''}
    link='vmess://'+base64.b64encode(json.dumps(obj,ensure_ascii=False,separators=(',',':')).encode()).decode()
    return base64.b64encode((link+'\n').encode())

def usage_header(record):
    return 'upload={}; download={}; total={}; expire={}'.format(
        record.get('usageUp',0),record.get('usageDown',0),record.get('trafficGb',0)*1000000000,expiry_timestamp(record))

def remove_blocked_clients(config,records):
    for record in records:
        if limit_reason(record): remove_clients(config,record)

def update_counters(record,generation,up,down,ip_count):
    """Consume non-resetting counters; persist baseline across agent restarts."""
    same=record.get('statsGeneration')==generation
    for value,last,total in [(up,'lastUp','usageUp'),(down,'lastDown','usageDown')]:
        previous=record.get(last,0) if same else 0
        record[total]=record.get(total,0)+(value-previous if value>=previous else value)
        record[last]=value
    record['statsGeneration']=generation
    record['onlineIps']=ip_count
    if record.get('ipLimit',0) and ip_count>record['ipLimit']:
        record['ipPeakViolation']=max(record.get('ipPeakViolation',0),ip_count)

def mutate(config,records,request,domain,panel_path):
    action=request.get('operation')
    record_id=request.get('id')
    old=next((r for r in records if r['id']==record_id),None)
    if action=='delete':
        if not old: raise SubscriptionError('Подписка не найдена.')
        remove_clients(config,old)
        return [r for r in records if r['id']!=record_id]
    if action=='reset_limits':
        if not old: raise SubscriptionError('Подписка не найдена.')
        old.update(usageUp=0,usageDown=0,devices=[],ipPeakViolation=0)
        remove_clients(config,old)
        if not limit_reason(old): attach_clients(config,old)
        return records
    if action not in ('create','edit'):
        raise SubscriptionError('Неизвестная операция подписки.')
    if action=='edit' and not old:
        raise SubscriptionError('Подписка не найдена.')
    if action=='create' and len(records)>=MAX_RECORDS:
        raise SubscriptionError('Достигнут лимит подписок.')
    name=request.get('name')
    if not isinstance(name,str) or not name.strip() or len(name)>80 or any(ord(c)<32 for c in name):
        raise SubscriptionError('Имя подписки: 1–80 символов.')
    tags=request.get('tags')
    if not isinstance(tags,list) or not tags or not all(isinstance(t,str) and 1<=len(t)<=120 for t in tags) or len(set(tags))!=len(tags):
        raise SubscriptionError('Выберите хотя бы один inbound с уникальным тегом.')
    path=request.get('path') or (old['path'] if old else new_path())
    validate_path(path,panel_path)
    if any(r['path']==path and r is not old for r in records):
        raise SubscriptionError('Этот адрес подписки уже используется.')
    enabled=request.get('enabled',True)
    if type(enabled) is not bool: raise SubscriptionError('Некорректный статус подписки.')
    record=dict(old or {'id':uuid.uuid4().hex,'uuid':str(uuid.uuid4()),'password':secrets.token_hex(24)})
    record.update(name=name.strip(),path=path,tags=tags,enabled=enabled,**limits_for(request,old))
    if 'routeProfile' in request or 'routeOverrides' in request:
        record.update(route_assignment(request,old or {},tags))
    elif 'routeOverrides' in record:
        record['routeOverrides']={k:v for k,v in record['routeOverrides'].items() if k in tags}
    if old: remove_clients(config,old)
    if not limit_reason(record): attach_clients(config,record)
    return [r for r in records if r is not old]+[record]

def build_link(inbound,client,domain,key_lookup):
    proto=inbound['protocol']
    stream=inbound.get('streamSettings') or {}
    net=network(inbound)
    sec=stream.get('security') or 'none'
    query={'type':net,'security':sec}
    if net=='ws':
        ws=stream.get('wsSettings') or {}
        query.update(path=ws.get('path','/'))
        if ws.get('headers',{}).get('Host'): query['host']=ws['headers']['Host']
    elif net=='grpc':
        grpc=stream.get('grpcSettings') or {}
        query.update(serviceName=grpc.get('serviceName',''),mode='multi' if grpc.get('multiMode') else 'gun')
        if grpc.get('authority'): query['authority']=grpc['authority']
    elif net in ('xhttp','httpupgrade'):
        opts=stream.get(net+'Settings') or (stream.get('splitHttpSettings') or stream.get('splithttpSettings') if net=='xhttp' else {}) or {}
        query['path']=opts.get('path','/')
        if opts.get('host'): query['host']=opts['host']
        if net=='xhttp': query['mode']=opts.get('mode','auto')
    elif net=='kcp':
        query['headerType']='none'
    if sec=='tls':
        tls=stream.get('tlsSettings') or {}
        query['sni']=tls.get('serverName') or domain
        if tls.get('alpn'): query['alpn']=','.join(tls['alpn'])
        if net!='kcp': query['fp']='chrome'
    if sec=='reality':
        reality=stream.get('realitySettings') or {}
        names=reality.get('serverNames') or []
        ids=reality.get('shortIds') or []
        if not names or not ids or not reality.get('privateKey'):
            raise SubscriptionError('REALITY: не заполнены параметры '+inbound['tag'])
        query.update(sni=names[0],sid=ids[0],pbk=key_lookup(reality['privateKey']),fp='chrome')
    label=inbound['tag']
    if proto=='vmess':
        obj={'v':'2','ps':label,'add':domain,'port':str(inbound['port']),'id':client['id'],'aid':'0',
             'scy':'auto','net':net,'type':'none','host':query.get('host',''),
             'path':query.get('path',query.get('serviceName','')),'tls':'tls' if sec=='tls' else '',
             'sni':query.get('sni',''),'alpn':query.get('alpn',''),'fp':query.get('fp','')}
        if net=='grpc':
            obj['type']=query['mode']
            if query.get('authority'): obj['authority']=query['authority']
        if net=='xhttp': obj['mode']=query.get('mode','auto')
        return 'vmess://'+base64.b64encode(json.dumps(obj,ensure_ascii=False,separators=(',',':')).encode()).decode()
    if proto=='vless':
        query['encryption']='none'
        flow=client.get('flow') or (inbound.get('settings') or {}).get('flow')
        if flow: query['flow']=flow
    value=client['password' if proto=='trojan' else 'id']
    return proto+'://'+urllib.parse.quote(value,safe='')+'@'+domain+':'+str(inbound['port'])+'?'+urllib.parse.urlencode(query)+'#'+urllib.parse.quote(label,safe='')

def project(config,records,domain,key_lookup):
    """Build public links only for credentials actually present in the new config."""
    tags={i['tag'] for i in inventory(config)}
    known={i['tag']:i for i in config.get('inbounds') or [] if i.get('tag') in tags}
    result=[]
    cache={}
    def cached(private):
        if private not in cache: cache[private]=key_lookup(private)
        return cache[private]
    for record in records:
        links=[];missing=[]
        for tag in record['tags']:
            inbound=known.get(tag)
            if limit_reason(record):
                break
            if inbound is None:
                missing.append(tag);continue
            clients=(inbound.get('settings') or {}).get(client_key(inbound),[])
            client=next((c for c in clients if client_matches(c,record,inbound['protocol'])),None)
            if client is None:
                missing.append(tag);continue
            links.append(build_link(inbound,client,domain,cached))
        feed=base64.b64encode(('\n'.join(links)+'\n').encode()).decode() if links else ''
        result.append(dict(record,feed=feed,missing=missing,count=len(links)))
    return result

def admin_list(config,records,domain):
    keys=('id','uuid','name','path','tags','enabled','count','missing','trafficGb','expires','hwidLimit','ipLimit','usageUp','usageDown','onlineIps','statsAvailable','statsUpdated','routeProfile','routeOverrides')
    return {'ok':True,'domain':domain,'inbounds':inventory_all(config),
            'routeProfiles':list_profiles(),
            'subscriptions':[dict({k:r.get(k) for k in keys},url='https://'+domain+r['path'],limitReason=limit_reason(r),deviceCount=len(r.get('devices',[]))) for r in records]}


def client_config_from_link(link):
    """Build a client-only Xray config from our sanitized subscription URI.
    Deliberately never copy server inbound settings, private keys or other users.
    """
    parsed=urllib.parse.urlsplit(link)
    q={key:values[0] for key,values in urllib.parse.parse_qs(parsed.query,keep_blank_values=True).items()}
    proto=parsed.scheme
    if proto=='vmess':
        obj=json.loads(base64.b64decode(link[len('vmess://'):]))
        host,port,uid=obj['add'],int(obj['port']),obj['id']
        label=obj.get('ps','VMess')
        net=obj.get('net','tcp')
        q={'type':net,'security':obj.get('tls') or 'none','sni':obj.get('sni',''),
           'alpn':obj.get('alpn',''),'fp':obj.get('fp',''),'host':obj.get('host',''),
           'path':obj.get('path',''),'serviceName':obj.get('path',''),
           'mode':obj.get('mode','auto') if net=='xhttp' else obj.get('type','gun'),
           'authority':obj.get('authority','')}
        settings={'vnext':[{'address':host,'port':port,'users':[{'id':uid,'alterId':0,'security':'auto'}]}]}
    elif proto in ('vless','trojan'):
        host,port=parsed.hostname,parsed.port
        uid=urllib.parse.unquote(parsed.username or '')
        label=urllib.parse.unquote(parsed.fragment) or proto
        if proto=='vless':
            user={'id':uid,'encryption':q.get('encryption','none')}
            if q.get('flow'): user['flow']=q['flow']
            settings={'vnext':[{'address':host,'port':port,'users':[user]}]}
        else:
            settings={'servers':[{'address':host,'port':port,'password':uid}]}
    else:
        raise SubscriptionError('Неподдерживаемая ссылка в JSON-подписке.')
    net=q.get('type','tcp')
    sec=q.get('security','none')
    if net not in NETWORKS or sec not in ('none','tls','reality') or not host or not port:
        raise SubscriptionError('Некорректные параметры JSON-подписки.')
    stream={'network':net,'security':sec}
    if net=='ws':
        stream['wsSettings']={'path':q.get('path') or '/'}
        if q.get('host'):stream['wsSettings']['headers']={'Host':q['host']}
    elif net=='grpc':
        stream['grpcSettings']={'serviceName':q.get('serviceName',''),'multiMode':q.get('mode')=='multi'}
        if q.get('authority'):stream['grpcSettings']['authority']=q['authority']
    elif net in ('xhttp','httpupgrade'):
        opts={'path':q.get('path') or '/'}
        if q.get('host'):opts['host']=q['host']
        if net=='xhttp':opts['mode']=q.get('mode') or 'auto'
        stream[net+'Settings']=opts
    if sec=='tls':
        tls={'serverName':q.get('sni') or host}
        if q.get('alpn'):tls['alpn']=q['alpn'].split(',')
        if q.get('fp'):tls['fingerprint']=q['fp']
        stream['tlsSettings']=tls
    elif sec=='reality':
        stream['realitySettings']={'serverName':q.get('sni',''),'password':q['pbk'],
                                   'shortId':q.get('sid',''),'fingerprint':q.get('fp') or 'chrome'}
    return {'remarks':label,'log':{'loglevel':'warning'},
            'inbounds':[{'tag':'socks','listen':'127.0.0.1','port':10808,'protocol':'socks',
                         'settings':{'auth':'noauth','udp':True}}],
            'outbounds':[{'tag':'proxy','protocol':proto,'settings':settings,'streamSettings':stream}]}

def json_feed(record):
    links=base64.b64decode(record['feed'],validate=True).decode().splitlines()
    profiles=profile_map() if record.get('routeProfile') or record.get('routeOverrides') else {}
    result=[]
    for link in links:
        if not link: continue
        config=client_config_from_link(link)
        tag=config['remarks']
        key=(record.get('routeOverrides') or {}).get(tag,record.get('routeProfile') or '')
        if key:
            if key not in profiles: raise SubscriptionError('Профиль маршрутизации не найден.')
            apply_client_profile(config,profiles[key])
        result.append(config)
    return json.dumps(result,ensure_ascii=False,separators=(',',':')).encode('utf-8')


# Client routing profiles are independent of the server routing configuration.
# Built-ins use explicit domain suffixes, so they do not depend on geosite data.
GOV_RU=['gosuslugi.ru','nalog.ru','gov.ru','mos.ru','sfr.gov.ru']
GOV_CH=['admin.ch','ch.ch','fedlex.admin.ch']
SOCIAL=['telegram.org','t.me','vk.com','ok.ru','instagram.com','facebook.com']
TELEGRAM=['telegram.org','t.me','telegram.me','telegra.ph','telesco.pe']
ACTIONS=('Direct','Block','Redirect','Proxy')

def builtin_profiles():
    def row(action,domains):
        return {'action':action,'domains':['domain:'+x.encode('idna').decode('ascii') for x in domains],'ips':[]}
    return [
        {'id':'ru','name':'RU — локальные сервисы','default':'Proxy','rules':[row('Direct',['ru','рф','su']+GOV_RU)],'updated':1797465600},
        {'id':'ch','name':'CH — Швейцария','default':'Proxy','rules':[row('Direct',['ch']+GOV_CH)],'updated':1797465600},
        {'id':'cn','name':'CN — Китай','default':'Proxy','rules':[row('Direct',['cn'])],'updated':1797465600},
        {'id':'gov','name':'Госсайты RU / CH','default':'Proxy','rules':[row('Direct',GOV_RU+GOV_CH)],'updated':1797465600},
        {'id':'social','name':'Социальные сети','default':'Direct','rules':[row('Proxy',SOCIAL)],'updated':1797465600},
        {'id':'telegram','name':'Только домены Telegram (JSON)','default':'Block','rules':[row('Proxy',TELEGRAM)],'updated':1797465600},
    ]

def profile_path():
    return STATE.with_name('routing-profiles.json')

def list_profiles():
    file=profile_path()
    custom=json.loads(vault.unseal(file.read_bytes(),file.name)) if file.exists() else []
    if not isinstance(custom,list) or len(custom)>40: raise SubscriptionError('Повреждён реестр маршрутов.')
    return [dict(x,builtin=True) for x in builtin_profiles()]+custom

def profile_map():
    return {p['id']:p for p in list_profiles()}

def normalize_profile(request):
    from egress import domain_list,ip_list
    name=request.get('name')
    if not isinstance(name,str) or not name.strip() or len(name)>80 or any(ord(c)<32 for c in name):
        raise SubscriptionError('Имя профиля: 1–80 символов.')
    default=request.get('default','Proxy')
    if default not in ('Direct','Block','Proxy'): raise SubscriptionError('Недопустимый маршрут по умолчанию.')
    rules=request.get('rules')
    if not isinstance(rules,list) or len(rules)>30: raise SubscriptionError('Не более 30 правил.')
    result=[]
    for rule in rules:
        if not isinstance(rule,dict) or rule.get('action') not in ACTIONS: raise SubscriptionError('Неизвестное действие.')
        domains=domain_list(rule.get('domains',[]));ips=ip_list(rule.get('ips',[]))
        if not domains and not ips: raise SubscriptionError('Укажите домены или IP.')
        item={'action':rule['action'],'domains':domains,'ips':ips}
        if item['action']=='Redirect':
            # Client-side redirect is an explicit host:port override; no shell or URL.
            target=rule.get('target','')
            if not isinstance(target,str) or len(target)>260: raise SubscriptionError('Redirect: host:port.')
            try:
                parsed=urllib.parse.urlsplit('//'+target)
                if not parsed.hostname or not parsed.port or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
                    raise ValueError()
                import ipaddress
                try: ipaddress.ip_address(parsed.hostname)
                except ValueError: domain_list([parsed.hostname])
                if any(c.isspace() for c in target): raise ValueError()
            except ValueError as error: raise SubscriptionError('Redirect: host:port, IPv6 в скобках.') from error
            item['target']=target
        result.append(item)
    profile={'name':name.strip(),'default':default,'rules':result}
    if len(json.dumps(profile,ensure_ascii=True))>2400: raise SubscriptionError('Профиль слишком велик для заголовка подписки.')
    return profile

def save_profile(request,records):
    profiles=list_profiles()
    custom=[p for p in profiles if not p.get('builtin')]
    key=request.get('id')
    old=next((p for p in custom if p['id']==key),None)
    action=request.get('operation')
    if action=='delete':
        if old is None: raise SubscriptionError('Персональный профиль не найден.')
        if any(r.get('routeProfile')==key or key in (r.get('routeOverrides') or {}).values() for r in records):
            raise SubscriptionError('Профиль используется подпиской. Сначала измените назначение.')
        custom.remove(old)
    elif action in ('create','edit'):
        if action=='edit' and old is None: raise SubscriptionError('Персональный профиль не найден.')
        if action=='create' and len(custom)>=40: raise SubscriptionError('Достигнут лимит профилей.')
        profile=normalize_profile(request)
        profile.update(id=old['id'] if old else uuid.uuid4().hex,updated=max(int(time.time()),(old or {}).get('updated',0)+1))
        if old: custom[custom.index(old)]=profile
        else: custom.append(profile)
    else: raise SubscriptionError('Неизвестная операция.')
    publish(custom,profile_path())
    return {'ok':True,'profiles':list_profiles(),'message':'Профили маршрутизации сохранены.'}

def route_assignment(request,old,tags):
    profiles=profile_map()
    key=request.get('routeProfile',old.get('routeProfile') or '')
    overrides=request.get('routeOverrides',old.get('routeOverrides') or {})
    if not isinstance(key,str) or key and key not in profiles: raise SubscriptionError('Неизвестный профиль подписки.')
    if not isinstance(overrides,dict): raise SubscriptionError('Некорректные переопределения.')
    for tag,value in overrides.items():
        if tag not in tags or not isinstance(value,str) or value and value not in profiles:
            raise SubscriptionError('Неизвестный профиль или inbound.')
    return {'routeProfile':key,'routeOverrides':overrides}

def apply_client_profile(config,profile):
    # Outbound names are local to the generated client config.
    out=config['outbounds']
    out.extend([{'tag':'direct','protocol':'freedom'},{'tag':'block','protocol':'blackhole'}])
    rules=[]
    for index,row in enumerate(profile['rules']):
        action=row['action']
        tag=action.lower()
        if action=='Redirect':
            tag='redirect-'+str(index)
            out.append({'tag':tag,'protocol':'freedom','settings':{'redirect':row['target']}})
        # Domain and IP categories are alternatives, rather than a conjunction.
        for key,source in [('domain','domains'),('ip','ips')]:
            if row[source]: rules.append({'type':'field',key:row[source],'outboundTag':tag})
    rules.append({'type':'field','network':'tcp,udp','outboundTag':profile['default'].lower()})
    config['routing']={'domainStrategy':'IPOnDemand' if any(r.get('ip') for r in rules) else 'AsIs','rules':rules}
    for inbound in config.get('inbounds',[]):
        inbound['sniffing']={'enabled':True,'destOverride':['http','tls','quic'],'routeOnly':True}
    return config

def ordinary_routing(record,provider='happ'):
    """One grouped profile per ordinary subscription; reject unsupported semantics."""
    key=record.get('routeProfile') or ''
    if any(v!=key for v in (record.get('routeOverrides') or {}).values()):
        raise SubscriptionError('Разные профили отдельных конфигов требуют JSON-подписку.')
    if not key: return ('incy' if provider=='incy' else 'happ')+'://routing/off' if 'routeProfile' in record else None
    profile=profile_map().get(key)
    if not profile: raise SubscriptionError('Профиль не найден.')
    if profile['default']=='Block' or any(r['action']=='Redirect' for r in profile['rules']):
        raise SubscriptionError('Redirect и Block по умолчанию требуют JSON-подписку.')
    data={'Name':'mollray '+profile['name'],'GlobalProxy':str(profile['default']=='Proxy').lower(),
          'LastUpdated':str(profile['updated']),'DomainStrategy':'IPOnDemand' if any(r['ips'] for r in profile['rules']) else 'AsIs'}
    for action in ('Direct','Proxy','Block'):
        data[action+'Sites']=list(dict.fromkeys(x for r in profile['rules'] if r['action']==action for x in r['domains']))
        data[action+'Ip']=list(dict.fromkeys(x for r in profile['rules'] if r['action']==action for x in r['ips']))
    payload=base64.b64encode(json.dumps(data,ensure_ascii=False,separators=(',',':')).encode()).decode()
    return ('incy' if provider=='incy' else 'happ')+'://routing/onadd/'+payload


def select_feed_node(record,node):
    """Subset of an already authorized subscription, not another credential."""
    if not isinstance(node,str) or node not in record['tags']:
        raise SubscriptionError('Подключение не найдено.')
    key=(record.get('routeOverrides') or {}).get(node,record.get('routeProfile') or '')
    result=dict(record,routeProfile=key,routeOverrides={},tags=[node])
    if limit_reason(record): return result
    links=base64.b64decode(record['feed'],validate=True).decode().splitlines()
    filtered=[link for link in links if link and client_config_from_link(link)['remarks']==node]
    if not filtered: raise SubscriptionError('Подключение недоступно.')
    result['feed']=base64.b64encode(('\n'.join(filtered)+'\n').encode()).decode()
    return result
