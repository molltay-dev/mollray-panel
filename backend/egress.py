"""Scoped Xray DNS interception and explicit Psiphon routing."""
import ipaddress
import urllib.parse
import copy
import re

PREFIX='mollray-egress-'
DNS_TAG=PREFIX+'dns'
PSIPHON_TAG=PREFIX+'psiphon'
BLOCK_TAG=PREFIX+'udp-block'
RULES={PREFIX+'dns-rule',PREFIX+'psiphon-rule',PREFIX+'udp-rule'}

def tags(config):
    names=[i.get('tag') for i in config.get('inbounds',[]) if isinstance(i,dict)]
    return [n for n in names if isinstance(n,str) and n and names.count(n)==1]

def dns_servers(values):
    if not isinstance(values,list) or len(values)>10: raise ValueError('Укажите до 10 DNS-серверов.')
    result=[]
    for value in values:
        if not isinstance(value,str) or not value or len(value)>512 or any(c.isspace() for c in value):
            raise ValueError('Некорректный DNS адрес.')
        try:
            ip=ipaddress.ip_address(value)
            if ip.is_unspecified or ip.is_multicast: raise ValueError('invalid')
        except ValueError:
            u=urllib.parse.urlsplit(value)
            if u.scheme not in ('https','https+local','quic+local','tcp','tcp+local') or not u.hostname or u.username or u.password or u.fragment:
                raise ValueError('DNS: IP либо https://, https+local://, quic+local://, tcp:// (без логина и пароля).')
            if u.port is not None and not 1<=u.port<=65535: raise ValueError('Некорректный DNS порт.')
        if value not in result: result.append(value)
    return result

def selection(value,allowed):
    if not isinstance(value,list) or any(not isinstance(n,str) or n not in allowed for n in value) or len(set(value))!=len(value):
        raise ValueError('Выберите существующие inbound с уникальными тегами.')
    return value

def read(config):
    rules=config.get('routing',{}).get('rules',[])
    rows={r.get('ruleTag'):r for r in rules if isinstance(r,dict)}
    servers=config.get('dns',{}).get('servers',[])
    return {'inbounds':tags(config),'servers':[x for x in servers if isinstance(x,str)],
            'customDns':any(not isinstance(x,str) for x in servers) or bool(config.get('dns',{}).get('script')),
            'dnsTags':rows.get(PREFIX+'dns-rule',{}).get('inboundTag',[]),
            'psiphonTags':rows.get(PREFIX+'psiphon-rule',{}).get('inboundTag',[])}

def apply(config,request,psiphon):
    cfg=copy.deepcopy(config)
    allowed=tags(cfg)
    dns_tags=selection(request.get('dnsTags',[]),allowed)
    ps_tags=selection(request.get('psiphonTags',[]),allowed)
    servers=dns_servers(request.get('servers',[]))
    if dns_tags and not servers: raise ValueError('Для выбранных DNS inbound укажите DNS-сервер.')
    dns=cfg.get('dns',{})
    if dns.get('script') or any(not isinstance(x,str) for x in dns.get('servers',[])):
        if request.get('replaceDns') is True:
            raise ValueError('Расширенный DNS изменяйте через полный JSON.')
        if dns_tags: raise ValueError('Расширенный DNS изменяйте через полный JSON.')
    elif request.get('replaceDns') is True:
        if servers:
            cfg.setdefault('dns',{})['servers']=servers
        elif 'dns' in cfg:
            cfg['dns'].pop('servers',None)
    elif dns_tags and servers!=dns.get('servers',[]):
        raise ValueError('Подтвердите изменение глобального DNS Xray.')
    routing=cfg.setdefault('routing',{})
    if routing.get('script'): raise ValueError('Пользовательский routing script нельзя объединить с правилами панели.')
    original=cfg.get('outbounds',[])
    if not original: original=[{'tag':'direct','protocol':'freedom'}]
    if original[0].get('tag') in (DNS_TAG,PSIPHON_TAG,BLOCK_TAG):
        raise ValueError('Управляемый outbound не должен быть маршрутом по умолчанию.')
    managed={DNS_TAG:'dns',PSIPHON_TAG:'socks',BLOCK_TAG:'blackhole'}
    for o in original:
        if o.get('tag') in managed and o.get('protocol')!=managed[o['tag']]:
            raise ValueError('Конфликт зарезервированного тега outbound.')
    old_rules=routing.get('rules',[])
    rules=[r for r in old_rules if r.get('ruleTag') not in RULES]
    # Do not silently break a custom rule referencing a managed outbound.
    if any(r.get('outboundTag') in managed and not (is_split(r) and r.get('outboundTag')==PSIPHON_TAG) for r in rules):
        raise ValueError('Пользовательские правила ссылаются на управляемый outbound.')
    out=[o for o in original if o.get('tag') not in managed]
    added=[]
    if dns_tags:
        out.append({'tag':DNS_TAG,'protocol':'dns','settings':{'rules':[{'action':'hijack','qType':'1,28'},{'action':'return','rCode':5}]}})
        added.append({'type':'field','ruleTag':PREFIX+'dns-rule','inboundTag':dns_tags,'port':'53','network':'tcp,udp','outboundTag':DNS_TAG})
    split_ps=any(is_split(r) and r.get('outboundTag')==PSIPHON_TAG for r in rules)
    if ps_tags or split_ps:
        if not psiphon.get('configured') or psiphon.get('state')!='active' or not psiphon.get('outbound'):
            raise ValueError('Сначала запустите Psiphon с приватным SOCKS.')
        proxy=copy.deepcopy(psiphon['outbound'])
        proxy['tag']=PSIPHON_TAG
        out.append(proxy)
    if ps_tags:
        out.append({'tag':BLOCK_TAG,'protocol':'blackhole'})
        added.extend([{'type':'field','ruleTag':PREFIX+'psiphon-rule','inboundTag':ps_tags,'network':'tcp','outboundTag':PSIPHON_TAG},
                      {'type':'field','ruleTag':PREFIX+'udp-rule','inboundTag':ps_tags,'network':'udp','outboundTag':BLOCK_TAG}])
    # Existing custom rules stay first: explicit existing policy retains priority.
    routing['rules']=ordered_rules(rules+added)
    cfg['outbounds']=out
    return cfg


# Reserved identifiers for the independent, ordered routing editor.
SPLIT_PREFIX='mollray-split-rule-'
SPLIT_DIRECT='mollray-split-direct'
SPLIT_BLOCK='mollray-split-block'
SPLIT_OUT={SPLIT_DIRECT:'freedom',SPLIT_BLOCK:'blackhole'}
STRATEGIES=('AsIs','IPIfNonMatch','IPOnDemand')

def is_split(rule):
    return isinstance(rule.get('ruleTag'),str) and re.fullmatch(SPLIT_PREFIX+r'[1-9][0-9]*',rule['ruleTag']) is not None

def ordered_rules(rules):
    # Existing manual rules first, then the DNS interception, then the ordered
    # split rules, then the optional broad Psiphon fallback. Preserve order
    # inside each group even when the other editor saves its own changes.
    def priority(rule):
        tag=rule.get('ruleTag')
        if tag==PREFIX+'dns-rule': return 1
        if is_split(rule): return 2
        if tag in (PREFIX+'psiphon-rule',PREFIX+'udp-rule'): return 3
        return 0
    return sorted(rules,key=priority)

def routing_targets(config):
    out=config.get('outbounds') or []
    excluded=set(SPLIT_OUT)|{DNS_TAG,BLOCK_TAG}
    names=[o.get('tag') for o in out]
    return [{'tag':o['tag'],'protocol':o.get('protocol','?')} for o in out
            if isinstance(o.get('tag'),str) and o['tag'] and o['tag'] not in excluded
            and names.count(o['tag'])==1]

def routing_read(config,psiphon=None):
    routing=config.get('routing') or {}
    rules=routing.get('rules') or []
    out=config.get('outbounds') or []
    managed=[copy.deepcopy(r) for r in rules if is_split(r)]
    custom=[{'tag':r.get('ruleTag',''),'target':r.get('outboundTag') or r.get('balancerTag') or '—',
             'conditions':[k for k in r if k not in ('type','ruleTag','outboundTag','balancerTag','webhook')]}
            for r in rules if not is_split(r) and r.get('ruleTag') not in RULES]
    # Do not expose outbound authentication settings or arbitrary manual rule values.
    targets=routing_targets(config)
    if not any(t['tag']==PSIPHON_TAG for t in targets) and psiphon_ready(psiphon):
        targets.append({'tag':PSIPHON_TAG,'protocol':'socks'})
    return {'inbounds':tags(config),'targets':targets,'rules':managed,
            'manual':custom,'dnsRule':any(r.get('ruleTag')==PREFIX+'dns-rule' for r in rules),
            'psiphonFallback':any(r.get('ruleTag')==PREFIX+'psiphon-rule' for r in rules),
            'default':{'tag':out[0].get('tag','') if out else '', 'protocol':out[0].get('protocol','?') if out else 'freedom'},
            'domainStrategy':next((x for x in STRATEGIES if x.lower()==str(routing.get('domainStrategy','')).lower()),'AsIs'),'script':bool(routing.get('script'))}

def string_list(value,field,max_items=100):
    if not isinstance(value,list) or len(value)>max_items:
        raise ValueError(f'{field}: ожидается список (до {max_items} элементов).')
    result=[]
    for item in value:
        if not isinstance(item,str) or not item or len(item)>512 or any(ord(c)<32 or ord(c)==127 for c in item):
            raise ValueError(f'{field}: некорректное значение.')
        if item not in result: result.append(item)
    return result

def domain_list(values):
    result=[]
    for value in string_list(values,'Домены'):
        prefix,sep,body=value.partition(':')
        if not sep: prefix,body='domain',value
        if prefix in ('domain','full'):
            try: body=body.rstrip('.').encode('idna').decode('ascii').lower()
            except UnicodeError as error: raise ValueError('Некорректный домен.') from error
            if len(body)>253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',part) for part in body.split('.')):
                raise ValueError('Некорректный домен: используйте имя без URL, порта или пути.')
        elif prefix=='geosite':
            if not re.fullmatch(r'[A-Za-z0-9_@!.-]{1,128}',body): raise ValueError('Некорректный geosite.')
        elif prefix in ('keyword','regexp'):
            if not body: raise ValueError('Пустой шаблон домена.')
        else: raise ValueError('Допустимые домены: domain:, full:, keyword:, regexp:, geosite:.')
        result.append(prefix+':'+body)
    return list(dict.fromkeys(result))

def ip_list(values):
    result=[]
    for value in string_list(values,'IP'):
        if value.startswith('geoip:'):
            if not re.fullmatch(r'geoip:!?[A-Za-z0-9_-]{1,64}',value): raise ValueError('Некорректный geoip.')
            result.append(value.lower())
        else:
            try: result.append(str(ipaddress.ip_network(value,strict=False)) if '/' in value else str(ipaddress.ip_address(value)))
            except ValueError as error: raise ValueError('IP: укажите адрес, CIDR или geoip:.') from error
    return list(dict.fromkeys(result))

def port_list(value):
    if not isinstance(value,str) or len(value)>512: raise ValueError('Некорректные порты.')
    if not value.strip(): return ''
    result=[]
    for part in value.split(','):
        m=re.fullmatch(r'([0-9]{1,5})(?:-([0-9]{1,5}))?',part.strip())
        if not m: raise ValueError('Порты: например 80,443,8000-8100.')
        a=int(m[1]);b=int(m[2] or m[1])
        if not 1<=a<=b<=65535: raise ValueError('Порт вне диапазона 1–65535.')
        result.append(str(a) if a==b else f'{a}-{b}')
    return ','.join(dict.fromkeys(result))

def psiphon_ready(psiphon):
    return bool(psiphon and psiphon.get('configured') and psiphon.get('state')=='active' and psiphon.get('outbound'))

def routing_apply(config,request,psiphon=None):
    cfg=copy.deepcopy(config)
    routing=cfg.setdefault('routing',{})
    if routing.get('script'): raise ValueError('Пользовательский routing script редактируется только через полный JSON.')
    old_rules=routing.get('rules',[])
    rows=request.get('rules')
    if not isinstance(rows,list) or len(rows)>100: raise ValueError('Допустимо до 100 правил.')
    out=cfg.get('outbounds') or []
    if not out:
        out=[{'protocol':'freedom','tag':'direct','settings':{}}]
    if out[0].get('tag') in SPLIT_OUT: raise ValueError('Управляемый маршрут не может быть основным outbound.')
    for item in out:
        tag=item.get('tag')
        if tag in SPLIT_OUT and item!={'tag':tag,'protocol':SPLIT_OUT[tag]}:
            raise ValueError('Конфликт зарезервированного outbound: '+tag)
    manual=[r for r in old_rules if not is_split(r)]
    # Unknown fields on a reserved rule indicate a manual modification.
    fields={'type','ruleTag','outboundTag','domain','ip','port','network','inboundTag'}
    if any(is_split(r) and (set(r)-fields) for r in old_rules):
        raise ValueError('Управляемое правило изменено через JSON; исправьте его там.')
    allowed_in=tags(cfg)
    allowed_out={o['tag'] for o in routing_targets(cfg)}|set(SPLIT_OUT)
    if psiphon_ready(psiphon): allowed_out.add(PSIPHON_TAG)
    added=[];used=set()
    for i,row in enumerate(rows,1):
        try:
            if not isinstance(row,dict) or set(row)-fields: raise ValueError('Неизвестные поля.')
            target=row.get('outboundTag')
            if not isinstance(target,str) or target not in allowed_out: raise ValueError('Выберите существующий исходящий маршрут.')
            rule={'type':'field','ruleTag':SPLIT_PREFIX+str(i),'outboundTag':target}
            domains=domain_list(row.get('domain',[]))
            ips=ip_list(row.get('ip',[]))
            ports=port_list(row.get('port',''))
            network=row.get('network','')
            inbound=selection(row.get('inboundTag',[]),allowed_in)
            if network not in ('','tcp','udp','tcp,udp'): raise ValueError('Сеть: TCP, UDP или обе.')
            if not (domains or ips or ports or network or inbound): raise ValueError('Нужно хотя бы одно условие; маршрут по умолчанию не меняется.')
            if target==PSIPHON_TAG:
                if network not in ('','tcp'): raise ValueError('Psiphon поддерживает только TCP; задайте отдельное правило UDP.')
                network='tcp'
            if domains: rule['domain']=domains
            if ips: rule['ip']=ips
            if ports: rule['port']=ports
            if network: rule['network']=network
            if inbound: rule['inboundTag']=inbound
            if len(rule)==3: raise ValueError('Нужно хотя бы одно условие; маршрут по умолчанию не меняется.')
            added.append(rule);used.add(target)
        except ValueError as error: raise ValueError(f'Правило {i}: {error}') from error
    for rule in manual:
        if rule.get('outboundTag') in SPLIT_OUT: used.add(rule['outboundTag'])
    # Do not remove a reserved outbound that a manual balancer may use.
    for balancer in routing.get('balancers',[]):
        for tag in SPLIT_OUT:
            if balancer.get('fallbackTag')==tag or any(tag.startswith(x) for x in balancer.get('selector',[]) if isinstance(x,str)):
                if any(o.get('tag')==tag for o in out): used.add(tag)
    cfg['outbounds']=[o for o in out if o.get('tag') not in SPLIT_OUT]
    for tag,proto in SPLIT_OUT.items():
        if tag in used: cfg['outbounds'].append({'tag':tag,'protocol':proto})
    if PSIPHON_TAG in used and not any(o.get('tag')==PSIPHON_TAG for o in out):
        if not psiphon_ready(psiphon): raise ValueError('Psiphon не запущен.')
        proxy=copy.deepcopy(psiphon['outbound']);proxy['tag']=PSIPHON_TAG
        cfg['outbounds'].append(proxy)
    if 'domainStrategy' in request:
        strategy=request['domainStrategy']
        if strategy not in STRATEGIES: raise ValueError('Некорректная domainStrategy.')
        routing['domainStrategy']=strategy
    routing['rules']=ordered_rules(manual+added)
    return cfg
