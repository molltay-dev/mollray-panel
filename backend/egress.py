"""Scoped Xray DNS interception and explicit Psiphon routing."""
import ipaddress
import urllib.parse
import copy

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
    if any(r.get('outboundTag') in managed for r in rules):
        raise ValueError('Пользовательские правила ссылаются на управляемый outbound.')
    out=[o for o in original if o.get('tag') not in managed]
    added=[]
    if dns_tags:
        out.append({'tag':DNS_TAG,'protocol':'dns','settings':{'rules':[{'action':'hijack','qType':'1,28'},{'action':'return','rCode':5}]}})
        added.append({'type':'field','ruleTag':PREFIX+'dns-rule','inboundTag':dns_tags,'port':'53','network':'tcp,udp','outboundTag':DNS_TAG})
    if ps_tags:
        if not psiphon.get('configured') or psiphon.get('state')!='active' or not psiphon.get('outbound'):
            raise ValueError('Сначала запустите Psiphon с приватным SOCKS.')
        proxy=copy.deepcopy(psiphon['outbound'])
        proxy['tag']=PSIPHON_TAG
        out.extend([proxy,{'tag':BLOCK_TAG,'protocol':'blackhole'}])
        added.extend([{'type':'field','ruleTag':PREFIX+'psiphon-rule','inboundTag':ps_tags,'network':'tcp','outboundTag':PSIPHON_TAG},
                      {'type':'field','ruleTag':PREFIX+'udp-rule','inboundTag':ps_tags,'network':'udp','outboundTag':BLOCK_TAG}])
    # Existing custom rules stay first: explicit existing policy retains priority.
    routing['rules']=rules+added
    cfg['outbounds']=out
    return cfg
