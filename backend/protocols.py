"""Independent protocol adapters for the pinned Xray core.

Server-side state lives in Xray config and is committed through its existing
validated, revision-checked rollback transaction. Client WireGuard private
keys are returned once and never persisted on the server.
"""
import base64
import copy
import ipaddress
import re
import secrets
import urllib.parse
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

WG_PREFIX='mollray-vpn-wg-'
SS_PREFIX='mollray-vpn-ss-'
METHOD='chacha20-ietf-poly1305'

def keypair():
    key=X25519PrivateKey.generate()
    private=key.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption())
    public=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    return b64(private),b64(public)

def b64(value):
    return base64.b64encode(value).decode('ascii')

def public_key(private):
    raw=base64.b64decode(private,validate=True)
    return b64(X25519PrivateKey.from_private_bytes(raw).public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw))

def tag_for(kind):
    return (WG_PREFIX if kind=='wireguard' else SS_PREFIX)+secrets.token_hex(6)

def kind_of(inbound):
    if not isinstance(inbound,dict): return None
    tag=inbound.get('tag','')
    if not isinstance(tag,str): return None
    if re.fullmatch(WG_PREFIX+r'[0-9a-f]{12}',tag) and inbound.get('protocol')=='wireguard':
        return 'wireguard'
    if re.fullmatch(SS_PREFIX+r'[0-9a-f]{12}',tag) and inbound.get('protocol')=='shadowsocks':
        return 'outline-compatible'
    return None

def label(value):
    if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,47}',value):
        raise ValueError('Имя клиента: 1–48 символов (латиница, цифры, точка, дефис, _).')
    return value

def valid_port(value):
    if type(value) is not int or not 1024<=value<=65535:
        raise ValueError('Порт должен быть целым числом 1024–65535.')
    return value

def endpoint(host,port):
    if not isinstance(host,str) or not re.fullmatch(r'[A-Za-z0-9.-]{1,253}',host):
        raise ValueError('Некорректный публичный адрес сервера.')
    return host+':'+str(valid_port(port))

def managed(config):
    rows=[]
    for item in config.get('inbounds',[]):
        kind=kind_of(item)
        if not kind: continue
        settings=item.get('settings') or {}
        peers=settings.get('peers' if kind=='wireguard' else 'clients') or []
        rows.append({'tag':item['tag'],'kind':kind,'port':item.get('port'),
                     'clients':[{'id':p.get('email',''),'address':(p.get('allowedIPs') or [''])[0]} for p in peers]})
    return rows

def route_refs(config,tag):
    return any(tag in (r.get('inboundTag') or []) for r in (config.get('routing') or {}).get('rules',[]))

def require_shape(inbound,kind):
    settings=inbound.get('settings') or {}
    if kind=='wireguard':
        if set(settings)-{'secretKey','address','peers','mtu'} or settings.get('address')!=['10.77.0.1','fd77:77:77::1'] or settings.get('mtu')!=1420:
            raise ValueError('WireGuard изменён вручную. Используйте полный JSON.')
        public_key(settings.get('secretKey',''))
        key='peers'
    else:
        if set(settings)-{'network','clients'} or settings.get('network')!='tcp,udp':
            raise ValueError('Shadowsocks изменён вручную. Используйте полный JSON.')
        key='clients'
    peers=settings.get(key)
    if not isinstance(peers,list): raise ValueError('Некорректный список клиентов.')
    for p in peers:
        if not isinstance(p,dict) or not isinstance(p.get('email'),str): raise ValueError('Некорректный клиент.')
    return peers

def peer_addresses(peers):
    used=set()
    for p in peers:
        for value in p.get('allowedIPs',[]):
            used.add(str(ipaddress.ip_interface(value).ip))
    for n in range(2,255):
        v4='10.77.0.'+str(n);v6='fd77:77:77::'+format(n,'x')
        if v4 not in used and v6 not in used:
            return v4+'/32',v6+'/128'
    raise ValueError('Адреса WireGuard исчерпаны.')

def export_ss(inbound,peer,host):
    token=base64.urlsafe_b64encode((METHOD+':'+peer['password']).encode()).decode().rstrip('=')
    return {'filename':'','content':'ss://'+token+'@'+endpoint(host,inbound['port'])+'/?outline=1#'+urllib.parse.quote(peer['email'],safe='')}

def add_peer(inbound,kind,request,host):
    peers=require_shape(inbound,kind)
    name=label(request.get('name'))
    if len(peers)>=100 or any(p.get('email')==name for p in peers):
        raise ValueError('Имя уже используется или достигнут лимит клиентов.')
    if kind=='wireguard':
        private,public=keypair()
        psk=b64(secrets.token_bytes(32))
        ip4,ip6=peer_addresses(peers)
        peers.append({'email':name,'publicKey':public,'preSharedKey':psk,'allowedIPs':[ip4,ip6]})
        server=public_key(inbound['settings']['secretKey'])
        content=f"""[Interface]
PrivateKey = {private}
Address = {ip4}, {ip6}
DNS = 1.1.1.1
MTU = 1420

[Peer]
PublicKey = {server}
PresharedKey = {psk}
Endpoint = {endpoint(host,inbound['port'])}
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"""
        return {'filename':name+'.conf','content':content,'once':True}
    peer={'email':name,'method':METHOD,'password':secrets.token_urlsafe(32)}
    peers.append(peer)
    return export_ss(inbound,peer,host)

def change(config,request,host):
    """Pure candidate construction. Calling code commits before exporting keys."""
    candidate=copy.deepcopy(config)
    inbounds=candidate.setdefault('inbounds',[])
    if not isinstance(inbounds,list): raise ValueError('inbounds должен быть массивом.')
    action=request.get('operation')
    export=None
    if action=='create':
        kind=request.get('kind')
        if kind not in ('wireguard','outline-compatible'): raise ValueError('Движок не поддерживается Xray-адаптером.')
        port=valid_port(request.get('port'))
        if any(x.get('port')==port for x in inbounds): raise ValueError('Порт уже занят inbound Xray.')
        tag=tag_for(kind)
        if any(x.get('tag')==tag for x in inbounds): raise ValueError('Повторите создание.')
        item={'tag':tag,'listen':'0.0.0.0','port':port,'protocol':'wireguard' if kind=='wireguard' else 'shadowsocks'}
        if kind=='wireguard':
            item['settings']={'secretKey':keypair()[0],'address':['10.77.0.1','fd77:77:77::1'],'mtu':1420,'peers':[]}
        else:
            item['settings']={'network':'tcp,udp','clients':[]}
        export=add_peer(item,kind,request,host)
        inbounds.append(item)
        if not candidate.get('outbounds'): candidate['outbounds']=[{'tag':'direct','protocol':'freedom'}]
    else:
        matches=[x for x in inbounds if x.get('tag')==request.get('tag') and kind_of(x)]
        if len(matches)!=1: raise ValueError('Управляемый inbound не найден.')
        item=matches[0];kind=kind_of(item)
        if request.get('kind') and request['kind']!=kind: raise ValueError('Неверный тип экземпляра.')
        peers=require_shape(item,kind)
        if action=='add_peer':
            export=add_peer(item,kind,request,host)
        elif action in ('revoke_peer','export_peer'):
            peer=next((x for x in peers if x.get('email')==request.get('name')),None)
            if peer is None: raise ValueError('Клиент не найден.')
            if action=='revoke_peer': peers.remove(peer)
            elif kind=='outline-compatible': export=export_ss(item,peer,host)
            else: raise ValueError('Приватный ключ WireGuard не хранится. Создайте новый peer.')
        elif action=='delete':
            if route_refs(candidate,item['tag']): raise ValueError('Inbound используется правилом маршрутизации.')
            inbounds.remove(item)
        else: raise ValueError('Неизвестная операция.')
    return candidate,export
