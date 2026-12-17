"""Versioned AmneziaWG config profiles.

The same wire-level parameters MUST be present in server and client configs.
This is not a wireguard-go replacement: awg-quick and a matching AWG kernel
module / userspace implementation must actually support these parameters.
Official references: https://docs.amnezia.org/documentation/amnezia-wg/
and https://github.com/amnezia-vpn/amneziawg-tools/tree/v3.1.20260812.
"""
import base64
import binascii
import re
import secrets

VERSIONS=('1.0','1.5','2.0','3.0','3.1')
BASE=('Jc','Jmin','Jmax','S1','S2','H1','H2','H3','H4')
V15=BASE+('I1',)
V20=V15+('S3','S4','I2','I3','I4','I5')
V30=V20+('HeaderProtectionKey','ContentPaddingAddition','RekeyAfterTime',
          'RekeyTimeout','RejectAfterTime','KeepaliveTimeout','MaxHandshakeAttempts')
V31=V30+('RandomTrailers','DisableCookies')
FIELDS={'1.0':BASE,'1.5':V15,'2.0':V20,'3.0':V30,'3.1':V31}
UINT16=('Jc','Jmin','Jmax','S1','S2','S3','S4')
RANGE16=('ContentPaddingAddition','RekeyAfterTime','RekeyTimeout',
         'RejectAfterTime','KeepaliveTimeout','MaxHandshakeAttempts')
HEADERS=('H1','H2','H3','H4')
CPS=('I1','I2','I3','I4','I5')
BOOLEANS=('RandomTrailers','DisableCookies')
ORDER=BASE+('S3','S4','I1','I2','I3','I4','I5')+V30[len(V20):]+BOOLEANS

def presets(version):
    if version not in VERSIONS: raise ValueError('Неизвестная версия AmneziaWG.')
    # All illustrative sizes are conservative, to avoid large packet fragments.
    params={'Jc':'3','Jmin':'40','Jmax':'90','S1':'16','S2':'16'}
    if version in ('1.0','1.5'):
        offsets=[secrets.randbelow(4000)+1000+(i*6000) for i in range(4)]
        params.update({h:str(n) for h,n in zip(HEADERS,offsets)})
    elif version=='2.0':
        params.update(S3='16',S4='16')
        offsets=[secrets.randbelow(4000)+1000+(i*6000) for i in range(4)]
        params.update({h:f'{n}-{n+99}' for h,n in zip(HEADERS,offsets)})
    else:
        params.update(S3='16',S4='16',H1='1',H2='2',H3='3',H4='4')
        params['HeaderProtectionKey']=base64.b64encode(secrets.token_bytes(32)).decode()
        if version=='3.1':
            params.update(RandomTrailers='off',DisableCookies='off')
    return {'version':version,'params':normalize(version,params)}

def int_value(name,value,maximum):
    if isinstance(value,bool) or not re.fullmatch(r'[0-9]{1,10}',str(value)):
        raise ValueError(f'{name}: необходимо целое число.')
    n=int(value)
    if n>maximum: raise ValueError(f'{name}: значение не более {maximum}.')
    return str(n)

def range_value(name,value,bits):
    text=str(value)
    if not re.fullmatch(r'[0-9]{1,10}(?:-[0-9]{1,10})?',text):
        raise ValueError(f'{name}: требуется число или диапазон a-b.')
    parts=[int(x) for x in text.split('-')]
    if parts[0]>parts[-1] or parts[-1]>2**bits-1:
        raise ValueError(f'{name}: диапазон вне uint{bits}.')
    return '-'.join(str(x) for x in parts)

def interval(value):
    pair=tuple(int(x) for x in value.split('-'))
    return (pair[0],pair[-1])

def cps_value(name,value):
    if not isinstance(value,str) or len(value)>2048 or any(ord(c)<32 for c in value):
        raise ValueError(f'{name}: неверная CPS-строка.')
    if not value: return ''
    parts=re.findall(r'<([^<>]+)>',value)
    if not parts or ''.join('<'+p+'>' for p in parts)!=value:
        raise ValueError(f'{name}: используйте токены <b 0x...>, <t>, <r N>, <rc N>, <rd N>.')
    total=0
    for part in parts:
        if part=='t': total+=4;continue
        matched=re.fullmatch(r'(r|rc|rd) ([0-9]{1,4})',part)
        if matched:
            n=int(matched.group(2))
            if not 1<=n<=1000: raise ValueError(f'{name}: длина токена 1–1000.')
            total+=n;continue
        match=re.fullmatch(r'b 0x([0-9a-fA-F]{2,2048})',part)
        if match and len(match.group(1))%2==0:
            total+=len(match.group(1))//2;continue
        raise ValueError(f'{name}: неизвестный CPS-токен.')
    if total>1200: raise ValueError(f'{name}: CPS-пакет слишком велик.')
    return value

def normalize(version,raw):
    if version not in VERSIONS: raise ValueError('Неизвестная версия AmneziaWG.')
    if not isinstance(raw,dict) or len(raw)>len(FIELDS[version]):
        raise ValueError('Параметры AmneziaWG должны быть объектом.')
    unknown=set(raw)-set(FIELDS[version])
    if unknown: raise ValueError('Версия '+version+' не поддерживает '+', '.join(sorted(unknown)))
    result={}
    for key in FIELDS[version]:
        if key not in raw or raw[key] in ('',None): continue
        value=raw[key]
        if key in UINT16:
            result[key]=int_value(key,value,65535)
        elif key in HEADERS:
            if version in ('1.0','1.5') and '-' in str(value):
                raise ValueError('Динамические H1–H4 доступны с версии 2.0.')
            result[key]=range_value(key,value,32)
        elif key in RANGE16:
            result[key]=range_value(key,value,16)
        elif key in CPS:
            if value: result[key]=cps_value(key,value)
        elif key=='HeaderProtectionKey':
            if not isinstance(value,str): raise ValueError('HeaderProtectionKey: нужен base64-ключ.')
            try: key_bytes=base64.b64decode(value,validate=True)
            except (ValueError,binascii.Error) as error: raise ValueError('HeaderProtectionKey: неверный base64.') from error
            if len(key_bytes)!=32: raise ValueError('HeaderProtectionKey: требуется 32 байта.')
            result[key]=base64.b64encode(key_bytes).decode()
        elif key in BOOLEANS:
            if value not in ('on','off'): raise ValueError(key+': только on или off.')
            result[key]=value
    for k in ('Jc','Jmin','Jmax','S1','S2'):
        if k not in result: raise ValueError('Отсутствует обязательный параметр '+k+'.')
    for k in ('H1','H2','H3','H4'):
        if k not in result: raise ValueError('Отсутствует '+k+'.')
    headers=[interval(result[k]) for k in HEADERS]
    for i,first in enumerate(headers):
        for second in headers[i+1:]:
            if first[0]<=second[1] and second[0]<=first[1]:
                raise ValueError('Диапазоны заголовков H1–H4 пересекаются.')
    if int(result['Jmin'])>int(result['Jmax']):
        raise ValueError('Jmin больше Jmax.')
    if int(result['Jc'])>100 or int(result['Jmax'])>1200:
        raise ValueError('Ограничение нагрузки: Jc ≤100 и Jmax ≤1200.')
    for k in ('S1','S2','S3','S4'):
        if int(result.get(k,'0'))>1200: raise ValueError(k+': размер префикса не более 1200 байт.')
    if result.get('HeaderProtectionKey'):
        if any(int(result.get(k,'0'))<12 for k in ('S1','S2','S3','S4')):
            raise ValueError('HeaderProtectionKey требует S1–S4 не меньше 12.')
        if any(result[k]!=str(i+1) for i,k in enumerate(HEADERS)):
            raise ValueError('С HeaderProtectionKey используйте H1=1, H2=2, H3=3, H4=4.')
    if result.get('RandomTrailers')=='on':
        prefixes=[result.get(k) for k in ('S1','S2','S3','S4')]
        if len(set(prefixes))!=1: raise ValueError('RandomTrailers требует одинаковые S1–S4.')
    return result

def render_params(state):
    profile=state.get('profile')
    if not profile: return ''  # Legacy native instance: preserve existing behavior.
    if not isinstance(profile,dict): raise ValueError('Повреждён профиль AmneziaWG.')
    version=profile.get('version')
    params=normalize(version,profile.get('params'))
    return ''.join(k+' = '+params[k]+'\n' for k in ORDER if k in params)

def export_profile(state):
    profile=state.get('profile')
    if not profile: return None
    data={'version':profile['version'],'params':dict(normalize(profile['version'],profile['params']))}
    # HeaderProtectionKey is a shared secret: never send it in status/list responses.
    if 'HeaderProtectionKey' in data['params']:
        data['params']['HeaderProtectionKey']='(скрыт)'
    return data

def compatibility(version,tools_output):
    if version not in VERSIONS: raise ValueError('Неизвестная версия AmneziaWG.')
    match=re.search(r'(?:amneziawg-tools|wireguard-tools)\s+v?([0-9]+)\.([0-9]+)(?:\.([0-9]+))?',tools_output,re.I)
    if not match: raise ValueError('Неизвестная версия awg. Нужна официальная сборка amneziawg-tools.')
    major,minor=int(match.group(1)),int(match.group(2))
    if version in ('3.0','3.1') and (major,minor)<(3,int(version.split('.')[1])):
        raise ValueError('AmneziaWG '+version+' требует awg-tools '+version+' или новее.')
    if version=='2.0' and (major,minor)<(3,0):
        build=int(match.group(3) or '0')
        if major<1 or (major==1 and build<20250901):
            raise ValueError('AmneziaWG 2.0 требует поддержку awg-tools от 2025-09-01 или новее.')
    return True

def changed(old,new):
    a=old.get('profile')
    b=new.get('profile')
    if not a or not b: return a!=b
    return (a['version']!=b['version'] or
            normalize(a['version'],a['params'])!=normalize(b['version'],b['params']))
