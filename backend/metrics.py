"""Read-only Linux metrics; no privileged processes or external telemetry."""
import os
import platform
import shutil
import threading
import time
from pathlib import Path

LOCK=threading.Lock()
PREVIOUS=None
PROC=Path('/proc')
OS_RELEASE=Path('/etc/os-release')

def read_cpu():
    line=(PROC/'stat').read_text().splitlines()[0].split()
    if line[0]!='cpu': raise ValueError('CPU counters not found')
    counters=[int(x) for x in line[1:9]]
    return sum(counters),counters[3]+counters[4]

def read_memory():
    values={}
    for line in (PROC/'meminfo').read_text().splitlines():
        key,_,value=line.partition(':')
        if value.strip(): values[key]=int(value.split()[0])*1024
    total=values['MemTotal']
    available=values.get('MemAvailable',values.get('MemFree',0))
    return {'total':total,'available':available,'used':max(0,total-available),
            'percent':round(100*(total-available)/total,1) if total else None,
            'swapTotal':values.get('SwapTotal',0),'swapUsed':max(0,values.get('SwapTotal',0)-values.get('SwapFree',0))}

def read_interfaces():
    result={}
    for line in (PROC/'net/dev').read_text().splitlines()[2:]:
        name,sep,counters=line.partition(':')
        if not sep or name.strip()=='lo': continue
        fields=counters.split()
        if len(fields)>=16:
            result[name.strip()]=(int(fields[0]),int(fields[8]))
    return result

def default_interface(interfaces):
    try:
        routes=[]
        for line in (PROC/'net/route').read_text().splitlines()[1:]:
            fields=line.split()
            if len(fields)>=8 and fields[1]=='00000000' and int(fields[3],16)&1 and fields[0] in interfaces:
                routes.append((int(fields[6]),fields[0]))
        if routes: return min(routes)[1]
    except (OSError,ValueError):
        pass
    return next(iter(sorted(interfaces)),None)

def cpu_model():
    try:
        for line in (PROC/'cpuinfo').read_text().splitlines():
            key,sep,value=line.partition(':')
            if sep and key.strip() in ('model name','Hardware','Processor'):
                return value.strip()[:160]
    except OSError:
        pass
    return platform.machine()

def os_name():
    try:
        for line in OS_RELEASE.read_text().splitlines():
            if line.startswith('PRETTY_NAME='):
                return line.partition('=')[2].strip('"')[:160]
    except OSError:
        pass
    return platform.system()

def sample():
    global PREVIOUS
    with LOCK:
        now=time.monotonic()
        total,idle=read_cpu()
        interfaces=read_interfaces()
        previous=PREVIOUS
        cpu=None
        network={}
        for name,(rx,tx) in interfaces.items():
            entry={'rxBytes':rx,'txBytes':tx,'rxBps':None,'txBps':None}
            if previous and name in previous['interfaces'] and now>previous['time']:
                old_rx,old_tx=previous['interfaces'][name]
                elapsed=now-previous['time']
                if rx>=old_rx and tx>=old_tx:
                    entry['rxBps']=round((rx-old_rx)/elapsed)
                    entry['txBps']=round((tx-old_tx)/elapsed)
            network[name]=entry
        if previous and total>previous['total']:
            busy=(total-previous['total'])-(idle-previous['idle'])
            cpu=round(max(0,min(100,100*busy/(total-previous['total']))),1)
        # Shared baseline is advanced no more than once per second, so concurrent
        # browser tabs do not constantly reset a too-short sample interval.
        if not previous or now-previous['time']>=1:
            PREVIOUS={'time':now,'total':total,'idle':idle,'interfaces':interfaces}
    disk=shutil.disk_usage('/')
    return {'ok':True,'timestamp':int(time.time()*1000),'hostname':platform.node(),
            'os':os_name(),'kernel':platform.release(),'architecture':platform.machine(),
            'cpuModel':cpu_model(),'cores':os.cpu_count() or 1,'cpuPercent':cpu,
            'load':list(os.getloadavg()),'memory':read_memory(),
            'disk':{'total':disk.total,'used':disk.used,'free':disk.free},
            'uptime':float((PROC/'uptime').read_text().split()[0]),
            'network':network,'defaultInterface':default_interface(interfaces)}
