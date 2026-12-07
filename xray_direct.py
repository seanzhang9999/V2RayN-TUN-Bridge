"""Read the generated Xray routing table, preserving order and compound conditions."""
from pathlib import Path
import ipaddress
import json
import os
import subprocess


def config_path():
    settings = Path(os.environ['LOCALAPPDATA']) / 'v2rayn-tun-controller/gui-settings.json'
    root = Path(json.loads(settings.read_text(encoding='utf-8-sig'))['app_root'])
    return root / 'binConfigs/config.json'


def direct_rules(path):
    config = json.loads(path.read_text(encoding='utf-8-sig'))
    freedom = {o['tag'] for o in config['outbounds'] if o.get('protocol') == 'freedom'}
    rules = [(n, rule) for n, rule in enumerate(config['routing']['rules'], 1)
             if rule.get('outboundTag') in freedom]
    return rules


def literal_targets(rule):
    if (set(rule) - {'type', 'outboundTag', 'ip'} or rule.get('type') != 'field'
            or not isinstance(rule.get('ip'), list)):
        return set()
    result = set()
    for item in rule['ip']:
        try:
            result.add(ipaddress.ip_address(item))
        except ValueError:
            continue
    return result


def _image_path(pid):
    """Query the executable with minimum rights, including elevated processes."""
    import ctypes as c
    from ctypes import wintypes as w
    kernel = c.WinDLL('kernel32', use_last_error=True)
    kernel.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
    kernel.OpenProcess.restype = w.HANDLE
    kernel.QueryFullProcessImageNameW.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, c.POINTER(w.DWORD)]
    kernel.CloseHandle.argtypes = [w.HANDLE]
    handle = kernel.OpenProcess(0x1000, False, pid)
    if not handle:
        raise c.WinError(c.get_last_error())
    try:
        size = w.DWORD(32768)
        buf = c.create_unicode_buffer(size.value)
        if not kernel.QueryFullProcessImageNameW(handle, 0, buf, c.byref(size)):
            raise c.WinError(c.get_last_error())
        return Path(buf.value).resolve()
    finally:
        kernel.CloseHandle(handle)


def verify_core(exe):
    script = r"""
$ErrorActionPreference='Stop'
$owners=@(& "$env:SystemRoot\System32\netstat.exe" -ano -p TCP |
    ForEach-Object { if ($_ -match '^\s*TCP\s+127\.0\.0\.1:1081\s+0\.0\.0\.0:0\s+LISTENING\s+(\d+)\s*$') { [int]$Matches[1] } })
if ($owners.Count -ne 1) {exit 1}
@{owner=$owners[0]; clients=@((Get-Process -Name v2rayN).Id)} | ConvertTo-Json -Compress
"""
    shell = Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
    cmd = subprocess.run([str(shell), '-NoProfile', '-NonInteractive', '-Command', script],
                         capture_output=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW)
    if cmd.returncode:
        raise RuntimeError('未找到唯一的 127.0.0.1:1081 监听进程或运行中的 v2rayN')
    ids = json.loads(cmd.stdout)
    core = _image_path(ids['owner'])
    if core == exe.resolve():
        for pid in ids['clients']:
            try:
                client = _image_path(pid)
            except OSError:
                continue
            if client.name.lower() == 'v2rayn.exe' and (client.parent / 'bin/Xray/xray.exe').resolve() == core:
                return
    raise RuntimeError('1081 监听进程与当前 v2rayN 安装的 Xray 路径未能匹配')


def _fields(data):
    """Decode the scalar and length-delimited fields used by Xray GeoIPList."""
    pos = 0
    def integer():
        nonlocal pos
        value = 0
        for shift in range(0, 70, 7):
            if pos == len(data):
                break
            byte = data[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError('Invalid GeoIP integer')
    while pos < len(data):
        tag = integer()
        if tag & 7 == 0:
            value = integer()
        elif tag & 7 == 2:
            size = integer()
            if size > len(data) - pos:
                raise ValueError('Truncated GeoIP field')
            value = data[pos:pos + size]
            pos += size
        else:
            raise ValueError('Unsupported GeoIP field')
        yield tag >> 3, value


from functools import lru_cache


@lru_cache(maxsize=2)
def _cn_networks(path, mtime, size):
    for field, entry in _fields(memoryview(path.read_bytes())):
        if field != 1:
            continue
        fields = iter(_fields(entry))
        first = next(fields, None)
        if not first or first[0] != 1 or bytes(first[1]).upper() != b'CN':
            continue
        networks = []
        for key, value in fields:
            if key == 3 and value:
                raise ValueError('Inverted CN record')
            if key == 2:
                cidr = dict(_fields(value))
                prefix = cidr.get(2, 0)
                if prefix == 0:
                    raise ValueError('Unexpected default route in CN record')
                networks.append(ipaddress.ip_network((ipaddress.ip_address(bytes(cidr[1])), prefix)))
        if not networks:
            break
        return frozenset(n for family in (4, 6) for n in
                         ipaddress.collapse_addresses(x for x in networks if x.version == family))
    raise ValueError('Missing CN record in v2rayN GeoIP database')


def _rule_networks(path, rule):
    networks = set()
    for item in rule.get('ip', []):
        if item.lower() == 'geoip:cn':
            db = path.parents[1] / 'bin' / 'geoip.dat'
            st = db.stat()
            networks.update(_cn_networks(db, st.st_mtime_ns, st.st_size))
        else:
            try:
                network = ipaddress.ip_network(item)
            except ValueError:
                continue
            if network.prefixlen:
                networks.add(network)
    return networks


def _port_ranges(value):
    ranges = []
    for token in str(value).split(','):
        bounds = token.strip().split('-')
        if len(bounds) > 2 or any(not v.isascii() or not v.isdigit() for v in bounds):
            return ()
        low, high = int(bounds[0]), int(bounds[-1])
        if not 1 <= low <= high <= 65535:
            return ()
        ranges.append((low, high))
    return ranges


def direct_filter_targets(path):
    targets = set()
    for _, rule in direct_rules(path):
        if (rule.get('type') != 'field' or not isinstance(rule.get('ip'), list)
                or set(rule) - {'type', 'outboundTag', 'ip', 'port', 'network'}):
            continue
        ports = _port_ranges(rule['port']) if 'port' in rule else [None]
        protocols = [None]
        if 'network' in rule:
            names = str(rule['network']).lower().split(',')
            numbers = {'tcp': 6, 'udp': 17}
            if any(name.strip() not in numbers for name in names):
                continue
            protocols = [numbers[name.strip()] for name in names]
        elif 'port' in rule:
            protocols = [6, 17]
        for net in _rule_networks(path, rule):
            for port in ports:
                for protocol in protocols:
                    targets.add((net, port, protocol))
    return targets


def direct_networks(path):
    # Observers using only destination addresses must ignore constrained permits.
    return {net for net, port, protocol in direct_filter_targets(path)
            if port is None and protocol is None}
