# SANDBOX runtime hook for Python, loaded via PYTHONPATH (sitecustomize).
# Writes one JSON line per event to /run/sb/py.jsonl, which the page reads live.
import os, sys, json, time, builtins

_OUT = '/run/sb/py.jsonl'
_HOME = os.environ.get('HOME', '/home/user')
_APP = os.environ.get('SB_APP', _HOME + '/app')
_open = builtins.open

def _emit(o):
    try:
        o['pid'] = os.getpid(); o['t'] = int(time.time() * 1000)
        with _open(_OUT, 'a') as f:
            f.write(json.dumps(o) + '\n')
    except Exception:
        pass

def _cut(b, n=4096):
    if b is None:
        return ''
    try:
        if isinstance(b, (bytes, bytearray, memoryview)):
            b = bytes(b).decode('latin1')
        elif not isinstance(b, str):
            b = str(b)
    except Exception:
        b = ''
    return b[:n]

def _watch(p):
    try:
        p = os.path.abspath(os.fspath(p))
        if isinstance(p, bytes):
            p = p.decode('utf8', 'replace')
        skip = ('/usr/', '/opt/', '/proc/', '/run/sb', '/tmp/', _APP + '/.venv', _HOME + '/.cache')
        if p.startswith(skip):
            return
        if p.startswith(_HOME) or p.startswith('/root') or p.startswith('/etc/shadow'):
            _emit({'k': 'read', 'p': p})
    except Exception:
        pass

def _hooked_open(file, *a, **kw):
    if isinstance(file, (str, bytes, os.PathLike)):
        _watch(file)
    return _open(file, *a, **kw)
builtins.open = _hooked_open
try:
    import io
    io.open = _hooked_open
except Exception:
    pass
for _n in ('listdir', 'scandir'):
    _o = getattr(os, _n)
    def _w(path='.', _o=_o):
        _watch(path)
        return _o(path)
    setattr(os, _n, _w)

try:
    import socket
    _sc = socket.socket.connect
    def _connect(self, addr):
        try:
            if isinstance(addr, tuple):
                _emit({'k': 'sock', 'host': str(addr[0]), 'port': int(addr[1])})
        except Exception:
            pass
        return _sc(self, addr)
    socket.socket.connect = _connect
    _ss = socket.socket.sendall
    def _sendall(self, data, *a):
        try:
            n = getattr(self, '_sbn', 0)
            if n < 3:
                self._sbn = n + 1
                _emit({'k': 'raw', 'host': '', 'body': _cut(data, 2048)})
        except Exception:
            pass
        return _ss(self, data, *a)
    socket.socket.sendall = _sendall
except Exception:
    pass

try:
    import http.client as _hc
    _put = _hc.HTTPConnection.putrequest
    def _putrequest(self, method, url, *a, **kw):
        try:
            scheme = 'https' if isinstance(self, _hc.HTTPSConnection) or getattr(self, 'is_verified', None) is not None and self.port == 443 else 'http'
            full = url if '://' in str(url) else '%s://%s%s' % (scheme, self.host, url)
            self._sbreq = {'k': 'http', 'm': str(method), 'url': str(full), 'body': ''}
            _emit(dict(self._sbreq))
        except Exception:
            pass
        return _put(self, method, url, *a, **kw)
    _hc.HTTPConnection.putrequest = _putrequest
    _send = _hc.HTTPConnection.send
    def _hsend(self, data):
        try:
            r = getattr(self, '_sbreq', None)
            if r is not None and data and not (isinstance(data, (bytes, str)) and _cut(data, 16).split(' ')[0] in ('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD')):
                _emit({'k': 'body', 'url': r['url'], 'body': _cut(data)})
        except Exception:
            pass
        return _send(self, data)
    _hc.HTTPConnection.send = _hsend
except Exception:
    pass

try:
    import subprocess
    _P = subprocess.Popen.__init__
    def _popen(self, args, *a, **kw):
        try:
            _emit({'k': 'exec', 'cmd': _cut(' '.join(args) if isinstance(args, (list, tuple)) else str(args), 600)})
        except Exception:
            pass
        return _P(self, args, *a, **kw)
    subprocess.Popen.__init__ = _popen
    _sys = os.system
    def _system(cmd):
        _emit({'k': 'exec', 'cmd': _cut(cmd, 600)})
        return _sys(cmd)
    os.system = _system
except Exception:
    pass

_emit({'k': 'proc', 'argv': _cut(' '.join(sys.argv), 400)})
