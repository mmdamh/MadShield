#!/usr/bin/env python3
"""CPU cost of the two MASQUE cores on a loopback stand-in edge (native/bench/edge).

usage: load.py <edge> <masque2> [sing-box]
For each variant: a fresh edge, a fresh core, then UDP datagrams of 1200 bytes through the core's SOCKS5 port at fixed
rates (and as fast as possible), counting echoes and the core process's CPU time and voluntary context switches.
"""
import base64, glob, hashlib, json, os, socket, struct, subprocess, sys, tempfile, threading, time

EDGE, OWN = sys.argv[1], sys.argv[2]
SB = sys.argv[3] if len(sys.argv) > 3 else None
SOCKS = 18231
RATES = [150, 1000, 4000, 0]
PKT = b'\0\0\0\x01' + socket.inet_aton('93.184.216.34') + struct.pack('>H', 9999) + b'x' * 1200


def cpu(pid):
    f = open(f'/proc/{pid}/stat').read().rsplit(')', 1)[1].split()
    return (int(f[11]) + int(f[12])) / os.sysconf('SC_CLK_TCK')


def switches(pid):
    n = 0
    for f in glob.glob(f'/proc/{pid}/task/*/status'):
        for line in open(f):
            if line.startswith('voluntary_ctxt'):
                n += int(line.split()[1])
    return n


def associate():
    c = socket.create_connection(('127.0.0.1', SOCKS), timeout=5)
    c.sendall(b'\x05\x01\x00')
    c.recv(2)
    c.sendall(b'\x05\x03\x00\x01\0\0\0\0\0\0')
    r = c.recv(10)
    if len(r) < 10 or r[1] != 0:
        c.close()
        raise OSError('associate refused')
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    u.settimeout(0.3)
    return c, u, ('127.0.0.1', struct.unpack('>H', r[8:10])[0])


def ready(proc):
    end = time.monotonic() + 30
    while time.monotonic() < end and proc.poll() is None:
        try:
            c, u, relay = associate()
            u.sendto(PKT, relay)
            u.recv(2048)
            return c, u, relay
        except OSError:
            time.sleep(0.2)
    return None


def run(name, kind, env_extra):
    edge = subprocess.Popen([EDGE, '4443'], stdout=subprocess.PIPE, text=True)
    peer = edge.stdout.readline().strip().split('=', 1)[1]
    priv = edge.stdout.readline().strip().split('=', 1)[1]
    own = {"socks": f"127.0.0.1:{SOCKS}", "private_key": priv, "peer_public_key": peer, "endpoints": ["127.0.0.1:4443"],
           "endpoint_mode": "custom", "family": "v4", "transport": "h3", "addr4": "172.16.0.2", "addr6": "",
           "dns": ["1.1.1.1"], "mtu": 1280}
    log = tempfile.NamedTemporaryFile('w+', delete=False)
    env = dict(os.environ, **env_extra)
    if kind == 'own':
        p = subprocess.Popen([OWN], stdin=subprocess.PIPE, stdout=log, stderr=log, text=True, env=env)
        p.stdin.write(json.dumps(own) + "\n")
        p.stdin.flush()
    else:
        ident = json.loads(subprocess.run([OWN, '--identity'], input=json.dumps(own) + "\n", capture_output=True,
                                          text=True, check=True).stdout)
        cfg = {
            "log": {"level": "warn"},
            "dns": {"servers": [{"type": "udp", "tag": "d", "server": "1.1.1.1", "detour": "proxy"}], "final": "d"},
            "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": SOCKS}],
            "endpoints": [{
                "type": "masque-client", "tag": "proxy", "server": "127.0.0.1", "server_port": 4443,
                "protocol": "cf-connect-ip", "path": "/", "headers": {"Host": "cloudflareaccess.com"}, "version": 3,
                "disable_version_fallback": True,
                "tls": {"enabled": True, "server_name": "localhost", "certificate_public_key_sha256": ident["pins"],
                        "client_certificate": [ident["cert"]], "client_key": [ident["key"]]},
                "address": ["172.16.0.2/32"], "mtu": 1280, "keep_alive_period": "20s"}],
            "route": {"final": "proxy"},
        }
        p = subprocess.Popen([SB, 'run', '-c', 'stdin', '--disable-color'], stdin=subprocess.PIPE, stdout=log,
                             stderr=log, text=True, env=env)
        p.stdin.write(json.dumps(cfg))
        p.stdin.close()
    try:
        assoc = ready(p)
        if assoc is None:
            print(f"{name}: did not come up", flush=True)
            log.seek(0)
            print(log.read()[-3000:], flush=True)
            return
        c, u, relay = assoc
        got, stop = [0], [False]

        def receive():
            while not stop[0]:
                try:
                    u.recv(2048)
                    got[0] += 1
                except socket.timeout:
                    pass
                except OSError:
                    break

        t = threading.Thread(target=receive, daemon=True)
        t.start()
        for rate in RATES:
            secs = 10.0 if rate else 5.0
            time.sleep(1.0)
            got[0] = 0
            c0, s0, t0, sent = cpu(p.pid), switches(p.pid), time.monotonic(), 0
            while True:
                now = time.monotonic() - t0
                if now >= secs:
                    break
                if rate and sent >= int(now * rate):
                    time.sleep(max(0.0, (sent + 1) / rate - now))
                    continue
                u.sendto(PKT, relay)
                sent += 1
            time.sleep(0.3)
            dt = time.monotonic() - t0
            used, sw = cpu(p.pid) - c0, switches(p.pid) - s0
            print(f"{name:18} rate={rate or 'max':>5} sent={sent:8} echoed={got[0]:8} cpu={100 * used / dt:6.1f}% "
                  f"switches/s={sw / dt:7.0f} Mbps={got[0] * 1200 * 8 / secs / 1e6:7.1f}", flush=True)
        stop[0] = True
        t.join()
        c.close()
        u.close()
    finally:
        p.kill()
        p.wait()
        edge.kill()
        edge.wait()


def go(procs, gogc):
    return {"GOMAXPROCS": str(procs), "GOGC": str(gogc), "GOMEMLIMIT": "640MiB"}


variants = [("own", "own", {"MASQUE2_IDLE_TICK_MS": "1000"})]
if SB:
    variants += [("sb procs=2 gc=200", "sb", go(2, 200)), ("sb procs=1 gc=200", "sb", go(1, 200)),
                 ("sb procs=2 gc=100", "sb", go(2, 100)), ("sb procs=2 gc=400", "sb", go(2, 400))]
for round_ in (1, 2):
    print(f"--- round {round_}", flush=True)
    for v in variants:
        run(*v)
