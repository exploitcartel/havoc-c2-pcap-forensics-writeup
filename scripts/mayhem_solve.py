#!/usr/bin/env python3
"""
Mayhem solver.
Pure Python standard library plus the 'cryptography' package for AES-CTR.
No Wireshark needed: it reads the pcapng, rebuilds TCP streams, and decrypts the
Havoc command and control traffic with the key and initialization vector that the
agent sends in clear text during registration.

Usage:  python3 mayhem_solve.py traffic.pcapng <step>
Steps:  flows | ps1 | exe | init | keyiv | meta | tasks | whoami | ipconfig | flag | persist | files | csv | timeline
"""
import sys, struct, re, hashlib, datetime, collections, ipaddress
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# ---------- pcapng parsing ----------
def blocks(path):
    data = open(path, 'rb').read(); i = 0
    while i < len(data):
        btype, blen = struct.unpack_from('<II', data, i)
        yield btype, data[i + 8:i + blen - 4]
        i += blen

def packets(path):
    n = 0
    for btype, body in blocks(path):
        if btype == 6:  # Enhanced Packet Block
            _, th, tl, cap, _ = struct.unpack_from('<IIIII', body, 0)
            n += 1
            yield n, ((th << 32) | tl) / 1e6, body[20:20 + cap]

def parse_frame(fr):
    if len(fr) < 14: return None
    et = struct.unpack('>H', fr[12:14])[0]; p = fr[14:]
    r = {'et': et}
    if et == 0x0800:
        ihl = (p[0] & 15) * 4; total = struct.unpack('>H', p[2:4])[0]
        r['proto'] = p[9]; r['src'] = '.'.join(map(str, p[12:16])); r['dst'] = '.'.join(map(str, p[16:20]))
        pl = p[ihl:total]  # total length removes Ethernet padding bytes
    else:
        return r
    if r['proto'] == 6 and len(pl) >= 20:
        sp, dp, seq = struct.unpack('>HHI', pl[:8]); off = (pl[12] >> 4) * 4
        r.update(sp=sp, dp=dp, seq=seq, flags=pl[13], data=pl[off:])
    return r

def utc(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime('%Y-%m-%d %I:%M:%S %p UTC')

def load_streams(path):
    """Return {(endpointA, endpointB): [(packet_no, ts, src_endpoint, seq, payload), ...]}"""
    streams = collections.defaultdict(list)
    for n, ts, fr in packets(path):
        r = parse_frame(fr)
        if r and r.get('proto') == 6 and r.get('data'):
            key = tuple(sorted([(r['src'], r['sp']), (r['dst'], r['dp'])]))
            streams[key].append((n, ts, (r['src'], r['sp']), r['seq'], r['data']))
    return streams

def reassemble(pkts, src):
    seen = {}
    for n, ts, s, seq, data in pkts:
        if s == src: seen.setdefault(seq, data)
    return b''.join(seen[q] for q in sorted(seen))

def split_http(buf):
    out = []; i = 0
    while i < len(buf):
        j = buf.index(b'\r\n\r\n', i)
        head = buf[i:j].decode('latin1')
        m = re.search(r'Content-Length: (\d+)', head)
        n = int(m.group(1)) if m else 0
        out.append((head, buf[j + 4:j + 4 + n])); i = j + 4 + n
    return out

# ---------- Havoc decryption ----------
def aes_ctr(key, iv, data):
    return Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor().update(data)

def hexdump(b, width=16, base=0):
    lines = []
    for o in range(0, len(b), width):
        c = b[o:o + width]
        lines.append('%08x  %-47s  %s' % (base + o, ' '.join('%02x' % x for x in c),
                     ''.join(chr(x) if 32 <= x < 127 else '.' for x in c)))
    return '\n'.join(lines)

def load_all(path):
    st = load_streams(path)
    c2 = [k for k in st if ('10.0.2.37', 80) in k][0]
    client = ('10.0.2.38', c2[0][1] if c2[0][0] == '10.0.2.38' else c2[1][1])
    server = ('10.0.2.37', 80)
    reqs = split_http(reassemble(st[c2], client))
    rsps = split_http(reassemble(st[c2], server))
    post_ts = [ts for (n, ts, s, seq, d) in st[c2] if d.startswith(b'POST')]
    init = reqs[0][1]
    key, iv = init[20:52], init[52:68]
    return st, c2, reqs, rsps, post_ts, key, iv

def main():
    path, step = sys.argv[1], sys.argv[2]
    st, c2, reqs, rsps, post_ts, key, iv = load_all(path)

    if step == 'flows':
        print('Conversations (TCP streams with payload):')
        print('%-34s %-8s %-27s %s' % ('Endpoints', 'Packets', 'First packet', 'Last packet'))
        for k, v in st.items():
            print('%-34s %-8d %-27s %s' % ('%s:%d <-> %s:%d' % (k[0] + k[1]), len(v), utc(v[0][1]), utc(v[-1][1])))
    elif step == 'ps1':
        k = [k for k in st if k[0][1] == 1337 and any(d.startswith(b'GET /install.ps1') for _, _, _, _, d in st[k])][0]
        srv = reassemble(st[k], ('10.0.2.37', 1337)).decode('latin1')
        print(reassemble(st[k], [x for x in k if x[1] != 1337][0]).decode())
        print(srv)
    elif step == 'exe':
        ks = [k for k in st if k[0][1] == 1337 or k[1][1] == 1337]
        for k in ks:
            cl = [x for x in k if x[1] != 1337][0]
            req = reassemble(st[k], cl).split(b'\r\n')[0].decode()
            if 'notepad' in req:
                resp = reassemble(st[k], ('10.0.2.37', 1337))
                if resp.startswith(b'HTTP'):
                    head, body = resp.split(b'\r\n\r\n', 1)
                    print(head.decode()); print()
                    open(sys.argv[3] if len(sys.argv) > 3 else 'notepad_dropper.bin', 'wb').write(body)
                    print('body length :', len(body)); print('MZ header   :', body[:2])
                    print('md5         :', hashlib.md5(body).hexdigest())
                    print('sha256      :', hashlib.sha256(body).hexdigest())
                    break
    elif step == 'init':
        print('Registration request, %d bytes (first 96 shown)' % len(reqs[0][1])); print()
        print(hexdump(reqs[0][1][:96]))
        h = struct.unpack('>IIIII', reqs[0][1][:20])
        print('\nHeader fields (big endian):')
        print('  packet size : 0x%08x (%d)' % (h[0], h[0]))
        print('  magic       : 0x%08x' % h[1])
        print('  agent id    : 0x%08x' % h[2])
        print('  command id  : %d (0x%x)  <- DEMON_INIT registration' % (h[3], h[3]))
        print('  request id  : %d' % h[4])
    elif step == 'keyiv':
        print('Offsets inside the registration body (after the 20 byte header)\n')
        print('AES-256 key (32 bytes) :', key.hex())
        print('AES counter IV (16 b)  :', iv.hex())
        print('Encrypted metadata     : %d bytes' % len(reqs[0][1][68:]))
    elif step == 'meta':
        d = aes_ctr(key, iv, reqs[0][1][68:])
        print('Decrypted registration metadata:\n'); print(hexdump(d[:160]))
        print()
        def rd(o):
            n = struct.unpack('>I', d[o:o + 4])[0]; return d[o + 4:o + 4 + n], o + 4 + n
        agent = struct.unpack('>I', d[:4])[0]; o = 4
        host, o = rd(o); user, o = rd(o); dom, o = rd(o); ip, o = rd(o); proc, o = rd(o)
        print('Agent id   : 0x%08x' % agent); print('Hostname   :', host.rstrip(b'\0').decode())
        print('User       :', user.rstrip(b'\0').decode()); print('Domain     :', dom.rstrip(b'\0').decode())
        print('Internal IP:', ip.rstrip(b'\0').decode()); print('Process    :', proc.decode('utf-16le', 'ignore').rstrip('\0'))
    elif step == 'tasks':
        print('%-4s %-26s %s' % ('#', 'Time (capture clock)', 'Operator task decrypted from the server response'))
        for i, (h, rs) in enumerate(rsps):
            if len(rs) > 12:
                d = aes_ctr(key, iv, rs[12:])
                s = d[8:].decode('latin1').replace('\x00', '')
                prog = re.search(r'[A-Za-z]:\\.*?\.exe', s).group(0)
                arg = s.split(prog, 1)[1]
                arg = re.sub(r'^[^\w/]*', '', arg) if False else arg[1:] if arg and not arg[0].isalnum() and arg[0] != '/' else arg
                print('%-4d %-26s %s %s' % (i, utc(post_ts[i]), prog, arg.lstrip('\x08\x18\x60\x56\x3c\x48\x66\x2c')))
    elif step in ('whoami', 'ipconfig', 'flag', 'persist', 'files', 'csv'):
        want = {'whoami': 10, 'ipconfig': 17, 'flag': 30, 'files': 77, 'csv': 83}
        if step == 'persist':
            for i in (39, 57):
                d = aes_ctr(key, iv, reqs[i][1][20:]); print('Agent output %d: %s' % (i, d[16:].decode('latin1').strip()))
            return
        i = want[step]
        d = aes_ctr(key, iv, reqs[i][1][20:])
        txt = d[16:].decode('latin1')
        if step == 'whoami':
            txt = txt[txt.index('UserName'):]; print('\n'.join(txt.splitlines()[:14]))
        else:
            print(re.sub(r'[\x00-\x08\x0e-\x1f\x7f-\xff]+', '', txt))
    elif step == 'timeline':
        for i in (0, 10, 16, 23, 29, 38, 56, 70, 76, 82): print(i, utc(post_ts[i]))

main()
