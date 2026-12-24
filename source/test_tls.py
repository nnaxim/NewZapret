"""Two TLS endpoints connected by MemoryBIO. Nothing leaves the process."""
import ctypes as c
from pathlib import Path
import ssl, subprocess, sys, tempfile
root=Path(__file__).resolve().parent
dll=c.CDLL(str(root/'build'/'fixture.dll'))
dll.split.argtypes=[c.c_char_p,c.c_uint,c.c_uint,c.c_void_p,c.POINTER(c.c_uint)]
dll.split.restype=c.c_uint

def handshake(v,mode,cert,key):
    s=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    s.load_cert_chain(cert,key)
    client=ssl.create_default_context(cafile=str(cert))
    client.minimum_version=client.maximum_version=v
    ci,co,si,so=[ssl.MemoryBIO() for _ in range(4)]
    a=client.wrap_bio(ci,co,server_hostname='www.youtube.com')
    b=s.wrap_bio(si,so,server_side=True)
    def step(p):
        try: p.do_handshake()
        except ssl.SSLWantReadError: pass
    step(a)
    first=co.read()
    out=c.create_string_buffer(len(first))
    sizes=(c.c_uint*3)()
    assert dll.split(first,len(first),mode,out,sizes)==mode+2
    assert out.raw==first and sum(sizes)==len(first)
    offset=0
    for length in sizes[:mode+2]:
        si.write(out.raw[offset:offset+length])
        offset+=length
        step(b)
    for _ in range(12):
        if so.pending: ci.write(so.read())
        step(a)
        if co.pending: si.write(co.read())
        step(b)
        if a.version() and b.version(): break
    assert a.version() and a.version()==b.version()
    a.write(b'NewZapret test')
    si.write(co.read())
    assert b.read()==b'NewZapret test'
    print('PASS offline',a.version(),'mode',mode+1)

with tempfile.TemporaryDirectory() as tmp:
    cert,key=Path(tmp)/'cert.pem',Path(tmp)/'key.pem'
    subprocess.run([sys.argv[1] if len(sys.argv)>1 else 'openssl','req','-x509','-newkey','rsa:2048',
       '-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=NewZapret offline test',
       '-addext','subjectAltName=DNS:www.youtube.com'],check=True,stderr=subprocess.PIPE)
    for v in (ssl.TLSVersion.TLSv1_2,ssl.TLSVersion.TLSv1_3):
        for mode in range(2): handshake(v,mode,cert,key)
