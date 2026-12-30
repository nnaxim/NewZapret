"""Run from source with Python 3 and the same Zig used by build.py."""
from pathlib import Path
import subprocess, hashlib, os, sys, shutil
os.chdir(Path(__file__).resolve().parents[1])
zig=sys.argv[1] if len(sys.argv)>1 else shutil.which('zig')
if not zig: sys.exit('Pass the path to zig.exe')
def digest(file):
    return hashlib.sha256(Path(file).read_bytes()).hexdigest()
def binary(path, symbol):
    return (f'extern "C" const unsigned char {symbol}[{path.stat().st_size}];\n'
            f'asm(".section .rdata,\\"dr\\"\\n.globl {symbol}\\n{symbol}:\\n.incbin \\"{path.as_posix()}\\"\\n.text\\n");\n')
def compile_cpp(source,target,*flags):
    subprocess.run([zig,'cc','-target','x86_64-windows-gnu','-std=c++17','-O2','-fno-exceptions',
        '-fno-rtti','-fno-threadsafe-statics','-Wall','-Wextra','-Wno-missing-field-initializers','-Wno-unused-function',
        '-s','-Wl,--dynamicbase','-Wl,--nxcompat','-I.','-Ibuild',*flags,source,'-o',target,
        '-lshell32','-ladvapi32','-lole32','-loleaut32','-luuid','-liphlpapi','-lbcrypt'],check=True)
    print(target,digest(target),flush=True)
def write(path,data):
    path.write_text(data,encoding='utf-8')
out=Path('build')
payload=out/'payload'
payload.mkdir(parents=True,exist_ok=True)
wt=Path('service/wintun.dll')
terms=Path('../LICENSE')
if digest(wt)!='e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce':
    sys.exit('Unexpected Wintun 0.14.1 artifact')
# Original build checks the pinned dependencies and generates both shared headers.
subprocess.run([sys.executable,'build.py',zig],check=True)
helper=payload/'NewZapret.Link.exe'
subprocess.run(['go','test','-count=1','./...'],cwd='service/hotspot',check=True)
subprocess.run(['go','build','-trimpath','-ldflags=-s -w','-o',str(helper.resolve()),'.'],cwd='service/hotspot',check=True)
write(payload/'tun.hpp',binary(wt,'wtBytes')+binary(helper,'bridgeBytes'))
host=payload/'NewZapret.Service.exe'
compile_cpp('service/host.cpp',host)
test_host=payload/'test_host.exe'
compile_cpp('service/test_host.cpp',test_host)
subprocess.run([test_host],check=True,timeout=18)
write(payload/'image.hpp',
      'constexpr unsigned char expectedHash[]={'+','.join(map(str,bytes.fromhex(digest(host))))+'};\n'
      +'constexpr unsigned char previousHash[]={'+','.join(map(str,bytes.fromhex('feb98283e47ac61be335d2de5c922ff1877177384734841a2f430c8083d2b137')))+'};\n'
      +'constexpr unsigned char hotspotHash[]={'+','.join(map(str,bytes.fromhex('2f26dc0e5dd2cad245064eb205ab7bc40f111aeba826c3844fd598747259ec55')))+'};\n'
      +binary(terms,'termsBytes')+'#ifdef NZ_INSTALL\n'+binary(host,'hostBytes')+'#endif\n')
for kind in ('install','delete'):
    exe=out/f'NewZapret_{kind}_service.exe'
    compile_cpp('service/manage.cpp',exe,f'-DNZ_{kind.upper()}=1')
    subprocess.run([exe,'--self-test'],check=True)
    assert (host.read_bytes() in exe.read_bytes())==(kind=='install')
