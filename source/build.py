from pathlib import Path
import hashlib, os, shutil, subprocess, sys
root = Path(__file__).resolve().parent
os.chdir(root)
zig = sys.argv[1] if len(sys.argv) > 1 else shutil.which('zig')
if not zig:
    sys.exit('Pass the path to zig.exe (tested with 0.14.1)')
out = root / 'build'
out.mkdir(exist_ok=True)
from pack import prepare
prepare(out)
pins = {
    'windivert.h': '5017a1768c1592fd664c0c2d3d2d30f81fad4ab98d322b1914c6f0a33fcacdf9',
    'WinDivert.dll': 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2',
    'WinDivert64.sys': '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2',
    'LICENSE': '14a0cb5214d536e4fdae6aa3f5696f981eeda106cd026e9794bba489ee79d628'
}
with (out/'embedded.hpp').open('w',encoding='ascii') as f:
    for name,key in zip(pins, ('','library','driver','licenseText')):
        b=(root/'vendor'/name).read_bytes()
        if hashlib.sha256(b).hexdigest()!=pins[name]:
            sys.exit('Mismatched WinDivert 2.2.2-A file: '+name)
        if key:
            f.write('static const unsigned char '+key+'[]={\n')
            for i in range(0,len(b),64):
                f.write(','.join(map(str,b[i:i+64]))+',\n')
            f.write('};\n')
exe=out/'NewZapret.exe'
subprocess.run([zig,'cc','-target','x86_64-windows-gnu','-std=c++17','-O2','-fno-exceptions',
    '-fno-rtti','-fno-threadsafe-statics','-Wall','-Wextra','-Wno-missing-field-initializers','-s','-Wl,--dynamicbase',
    '-Wl,--nxcompat','main.cpp','-o',str(exe),'-lshell32','-ladvapi32','-lole32','-lwinhttp'],check=True)
subprocess.run([str(exe),'--self-test'],check=True)
print(hashlib.sha256(exe.read_bytes()).hexdigest(),exe)
