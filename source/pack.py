"""Build the file table from pinned local dependencies. No downloads or command shell."""
from pathlib import Path
import hashlib, json, re

def prepare(out):
    vendor=Path('vendor/v2')
    pins=json.loads((vendor/'hashes.json').read_text())
    pins['cygwin1.dll']='103104a52e5293ce418944725df19e2bf81ad9269b9a120d71d39028e821499b'
    names=list(pins)
    headers=[]
    entries=[]
    for i,(name,digest) in enumerate(pins.items()):
        assert re.fullmatch('[a-zA-Z0-9._-]+',name)
        source=(vendor.parent if name=='cygwin1.dll' else vendor)/name
        data=source.read_bytes()
        if hashlib.sha256(data).hexdigest()!=digest:
            raise ValueError(f'Component mismatch: {source}')
        headers.append(f'extern "C" const unsigned char asset{i}[{len(data)}];\n'
                       f'asm(".section .rdata,\\"dr\\"\\n.globl asset{i}\\nasset{i}:\\n.incbin \\"{source.as_posix()}\\"\\n.text\\n");')
        entries.append(f'{{L"{name}",asset{i},sizeof(asset{i})}}')
    for path,header,symbol in [('../sites.txt','defaults.hpp','defaultSites'),('../LICENSE','terms.hpp','licenseText')]:
        data=Path(path).read_bytes()
        if path.endswith('LICENSE'):
            for title in ('WinDivert', 'WINTUN-LICENSE', 'Flowseal', 'zapret2', 'LuaJIT', 'gvisor.dev-gvisor-LICENSE'):
                if ('===== '+title+' =====').encode() not in data:
                    raise ValueError('Missing terms for '+title)
        elif not 0 < len(data) <= 65536:
            raise ValueError('Invalid sites.txt size')
        (out/header).write_text('#pragma once\nstatic const unsigned char '+symbol+'[]={'+','.join(map(str,data))+'};\n')
    args=[]
    for line in Path('profiles.txt').read_text(encoding='utf8').splitlines():
        if not line or line.startswith('#'): continue
        token=line
        if not re.fullmatch(r'--[a-z0-9-]+(?:=[a-zA-Z0-9.,_:=@+-]+)?',token):
            raise ValueError('Invalid argument: '+token)
        if '@' in token and token.split('@')[1] not in names:
            raise ValueError('Missing asset: '+token)
        args.append(token)
    cmd=' '.join(args)
    if len(cmd)>15000: raise ValueError('command too long')
    (out/'bundle.hpp').write_text('\n'.join(headers)+'\nstatic const Asset assets[]={'+',\n'.join(entries)+'};\n'
        'static constexpr wchar_t options[]=L"'+cmd+'";\n')
    return args
