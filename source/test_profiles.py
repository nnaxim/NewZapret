"""Offline test of the actual Lua orchestration library. No native network functions."""
from pathlib import Path
from lupa.lua54 import LuaRuntime
import re, tempfile
from pack import prepare

root = Path(__file__).resolve().parent
lua = LuaRuntime(unpack_returned_tuples=True)
lua.execute("""
NFQWS2_COMPAT_VER=6
function bitnot(a) return ~a end
function bitxor(a,b,c) return a~b~c end
function getpid() return 1 end
function gettid() return 2 end
function clock_gettime() return 3 end
function DLOG(msg) end
function DLOG_ERR(msg) error(msg) end
""")
with tempfile.TemporaryDirectory() as tmp:
    args=prepare(Path(tmp))
for t in args:
    if t.startswith('--lua-init=@'):
        f=t.split('@')[1]
        lua.execute((root/'vendor/v2'/f).read_text(encoding="utf-8"),name=f)
for t in args:
    if t.startswith('--lua-desync='):
        fn=t.split('=',1)[1].split(':')[0]
        assert lua.eval('type('+fn+')')=='function',fn
profiles=' '.join(args).split(' --new ')
assert len(profiles)==6
assert all('--hostlist=video.txt ' in profile for profile in profiles[:2])
assert '--hostlist=sites.txt' in profiles[-1] and '--hostlist=discord.txt' in profiles[-2]
assert '--filter-udp=1024-65535' in profiles[3] and '--filter-l7=discord,stun' in profiles[3]
for transport in ('tcp','udp'):
    assert '--wf-'+transport+'-out=443,1024-65535' in args
    assert '--filter-'+transport+'=443,1024-65535' in args
assert '--lua-desync=drop' not in ' '.join(profiles[1:])
assert not any('--ipset' in t or '--wf-tcp-in=' in t for t in args)
for profile in profiles[-2:]:
    numbers=[int(n) for n in re.findall(r':strategy=(\d+)',profile)]
    assert numbers==list(range(1,len(numbers)+1))
    assert ':fails=2:time=60:retrans=2:maxseq=16384' in profile
lua.execute("""
-- Drive the library with generated retransmission events. Replace only the
-- native data source and the actual packet output with test doubles.
VERDICT_PASS=0
function pos_get(d,_) return d.pos end
function is_retransmission(d) return d.repeat_packet end
function plan_instance_execute(d,verdict,instance) return tonumber(instance.arg.strategy) end
local function run(host,key,kind)
    local d={arg={key=key,reqhost=true,fails='2',time='60',retrans='2',maxseq='16384'},
        track={hostname=host,lua_state={}},pos=kind=='success' and 17000 or 1,
        dis={tcp={},payload='test'},outgoing=true,repeat_packet=kind=='fail'}
    local function step()
        d.plan={}
        for i=1,(key=='discord' and 4 or 3) do
            d.plan[i]={arg={strategy=tostring(i)}}
        end
        return circular({},d)
    end
    step()
    local x=step()
    assert(step()==x,'same connection counted twice')
    return x
end
local host='gateway.discord.gg'
assert(run(host,'discord','fail')==1)
assert(run(host,'discord','success')==1)
assert(run(host,'discord','fail')==1)
assert(run(host,'discord','fail')==2)
assert(run('discord.com','discord','normal')==1)
assert(run('www.youtube.com','youtube','normal')==1)
assert(run(host,'discord','normal')==2)
for i=3,5 do
   run(host,'discord','fail')
   assert(run(host,'discord','fail')==((i-1)%4)+1)
end
""")
print('PASS 5 Lua modules, 6 profiles, isolated hosts, success reset, duplicate failure, rotation')
