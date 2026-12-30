#pragma once
#include "engine.hpp"

namespace test {
static Byte packet[4096], part[4096], joined[4096];
static unsigned fixture(const char *domain,bool v6,unsigned port=443) {
    memset(packet,0,sizeof(packet));
    unsigned h=v6?40:20, size=(unsigned)strlen(domain);
    if(v6) {
        packet[0]=0x60; packet[6]=6; packet[7]=64;
        packet[8]=packet[24]=0x20; packet[23]=1; packet[39]=2;
    } else {
        packet[0]=0x45; packet[8]=64; packet[9]=6; packet[6]=0x40;
        packet[12]=192; packet[15]=1; packet[16]=203; packet[19]=2;
    }
    Byte *t=packet+h;
    put16(t,51000); put16(t+2,port); put32(t+4,0xfffffff0);
    t[12]=0x80; t[13]=0x18; put16(t+14,4096); t[20]=t[21]=1;
    t[22]=8; t[23]=10;
    Byte *p=t+32;
    unsigned n=61+size+68;
    p[0]=22; p[1]=3; p[2]=1; put16(p+3,n-5); p[5]=1; put16(p+7,n-9);
    p[9]=p[10]=3;
    put16(p+44,2); put16(p+46,0x1301); p[48]=1;
    put16(p+50,n-52); put16(p+54,5+size); put16(p+56,3+size);
    put16(p+59,size); memcpy(p+61,domain,size);
    put16(p+61+size,21); put16(p+63+size,64);
    n+=h+32;
    if(v6) put16(packet+4,n-40); else put16(packet+2,n);
    return n;
}
#define CHECK(x) do { if(!(x)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); return false; } } while(0)
static unsigned sent,failAt,originals,expected;
static BOOL fakeSend(HANDLE,const void *p,UINT n,UINT *out,const WINDIVERT_ADDRESS *) {
    ++sent;
    if(sent==failAt) { SetLastError(ERROR_WRITE_FAULT); return FALSE; }
    if(n==expected && memcmp(packet,p,n)==0) ++originals;
    *out=n;
    return TRUE;
}
static BOOL fakeRecv(HANDLE,void *p,UINT cap,UINT *n,WINDIVERT_ADDRESS *a) {
    if(sent || cap<expected) { SetLastError(ERROR_NO_DATA); return FALSE; }
    memcpy(p,packet,expected);
    *n=expected;
    a->Outbound=1;
    return TRUE;
}
static bool simulate(Runtime &rt) {
    Runtime fake;
    fake.send=fakeSend;
    fake.recv=fakeRecv;
    fake.checksums=rt.checksums;
    Engine engine(fake);
    WINDIVERT_ADDRESS addr{};
    addr.Outbound=1;
    expected=fixture("www.youtube.com",false);
    memcpy(engine.input,packet,expected);
    sent=originals=failAt=0;
    CHECK(!engine.forward(expected,addr));
    CHECK(sent==2 && !originals && engine.counts[YouTube]==1);
    sent=originals=0;
    failAt=2;
    CHECK(Engine::run(&engine)==1);
    CHECK(sent==3 && originals==1 && engine.failed==ERROR_WRITE_FAULT && engine.fallback==1);
    sent=originals=failAt=0;
    engine.failed=0;
    engine.stopping=1;
    CHECK(Engine::run(&engine)==0);
    CHECK(sent==1 && originals==1 && !engine.failed);
    sent=originals=0;
    engine.stopping=0;
    expected=fixture("example.org",false);
    memcpy(engine.input,packet,expected);
    CHECK(!engine.forward(expected,addr));
    CHECK(sent==1 && originals==1);
    return true;
}
static bool run(Runtime &rt,bool verbose=true) {
    const char *description=nullptr;
    unsigned pos=0;
    if(!rt.compile(filter,WINDIVERT_LAYER_NETWORK,nullptr,0,&description,&pos)) {
        fprintf(stderr,"Filter %u: %s\n",pos,description?description:"unknown");
        return false;
    }
    WINDIVERT_ADDRESS a{};
    a.Outbound=1;
    a.Layer=WINDIVERT_LAYER_NETWORK;
    for(int v=0;v<=1;v++) {
        a.IPv6=v;
        for(unsigned mode=0;mode<2;mode++) {
            const char* positive[]={"www.youTube.com","r3.sn-123.googlevideo.com","gateway.discord.gg","cdn.discordapp.com"};
            for(const auto domain:positive) {
                unsigned n=fixture(domain,v);
                CHECK(rt.eval(filter,packet,n,&a));
                Plan q=plan(packet,n,mode);
                CHECK(q.count==mode+2);
                unsigned filled=0;
                for(unsigned k=0;k<q.count;k++) {
                    unsigned m=piece(packet,q,k,part);
                    CHECK(m>q.header && m<n);
                    CHECK(rt.checksums(part,m,&a,0));
                    CHECK(read32(part+q.ip+4)==0xfffffff0u+filled);
                    CHECK(read16(part+(v?4:2))==m-(v?40:0));
                    CHECK(bool(part[q.ip+13]&8)==(k+1==q.count));
                    CHECK(!memcmp(part+q.ip+20,packet+q.ip+20,12));
                    memcpy(joined+filled,part+q.header,m-q.header);
                    filled+=m-q.header;
                }
                CHECK(filled==q.payload && memcmp(joined,packet+q.header,q.payload)==0);
                for(unsigned cut=0;cut<q.header+61+strlen(domain);cut++)
                    CHECK(plan(packet,cut,mode).count==0);
                CHECK(parse(packet+q.header,q.payload-50).target!=Other);
                a.Outbound=0; CHECK(!rt.eval(filter,packet,n,&a)); a.Outbound=1;
                a.Loopback=1; CHECK(!rt.eval(filter,packet,n,&a)); a.Loopback=0;
                packet[q.header]=23; CHECK(!rt.eval(filter,packet,n,&a));
            }
        }
        const char* negative[]={"notyoutube.com","discord.com.example.org","other.org","..youtube.com","youtube.com.",""};
        for(const auto d:negative) {
            unsigned n=fixture(d,v);
            CHECK(!plan(packet,n,0).count);
        }
        unsigned n=fixture("discord.com",v,80);
        CHECK(!rt.eval(filter,packet,n,&a) && !plan(packet,n,0).count);
        n=fixture("discord.media",v,8443); CHECK(plan(packet,n,0).target==Discord);
        const unsigned ports[]={1023,1024,65535};
        for(unsigned port : ports) {
            n=fixture("youtube.com",v,port);
            CHECK(bool(rt.eval(filter,packet,n,&a))==(port>=1024));
            CHECK(bool(plan(packet,n,0).count)==(port>=1024));
        }
        n=fixture("youtube.com",v);
        packet[(v?40:20)+13]|=2;
        CHECK(!plan(packet,n,0).count);
    }
    CHECK(simulate(rt));
    if(verbose) puts("PASS  untouched third-party traffic | partial send failure | shutdown queue drain (simulated)");
    if(verbose) puts("PASS  WinDivert filter | IPv4 + IPv6 | two modes | byte-exact TCP reassembly | exclusions");
    return true;
}
#undef CHECK
}
