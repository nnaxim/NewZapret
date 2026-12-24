#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

namespace nz {
using Byte = unsigned char;
inline unsigned read16(const Byte *x) { return x[0]*256u+x[1]; }
inline uint32_t read32(const Byte *x) { return (read16(x)<<16)|read16(x+2); }
inline void put16(Byte *x, unsigned v) { x[0]=Byte(v>>8); x[1]=Byte(v); }
inline void put32(Byte *x, uint32_t v) { put16(x,v>>16); put16(x+2,v); }

enum Target { Other, YouTube, Discord };
struct Name { Target target=Other; unsigned offset=0, size=0; };
inline Target service(const Byte *host, unsigned n) {
    if (!n || n>253) return Other;
    char h[254];
    unsigned label=0;
    for (unsigned i=0;i<n;++i) {
        char c=char(host[i]);
        if(c>='A'&&c<='Z') c+='a'-'A';
        if (c=='.') {
            if (!label || h[i-1]=='-') return Other;
            label=0;
        } else {
            if (!(c>='a'&&c<='z') && !(c>='0'&&c<='9') && !(c=='-' && label)) return Other;
            if (++label>63) return Other;
        }
        h[i]=c;
    }
    if (!label || h[n-1]=='-') return Other;
    h[n]=0;
    static constexpr struct { const char *suffix; Target t; } domains[]={
        {"youtube.com",YouTube},{"youtu.be",YouTube},{"youtube-nocookie.com",YouTube},
        {"googlevideo.com",YouTube},{"ytimg.com",YouTube},{"youtubei.googleapis.com",YouTube},
        {"youtube.googleapis.com",YouTube},{"yt3.ggpht.com",YouTube},{"yt4.ggpht.com",YouTube},
        {"discord.com",Discord},{"discord.gg",Discord},{"discordapp.com",Discord},
        {"discordapp.net",Discord},{"discord.media",Discord},{"discordcdn.com",Discord},
        {"discordstatus.com",Discord},{"discord.gift",Discord}
    };
    for (auto &d: domains) {
        unsigned k=(unsigned)strlen(d.suffix);
        if(n>=k && (n==k || h[n-k-1]=='.') && !memcmp(h+n-k,d.suffix,k)) return d.t;
    }
    return Other;
}

// Accept a partial first TLS record only if the entire host_name is present.
// No stream buffering. Malformed or unrecognised data takes the original path.
inline Name parse(const Byte *p, unsigned n) {
    if(n<44 || p[0]!=22 || p[1]!=3 || p[2]>3 || p[5]!=1 || p[9]!=3) return {};
    unsigned record=5+read16(p+3);
    unsigned end=9+(unsigned(p[6])<<16)+read16(p+7);
    if(record>16389 || end>record || end<44 || p[43]>32) return {};
    if(n>end) n=end;
    unsigned i=44+p[43];
    if(i+2>n) return {};
    unsigned suites=read16(p+i);
    if(!suites || suites%2) return {};
    i+=2+suites;
    if(i>=n || p[i]==0) return {};
    i+=1+p[i];
    if(i+2>n || i+2+read16(p+i)!=end) return {};
    i+=2;
    while(i+4<=n) {
        unsigned kind=read16(p+i), len=read16(p+i+2);
        i+=4;
        if(i+len>n) return {};
        if(kind==0) {
            if(len<6 || read16(p+i)!=len-2 || p[i+2]!=0 || read16(p+i+3)!=len-5) return {};
            i+=5;
            return {service(p+i,len-5),i,len-5};
        }
        i+=len;
    }
    return {};
}

struct Plan {
    unsigned ip=0, header=0, payload=0, count=0, ends[3]={};
    Target target=Other;
};
inline Plan plan(const Byte *p,unsigned n,unsigned variant) {
    if(n<40 || n>65535) return {};
    unsigned ip=0;
    if (p[0]==0x45 && p[9]==6 && read16(p+2)==n && !(read16(p+6)&0x3fff)) ip=20;
    else if ((p[0]>>4)==6 && n>=60 && p[6]==6 && read16(p+4)+40==n) ip=40;
    else return {};
    const Byte *t=p+ip;
    unsigned h=ip+(t[12]>>4)*4;
    unsigned port=read16(t+2);
    if (port!=443 && port!=8443 && port!=2053 && port!=2083 && port!=2087 && port!=2096) return {};
    if(h<ip+20 || h>=n || (t[13]&0x37)!=0x10) return {};
    Name s=parse(p+h,n-h);
    if(s.target==Other || (port!=443 && s.target!=Discord)) return {};
    Plan q{ip,h,n-h};
    q.target=s.target;
    if(variant==1) {
        q.ends[q.count++]=1;
        q.ends[q.count++]=s.offset+1;
    } else {
        q.ends[q.count++]=s.offset+s.size/2;
    }
    q.ends[q.count++]=q.payload;
    return q;
}

// All pieces carry original, adjacent bytes. No sequence overlap or synthetic data.
inline unsigned piece(const Byte *p, const Plan &q, unsigned k, Byte *out) {
    if(k>=q.count) return 0;
    unsigned from=k?q.ends[k-1]:0, len=q.ends[k]-from, total=q.header+len;
    memcpy(out,p,q.header);
    memcpy(out+q.header,p+q.header+from,len);
    if(q.ip==20) {
        put16(out+2,total);
        put16(out+4,read16(p+4)+k);
        put16(out+10,0);
    } else put16(out+4,total-40);
    Byte *t=out+q.ip;
    put32(t+4,read32(t+4)+from);
    if(k+1<q.count) t[13]&=0xf7; // PSH on last piece
    if(k) t[13]&=0x7f; // CWR on first piece
    put16(t+16,0);
    return total;
}
} // namespace nz
