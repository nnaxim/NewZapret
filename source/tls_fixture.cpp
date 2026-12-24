// Optional offline integration test. Receives the first TLS flight in memory.
#include "core.hpp"
using namespace nz;
extern "C" __declspec(dllexport) unsigned split(const Byte* src,unsigned length,unsigned mode,
                                               Byte* dst,unsigned* sizes) {
    if(length>16000 || mode>1) return 0;
    Byte buf[16040]{}, seg[16040]{};
    buf[0]=0x45;
    buf[9]=6;
    put16(buf+2,length+40);
    put16(buf+22,443);
    buf[32]=0x50;
    buf[33]=0x18;
    memcpy(buf+40,src,length);
    auto q=plan(buf,length+40,mode);
    unsigned total=0;
    for(unsigned i=0;i<q.count;i++) {
        unsigned n=piece(buf,q,i,seg)-q.header;
        sizes[i]=n;
        memcpy(dst+total,seg+q.header,n);
        total+=n;
    }
    return q.count;
}
