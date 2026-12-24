#pragma once
#include "runtime.hpp"
#include "core.hpp"
using namespace nz;

// Only the beginning of outbound TLS client handshakes, never the download.
static const char filter[]=
    "outbound and !loopback and !impostor and tcp and tcp.Ack and !tcp.Syn and !tcp.Fin and !tcp.Rst "
    "and (tcp.DstPort == 443 or tcp.DstPort == 8443 or tcp.DstPort == 2053 or "
    "tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096) "
    "and tcp.PayloadLength >= 44 and tcp.Payload[0] == 22 and tcp.Payload[1] == 3 and tcp.Payload[5] == 1";

struct Engine {
    Runtime &api;
    HANDLE handle=INVALID_HANDLE_VALUE;
    volatile LONG stopping=0, failed=0, selected[3]{}, counts[3]{}, fallback=0;
    Byte input[WINDIVERT_MTU_MAX], output[3][WINDIVERT_MTU_MAX];
    explicit Engine(Runtime &rt):api(rt) {}
    DWORD sendOne(const Byte *buf,UINT size,const WINDIVERT_ADDRESS &addr) {
        UINT sent=0;
        if(!api.send(handle,buf,size,&sent,&addr)) {
            DWORD err=GetLastError();
            return err?err:ERROR_WRITE_FAULT;
        }
        return sent==size?ERROR_SUCCESS:ERROR_WRITE_FAULT;
    }
    DWORD forward(UINT n, WINDIVERT_ADDRESS addr) {
        Plan q=plan(input,n,0);
        if(!q.count || InterlockedCompareExchange(&stopping,0,0)) return sendOne(input,n,addr);
        LONG variant=InterlockedCompareExchange(&selected[q.target],0,0);
        if(variant==1) q=plan(input,n,1);
        WINDIVERT_ADDRESS addrs[3]{};
        UINT sizes[3]{};
        for(unsigned k=0;k<q.count;k++) {
            addrs[k]=addr;
            sizes[k]=piece(input,q,k,output[k]);
            if(!api.checksums(output[k],sizes[k],&addrs[k],0)) {
                InterlockedIncrement(&fallback);
                return sendOne(input,n,addr);
            }
        }
        for(unsigned k=0;k<q.count;k++) {
            DWORD error=sendOne(output[k],sizes[k],addrs[k]);
            if(error) {
                // In the event of a partial send the TCP stack accepts identical
                // retransmitted bytes. Abort filtering immediately afterwards.
                InterlockedIncrement(&fallback);
                sendOne(input,n,addr);
                return error;
            }
        }
        InterlockedIncrement(&counts[q.target]);
        return ERROR_SUCCESS;
    }
    static DWORD WINAPI run(void *context) {
        Engine &e=*static_cast<Engine*>(context);
        for(;;) {
            WINDIVERT_ADDRESS addr{};
            UINT n=0;
            if(!e.api.recv(e.handle,e.input,sizeof(e.input),&n,&addr)) {
                DWORD err=GetLastError();
                if(err==ERROR_NO_DATA && InterlockedCompareExchange(&e.stopping,0,0)) return 0;
                InterlockedExchange(&e.failed,(LONG)(err?err:ERROR_READ_FAULT));
                return 1;
            }
            DWORD err=e.forward(n,addr);
            if(err) {
                InterlockedExchange(&e.failed,(LONG)err);
                return 1;
            }
        }
    }
};
