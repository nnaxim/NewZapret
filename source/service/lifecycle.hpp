#pragma once
#include "common.hpp"
namespace nzsvc {
// The same transaction is exercised with a fake backend by both console tools.
template<class Backend> DWORD uninstall(Backend &b) {
    DWORD e=b.inspect();
    if(e) return e;
    if(!b.present) {
        // A previous uninstall may have removed the SCM entry before the link.
        if(b.hasAdapter()) {b.detachSharing();b.checkCleanup();}
        return b.removeOwnedFile();
    }
    b.detachSharing();
    if((e=b.stop())) return e;
    b.checkCleanup();
    if((e=b.erase())) return e;
    return b.removeOwnedFile();
}

template<class Backend> DWORD install(Backend &b) {
    DWORD e=b.inspect();
    if(e) return e;
    if(b.present) {
        if((e=b.verifyImage())) return e;
        if(!b.running && (e=b.preflight())) return e;
        if((e=b.start())) return e;
        return b.enable();
    }
    if((e=b.preflight())) return e;
    if((e=b.stage())) return e;
    if((e=b.create())) {
        b.rollbackError=b.removeOwnedFile();
        return e;
    }
    // Never enable automatic start until both the filter and link are up.
    e=b.start();
    if(!e) e=b.enable();
    if(!e) return 0;
    b.rollbackError=b.stop();
    if(!b.rollbackError) b.rollbackError=b.erase();
    if(!b.rollbackError) b.rollbackError=b.removeOwnedFile();
    return e;
}

struct Sim {
    bool present=false,running=false,automatic=false,image=false,foreign=false;
    DWORD fail=0,rollbackError=0,changes=0;
    DWORD inspect(){return foreign?ERROR_ACCESS_DENIED:0;}
    DWORD preflight(){return fail==1?ERROR_BUSY:0;}
    DWORD verifyImage(){return image?0:ERROR_FILE_NOT_FOUND;}
    DWORD stage(){if(fail==2 || image) return ERROR_ALREADY_EXISTS; image=true; ++changes;return 0;}
    DWORD create(){if(fail==3) return ERROR_ACCESS_DENIED; present=true; ++changes;return 0;}
    DWORD start(){if(fail==4) return ERROR_TIMEOUT; running=true;return 0;}
    DWORD enable(){if(fail==5 || !running) return ERROR_ACCESS_DENIED; automatic=true;return 0;}
    bool detached=false,checked=false,orphan=false;
    bool hasAdapter() const {return orphan;}
    void detachSharing(){detached=present||orphan;}
    void checkCleanup(){checked=detached&&!running;}
    DWORD stop(){if(fail==6) return ERROR_TIMEOUT; ++changes; running=false;return 0;}
    DWORD erase(){if(fail==7 || running) return ERROR_BUSY; ++changes; present=automatic=false;return 0;}
    DWORD removeOwnedFile(){if(foreign||present||running) return ERROR_ACCESS_DENIED; image=false;return 0;}
};
inline bool testLifecycle() {
    for(DWORD f=1;f<=5;f++){
        Sim s; s.fail=f;
        if(!install(s)||s.image||s.present||s.running||s.automatic||s.rollbackError) return false;
    }
    Sim s;
    if(uninstall(s)||install(s)||!s.image||!s.present||!s.running||!s.automatic) return false;
    if(install(s)||s.changes!=2) return false;
    s.fail=6;
    if(!uninstall(s)||!s.present||!s.image) return false;
    s.fail=7;
    if(!uninstall(s)||!s.image) return false;
    s.fail=0;
    if(uninstall(s)||!s.checked||uninstall(s)||s.present||s.image||s.running||s.automatic) return false;
    Sim stale; stale.orphan=true;
    if(uninstall(stale)||!stale.detached||!stale.checked) return false;
    Sim other; other.foreign=other.present=other.image=true;
    if(!install(other)||!uninstall(other)||other.changes||other.detached||!other.image) return false;
    MIB_IPFORWARD_ROW2 route{};
    NET_LUID target{};target.Value=10; route.InterfaceLuid.Value=11;
    if(isDefault(route,target)) return false;
    route.InterfaceLuid=target;
    if(!isDefault(route,target)) return false;
    route.NextHop.si_family=AF_INET;
    route.NextHop.Ipv4.sin_addr.S_un.S_addr=0x02fa13c6u;
    route.Metric=1;
    if(!ownedRoute(route,target)) return false;
    route.Metric=10;
    if(ownedRoute(route,target)) return false;
    route.DestinationPrefix.PrefixLength=24;
    if(isDefault(route,target)) return false;
    MIB_IF_ROW2 row{};
    wcscpy(row.Alias,L"Wi-Fi");
    if(matchesInterface(row)||up(row)) return false;
    wcscpy(row.Alias,alias);
    if(!matchesInterface(row)||up(row)) return false;
    row.OperStatus=IfOperStatusUp;
    return up(row);
}
}
