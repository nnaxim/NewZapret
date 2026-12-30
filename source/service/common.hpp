#pragma once
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <stdio.h>
#include <wchar.h>

namespace nzsvc {
constexpr wchar_t serviceName[]=L"NewZapret";
constexpr wchar_t alias[]=L"NewZapret";
constexpr wchar_t filterLock[]=L"Global\\NewZapret.Session.1";
constexpr wchar_t controlLock[]=L"Global\\NewZapret.Setup.1";
constexpr GUID adapterGuid={0x1af214d3,0x366c,0x4ab6,{0xbc,0xa0,0x7d,0xc3,0xd3,0x2d,0x51,0xd8}};

inline DWORD lastFailure() {
    DWORD e=GetLastError();
    return e?e:ERROR_GEN_FAILURE;
}
struct Handle {
    HANDLE value=nullptr;
    Handle()=default;
    Handle(const Handle&)=delete;
    Handle& operator=(const Handle&)=delete;
    ~Handle() {if(value && value!=INVALID_HANDLE_VALUE) CloseHandle(value);}
    DWORD acquire(const wchar_t* name) {
        SetLastError(0);
        value=CreateMutexW(nullptr,FALSE,name);
        if(!value) return lastFailure();
        return GetLastError()==ERROR_ALREADY_EXISTS ? ERROR_BUSY : ERROR_SUCCESS;
    }
};
inline bool matchesInterface(const MIB_IF_ROW2 &row) {
    return !_wcsicmp(row.Alias,alias) || IsEqualGUID(row.InterfaceGuid,adapterGuid);
}
// Query only. Never open, change or remove an adapter by name.
inline DWORD available() {
    PMIB_IF_TABLE2 table=nullptr;
    DWORD e=GetIfTable2(&table);
    if(e) return e;
    for(ULONG i=0;i<table->NumEntries;i++) {
        if(matchesInterface(table->Table[i])) { e=ERROR_ALREADY_EXISTS; break; }
    }
    FreeMibTable(table);
    return e;
}
inline bool isDefault(const MIB_IPFORWARD_ROW2 &route,NET_LUID id) {
    return id.Value && id.Value==route.InterfaceLuid.Value &&
        route.DestinationPrefix.PrefixLength==0;
}
inline bool ownedRoute(const MIB_IPFORWARD_ROW2 &r,NET_LUID id) {
    return isDefault(r,id) && r.NextHop.si_family==AF_INET &&
        r.NextHop.Ipv4.sin_addr.S_un.S_addr==0x02fa13c6u &&
        (r.Metric==4096 || r.Metric==1);
}
inline DWORD verifyRoute(NET_LUID id) {
    if(!id.Value) return ERROR_INVALID_DATA;
    PMIB_IPFORWARD_TABLE2 t=nullptr;
    DWORD e=GetIpForwardTable2(AF_UNSPEC,&t);
    if(e) return e;
    for(ULONG i=0;i<t->NumEntries;i++) if(isDefault(t->Table[i],id)) {
        const auto &r=t->Table[i];
        // Only our IPv4 peer 198.19.250.2 in network byte order.
        if(!ownedRoute(r,id)) { e=ERROR_BAD_NETPATH; break; }
    }
    FreeMibTable(t);
    return e;
}
inline bool up(const MIB_IF_ROW2 &row) {
    return !_wcsicmp(row.Alias,alias) && row.OperStatus==IfOperStatusUp;
}
inline DWORD checkInterface(NET_LUID id) {
    MIB_IF_ROW2 row{};
    row.InterfaceLuid=id;
    DWORD e=GetIfEntry2(&row);
    if(e) return e;
    if(!up(row)) return ERROR_NOT_READY;
    return verifyRoute(id);
}
} // namespace nzsvc
