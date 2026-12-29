#pragma once
#include "common.hpp"
#include "../runtime.hpp"
#include "payload/tun.hpp"
namespace nzsvc {

// A service-lifetime link. Traffic is still processed on its real interfaces.
// Intentionally no forwarding, gateway, DNS, interface registration or route edits.
struct Link {
    Runtime &rt;
    wchar_t file[MAX_PATH]{};
    bool ownsFile=false;
    HMODULE library=nullptr;
    void *adapter=nullptr,*session=nullptr;
    NET_LUID id{};
    void *(WINAPI *create)(LPCWSTR,LPCWSTR,const GUID*)=nullptr;
    void (WINAPI *destroy)(void*)=nullptr;
    void (WINAPI *luid)(void*,NET_LUID*)=nullptr;
    void *(WINAPI *start)(void*,DWORD)=nullptr;
    void (WINAPI *end)(void*)=nullptr;
    DWORD open() {
        DWORD e=available();
        if(e) return e;
        if(swprintf(file,MAX_PATH,L"%ls\\wintun.dll",rt.dir)<0) return ERROR_BUFFER_OVERFLOW;
        if(!Runtime::save(file,wtBytes,sizeof(wtBytes),ownsFile)) return lastFailure();
        library=LoadLibraryExW(file,nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
        if(!library) return lastFailure();
#define WINTUN(member,name) member=reinterpret_cast<decltype(member)>(reinterpret_cast<void*>(GetProcAddress(library,"Wintun" #name))); if(!member) return ERROR_PROC_NOT_FOUND
        WINTUN(create,CreateAdapter);
        WINTUN(destroy,CloseAdapter);
        WINTUN(luid,GetAdapterLUID);
        WINTUN(start,StartSession);
        WINTUN(end,EndSession);
#undef WINTUN
        adapter=create(alias,L"NewZapret",&adapterGuid);
        if(!adapter) return lastFailure();
        luid(adapter,&id);
        if((e=verifyRoute(id))) return e;
        session=start(adapter,0x40000);
        if(!session) return lastFailure();
        return ERROR_SUCCESS;
    }
    void close() {
        if(session) {end(session);session=nullptr;}
        if(adapter) {destroy(adapter);adapter=nullptr;}
        if(library) {FreeLibrary(library);library=nullptr;}
        if(ownsFile) {rt.removeOwn(file);ownsFile=false;}
    }
    ~Link() {close();}
};
}
