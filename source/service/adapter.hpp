#pragma once
#include "common.hpp"
#include "../runtime.hpp"
#include "payload/tun.hpp"
#include "sharing.hpp"
#include "../compat.hpp"
namespace nzsvc {

// The service owns the adapter. A job-scoped helper owns the packet session.
struct Link {
    Runtime &rt;
    wchar_t file[MAX_PATH]{},helper[MAX_PATH]{};
    bool ownsFile=false,ownsHelper=false;
    Child relay;
    Handle halt;
    HANDLE process=nullptr;
    DWORD index=0;
    HMODULE library=nullptr;
    void *adapter=nullptr;
    NET_LUID id{};
    void *(WINAPI *create)(LPCWSTR,LPCWSTR,const GUID*)=nullptr;
    void (WINAPI *destroy)(void*)=nullptr;
    void (WINAPI *luid)(void*,NET_LUID*)=nullptr;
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
#undef WINTUN
        adapter=create(alias,L"NewZapret",&adapterGuid);
        if(!adapter) return lastFailure();
        luid(adapter,&id);
        if((e=ConvertInterfaceLuidToIndex(&id,&index))) return e;
        if(swprintf(helper,MAX_PATH,L"%ls\\NewZapret.Link.exe",rt.dir)<0) return ERROR_BUFFER_OVERFLOW;
        if(!Runtime::save(helper,bridgeBytes,sizeof(bridgeBytes),ownsHelper)) return lastFailure();
        wchar_t signalName[128],cmd[320];
        auto base=wcsrchr(rt.dir,L'\\');
        if(!base) return ERROR_INVALID_NAME;
        swprintf(signalName,128,L"Local\\%ls",base+1);
        Handle signal;
        SetLastError(0);
        signal.value=CreateEventW(nullptr,FALSE,FALSE,signalName);
        if(!signal.value||GetLastError()==ERROR_ALREADY_EXISTS) return lastFailure();
        wchar_t stopName[144];
        swprintf(stopName,144,L"%ls-stop",signalName);
        SetLastError(0);
        halt.value=CreateEventW(nullptr,TRUE,FALSE,stopName);
        if(!halt.value||GetLastError()==ERROR_ALREADY_EXISTS) return lastFailure();
        swprintf(cmd,320,L"NewZapret.Link.exe --link %llu %ls",(unsigned long long)id.Value,signalName);
        if(!relay.start(helper,cmd,rt.dir)) return lastFailure();
        process=relay.process;
        HANDLE monitor=CreateThread(nullptr,0,monitorSharing,signal.value,0,nullptr);
        if(!monitor) return lastFailure();
        signal.value=nullptr;
        CloseHandle(monitor);
        return ERROR_SUCCESS;
    }
    void close() {
        if(process && halt.value){
            SetEvent(halt.value);
            WaitForSingleObject(process,8000);
        }
        relay.stop();
        if(process) {WaitForSingleObject(process,1800);process=nullptr;}
        if(ownsHelper) {rt.removeOwn(helper);ownsHelper=false;}
        if(adapter) {destroy(adapter);adapter=nullptr;}
        if(library) {FreeLibrary(library);library=nullptr;}
        if(ownsFile) {rt.removeOwn(file);ownsFile=false;}
    }
    ~Link() {close();}
};
}
