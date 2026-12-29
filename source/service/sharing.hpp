#pragma once
#include "common.hpp"
#include <netcon.h>
#include <objbase.h>
#include <oleauto.h>

namespace nzsvc {
template<class T> struct ComPtr {
    T *p=nullptr;
    ~ComPtr(){ if(p) p->Release(); }
    T* operator->() const { return p; }
};
inline bool selectedForSharing(){
    // Read the user's existing ICS selection. Never enable or disable ICS here.
    ComPtr<INetSharingManager> mgr;
    if(FAILED(CoCreateInstance(CLSID_NetSharingManager,nullptr,CLSCTX_INPROC_SERVER,
        IID_INetSharingManager,reinterpret_cast<void**>(&mgr.p)))) return false;
    ComPtr<INetSharingEveryConnectionCollection> list;
    ComPtr<IUnknown> all;
    ComPtr<IEnumVARIANT> iter;
    if(FAILED(mgr->get_EnumEveryConnection(&list.p))||!list.p||
       FAILED(list->get__NewEnum(&all.p))||!all.p||
       FAILED(all->QueryInterface(IID_IEnumVARIANT,reinterpret_cast<void**>(&iter.p)))||!iter.p) return false;
    bool pub=false,priv=false;
    for(;;){
        VARIANT v{}; ULONG count=0;
        if(iter->Next(1,&v,&count)!=S_OK || !count) break;
        ComPtr<INetConnection> item;
        IUnknown *u=(v.vt==VT_UNKNOWN)?v.punkVal:((v.vt==VT_DISPATCH)?v.pdispVal:nullptr);
        if(u) u->QueryInterface(IID_INetConnection,reinterpret_cast<void**>(&item.p));
        VariantClear(&v);
        if(!item.p) continue;
        ComPtr<INetSharingConfiguration> cfg;
        VARIANT_BOOL sharing=VARIANT_FALSE;
        SHARINGCONNECTIONTYPE role{};
        if(FAILED(mgr->get_INetSharingConfigurationForINetConnection(item.p,&cfg.p))||!cfg.p||
           FAILED(cfg->get_SharingEnabled(&sharing))||sharing==VARIANT_FALSE||
           FAILED(cfg->get_SharingConnectionType(&role))) continue;
        ComPtr<INetConnectionProps> props;
        if(FAILED(mgr->get_NetConnectionProps(item.p,&props.p))||!props.p) continue;
        BSTR name=nullptr;
        if(FAILED(props->get_Name(&name))||!name) continue;
        bool ours=!_wcsicmp(name,alias);
        SysFreeString(name);
        if(ours && role==ICSSHARINGTYPE_PUBLIC) pub=true;
        NETCON_STATUS state=NCS_DISCONNECTED;
        if(!ours && role==ICSSHARINGTYPE_PRIVATE && SUCCEEDED(props->get_Status(&state)) && state==NCS_CONNECTED)
            priv=true;
    }
    return pub&&priv;
}
// Use a short-lived signal, not a persistent flag. If COM stalls or sharing is
// turned off, the forwarder automatically restores the standby route metric.
inline DWORD WINAPI monitorSharing(void *ptr){
    HANDLE signal=static_cast<HANDLE>(ptr);
    if(FAILED(CoInitializeEx(nullptr,COINIT_MULTITHREADED))) {CloseHandle(signal);return 1;}
    while(true) {
        if(selectedForSharing()) SetEvent(signal);
        Sleep(3000);
    }
}
}
