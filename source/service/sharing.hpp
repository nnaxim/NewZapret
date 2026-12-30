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
inline bool ownShare(const GUID &id,SHARINGCONNECTIONTYPE role) {
    return IsEqualGUID(id,adapterGuid) && role==ICSSHARINGTYPE_PUBLIC;
}
// Never touch the private Wi-Fi interface or a different public connection.
inline HRESULT examineSharing(bool remove,bool &active,bool &pub,bool &priv){
    active=pub=priv=false;
    ComPtr<INetSharingManager> mgr;
    HRESULT created=CoCreateInstance(CLSID_NetSharingManager,nullptr,CLSCTX_INPROC_SERVER,
        IID_INetSharingManager,reinterpret_cast<void**>(&mgr.p));
    if(FAILED(created)) return created;
    if(!mgr.p) return E_NOINTERFACE;
    ComPtr<INetSharingEveryConnectionCollection> list;
    ComPtr<IUnknown> all;
    ComPtr<IEnumVARIANT> iter;
    HRESULT result=mgr->get_EnumEveryConnection(&list.p);
    if(FAILED(result)||!list.p) return FAILED(result)?result:E_NOINTERFACE;
    result=list->get__NewEnum(&all.p);
    if(FAILED(result)||!all.p) return FAILED(result)?result:E_NOINTERFACE;
    result=all->QueryInterface(IID_IEnumVARIANT,reinterpret_cast<void**>(&iter.p));
    if(FAILED(result)||!iter.p) return FAILED(result)?result:E_NOINTERFACE;
    for(;;){
        VARIANT v{}; ULONG count=0;
        HRESULT next=iter->Next(1,&v,&count);
        if(FAILED(next)) return next;
        if(next!=S_OK || !count) break;
        ComPtr<INetConnection> item;
        IUnknown *u=(v.vt==VT_UNKNOWN)?v.punkVal:((v.vt==VT_DISPATCH)?v.pdispVal:nullptr);
        if(u) u->QueryInterface(IID_INetConnection,reinterpret_cast<void**>(&item.p));
        VariantClear(&v);
        if(!item.p) continue;
        ComPtr<INetConnectionProps> props;
        if(FAILED(mgr->get_NetConnectionProps(item.p,&props.p))||!props.p) continue;
        BSTR guid=nullptr;
        if(FAILED(props->get_Guid(&guid))||!guid) continue;
        GUID id{};
        bool parsed=guid[0]=='{' && SUCCEEDED(CLSIDFromString(guid,&id));
        SysFreeString(guid);
        if(!parsed) continue;
        bool ours=IsEqualGUID(id,adapterGuid);
        if(remove && !ours) continue;
        ComPtr<INetSharingConfiguration> cfg;
        VARIANT_BOOL sharing=VARIANT_FALSE;
        SHARINGCONNECTIONTYPE role{};
        HRESULT hr=mgr->get_INetSharingConfigurationForINetConnection(item.p,&cfg.p);
        if(FAILED(hr)||!cfg.p) {if(ours) return E_FAIL;continue;}
        hr=cfg->get_SharingEnabled(&sharing);
        if(FAILED(hr)) {if(ours) return hr;continue;}
        if(sharing==VARIANT_FALSE) continue;
        hr=cfg->get_SharingConnectionType(&role);
        if(FAILED(hr)) {if(ours) return hr;continue;}
        if(ownShare(id,role)) {
            pub=true;
            if(remove) {
                hr=cfg->DisableSharing();
                if(FAILED(hr)) return hr;
                hr=cfg->get_SharingEnabled(&sharing);
                if(FAILED(hr)) return hr;
                return sharing==VARIANT_FALSE?S_OK:E_PENDING;
            }
        }
        NETCON_STATUS state=NCS_DISCONNECTED;
        if(!ours && role==ICSSHARINGTYPE_PRIVATE && SUCCEEDED(props->get_Status(&state)) && state==NCS_CONNECTED)
            priv=true;
    }
    active=pub&&priv;
    return S_OK;
}
inline HRESULT sharingState(bool cleanup,bool &active,bool &pub,bool &priv) {
    HRESULT init=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);
    if(FAILED(init)) return init;
    HRESULT result=examineSharing(cleanup,active,pub,priv);
    CoUninitialize();
    return result;
}
// Use a short-lived signal, not a persistent flag. If COM stalls or sharing is
// turned off, the forwarder automatically restores the standby route metric.
inline DWORD WINAPI monitorSharing(void *ptr){
    HANDLE signal=static_cast<HANDLE>(ptr);
    if(FAILED(CoInitializeEx(nullptr,COINIT_MULTITHREADED))) {CloseHandle(signal);return 1;}
    while(true) {
        bool active,pub,priv;
        if(SUCCEEDED(examineSharing(false,active,pub,priv)) && active) SetEvent(signal);
        Sleep(3000);
    }
}
}
