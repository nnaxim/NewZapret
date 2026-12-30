#pragma once
#include "lifecycle.hpp"
#include <sddl.h>
#include <bcrypt.h>
#include "payload/image.hpp"
#include "../sites.hpp"
#include "sharing.hpp"

namespace nzsvc {
inline bool correctHash(const unsigned char *data,DWORD size,const unsigned char* pin=expectedHash) {
    BCRYPT_ALG_HANDLE alg=nullptr;
    unsigned char hash[32]{};
    if(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0) return false;
    auto status=BCryptHash(alg,nullptr,0,const_cast<PUCHAR>(data),size,hash,sizeof(hash));
    BCryptCloseAlgorithmProvider(alg,0);
    return status>=0 && !memcmp(hash,pin,sizeof(hash));
}
struct ScHandle {
    SC_HANDLE h=nullptr;
    void close(){if(h){CloseServiceHandle(h);h=nullptr;}}
    ~ScHandle(){close();}
};
struct Paths {
    wchar_t folder[MAX_PATH]{},file[MAX_PATH]{},cmd[MAX_PATH+16]{};
    DWORD resolve(){
        wchar_t pf[MAX_PATH]{};
        DWORD bytes=sizeof(pf);
        auto err=RegGetValueW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion",
            L"ProgramFilesDir",RRF_RT_REG_SZ|RRF_SUBKEY_WOW6464KEY,nullptr,pf,&bytes);
        if(err) return err;
        if(!pf[0] || pf[1]!=L':' || pf[2]!=L'\\' || wcschr(pf,L'"') || wcslen(pf)>MAX_PATH-72)
            return ERROR_INVALID_NAME;
        swprintf(folder,MAX_PATH,L"%ls\\NewZapret-Service",pf);
        swprintf(file,MAX_PATH,L"%ls\\NewZapret.Service.exe",folder);
        swprintf(cmd,MAX_PATH+16,L"\"%ls\" --scm",file);
        return 0;
    }
    bool ours(const QUERY_SERVICE_CONFIGW &c) const {
        return c.dwServiceType==SERVICE_WIN32_OWN_PROCESS &&
            c.lpServiceStartName && !_wcsicmp(c.lpServiceStartName,L"LocalSystem") &&
            c.lpBinaryPathName && !_wcsicmp(c.lpBinaryPathName,cmd);
    }
    DWORD verify(const unsigned char* pin=expectedHash) const {
        DWORD flags=GetFileAttributesW(folder);
        if(flags==INVALID_FILE_ATTRIBUTES) return lastFailure();
        if((flags&FILE_ATTRIBUTE_REPARSE_POINT)||!(flags&FILE_ATTRIBUTE_DIRECTORY)) return ERROR_ACCESS_DENIED;
        flags=GetFileAttributesW(file);
        if(flags==INVALID_FILE_ATTRIBUTES) return lastFailure();
        if(flags&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY)) return ERROR_ACCESS_DENIED;
        Handle f;
        f.value=CreateFileW(file,GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
                            FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if(f.value==INVALID_HANDLE_VALUE) return lastFailure();
        LARGE_INTEGER size{};
        if(!GetFileSizeEx(f.value,&size)||size.QuadPart<=0||size.QuadPart>64*1024*1024) return ERROR_INVALID_DATA;
        Handle map;
        map.value=CreateFileMappingW(f.value,nullptr,PAGE_READONLY,0,0,nullptr);
        if(!map.value) return lastFailure();
        auto bytes=static_cast<const unsigned char*>(MapViewOfFile(map.value,FILE_MAP_READ,0,0,0));
        if(!bytes) return lastFailure();
        bool valid=correctHash(bytes,size.LowPart,pin);
        UnmapViewOfFile(bytes);
        return valid?0:ERROR_REVISION_MISMATCH;
    }
};
inline bool missing(DWORD e){return e==ERROR_FILE_NOT_FOUND || e==ERROR_PATH_NOT_FOUND;}
struct Backend {
    ScHandle manager,service;
    Paths path;
    bool running=false,present=false,automatic=false,registeredAtStart=false,deletionPending=false;
    DWORD rollbackError=0;
    const char* step="Проверка службы";
    DWORD knownImage() const {
        DWORD e=path.verify();
        if(e==ERROR_REVISION_MISMATCH) e=path.verify(hotspotHash);
        if(e==ERROR_REVISION_MISMATCH) e=path.verify(previousHash);
        return e;
    }
    DWORD status(SERVICE_STATUS_PROCESS &s) {
        DWORD needed=0;
        return QueryServiceStatusEx(service.h,SC_STATUS_PROCESS_INFO,(BYTE*)&s,sizeof(s),&needed)?0:lastFailure();
    }
    DWORD inspect(bool readonly=false) {
        DWORD e=path.resolve();
        if(e) return e;
        DWORD mgrAccess=SC_MANAGER_CONNECT;
        DWORD access=SERVICE_QUERY_STATUS|SERVICE_QUERY_CONFIG;
        if(!readonly) {
            access|=SERVICE_STOP|DELETE;
#ifdef NZ_INSTALL
            mgrAccess|=SC_MANAGER_CREATE_SERVICE;
            access|=SERVICE_START|SERVICE_CHANGE_CONFIG;
#endif
        }
        manager.h=OpenSCManagerW(nullptr,nullptr,mgrAccess);
        if(!manager.h) return lastFailure();
        service.h=OpenServiceW(manager.h,serviceName,access);
        if(!service.h) {
            e=lastFailure();
            return e==ERROR_SERVICE_DOES_NOT_EXIST?0:e;
        }
        alignas(QUERY_SERVICE_CONFIGW) unsigned char storage[8192];
        auto cfg=reinterpret_cast<QUERY_SERVICE_CONFIGW*>(storage);
        DWORD bytes=0;
        if(!QueryServiceConfigW(service.h,cfg,sizeof(storage),&bytes)) return lastFailure();
        if(!path.ours(*cfg)) return ERROR_DUP_NAME;
#ifdef NZ_DELETE
        if(!readonly) {
            step="Проверка владельца файла службы";
            DWORD verified=knownImage();
            if(verified && !missing(verified)) return verified;
        }
#endif
        SERVICE_STATUS_PROCESS s{};
        if((e=status(s))) return e;
        present=registeredAtStart=true;
        running=s.dwCurrentState==SERVICE_RUNNING;
        automatic=cfg->dwStartType==SERVICE_AUTO_START;
        return 0;
    }
#ifdef NZ_INSTALL
    DWORD verifyImage(){
        step="Проверка файла службы";
        DWORD e=path.verify();
        if(!e) {
            static SiteLists old;
            if((e=old.installed())) return e;
            if(old.size==sites.size && !memcmp(old.raw,sites.raw,old.size)) return 0;
            step="Обновление sites.txt";
            bool wasRunning=running;
            if((e=stop())) return e;
            e=sites.save();
            if(!e) e=start();
            if(e) {
                rollbackError=stop();
                if(!rollbackError) rollbackError=old.save();
                if(!rollbackError && wasRunning) rollbackError=start();
            }
            return e;
        }
        if(e!=ERROR_REVISION_MISMATCH) return e;
        auto previous=path.verify(hotspotHash)==0?hotspotHash:previousHash;
        if(path.verify(previous)) return e;
        puts("Обновляю установленную службу.");
        step="Обновление службы";
        if(!correctHash(hostBytes,sizeof(hostBytes))) return ERROR_INVALID_DATA;
        GUID id{};
        wchar_t nonce[42],next[MAX_PATH],prev[MAX_PATH];
        if(FAILED(CoCreateGuid(&id)) || !StringFromGUID2(id,nonce,42) ||
           swprintf(next,MAX_PATH,L"%ls\\%ls.new",path.folder,nonce)<0 ||
           swprintf(prev,MAX_PATH,L"%ls\\%ls.old",path.folder,nonce)<0)
            return ERROR_INVALID_NAME;
        HANDLE f=CreateFileW(next,GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
        if(f==INVALID_HANDLE_VALUE) return lastFailure();
        DWORD wrote=0;
        bool ok=WriteFile(f,hostBytes,sizeof(hostBytes),&wrote,nullptr) && wrote==sizeof(hostBytes) && FlushFileBuffers(f);
        CloseHandle(f);
        if(!ok){DeleteFileW(next);return ERROR_WRITE_FAULT;}
        bool wasRunning=running;
        if((e=stop())){DeleteFileW(next);return e;}
        for(int i=0;i<60;i++){
            if(ReplaceFileW(path.file,next,prev,0,nullptr,nullptr)){e=0;break;}
            e=lastFailure();
            if(e!=ERROR_SHARING_VIOLATION && e!=ERROR_ACCESS_DENIED) break;
            Sleep(100);
        }
        if(e){
            DeleteFileW(next);
            if(GetFileAttributesW(path.file)==INVALID_FILE_ATTRIBUTES)
                MoveFileExW(prev,path.file,MOVEFILE_WRITE_THROUGH);
            rollbackError=path.verify(previous);
            if(!rollbackError && wasRunning) rollbackError=start();
            return e;
        }
        e=path.verify();
        if(!e) e=sites.save();
        if(!e) e=start();
        if(!e) e=enable();
        if(!e) {
            running=true;
            automatic=true;
            if(!DeleteFileW(prev)) puts("Не удалось удалить резервный файл из защищённой папки.");
            return 0;
        }
        rollbackError=stop();
        if(!rollbackError){
            for(int i=0;i<60;i++){
                if(MoveFileExW(prev,path.file,MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)){rollbackError=0;break;}
                rollbackError=lastFailure(); Sleep(100);
            }
        }
        if(!rollbackError) rollbackError=path.verify(previous);
        if(!rollbackError && wasRunning) rollbackError=start();
        if(!rollbackError) puts("Предыдущая версия службы восстановлена.");
        return e;
    }
#endif
    DWORD preflight() {
        step="Проверка запущенных экземпляров";
        Handle check;
        DWORD e=check.acquire(filterLock);
        if(e) return e;
        step="Проверка имени сетевого адаптера";
        return available();
    }
#ifdef NZ_INSTALL
    DWORD stage() {
        step="Подготовка защищённого каталога";
        if(!correctHash(hostBytes,sizeof(hostBytes))) return ERROR_INVALID_DATA;
        PSECURITY_DESCRIPTOR sd=nullptr;
        if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(
              L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",SDDL_REVISION_1,&sd,nullptr)) return lastFailure();
        SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};
        DWORD err=CreateDirectoryW(path.folder,&sa)?0:lastFailure();
        LocalFree(sd);
        if(err) return err; // Never adopt a pre-existing directory or junction.
        step="Копирование службы";
        HANDLE f=CreateFileW(path.file,GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
        if(f==INVALID_HANDLE_VALUE) {err=lastFailure();RemoveDirectoryW(path.folder);return err;}
        DWORD count=0;
        if(!WriteFile(f,hostBytes,sizeof(hostBytes),&count,nullptr)||!FlushFileBuffers(f)) err=lastFailure();
        else if(count!=sizeof(hostBytes)) err=ERROR_WRITE_FAULT;
        CloseHandle(f);
        if(!err) err=path.verify();
        if(err) {DeleteFileW(path.file);RemoveDirectoryW(path.folder);}
        return err;
    }
    DWORD create() {
        step="Регистрация службы";
        service.h=CreateServiceW(manager.h,serviceName,L"NewZapret",
            SERVICE_QUERY_STATUS|SERVICE_START|SERVICE_STOP|SERVICE_CHANGE_CONFIG|DELETE,
            SERVICE_WIN32_OWN_PROCESS,SERVICE_DEMAND_START,SERVICE_ERROR_NORMAL,path.cmd,
            nullptr,nullptr,L"Tcpip\0BFE\0",nullptr,nullptr);
        if(!service.h) return lastFailure();
        present=true;
        wchar_t message[]=L"NewZapret — сетевой фильтр и адаптер для раздачи IPv4 через общий доступ Windows.";
        SERVICE_DESCRIPTIONW desc{message};
        ChangeServiceConfig2W(service.h,SERVICE_CONFIG_DESCRIPTION,&desc);
        return 0;
    }
    DWORD start() {
        if(!registeredAtStart) {
            step="Сохранение списка сайтов";
            DWORD err=sites.save();
            if(err) return err;
        }
        step="Запуск фильтра и адаптера";
        SERVICE_STATUS_PROCESS s{};
        DWORD e=status(s);
        if(e) return e;
        if(s.dwCurrentState==SERVICE_STOPPED && !StartServiceW(service.h,0,nullptr)) {
            e=lastFailure(); if(e!=ERROR_SERVICE_ALREADY_RUNNING) return e;
        }
        ULONGLONG until=GetTickCount64()+105000;
        do {
            if((e=status(s))) return e;
            if(s.dwCurrentState==SERVICE_RUNNING) {
                NET_LUID luid{};
                e=ConvertInterfaceAliasToLuid(alias,&luid);
                return e?e:checkInterface(luid);
            }
            if(s.dwCurrentState==SERVICE_STOPPED) {
                if(s.dwWin32ExitCode==ERROR_SERVICE_SPECIFIC_ERROR && s.dwServiceSpecificExitCode)
                    return s.dwServiceSpecificExitCode;
                return s.dwWin32ExitCode?s.dwWin32ExitCode:ERROR_SERVICE_NOT_ACTIVE;
            }
            Sleep(200);
        }while(GetTickCount64()<until);
        return ERROR_TIMEOUT;
    }
    DWORD enable() {
        step="Включение автозапуска";
        wchar_t text[]=L"NewZapret — сетевой фильтр и адаптер для раздачи IPv4 через общий доступ Windows.";
        SERVICE_DESCRIPTIONW description{text};
        ChangeServiceConfig2W(service.h,SERVICE_CONFIG_DESCRIPTION,&description);
        if(!automatic && !ChangeServiceConfigW(service.h,SERVICE_NO_CHANGE,SERVICE_AUTO_START,
                SERVICE_NO_CHANGE,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr)) return lastFailure();
        SERVICE_STATUS_PROCESS s{};
        DWORD e=status(s);
        return e?e:(s.dwCurrentState==SERVICE_RUNNING?0:ERROR_SERVICE_NOT_ACTIVE);
    }
#endif
    HRESULT sharingResult=S_OK;
    bool adapterPending=false;
    bool ourAdapter(NET_LUID &id) const {
        if(ConvertInterfaceGuidToLuid(&adapterGuid,&id)!=NO_ERROR) return false;
        MIB_IF_ROW2 row{};
        row.InterfaceLuid=id;
        return GetIfEntry2(&row)==NO_ERROR && IsEqualGUID(row.InterfaceGuid,adapterGuid) &&
               !_wcsicmp(row.Alias,alias) && !row.InterfaceAndOperStatusFlags.HardwareInterface;
    }
    bool hasAdapter() const {
        NET_LUID id{};
        return ourAdapter(id);
    }
    void detachSharing() {
        step="Отключение общего доступа NewZapret";
        bool active,pub,priv;
        sharingResult=sharingState(true,active,pub,priv);
    }
    void checkCleanup() {
        // Wintun removes the adapter created by this service on close. If
        // removal is delayed, withdraw only our exact route on that device.
        for(int pass=0;pass<40;pass++) {
            NET_LUID id{};
            if(!ourAdapter(id)) return;
            if(!pass) {
                PMIB_IPFORWARD_TABLE2 t=nullptr;
                if(!GetIpForwardTable2(AF_INET,&t)) {
                    for(ULONG i=0;i<t->NumEntries;i++) {
                        auto &r=t->Table[i];
                        if(ownedRoute(r,id)) DeleteIpForwardEntry2(&r);
                    }
                    FreeMibTable(t);
                }
            }
            Sleep(150);
        }
        adapterPending=true;
    }
    DWORD stop() {
#ifndef NZ_INSTALL
        step="Остановка службы";
#endif
        SERVICE_STATUS_PROCESS s{};
        bool requested=false;
        ULONGLONG until=GetTickCount64()+45000;
        do {
            DWORD e=status(s);
            if(e) return e;
            if(s.dwCurrentState==SERVICE_STOPPED) return 0;
            if(s.dwCurrentState==SERVICE_RUNNING && !requested) {
                SERVICE_STATUS out{};
                if(!ControlService(service.h,SERVICE_CONTROL_STOP,&out)) {
                    e=lastFailure();
                    if(e==ERROR_SERVICE_NOT_ACTIVE) return 0;
                    if(e!=ERROR_SERVICE_CANNOT_ACCEPT_CTRL) return e;
                } else requested=true;
            }
            Sleep(200);
        }while(GetTickCount64()<until);
        return ERROR_TIMEOUT;
    }
    DWORD erase() {
#ifndef NZ_INSTALL
        step="Удаление регистрации службы";
#endif
        if(!DeleteService(service.h)) return lastFailure();
        service.close();
        present=false;
        // The SCM may retain the registration while another management console
        // has it open. It is already stopped and marked for removal.
        ScHandle probe;
        probe.h=OpenServiceW(manager.h,serviceName,SERVICE_QUERY_STATUS);
        deletionPending=probe.h!=nullptr || GetLastError()!=ERROR_SERVICE_DOES_NOT_EXIST;
        return 0;
    }
    DWORD removeOwnedFile(){
#ifndef NZ_INSTALL
        step="Проверка и удаление файла службы";
#endif
        DWORD e=knownImage();
        if(!missing(e)) {
            if(e) return e;
            for(int i=0;i<40;i++) {
                if(DeleteFileW(path.file)) {e=0;break;}
                e=lastFailure();
                if(missing(e)) {e=0;break;}
                if(e!=ERROR_ACCESS_DENIED && e!=ERROR_SHARING_VIOLATION) return e;
                Sleep(100);
            }
            if(e) return e;
        } else if(!registeredAtStart) {
            // With no matching file and no original registration, own nothing.
            return 0;
        }
        if(!RemoveDirectoryW(path.folder)) {
            e=lastFailure();
            if(e==ERROR_DIR_NOT_EMPTY) {
                puts("В папке есть другие файлы. Они сохранены.");
                return 0;
            }
            if(!missing(e)) return e;
        }
        return 0;
    }
};
}
