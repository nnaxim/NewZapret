#pragma once
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <shellapi.h>
#include <sddl.h>
#include <objbase.h>
#include <winhttp.h>
#include <stdio.h>
#include <wchar.h>
#include <tlhelp32.h>
#include "vendor/windivert.h"
#include "build/embedded.hpp"

struct Runtime {
    wchar_t dir[MAX_PATH]{}, dll[MAX_PATH]{}, sys[MAX_PATH]{};
    bool elevated=false, ownDir=false, ownDll=false, ownSys=false;
    HMODULE module=nullptr;
#define PROC(member,name) decltype(&WinDivert##name) member=nullptr
    PROC(open,Open); PROC(close,Close); PROC(shutdown,Shutdown);
    PROC(recv,Recv); PROC(send,Send); PROC(checksums,HelperCalcChecksums);
    PROC(compile,HelperCompileFilter); PROC(eval,HelperEvalFilter);
#undef PROC

    static bool save(const wchar_t *path,const unsigned char *data,DWORD size,bool &owned) {
        HANDLE f=CreateFileW(path,GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
        if(f==INVALID_HANDLE_VALUE) return false;
        owned=true;
        DWORD bytes=0;
        bool ok=WriteFile(f,data,size,&bytes,nullptr) && bytes==size;
        CloseHandle(f);
        return ok;
    }
    bool init(bool live) {
        elevated=live;
        wchar_t base[MAX_PATH]{}, id[42]{};
        GUID guid{};
        if(FAILED(CoCreateGuid(&guid)) || !StringFromGUID2(guid,id,42)) return false;
        UINT n=live? GetSystemWindowsDirectoryW(base,MAX_PATH):GetTempPathW(MAX_PATH,base);
        if(!n || n>MAX_PATH-85) return false;
        swprintf(dir,MAX_PATH,L"%ls%lsNewZapret-%ls",base,live?L"\\Temp\\":L"",id);
        swprintf(dll,MAX_PATH,L"%ls\\WinDivert.dll",dir);
        swprintf(sys,MAX_PATH,L"%ls\\WinDivert64.sys",dir);
        // Never load libraries or drivers next to the executable. Fresh directory,
        // restricted to SYSTEM and elevated administrators during a live session.
        PSECURITY_DESCRIPTOR sd=nullptr;
        if(live && !ConvertStringSecurityDescriptorToSecurityDescriptorW(
              L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",SDDL_REVISION_1,&sd,nullptr)) return false;
        SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};
        ownDir=CreateDirectoryW(dir,live?&sa:nullptr)!=FALSE;
        DWORD err=GetLastError();
        if(sd) LocalFree(sd);
        if(!ownDir) { SetLastError(err); return false; }
        if(!save(dll,library,sizeof(library),ownDll)) return false;
        if(live && !save(sys,driver,sizeof(driver),ownSys)) return false;
        module=LoadLibraryExW(dll,nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
        if(!module) return false;
#define LOAD(member,name) if(!(member=reinterpret_cast<decltype(member)>(reinterpret_cast<void*>(GetProcAddress(module,"WinDivert" #name))))) return false
        LOAD(open,Open); LOAD(close,Close); LOAD(shutdown,Shutdown); LOAD(recv,Recv);
        LOAD(send,Send); LOAD(checksums,HelperCalcChecksums); LOAD(compile,HelperCompileFilter);
        LOAD(eval,HelperEvalFilter);
#undef LOAD
        return true;
    }
    void removeOwn(const wchar_t *path,bool folder=false) {
        if((folder?RemoveDirectoryW(path):DeleteFileW(path)) || GetLastError()==ERROR_FILE_NOT_FOUND) return;
        if(elevated && MoveFileExW(path,nullptr,MOVEFILE_DELAY_UNTIL_REBOOT))
            printf("Временный файл или папка будет удалён при перезагрузке.\n");
        else fprintf(stderr,"Не удалось убрать временный объект (%lu).\n",GetLastError());
    }
    ~Runtime() {
        if(module) FreeLibrary(module);
        if(ownDll) removeOwn(dll);
        if(ownSys) removeOwn(sys);
        if(ownDir) removeOwn(dir,true);
    }
};
static bool admin() {
    HANDLE token;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token)) return false;
    TOKEN_ELEVATION elevation{};
    DWORD len=0;
    BOOL ok=GetTokenInformation(token,TokenElevation,&elevation,sizeof(elevation),&len);
    CloseHandle(token);
    return ok && elevation.TokenIsElevated;
}
static bool otherFilter() {
    HANDLE snap=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    if(snap==INVALID_HANDLE_VALUE) return true;
    PROCESSENTRY32W pe{sizeof(pe)};
    bool busy=false;
    if(!Process32FirstW(snap,&pe)) busy=true;
    else do {
        if(!_wcsicmp(pe.szExeFile,L"winws.exe") || !_wcsicmp(pe.szExeFile,L"winws2.exe") ||
           !_wcsicmp(pe.szExeFile,L"goodbyedpi.exe") || !_wcsicmp(pe.szExeFile,L"Rill.exe")) {
            busy=true;
            break;
        }
    } while(Process32NextW(snap,&pe));
    CloseHandle(snap);
    return busy;
}
