#pragma once
#include "runtime.hpp"
#include "sites.hpp"
struct Asset { const wchar_t* name; const unsigned char* bytes; DWORD size; };
#include "build/bundle.hpp"

struct Child {
    HANDLE job=nullptr,process=nullptr;
    bool start(const wchar_t* exe,wchar_t* cmd,const wchar_t* cwd) {
        job=CreateJobObjectW(nullptr,nullptr);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};
        lim.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if(!job || !SetInformationJobObject(job,JobObjectExtendedLimitInformation,&lim,sizeof(lim))) return false;
        STARTUPINFOW si{sizeof(si)};
        PROCESS_INFORMATION pi{};
        if(!CreateProcessW(exe,cmd,nullptr,nullptr,FALSE,CREATE_SUSPENDED|CREATE_NEW_PROCESS_GROUP,
                           nullptr,cwd,&si,&pi)) return false;
        process=pi.hProcess;
        bool ok=AssignProcessToJobObject(job,process) && ResumeThread(pi.hThread)!=DWORD(-1);
        DWORD err=GetLastError();
        if(!ok) TerminateProcess(process,1);
        CloseHandle(pi.hThread);
        SetLastError(err);
        return ok;
    }
    void stop() {
        if(job) { CloseHandle(job); job=nullptr; }
    }
    ~Child() {
        stop();
        if(process) { WaitForSingleObject(process,1200); CloseHandle(process); }
    }
};
static bool checkJob() {
    wchar_t exe[32768],cmd[64]=L"NewZapret.exe --job-test";
    Child c;
    if(!GetModuleFileNameW(nullptr,exe,32768) || !c.start(exe,cmd,nullptr)) return false;
    if(WaitForSingleObject(c.process,100)!=WAIT_TIMEOUT) return false;
    c.stop();
    return WaitForSingleObject(c.process,2000)==WAIT_OBJECT_0;
}
struct Bundle {
    Runtime &rt;
    static constexpr unsigned count=sizeof(assets)/sizeof(assets[0]);
    wchar_t filenames[count][MAX_PATH]{};
    bool owned[count]{};
    const wchar_t *exe=nullptr;
    wchar_t lists[3][MAX_PATH]{};
    bool saved[3]{};
    bool init(bool service=false) {
        DWORD e=service?sites.installed():sites.besideExe();
        if(e) { if(!service) sites.explain(); SetLastError(e);return false; }
        for(unsigned i=0;i<3;i++) {
            if(swprintf(lists[i],MAX_PATH,L"%ls\\%ls",rt.dir,sites.files[i])<0 ||
               !Runtime::save(lists[i],(const unsigned char*)sites.names[i],sites.used[i],saved[i])) return false;
        }
        for(unsigned i=0;i<count;i++) {
            const Asset &asset=assets[i];
            if(swprintf(filenames[i],MAX_PATH,L"%ls\\%ls",rt.dir,asset.name)<0 ||
               !Runtime::save(filenames[i],asset.bytes,asset.size,owned[i])) return false;
            if(!wcscmp(asset.name,L"winws2.exe")) exe=filenames[i];
        }
        return exe!=nullptr;
    }
    ~Bundle(){
        for(unsigned i=0;i<count;i++) if(owned[i]) rt.removeOwn(filenames[i]);
        for(unsigned i=0;i<3;i++) if(saved[i]) rt.removeOwn(lists[i]);
    }
};
static bool command(wchar_t *buf,bool dry) {
    return swprintf(buf,16384,L"winws2.exe %ls%ls",dry?L"--dry-run ":L"",options)>0;
}
static bool profilesTest() {
    wchar_t buf[16384];
    if(!command(buf,true) || !wcsstr(buf,L"--dry-run ") || !command(buf,false) || wcsstr(buf,L"--dry-run ")) return false;
    const wchar_t* required[]={L"--lua-init=@zapret-auto.lua",L"--name=GooglevideoWS",L"--name=DiscordVoice",
            L"--wf-tcp-out=443,1024-65535", L"--wf-udp-out=443,1024-65535", L"--hostlist=sites.txt",
            L"--lua-desync=circular:key=discord:", L"--lua-desync=circular:key=youtube:"};
    for(auto marker:required) if(!wcsstr(buf,marker)) return false;
    for(const auto& a:assets) if(!a.size || wcspbrk(a.name,L"\\/:") || wcsstr(a.name,L"..")) return false;
    return testSites() && !wcsstr(buf,L"--ipset=") && !wcsstr(buf,L"--wf-udp-out=1-65535");
}
static int compat(Runtime &rt,HANDLE stop) {
    Bundle files{rt};
    if(!files.init()) { printf("Ошибка подготовки winws2 %lu\n",GetLastError()); return 9; }
    for(int dry=1;dry>=0;--dry) {
        if(WaitForSingleObject(stop,0)!=WAIT_TIMEOUT) return 0;
        wchar_t cmd[16384];
        Child child;
        if(!command(cmd,dry!=0) || !child.start(files.exe,cmd,rt.dir)) {
            printf("Ошибка запуска winws2 %lu. Проверьте сообщения Windows.\n",GetLastError());
            return 10;
        }
        HANDLE handles[]={stop,child.process};
        DWORD event=WaitForMultipleObjects(2,handles,FALSE,dry?15000:1800);
        if(event==WAIT_OBJECT_0) return 0;
        if(dry) {
            DWORD code=0;
            if(event!=WAIT_OBJECT_0+1 || !GetExitCodeProcess(child.process,&code) || code) {
                puts("Проверка параметров winws2 не пройдена. Фильтр не запущен.");
                return 11;
            }
            continue;
        }
        if(event==WAIT_TIMEOUT) {
            puts("NewZapret работает. Можно открывать сайты и приложения.");
            puts("Оставьте это окно открытым. Для остановки нажмите Ctrl+C.");
            event=WaitForMultipleObjects(2,handles,FALSE,INFINITE);
            if(event==WAIT_OBJECT_0) return 0;
        }
        DWORD code=0;
        GetExitCodeProcess(child.process,&code);
        printf("winws2 завершился, код %lu. Проверьте сообщения выше.\n",code);
        return 12;
    }
    return 0;
}
