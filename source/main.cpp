#include "tests.hpp"
#include "compat.hpp"

static HANDLE stopEvent,finished;
static BOOL WINAPI onStop(DWORD kind) {
    SetEvent(stopEvent);
    if(kind!=CTRL_C_EVENT && kind!=CTRL_BREAK_EVENT) WaitForSingleObject(finished,4100);
    return TRUE;
}

static int session() {
    if(otherFilter()) {
        puts("Уже работает другой сетевой фильтр. Закройте его и запустите NewZapret снова.");
        return 2;
    }
    Runtime rt;
    if(!rt.init(true)) {
        printf("Не удалось подготовить WinDivert. Код Windows %lu.\n",GetLastError());
        return 3;
    }
    return compat(rt,stopEvent);
}

static int elevate() {
    wchar_t path[32768];
    DWORD len=GetModuleFileNameW(nullptr,path,32768);
    if(!len || len>=32768) return 1;
    SHELLEXECUTEINFOW s{sizeof(s)};
    s.fMask=SEE_MASK_NOASYNC;
    s.lpVerb=L"runas"; s.lpFile=path; s.nShow=SW_SHOWNORMAL;
    s.lpParameters=L"--auto";
    if(!ShellExecuteExW(&s)) {
        printf("Запуск отменён или недоступен. Код Windows %lu.\n",GetLastError());
        return 1;
    }
    return 0;
}
int main(int argc,char **argv) {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    setvbuf(stdout,nullptr,_IONBF,0);
    if(argc==2 && !strcmp(argv[1],"--job-test")) { Sleep(4000); return 0; }
    if(argc==2 && !strcmp(argv[1],"--license")) {
        fwrite(licenseText,1,sizeof(licenseText),stdout);
        return 0;
    }
    if(argc==2 && !strcmp(argv[1],"--self-test")) {
        Runtime rt;
        if(!rt.init(false)) {printf("Library error %lu\n",GetLastError()); return 3;}
        if(!test::run(rt)) return 4;
        if(!profilesTest() || !checkJob()) { puts("Job or profile test failed"); return 15; }
        puts("PASS  job cleanup and single-process profile configuration");
        puts("Offline test only. Driver not opened. No network access.");
        return 0;
    }
    if(argc==2 && !strcmp(argv[1],"--check-list")) {
        UINT cp=GetConsoleOutputCP();
        if(cp) SetConsoleOutputCP(CP_UTF8);
        DWORD e=sites.besideExe();
        if(e) sites.explain();
        else printf("sites.txt  |  сайты %lu  |  Discord %lu  |  видео %lu\n",sites.count[0],sites.count[1],sites.count[2]);
        if(cp) SetConsoleOutputCP(cp);
        return e?1:0;
    }
    if(argc>2 || (argc==2 && strcmp(argv[1],"--auto"))) {
        puts("NewZapret.exe [--auto | --check-list | --self-test | --license]");
        return argc==2 && !strcmp(argv[1],"--help")?0:1;
    }
    if(!admin()) return elevate();
    UINT old=GetConsoleOutputCP();
    if(old) SetConsoleOutputCP(CP_UTF8);
    puts("NewZapret 0.5.0  |  Windows x64");
    stopEvent=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    finished=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    HANDLE lock=CreateMutexW(nullptr,FALSE,L"Global\\NewZapret.Session.1");
    int code=1;
    if(!lock || GetLastError()==ERROR_ALREADY_EXISTS) puts("Не удалось запустить NewZapret. Проверьте, не работает ли он уже как служба.");
    else if(!stopEvent || !finished || !SetConsoleCtrlHandler(onStop,TRUE))
        puts("Не удалось настроить безопасную остановку.");
    else code=session();
    if(lock) CloseHandle(lock);
    if(code && stopEvent && WaitForSingleObject(stopEvent,0)==WAIT_TIMEOUT) {
        puts("Выход через 12 секунд. Ctrl+C для выхода сейчас.");
        WaitForSingleObject(stopEvent,12000);
    }
    if(old) SetConsoleOutputCP(old);
    if(finished) SetEvent(finished);
    return code;
}
