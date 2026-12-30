#include "backend.hpp"
#include <shellapi.h>
using namespace nzsvc;
static bool elevated(){
    Handle h;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&h.value)) return false;
    TOKEN_ELEVATION t{};
    DWORD n=0;
    return GetTokenInformation(h.value,TokenElevation,&t,sizeof(t),&n) && t.TokenIsElevated;
}
static DWORD requestElevation(){
    wchar_t file[32768];
    DWORD size=GetModuleFileNameW(nullptr,file,32768);
    if(!size||size>=32768) return ERROR_INVALID_NAME;
    SHELLEXECUTEINFOW sh{sizeof(sh)};
    sh.fMask=SEE_MASK_NOASYNC|SEE_MASK_NOCLOSEPROCESS;
    sh.lpVerb=L"runas";
    sh.lpFile=file;
    sh.lpParameters=L"--elevated";
    sh.nShow=SW_SHOWNORMAL;
    if(!ShellExecuteExW(&sh)) return lastFailure();
    if(!sh.hProcess) return ERROR_INVALID_HANDLE;
    WaitForSingleObject(sh.hProcess,INFINITE);
    DWORD code=1;
    GetExitCodeProcess(sh.hProcess,&code);
    CloseHandle(sh.hProcess);
    return code;
}
static HANDLE completed;
static BOOL WINAPI waitOnExit(DWORD c) {
    if(c==CTRL_CLOSE_EVENT||c==CTRL_LOGOFF_EVENT||c==CTRL_SHUTDOWN_EVENT)
        WaitForSingleObject(completed,4000);
    return TRUE;
}
static void explain(const char* stage,DWORD e) {
    printf("%s. Код Windows %lu.\n",stage,e);
    if(e==ERROR_BUSY) puts("Закройте обычный NewZapret, другие сетевые фильтры и повторные установщики.");
    if(e==ERROR_ALREADY_EXISTS || e==ERROR_DUP_NAME)
        puts("Имя службы, адаптера или каталога уже занято. Чужие объекты не заменяются.");
    if(e==ERROR_REVISION_MISMATCH)
        puts("Контрольная сумма отличается. Нужен установщик или удаление из соответствующей сборки.");
    if(e==ERROR_SERVICE_MARKED_FOR_DELETE)
        puts("Закройте консоль управления службами. Windows завершит удаление после закрытия открытых дескрипторов.");
    if(e==ERROR_PROCESS_ABORTED || e==ERROR_BAD_ARGUMENTS)
        puts("Ошибка запуска winws2. Проверьте обычный запуск NewZapret и журнал Windows.");
    if(e==ERROR_ACCESS_DENIED || e==ERROR_VIRUS_INFECTED || e==ERROR_INVALID_IMAGE_HASH)
        puts("Доступ запрещён или компонент отклонён Windows. Не отключайте защиту.");
}
static int runSetup() {
    Backend b;
    Handle setup;
    DWORD e=setup.acquire(controlLock);
    if(e) {explain("Блокировка установки",e);return 1;}
#ifdef NZ_INSTALL
    puts("NewZapret   |   Установка службы Windows");
    puts("Проверяю запуск фильтра и служебного адаптера. Дождитесь завершения.");
    if(sites.besideExe()) {sites.explain();return 1;}
    e=install(b);
#else
    puts("NewZapret   |   Удаление службы Windows");
    puts("Отключаю общий доступ NewZapret и останавливаю службу. Дождитесь завершения.");
    e=uninstall(b);
#endif
    if(e) {
        explain(b.step,e);
        if(b.rollbackError) explain("Откат не завершён, повторите удаление",b.rollbackError);
        return 1;
    }
#ifdef NZ_INSTALL
    puts("Служба NewZapret работает. Автозапуск включён.");
    puts("Для раздачи Wi-Fi откройте «Мобильный хот-спот» и выберите NewZapret как источник интернета.");
#else
    if(FAILED(b.sharingResult)) {
        printf("Windows не подтвердила отключение общего доступа (0x%08lX). Проверьте вкладку «Доступ» в ncpa.cpl.\n",(DWORD)b.sharingResult);
    }
    if(b.adapterPending) {
        puts("Служба остановлена, но Windows ещё видит адаптер NewZapret. Выключите хот-спот и перезагрузите компьютер.");
        return 1;
    }
    if(b.deletionPending) puts("Служба остановлена и помечена для удаления. Закройте окно «Службы».");
    else puts("Служба NewZapret удалена. При необходимости можно запускать NewZapret.exe вручную.");
    puts("Если раздача Wi-Fi ещё нужна, выберите Ethernet или Wi-Fi в параметрах хот-спота.");
#endif
    return 0;
}
static int checkOnly() {
    Backend b;
    DWORD e=b.inspect(true);
    if(e){explain("Проверка службы без изменений",e);return 1;}
    printf("Служба NewZapret — %s. Автозапуск %s.\n",b.present?(b.running?"работает":"остановлена"):"не установлена",
        b.automatic?"включён":"выключен");
    NET_LUID id{};
    e=ConvertInterfaceGuidToLuid(&adapterGuid,&id);
    if(e) puts("Адаптер NewZapret не найден.");
    else {
        e=checkInterface(id);
        puts(e?"Проверьте адаптер NewZapret и его маршруты.":"Адаптер NewZapret включён.");
        PMIB_IPFORWARD_TABLE2 t=nullptr;
        if(!GetIpForwardTable2(AF_INET,&t)){
            DWORD metric=0;
            bool split=false;
            for(ULONG i=0;i<t->NumEntries;i++) {
                const auto &row=t->Table[i];
                if(ownedRoute(row,id)) metric=row.Metric;
                if(row.InterfaceLuid.Value!=id.Value && row.DestinationPrefix.PrefixLength==1) {
                    MIB_IPINTERFACE_ROW iface{};
                    iface.Family=AF_INET;
                    iface.InterfaceLuid=row.InterfaceLuid;
                    if(!GetIpInterfaceEntry(&iface) && iface.Connected) split=true;
                }
            }
            if(split) puts("Раздача приостановлена. Другое подключение заняло маршруты /1. Проверьте, не включён ли VPN.");
            else if(metric==1) puts("Раздача через NewZapret активна.");
            else if(metric==4096) puts("Ожидание. Выберите NewZapret в настройках хот-спота и подключите устройство.");
            else puts("Нет маршрута через NewZapret. Проверьте интернет на ПК и другие подключения.");
            FreeMibTable(t);
        }
        bool active=false,pub=false,priv=false;
        HRESULT hr=sharingState(false,active,pub,priv);
        if(SUCCEEDED(hr)) {
            printf("Общий доступ NewZapret %s. Внутреннее подключение %s.\n",pub?"включён":"выключен",priv?"активно":"не найдено");
        } else printf("Не удалось прочитать состояние общего доступа (0x%08lX). Проверьте вкладку «Доступ» в ncpa.cpl.\n",(DWORD)hr);
        if(!b.present) return 1;
    }
    return (b.present && (!b.running || !b.automatic || e))?1:0;
}
static bool offline(){
    Paths p;
    GUID otherId{};
    if(!ownShare(adapterGuid,ICSSHARINGTYPE_PUBLIC)||ownShare(adapterGuid,ICSSHARINGTYPE_PRIVATE)||
       ownShare(otherId,ICSSHARINGTYPE_PUBLIC)) return false;
    if(!testSites() || !testLifecycle() || p.resolve()) return false;
    QUERY_SERVICE_CONFIGW c{};
    c.lpBinaryPathName=p.cmd;
    wchar_t account[]=L"LocalSystem",other[]=L"\"C:\\other.exe\" --scm";
    c.lpServiceStartName=account;c.dwServiceType=SERVICE_WIN32_OWN_PROCESS;
    if(!p.ours(c)) return false;
    c.lpBinaryPathName=other;
    if(p.ours(c)) return false;
    c.lpBinaryPathName=p.cmd;c.dwServiceType=SERVICE_KERNEL_DRIVER;
    if(p.ours(c)) return false;
#ifdef NZ_INSTALL
    if(!correctHash(hostBytes,sizeof(hostBytes))) return false;
#endif
    return !correctHash(termsBytes,sizeof(termsBytes));
}
int main(int argc,char **argv) {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    setvbuf(stdout,nullptr,_IONBF,0);
    if(argc==2 && !strcmp(argv[1],"--self-test")) {
        if(!offline()) {puts("FAIL offline"); return 1;}
        puts("PASS simulated lifecycle, rollback, ownership, interface, route and payload checks. No system changes.");
        return 0;
    }
    if(argc==2 && !strcmp(argv[1],"--license")) {
        fwrite(termsBytes,1,sizeof(termsBytes),stdout);return 0;
    }
    bool adminChild=argc==2 && !strcmp(argv[1],"--elevated");
    bool check=argc==2 && !strcmp(argv[1],"--check");
    if(argc!=1 && !adminChild && !check) {
        puts("NewZapret service tool: double-click to apply, or use --check, --self-test, --license.");
        return argc==2 && !strcmp(argv[1],"--help")?0:1;
    }
    UINT old=GetConsoleOutputCP();
    if(old) SetConsoleOutputCP(CP_UTF8);
    int status=1;
    if(check) status=checkOnly();
    else if(!elevated()) {
        DWORD rc=adminChild?ERROR_ACCESS_DENIED:requestElevation();
        if(rc>1) explain("Запуск от администратора отменён или недоступен",rc);
        status=rc?1:0;
    } else {
        completed=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        if(completed) SetConsoleCtrlHandler(waitOnExit,TRUE);
        status=runSetup();
        if(completed) {
            SetEvent(completed);
            SetConsoleCtrlHandler(waitOnExit,FALSE);
        }
        Sleep(status?14000:6500);
    }
    if(old) SetConsoleOutputCP(old);
    return status;
}
