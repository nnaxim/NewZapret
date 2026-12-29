#include "common.hpp"
#include "../compat.hpp"
#include "adapter.hpp"
using namespace nzsvc;

static SERVICE_STATUS_HANDLE scm;
static HANDLE stopEvent;
static SRWLOCK statusGuard=SRWLOCK_INIT;
static DWORD current=SERVICE_START_PENDING, checkpoint=0;
static void report(DWORD state,DWORD result=0) {
    AcquireSRWLockExclusive(&statusGuard);
    if(current!=SERVICE_STOPPED && !(current==SERVICE_STOP_PENDING && state!=SERVICE_STOPPED)) {
        current=state;
        SERVICE_STATUS status{};
        status.dwServiceType=SERVICE_WIN32_OWN_PROCESS;
        status.dwCurrentState=state;
        if(state==SERVICE_RUNNING)
            status.dwControlsAccepted=SERVICE_ACCEPT_STOP|SERVICE_ACCEPT_SHUTDOWN;
        if(state==SERVICE_START_PENDING || state==SERVICE_STOP_PENDING) {
            status.dwCheckPoint=++checkpoint;
            status.dwWaitHint=state==SERVICE_START_PENDING ? 90000 : 15000;
        }
        if(state==SERVICE_STOPPED && result) {
            status.dwWin32ExitCode=ERROR_SERVICE_SPECIFIC_ERROR;
            status.dwServiceSpecificExitCode=result;
        }
        SetServiceStatus(scm,&status);
    }
    ReleaseSRWLockExclusive(&statusGuard);
}
static DWORD WINAPI control(DWORD code,DWORD,void*,void*) {
    if(code==SERVICE_CONTROL_STOP || code==SERVICE_CONTROL_SHUTDOWN) {
        report(SERVICE_STOP_PENDING);
        SetEvent(stopEvent);
        return NO_ERROR;
    }
    return code==SERVICE_CONTROL_INTERROGATE?NO_ERROR:ERROR_CALL_NOT_IMPLEMENTED;
}
static DWORD run() {
    Handle lock;
    DWORD e=lock.acquire(filterLock);
    if(e) return e;
    if(otherFilter()) return ERROR_BUSY;
    if((e=available())) return e;
    Runtime rt;
    if(!rt.init(true)) return lastFailure();
    Bundle files{rt};
    if(!files.init()) return lastFailure();
    Link link{rt};
    if((e=link.open())) return e;
    wchar_t cmd[16384];
    auto prepare=[&](bool dry){
        if(!command(cmd,dry)) return false;
        size_t used=wcslen(cmd);
        return swprintf(cmd+used,16384-used,L" --wf-raw-filter=ifIdx!=%lu",(unsigned long)link.index)>0;
    };
    {
        Child test;
        if(!prepare(true)) return ERROR_INVALID_PARAMETER;
        if(!test.start(files.exe,cmd,rt.dir)) return lastFailure();
        DWORD result=0;
        if(WaitForSingleObject(test.process,16000)!=WAIT_OBJECT_0) return ERROR_TIMEOUT;
        if(!GetExitCodeProcess(test.process,&result) || result) return ERROR_BAD_ARGUMENTS;
    }
    report(SERVICE_START_PENDING);
    // Launch the same immutable winws2 profile as manual NewZapret.
    Child worker;
    if(!prepare(false)) return ERROR_INVALID_PARAMETER;
    if(!worker.start(files.exe,cmd,rt.dir)) return lastFailure();
    if(WaitForSingleObject(worker.process,2200)!=WAIT_TIMEOUT) return ERROR_PROCESS_ABORTED;
    report(SERVICE_START_PENDING);
    HANDLE events[]={stopEvent,worker.process,link.process};
    for(int i=0;i<80;i++) {
        DWORD w=WaitForMultipleObjects(3,events,FALSE,150);
        if(w==WAIT_OBJECT_0) return 0;
        if(w!=WAIT_TIMEOUT) return ERROR_PROCESS_ABORTED;
        e=checkInterface(link.id);
        if(!e) break;
        if(e!=ERROR_NOT_READY && e!=ERROR_NOT_FOUND) return e;
    }
    if(e) return e;
    report(SERVICE_RUNNING);
    for(;;) {
        DWORD w=WaitForMultipleObjects(3,events,FALSE,10000);
        if(w==WAIT_OBJECT_0) return 0;
        if(w!=WAIT_TIMEOUT) return ERROR_PROCESS_ABORTED;
        if((e=checkInterface(link.id))) return e;
    }
}
static void WINAPI serviceMain(DWORD,LPWSTR*) {
    scm=RegisterServiceCtrlHandlerExW(serviceName,control,nullptr);
    if(!scm) return;
    report(SERVICE_START_PENDING);
    stopEvent=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    DWORD result=stopEvent?run():lastFailure();
    // All RAII resources (adapter, worker job and temporary files) are gone.
    report(SERVICE_STOPPED,result);
}
int main(int argc,char **argv) {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    if(argc!=2 || strcmp(argv[1],"--scm")) return ERROR_BAD_ARGUMENTS;
    SERVICE_TABLE_ENTRYW table[]={{const_cast<LPWSTR>(serviceName),serviceMain},{nullptr,nullptr}};
    return StartServiceCtrlDispatcherW(table)?0:(int)GetLastError();
}
