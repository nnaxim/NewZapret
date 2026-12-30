// Same run() and stop handler as the SCM executable. Replace the driver,
// operations on real interfaces and the worker with memory-only test doubles.
#include "common.hpp"
#include "../compat.hpp"
#include "adapter.hpp"
using namespace nzsvc;
static int scenario,workers,links,hits,started;
static bool everRunning=false;
struct FakeRuntime {const wchar_t *dir=L"mock";bool init(bool live){return live;}};
struct FakeBundle {
    FakeRuntime &rt;
    const wchar_t* exe=L"mock";
    bool init(bool service){return service;}
};
static HANDLE mockProcess;
struct FakeChild {
    HANDLE process=nullptr;
    bool start(const wchar_t*,wchar_t* cmd,const wchar_t*) {
        bool test=wcsstr(cmd,L"--dry-run")!=nullptr;
        if(!wcsstr(cmd,L"--wf-raw-filter=ifIdx!=42")) return false;
        process=CreateEventW(nullptr,TRUE,test||scenario==1,nullptr);
        if(!test) {mockProcess=process;started++;}
        if(process) workers++;
        return process!=nullptr;
    }
    ~FakeChild(){if(process){CloseHandle(process);workers--;}}
};
struct FakeLink {
    FakeRuntime &rt;
    NET_LUID id{};
    bool allocated=false;
    DWORD index=42;
    HANDLE process=CreateEventW(nullptr,TRUE,scenario==8,nullptr);
    DWORD open(){allocated=true;links++;id.Value=99;return scenario==2?ERROR_ALREADY_EXISTS:0;}
    ~FakeLink(){ CloseHandle(process);if(allocated) links--;}
};
static DWORD checkFake(NET_LUID id){
    hits++;
    if(id.Value!=99) return ERROR_INVALID_DATA;
    return scenario==3?ERROR_BAD_NETPATH:0;
}
static DWORD WINAPI control(DWORD,DWORD,void*,void*);
static DWORD WINAPI endSession(void*) {
    Sleep(20);
    if(scenario==4) SetEvent(mockProcess);
    else control(scenario==5?SERVICE_CONTROL_SHUTDOWN:SERVICE_CONTROL_STOP,0,nullptr,nullptr);
    return 0;
}
static Handle endThread;
static BOOL reportFake(SERVICE_STATUS_HANDLE,SERVICE_STATUS *s){
    if(s->dwCurrentState==SERVICE_RUNNING){
        everRunning=true;
        endThread.value=CreateThread(nullptr,0,endSession,nullptr,0,nullptr);
    }
    return TRUE;
}
static DWORD waitFake(HANDLE h,DWORD ms){return WaitForSingleObject(h,ms==2200?5:ms);}
static BOOL resultFake(HANDLE,DWORD *e){ *e=scenario==6?1:0; return TRUE; }
static bool conflictFake(){return scenario==7;}
static DWORD availableFake(){return 0;}
#define available availableFake
#define checkInterface checkFake
#define SetServiceStatus reportFake
#define GetExitCodeProcess resultFake
#define WaitForSingleObject waitFake
#define otherFilter conflictFake
#define Runtime FakeRuntime
#define Link FakeLink
#define Child FakeChild
#define Bundle FakeBundle
#define filterLock L"Local\\NewZapret.UnitTestOnly"
#define main unusedSCMEntry
#include "host.cpp"
#undef main
#undef WaitForSingleObject
int main(){
    DWORD expect[]={0,ERROR_PROCESS_ABORTED,ERROR_ALREADY_EXISTS,ERROR_BAD_NETPATH,ERROR_PROCESS_ABORTED,0,ERROR_BAD_ARGUMENTS,ERROR_BUSY,ERROR_PROCESS_ABORTED};
    for(scenario=0;scenario<9;scenario++){
        current=SERVICE_START_PENDING;
        everRunning=false; hits=started=0;
        stopEvent=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        DWORD r=run();
        if(endThread.value){
            WaitForSingleObject(endThread.value,2000);
            CloseHandle(endThread.value); endThread.value=nullptr;
        }
        CloseHandle(stopEvent);
        if(r!=expect[scenario] || links || workers || everRunning!=(scenario==0||scenario==4||scenario==5)
              || started!=((scenario<6&&scenario!=2)||scenario==8?1:0)){
            printf("FAIL simulated case %d, code %lu, workers %d, links %d\n",scenario,r,workers,links); return 1;
        }
    }
    puts("PASS simulated service: stop, shutdown, startup failure, lost worker, conflict, failed validation, adapter and default-route failures");
}
