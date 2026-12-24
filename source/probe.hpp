#pragma once
#include "engine.hpp"

// Ordinary end-to-end HTTPS, default OS certificate checks, no proxy, login,
// cookies or redirects. Only performed after an explicit interactive launch.
struct Probe {
    HINTERNET session=nullptr,connection=nullptr,request=nullptr;
    ~Probe() {
        if(request) WinHttpCloseHandle(request);
        if(connection) WinHttpCloseHandle(connection);
        if(session) WinHttpCloseHandle(session);
    }
    DWORD head(const wchar_t* host,DWORD &code,int gateway=0) {
        session=WinHttpOpen(L"NewZapret/0.3",WINHTTP_ACCESS_TYPE_NO_PROXY,
                            WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);
        if(!session || !WinHttpSetTimeouts(session,2500,3500,3500,4500)) return GetLastError();
        connection=WinHttpConnect(session,host,INTERNET_DEFAULT_HTTPS_PORT,0);
        if(!connection) return GetLastError();
        request=WinHttpOpenRequest(connection,gateway?L"GET":L"HEAD",gateway==1?L"/api/v10/gateway":gateway==2?L"/?v=10&encoding=json":gateway==3?L"/report_mapping":L"/",nullptr,WINHTTP_NO_REFERER,
                                   WINHTTP_DEFAULT_ACCEPT_TYPES,WINHTTP_FLAG_SECURE);
        if(gateway==2 && (!request || !WinHttpSetOption(request,WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET,nullptr,0))) return GetLastError();
        DWORD flags=WINHTTP_DISABLE_REDIRECTS|WINHTTP_DISABLE_COOKIES|WINHTTP_DISABLE_AUTHENTICATION;
        if(!request || !WinHttpSetOption(request,WINHTTP_OPTION_DISABLE_FEATURE,&flags,sizeof(flags)) ||
           !WinHttpSendRequest(request,nullptr,0,nullptr,0,0,0) || !WinHttpReceiveResponse(request,nullptr))
            return GetLastError();
        DWORD len=sizeof(code);
        if(!WinHttpQueryHeaders(request,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX,&code,&len,nullptr)) return GetLastError();
        if(gateway==1 && code==200) {
            char body[2048]{};
            DWORD used=0,got=0;
            do {
                if(!WinHttpReadData(request,body+used,sizeof(body)-1-used,&got)) return GetLastError();
                used+=got;
            } while(got && used<sizeof(body)-1);
            if(!strstr(body,"wss://gateway.discord.gg")) return ERROR_INVALID_DATA;
        }
        return 0;
    }
};
struct Check {
    Engine *engine;
    Target target;
    const wchar_t *host;
    const char *label;
    bool fixed;
    static DWORD WINAPI run(void *ptr) {
        auto &c=*static_cast<Check*>(ptr);
        Engine &e=*c.engine;
        for(int i=0;i<(c.fixed?1:2);i++) {
            if(InterlockedCompareExchange(&e.stopping,0,0)) return 0;
            if(!c.fixed) InterlockedExchange(&e.selected[c.target],i);
            DWORD code=0;
            LONG before=InterlockedCompareExchange(&e.counts[c.target],0,0);
            DWORD err=Probe().head(c.host,code);
            if(InterlockedCompareExchange(&e.stopping,0,0)) return 0;
            LONG mode=InterlockedCompareExchange(&e.selected[c.target],0,0);
            LONG after=InterlockedCompareExchange(&e.counts[c.target],0,0);
            if(!err) {
                printf("%-8s   HTTPS %lu   |   режим %ld   |   обработано за проверку %ld\n",
                       c.label,code,mode+1,after-before);
                if(code<500) return 0;
            } else {
                printf("%-8s   ошибка WinHTTP %lu   |   режим %ld\n",c.label,err,mode+1);
            }
        }
        printf("%-8s   Проверка не удалась. Доступ не подтверждён.\n",c.label);
        return 0;
    }
};
