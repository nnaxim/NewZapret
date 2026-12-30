#pragma once
#include "build/defaults.hpp"

// The privileged worker only sees canonical domain names in its own directory.
// Never pass user data as command-line options, paths, or Lua code.
struct SiteLists {
    static constexpr DWORD limit=65536;
    static constexpr wchar_t key[]=L"SYSTEM\\CurrentControlSet\\Services\\NewZapret";
    static constexpr wchar_t value[]=L"NewZapretSites";
    unsigned char raw[limit];
    DWORD size=0,line=0,used[3]{},count[3]{};
    char names[3][limit+1];
    static constexpr const wchar_t* files[]={L"sites.txt",L"discord.txt",L"video.txt"};
    static bool valid(const unsigned char* s,DWORD n) {
        if(!n || n>253 || s[0]=='-' || s[n-1]=='-') return false;
        unsigned label=0;
        bool dot=false,letter=false;
        for(DWORD i=0;i<n;++i) {
            unsigned c=s[i];
            if(c=='.') {
                if(!label || s[i-1]=='-') return false;
                label=0; dot=true; letter=false; continue;
            }
            if((c>='a'&&c<='z')||(c>='A'&&c<='Z')) letter=true;
            else if(!(c>='0'&&c<='9') && !(c=='-' && label)) return false;
            if(++label>63) return false;
        }
        return dot && label && letter;
    }
    DWORD parse() {
        memset(used,0,sizeof(used)); memset(count,0,sizeof(count));
        line=0;
        if(!size || size>limit || memchr(raw,0,size)) return ERROR_INVALID_DATA;
        DWORD i=size>=3 && !memcmp(raw,"\xef\xbb\xbf",3)?3:0;
        unsigned group=0;
        while(i<size) {
            ++line;
            DWORD start=i;
            while(i<size && raw[i]!='\n') ++i;
            DWORD end=i;
            if(i<size) ++i;
            while(start<end && (raw[start]==' '||raw[start]=='\t')) start++;
            while(end>start && (raw[end-1]=='\r'||raw[end-1]==' '||raw[end-1]=='\t')) end--;
            if(start==end || raw[start]=='#') continue;
            const auto *s=raw+start;
            DWORD n=end-start;
            if(n==7 && !memcmp(s,"[sites]",7)) {group=0;continue;}
            if(n==9 && !memcmp(s,"[discord]",9)) {group=1;continue;}
            if(n==7 && !memcmp(s,"[video]",7)) {group=2;continue;}
            if(!valid(s,n) || used[group]+n+1>sizeof(names[0])) return ERROR_INVALID_DATA;
            for(DWORD k=0;k<n;k++){
                char c=s[k];
                names[group][used[group]++]=(c>='A'&&c<='Z')?c+32:c;
            }
            names[group][used[group]++]='\n';
            ++count[group];
        }
        line=0;
        return used[0]&&used[1]&&used[2]?0:ERROR_INVALID_DATA;
    }
    DWORD defaults() {
        static_assert(sizeof(defaultSites)<=limit);
        size=sizeof(defaultSites);
        memcpy(raw,defaultSites,size);
        return parse();
    }
    DWORD besideExe() {
        wchar_t file[32768];
        DWORD n=GetModuleFileNameW(nullptr,file,32768);
        if(!n || n>32750) return ERROR_INVALID_NAME;
        auto p=wcsrchr(file,L'\\');
        if(!p) return ERROR_INVALID_NAME;
        wcscpy(p+1,L"sites.txt");
        HANDLE f=CreateFileW(file,GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
                             FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if(f==INVALID_HANDLE_VALUE) {
            DWORD e=GetLastError();
            return e==ERROR_FILE_NOT_FOUND?defaults():e;
        }
        BY_HANDLE_FILE_INFORMATION info{};
        bool ok=GetFileType(f)==FILE_TYPE_DISK && GetFileInformationByHandle(f,&info)
             && !(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))
             && !info.nFileSizeHigh && info.nFileSizeLow>0 && info.nFileSizeLow<=limit
             && ReadFile(f,raw,info.nFileSizeLow,&size,nullptr) && size==info.nFileSizeLow;
        CloseHandle(f);
        return ok?parse():ERROR_INVALID_DATA;
    }
    DWORD installed() {
        size=limit;
        DWORD e=RegGetValueW(HKEY_LOCAL_MACHINE,key,value,RRF_RT_REG_BINARY,nullptr,raw,&size);
        if(e==ERROR_FILE_NOT_FOUND) return defaults();
        return e?e:parse();
    }
    DWORD save() const {
        HKEY k{};
        DWORD e=RegOpenKeyExW(HKEY_LOCAL_MACHINE,key,0,KEY_SET_VALUE,&k);
        if(e) return e;
        e=RegSetValueExW(k,value,0,REG_BINARY,raw,size);
        RegCloseKey(k);
        return e;
    }
    void explain() const {
        if(line) printf("Проверьте строку %lu в sites.txt. Нужен домен без https:// и пути.\n",line);
        else puts("Проверьте sites.txt. Нужны три непустых раздела, размер файла до 64 КБ.");
    }
};
static SiteLists sites;
static bool testSites() {
    if(sites.defaults()) return false;
    const char *bad[]={"--new","*.com","https://test.com","a..com","192.0.2.1","abc.xyz/","-x.test","x.-a.net"};
    for(auto s : bad) {
        if(SiteLists::valid((const unsigned char*)s,(DWORD)strlen(s))) return false;
    }
    return SiteLists::valid((const unsigned char*)"tv.example.com",14);
}
