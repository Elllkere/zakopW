// ABI from ProtonVPN/win-app 52b9967, Public.h.
// The kernel component is externally supplied. We do not install it here.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <winternl.h>
#include <fwpsu.h>
#include <cstdio>
#include <cwchar>
#include <initializer_list>
#include <string>
#include <vector>
#include <set>
#include <map>
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "ws2_32.lib")

namespace {
constexpr GUID tcp = {0x3c5a284f,0xaf01,0x51fa,{0x43,0x61,0x6c,0x6c,0x50,0x42,0x41,0x44}};
constexpr GUID udp = {0x10636af3,0x50d6,0x4f53,{0xac,0xb7,0xd5,0xaf,0x33,0x21,0x7f,0xca}};
constexpr GUID tcp6 = {0x3c5a284f,0xaf01,0x51fa,{0x43,0x61,0x6c,0x6c,0x50,0x42,0x41,0x45}};
constexpr GUID udp6 = {0x10636af3,0x50d6,0x4f53,{0xac,0xb7,0xd5,0xaf,0x33,0x21,0x7f,0xaa}};
struct Target {
    ADDRESS_FAMILY family;
    union { IN_ADDR ip; IN6_ADDR ip6; };
};
static_assert(sizeof(Target)==20 && offsetof(Target,ip)==4);
constexpr UINT32 tunIP = 0xac1ffe01; // 172.31.254.1
struct Filters {
    std::vector<UINT64> apps, guards;
};
struct Session {
    HANDLE engine{};
    HANDLE lifetime{};
    GUID sub{}, contexts[2]{};
    Filters filters;
    bool pending{};
    ~Session() {
        if(pending) FwpmTransactionAbort0(engine);
        if(engine) FwpmEngineClose0(engine);
        if(lifetime) CloseHandle(lifetime);
    }
};
struct App {
    FWP_BYTE_BLOB* id{};
    ~App(){ if(id) FwpmFreeMemory0(reinterpret_cast<void**>(&id)); }
};
using Names=std::vector<std::wstring>;
struct Failure { const char* step; DWORD status; };
void check(const char* step, DWORD rc) {
    if(rc) throw Failure{step,rc};
}

wchar_t name[]=L"zakopW application steering";
void add(Session& s, FWPM_FILTER0& f, std::vector<UINT64>& ids) {
    UINT64 id{};
    check("filter",FwpmFilterAdd0(s.engine,&f,nullptr,&id));
    ids.push_back(id);
}
#include "retire.h"

// Keep the guard until both families have lost the controller's next
// hops. A failed query is never evidence of successful cleanup.
bool routesGone(){
    IN6_ADDR v6{};
    if(InetPtonW(AF_INET6,L"fd73:616b:6f70::2",&v6)!=1)return false;
    PMIB_IPFORWARD_TABLE2 table{};
    if(GetIpForwardTable2(AF_UNSPEC,&table)!=NO_ERROR || !table)return false;
    bool gone=true;
    for(ULONG i=0;i<table->NumEntries;i++){
        const auto& hop=table->Table[i].NextHop;
        if((hop.si_family==AF_INET && hop.Ipv4.sin_addr.s_addr==htonl(tunIP+1)) ||
           (hop.si_family==AF_INET6 && IN6_ADDR_EQUAL(&hop.Ipv6.sin6_addr,&v6))){
            gone=false;
            break;
        }
    }
    FreeMibTable(table);
    return gone;
}

void drainGuard(DWORD lease){
    const auto until=GetTickCount64()+(lease+3)*1000;
    bool previous=false;
    while(GetTickCount64()<until){
        Sleep(250);
        const bool gone=routesGone();
        if(gone && previous)return;
        previous=gone;
    }
}
void familyFilters(Session& s, Filters& next, bool first, bool v6, const Names& apps, const Names& prefixes) {
    Target dst{};
    dst.family=static_cast<ADDRESS_FAMILY>(v6?AF_INET6:AF_INET);
    if(v6) {
        if(InetPtonW(AF_INET6,L"fd73:616b:6f70::1",&dst.ip6)!=1) throw Failure{"TUN address",ERROR_INVALID_DATA};
    } else dst.ip.S_un.S_addr=_byteswap_ulong(tunIP);
    GUID& context=s.contexts[v6?1:0];
    if(first){
        FWP_BYTE_BLOB blob{sizeof(dst),reinterpret_cast<UINT8*>(&dst)};
        FWPM_PROVIDER_CONTEXT0 ctx{};
        check("context key",CoCreateGuid(&context));
        ctx.providerContextKey=context;
        ctx.type=FWPM_GENERAL_CONTEXT;
        ctx.displayData.name=name;
        ctx.dataBuffer=&blob;
        check("context",FwpmProviderContextAdd0(s.engine,&ctx,nullptr,nullptr));
    }
    FWPM_FILTER_CONDITION0 c[2]{};
    c[0].fieldKey=FWPM_CONDITION_IP_LOCAL_ADDRESS;
    c[0].matchType=FWP_MATCH_EQUAL;
    FWP_BYTE_ARRAY16 local{};
    if(v6){
        memcpy(local.byteArray16,&dst.ip6,16);
        c[0].conditionValue.type=FWP_BYTE_ARRAY16_TYPE;
        c[0].conditionValue.byteArray16=&local;
    }else{
        c[0].conditionValue.type=FWP_UINT32;
        c[0].conditionValue.uint32=tunIP;
    }
    // A single low-weight block. Independent NOT_EQUAL filters would block
    // every app as soon as the list contains more than one executable.
    FWPM_FILTER0 guard{};
    guard.displayData.name=name;
    guard.layerKey=v6?FWPM_LAYER_ALE_AUTH_CONNECT_V6:FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    guard.subLayerKey=s.sub;
    guard.action.type=FWP_ACTION_BLOCK;
    guard.weight.type=FWP_UINT8;
    guard.weight.uint8=1;
    guard.filterCondition=c;
    guard.numFilterConditions=1;
    add(s,guard,next.guards);
    guard.action.type=FWP_ACTION_PERMIT;
    guard.weight.uint8=10;
    guard.numFilterConditions=2;
    c[1].matchType=FWP_MATCH_EQUAL;
    c[1].fieldKey=FWPM_CONDITION_ALE_APP_ID;
    c[1].conditionValue.type=FWP_BYTE_BLOB_TYPE;

    for(bool isTCP : {true,false}){
        FWPM_CALLOUT0 call{};
        call.calloutKey=isTCP ? (v6?tcp6:tcp) : (v6?udp6:udp);
        call.applicableLayer=isTCP ? (v6?FWPM_LAYER_ALE_CONNECT_REDIRECT_V6:FWPM_LAYER_ALE_CONNECT_REDIRECT_V4)
                                   : (v6?FWPM_LAYER_ALE_BIND_REDIRECT_V6:FWPM_LAYER_ALE_BIND_REDIRECT_V4);
        if(first){
            call.flags=FWPM_CALLOUT_FLAG_USES_PROVIDER_CONTEXT;
            call.displayData.name=name;
            check("add callout",FwpmCalloutAdd0(s.engine,&call,nullptr,nullptr));
            FWPM_CALLOUT0* live{};
            check("lookup callout",FwpmCalloutGetByKey0(s.engine,&call.calloutKey,&live));
            const auto flags=live->flags;
            FwpmFreeMemory0(reinterpret_cast<void**>(&live));
            if(!(flags & FWPM_CALLOUT_FLAG_REGISTERED)) throw Failure{"kernel callout missing",flags};
        }
        for(const auto& exe:apps){
            App app;
            check("AppID",FwpmGetAppIdFromFileName0(exe.c_str(),&app.id));
            auto* path=reinterpret_cast<wchar_t*>(app.id->data);
            if(!CharLowerBuffW(path,app.id->size/static_cast<DWORD>(sizeof(wchar_t)))) throw Failure{"AppID lowercase",GetLastError()};
            c[1].conditionValue.byteBlob=app.id;
            if(isTCP) add(s,guard,next.apps);
            FWPM_FILTER_CONDITION0 redirect[2]{c[1],{}};
            redirect[1].fieldKey=FWPM_CONDITION_IP_PROTOCOL;
            redirect[1].matchType=FWP_MATCH_EQUAL;
            redirect[1].conditionValue.type=FWP_UINT8;
            redirect[1].conditionValue.uint8=static_cast<UINT8>(isTCP?IPPROTO_TCP:IPPROTO_UDP);
            FWPM_FILTER0 filter{};
            filter.displayData.name=name;
            filter.layerKey=call.applicableLayer;
            filter.subLayerKey=s.sub;
            filter.flags=FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT;
            filter.providerContextKey=context;
            filter.action.type=FWP_ACTION_CALLOUT_TERMINATING;
            filter.action.calloutKey=call.calloutKey;
            filter.numFilterConditions=2;
            filter.filterCondition=redirect;
            add(s,filter,next.apps);
        }
    }
    c[1].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;
    for(auto p:prefixes){
        if((p.find(L':')!=std::wstring::npos)!=v6) continue;
        auto slash=p.find(L'/');
        if(slash==std::wstring::npos) throw Failure{"prefix",ERROR_INVALID_DATA};
        wchar_t* end{};
        auto bits=wcstoul(p.c_str()+slash+1,&end,10);
        if(*end || bits<(v6?16u:8u) || bits>(v6?128u:32u)) throw Failure{"mask",ERROR_INVALID_DATA};
        p.resize(slash);
        FWP_V4_ADDR_AND_MASK a4{};
        FWP_V6_ADDR_AND_MASK a6{};
        if(v6){
            if(InetPtonW(AF_INET6,p.c_str(),a6.addr)!=1) throw Failure{"IPv6",ERROR_INVALID_DATA};
            a6.prefixLength=static_cast<UINT8>(bits);
            c[1].conditionValue.type=FWP_V6_ADDR_MASK;
            c[1].conditionValue.v6AddrMask=&a6;
        }else{
            if(InetPtonW(AF_INET,p.c_str(),&a4.addr)!=1) throw Failure{"IPv4",ERROR_INVALID_DATA};
            a4.addr=_byteswap_ulong(a4.addr);
            a4.mask=0xffffffffu<<(32-bits);
            c[1].conditionValue.type=FWP_V4_ADDR_MASK;
            c[1].conditionValue.v4AddrMask=&a4;
        }
        add(s,guard,next.guards);
    }
}

void replace(Session& s, bool dual, const Names& apps, const Names& prefixes) {
    bool first=!s.engine;
    if(first){
        FWPM_SESSION0 session{};
        session.flags=FWPM_SESSION_FLAG_DYNAMIC;
        session.txnWaitTimeoutInMSec=5000;
        check("open",FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,&session,&s.engine));
    }
    check("begin",FwpmTransactionBegin0(s.engine,0));
    s.pending=true;
    Filters next;
    if(first){
        FWPM_SUBLAYER0 sub{};
        sub.displayData.name=name;
        check("sublayer key",CoCreateGuid(&s.sub));
        sub.subLayerKey=s.sub;
        sub.weight=0x5000;
        check("sublayer",FwpmSubLayerAdd0(s.engine,&sub,nullptr));
    }
    for(auto id:s.filters.apps) check("delete app",FwpmFilterDeleteById0(s.engine,id));
    for(auto id:s.filters.guards) check("delete guard",FwpmFilterDeleteById0(s.engine,id));
    familyFilters(s,next,first,false,apps,prefixes);
    if(dual) familyFilters(s,next,first,true,apps,prefixes);
    check("commit",FwpmTransactionCommit0(s.engine));
    s.pending=false;
    s.filters=std::move(next);
}

std::wstring readName(){
    char bytes[4100]{};
    if(!std::fgets(bytes,sizeof(bytes),stdin) || !strchr(bytes,'\n')) throw Failure{"name",ERROR_INVALID_DATA};
    bytes[strcspn(bytes,"\r\n")]=0;
    wchar_t result[4100]{};
    if(!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,bytes,-1,result,ARRAYSIZE(result)))throw Failure{"UTF-8",ERROR_INVALID_DATA};
    return result;
}
void readPolicy(Names& apps,Names& prefixes){
    char line[64]{};
    unsigned n{},m{};
    if(!std::fgets(line,sizeof(line),stdin) || sscanf_s(line,"%u %u",&n,&m)!=2 || n>32 || m>256)throw Failure{"policy",ERROR_INVALID_DATA};
    while(n--)apps.push_back(readName());
    while(m--)prefixes.push_back(readName());
}
}

int wmain(int argc,wchar_t** argv){
    bool managed=argc==3 && !wcscmp(argv[1],L"--managed");
    bool dual=managed || (argc>=4 && !wcscmp(argv[1],L"--dual"));
#ifdef ZAKOPW_PILOT
    // Accept only managed sessions from SYSTEM with a controller pipe.
    HANDLE token{};
    if(!managed || GetFileType(GetStdHandle(STD_INPUT_HANDLE))!=FILE_TYPE_PIPE ||
       !OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token)) return 2;
    alignas(TOKEN_USER) BYTE data[sizeof(TOKEN_USER)+SECURITY_MAX_SID_SIZE]{};
    DWORD len{};
    bool authorized=GetTokenInformation(token,TokenUser,data,sizeof(data),&len) &&
        IsWellKnownSid(reinterpret_cast<TOKEN_USER*>(data)->User.Sid,WinLocalSystemSid);
    CloseHandle(token);
    if(!authorized) return 2;
#else
    wchar_t host[64]{};
    DWORD len=ARRAYSIZE(host);
    if((argc!=2 && !dual) || !GetComputerNameW(host,&len) || _wcsicmp(host,L"ZAKOPW-LAB") ||
       GetFileAttributesW(L"C:\\Lab\\guest.marker")==INVALID_FILE_ATTRIBUTES){
        std::puts("Requires lab guest and executable paths");
        return 2;
    }
#endif
    try {
        Session s;
        const auto lease=dual?wcstoul(argv[2],nullptr,10):0;
        if(dual && (!lease || lease>90)) throw Failure{"invalid route lease",ERROR_INVALID_DATA};
        Names apps,prefixes;
        if(managed){
            s.lifetime=CreateMutexW(nullptr,FALSE,L"Global\\ZakopW-Lab-WFP");
            const auto code=GetLastError();
            if(!s.lifetime || code==ERROR_ALREADY_EXISTS)throw Failure{"WFP session busy",code};
            readPolicy(apps,prefixes);
        }
        else{
            apps.emplace_back(argv[dual?3:1]);
            for(int i=4;i<argc;++i)prefixes.emplace_back(argv[i]);
        }
        replace(s,dual,apps,prefixes);
        std::printf("READY %s ALE_APP_ID TCP_CONNECT UDP_BIND TUN_SOURCE_GUARD\n",dual?"dual":"IPv4");
        std::fflush(stdout);
        std::vector<Flow> snapshot;
        std::vector<Retired> active;
        for(;;){
            const int command=std::getchar();
            if(command=='C' || !dual) break;
            if(managed && (command=='S' || command=='X')){
                const auto count=std::stoul(readName());
                if(command=='S'){
                    if(count>64)throw Failure{"snapshot count",ERROR_INVALID_DATA};
                    Names paths;
                    for(unsigned i=0;i<count;i++)paths.push_back(readName());
                    snapshot=capture(s,paths);
                }else{
                    if(count>snapshot.size())throw Failure{"flow count",ERROR_INVALID_DATA};
                    std::vector<Flow> batch;
                    for(unsigned i=0;i<count;i++){
                        auto index=std::stoul(readName());
                        if(index>=snapshot.size())throw Failure{"flow index",ERROR_INVALID_DATA};
                        batch.push_back(snapshot[index]);
                    }
                    snapshot.clear();
                    retire(s,active,batch);
                }
                continue;
            }
            if(managed && command=='U'){
                try{
                    Names nextApps,nextPrefixes;
                    readPolicy(nextApps,nextPrefixes);
                    replace(s,true,nextApps,nextPrefixes);
                    std::puts("APPLIED");
                }catch(const Failure& e){
                    if(s.pending)check("abort",FwpmTransactionAbort0(s.engine));
                    s.pending=false;
                    std::printf("REJECT %s 0x%08lx\n",e.step,e.status);
                }
                std::fflush(stdout);
                continue;
            }
            // On EOF remove app redirection but keep source protection
            // through route cleanup, or the full lease plus grace period.
            bool failed=false;
            for(auto id:s.filters.apps)if(FwpmFilterDeleteById0(s.engine,id))failed=true;
            if(managed)drainGuard(lease);
            else Sleep((lease+3)*1000);
            if(failed)return 1;
            break;
        }
    } catch(const Failure& e){
        std::printf("ERROR %s 0x%08lx\n",e.step,e.status);
        return 1;
    }
    return 0;
}
