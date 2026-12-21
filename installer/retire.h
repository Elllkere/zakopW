// Included inside the private namespace in wfp-route.cpp. All objects belong
// to the same dynamic session as the routing filters. Never close app handles.
struct Flow {
    UINT64 id;
    bool v6;
    UINT8 proto;
    UINT16 port, peer;
    FWP_BYTE_ARRAY16 addr{};
    std::wstring app;
    LONGLONG bound{};
};

using Binds=std::map<std::pair<bool,UINT16>,LONGLONG>;
template<typename Table> void bindings(Binds& out, bool v6){
    DWORD size=4096;
    std::vector<BYTE> buf;
    for(int retry=0;retry<5;retry++){
        buf.resize(size);
        auto rc=GetExtendedUdpTable(buf.data(),&size,FALSE,v6?AF_INET6:AF_INET,UDP_TABLE_OWNER_MODULE,0);
        if(rc==ERROR_INSUFFICIENT_BUFFER)continue;
        check("UDP bindings",rc);
        auto t=reinterpret_cast<Table*>(buf.data());
        for(DWORD j=0;j<t->dwNumEntries;j++){
            const auto& row=t->table[j];
            auto key=std::make_pair(v6,ntohs(static_cast<UINT16>(row.dwLocalPort)));
            if(!out.emplace(key,row.liCreateTimestamp.QuadPart).second)out[key]=0; // ambiguous
        }
        return;
    }
    throw Failure{"UDP bindings",ERROR_RETRY};
}
Binds udpBinds(){
    Binds out;
    bindings<MIB_UDPTABLE_OWNER_MODULE>(out,false);
    bindings<MIB_UDP6TABLE_OWNER_MODULE>(out,true);
    return out;
}
struct Iterator {
    HANDLE engine, handle{};
    ~Iterator(){if(handle)FwpsAleEndpointDestroyEnumHandle0(engine,handle);}
};
struct Page {
    FWPS_ALE_ENDPOINT_PROPERTIES0** data{};
    ~Page(){if(data)FwpmFreeMemory0(reinterpret_cast<void**>(&data));}
};
std::wstring appName(const FWP_BYTE_BLOB& b){
    if(!b.data || !b.size || b.size%sizeof(wchar_t))return {};
    std::wstring a(reinterpret_cast<wchar_t*>(b.data),b.size/sizeof(wchar_t));
    if(a.size() && a.back()==0)a.pop_back();
    return a;
}
std::vector<Flow> capture(Session& s,const Names& paths){
    Names apps;
    for(auto& path:paths){
        App app;
        check("snapshot AppID",FwpmGetAppIdFromFileName0(path.c_str(),&app.id));
        apps.push_back(appName(*app.id));
    }
    auto binds=udpBinds();
    Iterator it{s.engine};
    check("snapshot",FwpsAleEndpointCreateEnumHandle0(s.engine,nullptr,&it.handle));
    std::vector<Flow> result;
    for(;;){
        Page page;
        UINT32 n{};
        check("endpoints",FwpsAleEndpointEnum0(s.engine,it.handle,256,&page.data,&n));
        for(UINT32 i=0;i<n;i++){
            const auto& a=*page.data[i];
            if(!a.localPort || !a.remotePort || (a.ipProtocol!=IPPROTO_TCP && a.ipProtocol!=IPPROTO_UDP))continue;
            Flow f{a.endpointId,a.ipVersion==FWP_IP_VERSION_V6,a.ipProtocol,a.localPort,a.remotePort,{},appName(a.appId)};
            if(f.app.empty())continue;
            char host[64]{};
            if(f.v6){
                memcpy(f.addr.byteArray16,a.remoteV6Address,16);
                if(!InetNtopA(AF_INET6,f.addr.byteArray16,host,sizeof(host)))continue;
            }else{
                auto ip=htonl(a.remoteV4Address);
                memcpy(f.addr.byteArray16,&ip,4);
                if(!InetNtopA(AF_INET,&ip,host,sizeof(host)))continue;
            }
            f.bound=binds[{f.v6,f.port}];
            size_t idx=0;
            while(idx<apps.size() && _wcsicmp(apps[idx].c_str(),f.app.c_str()))idx++;
            std::printf("FLOW %zu %zu %u %u %s %u\n",result.size(),idx,f.proto,f.port,host,f.peer);
            result.push_back(std::move(f));
        }
        if(n<256)break;
    }
    std::puts("SNAPSHOT");
    std::fflush(stdout);
    return result;
}

struct Retired { Flow flow; UINT64 filter; };
bool alive(Session& s,const Flow& f,const Binds& binds){
    if(f.proto==IPPROTO_UDP && f.bound){
        auto it=binds.find({f.v6,f.port});
        return it!=binds.end() && it->second==f.bound;
    }
    FWPS_ALE_ENDPOINT_PROPERTIES0* endpoint{};
    if(FwpsAleEndpointGetById0(s.engine,f.id,&endpoint))return false;
    bool same=endpoint->ipProtocol==f.proto && endpoint->localPort==f.port &&
              endpoint->remotePort==f.peer && appName(endpoint->appId)==f.app;
    FwpmFreeMemory0(reinterpret_cast<void**>(&endpoint));
    return same;
}
UINT64 blockOld(Session& s,Flow& flow){
    FWPM_FILTER_CONDITION0 c[5]{};
    for(auto& cond:c)cond.matchType=FWP_MATCH_EQUAL;
    c[0].fieldKey=FWPM_CONDITION_ALE_APP_ID;
    FWP_BYTE_BLOB app{static_cast<UINT32>((flow.app.size()+1)*sizeof(wchar_t)),reinterpret_cast<UINT8*>(flow.app.data())};
    c[0].conditionValue.type=FWP_BYTE_BLOB_TYPE;
    c[0].conditionValue.byteBlob=&app;
    c[1].fieldKey=FWPM_CONDITION_IP_PROTOCOL;
    c[1].conditionValue.type=FWP_UINT8;
    c[1].conditionValue.uint8=flow.proto;
    c[2].fieldKey=FWPM_CONDITION_IP_LOCAL_PORT;
    c[2].conditionValue.type=FWP_UINT16;
    c[2].conditionValue.uint16=flow.port;
    c[3].fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;
    c[3].conditionValue.type=FWP_UINT16;
    c[3].conditionValue.uint16=flow.peer;
    c[4].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;
    auto& remote=c[4].conditionValue;
    if(flow.v6){
        remote.type=FWP_BYTE_ARRAY16_TYPE;
        remote.byteArray16=&flow.addr;
    }else{
        UINT32 ip{};
        memcpy(&ip,flow.addr.byteArray16,4);
        remote.type=FWP_UINT32;
        remote.uint32=ntohl(ip);
    }
    FWPM_FILTER0 filter{};
    filter.displayData.name=name;
    filter.layerKey=flow.v6?FWPM_LAYER_ALE_AUTH_CONNECT_V6:FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    filter.subLayerKey=s.sub;
    filter.action.type=FWP_ACTION_BLOCK;
    filter.weight.type=FWP_UINT8;
    filter.weight.uint8=15;
    filter.filterCondition=c;
    filter.numFilterConditions=ARRAYSIZE(c);
    UINT64 id{};
    check("retire flow",FwpmFilterAdd0(s.engine,&filter,nullptr,&id));
    return id;
}
void retire(Session& s,std::vector<Retired>& active,std::vector<Flow>& batch){
    auto binds=udpBinds();
    std::vector<Retired> next;
    std::vector<UINT64> expired;
    std::set<UINT64> known;
    for(auto& old:active){
        if(alive(s,old.flow,binds)){
            known.insert(old.flow.id);
            next.push_back(old);
        }else expired.push_back(old.filter);
    }
    for(auto& f:batch){
        if(known.insert(f.id).second && alive(s,f,binds))next.push_back({f,0});
    }
    if(!expired.empty() || next.size()!=active.size()){
        check("retire begin",FwpmTransactionBegin0(s.engine,0));
        s.pending=true;
        for(auto id:expired)check("release",FwpmFilterDeleteById0(s.engine,id));
        for(auto& a:next)if(!a.filter)a.filter=blockOld(s,a.flow);
        check("retire commit",FwpmTransactionCommit0(s.engine));
        s.pending=false;
        active=std::move(next);
    }
    std::printf("ACTIVE %zu\n",active.size());
    std::fflush(stdout);
}
