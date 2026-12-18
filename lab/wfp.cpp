// Windows SDK only. Tests ALE selection, never claims to redirect.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <fwpmu.h>
#include <cstdio>
#include <cwchar>
#include <initializer_list>
#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "uuid.lib")

struct Session {
    HANDLE engine{};
    FWP_BYTE_BLOB* id{};
    ~Session() {
        if (engine) FwpmEngineClose0(engine);
        if (id) FwpmFreeMemory0(reinterpret_cast<void**>(&id));
    }
};

static int fail(const char* operation, DWORD code) {
    std::fprintf(stderr, "%s: 0x%08lx\n", operation, code);
    return 1;
}

// Installing these four filters is atomic. The dynamic session owns them.
int wmain(int argc, wchar_t** argv) {
    if (argc != 3 || (wcscmp(argv[1], L"id") && wcscmp(argv[1], L"lab-block"))) {
        std::fwprintf(stderr, L"Usage: wfp id|lab-block FULL_EXE_PATH\n");
        return 2;
    }
    Session s;
    DWORD rc = FwpmGetAppIdFromFileName0(argv[2], &s.id);
    if (rc) return fail("FwpmGetAppIdFromFileName0", rc);
    std::wprintf(L"ALE_APP_ID: %.*ls\n", static_cast<int>(s.id->size / sizeof(wchar_t)),
                 reinterpret_cast<const wchar_t*>(s.id->data));
    if (!wcscmp(argv[1], L"id")) return 0;

    FWPM_SESSION0 session{};
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    rc = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &s.engine);
    if (rc) return fail("FwpmEngineOpen0", rc);
    rc = FwpmTransactionBegin0(s.engine, 0);
    if (rc) return fail("begin", rc);

    FWPM_FILTER_CONDITION0 conditions[3]{};
    conditions[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
    conditions[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
    conditions[0].conditionValue.byteBlob = s.id;
    conditions[1].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
    conditions[1].conditionValue.type = FWP_UINT16;
    conditions[1].conditionValue.uint16 = 39091;
    conditions[2].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    conditions[2].conditionValue.type = FWP_UINT8;
    for (auto& c : conditions) c.matchType = FWP_MATCH_EQUAL;
    wchar_t name[] = L"ZakopW lab process selector port 39091";
    for (const GUID* layer : {&FWPM_LAYER_ALE_AUTH_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_CONNECT_V6}) {
        for (auto proto : {IPPROTO_TCP, IPPROTO_UDP}) {
            conditions[2].conditionValue.uint8 = static_cast<UINT8>(proto);
            FWPM_FILTER0 filter{};
            filter.displayData.name = name;
            filter.layerKey = *layer;
            filter.subLayerKey = FWPM_SUBLAYER_UNIVERSAL;
            filter.action.type = FWP_ACTION_BLOCK;
            filter.numFilterConditions = ARRAYSIZE(conditions);
            filter.filterCondition = conditions;
            rc = FwpmFilterAdd0(s.engine, &filter, nullptr, nullptr);
            if (rc) {
                FwpmTransactionAbort0(s.engine);
                return fail("FwpmFilterAdd0", rc);
            }
        }
    }
    rc = FwpmTransactionCommit0(s.engine);
    if (rc) return fail("commit", rc);
    std::wprintf(L"BLOCK only, TCP/UDP remote port 39091. Press Enter to release.\n");
    std::getchar();
    return 0;
}

