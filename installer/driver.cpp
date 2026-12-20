// Private x64 package. Invoked only by the elevated MSI custom action.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <setupapi.h>
#include <newdev.h>
#include <msiquery.h>
#include <memory>
#include <string>
#include <vector>

#pragma comment(lib,"setupapi.lib")
#pragma comment(lib,"newdev.lib")
#pragma comment(lib,"crypt32.lib")

namespace {
using std::wstring;
using Service=std::unique_ptr<SC_HANDLE__, decltype(&CloseServiceHandle)>;
constexpr auto key=L"SYSTEM\\CurrentControlSet\\Services\\ProtonVPNCallout";
constexpr auto inf=L"ProtonVPN.CalloutDriver.inf";
constexpr auto sys=L"ProtonVPN.CalloutDriver.sys";
constexpr auto sysHash=L"BA788FFDC1BD95DD4AA0ECCB1B43A5E512EAE09FB2D8D623E7266BDE65D79E00";
constexpr auto infHash=L"9DD563293C24DF9D52CD29EF87F59498E507828B0C425BDB3674F8D5BB47AFE9";
constexpr auto catHash=L"D241CCF64212232D9FAD0B775B63F93298B3621ABA097A0551945C73782EB9E8";

bool pinned(const wstring& path, const wchar_t* expected) {
    std::unique_ptr<void, decltype(&CloseHandle)> file(CreateFileW(path.c_str(),GENERIC_READ,
        FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr),CloseHandle);
    if(file.get()==INVALID_HANDLE_VALUE){file.release();return false;}
    LARGE_INTEGER size{};
    if(!GetFileSizeEx(file.get(),&size) || size.QuadPart<=0 || size.QuadPart>1048576) return false;
    std::vector<BYTE> bytes(size.LowPart);
    BYTE digest[32]{};
    DWORD n=0,len=sizeof(digest);
    if(!ReadFile(file.get(),bytes.data(),size.LowPart,&n,nullptr) || n!=size.LowPart ||
       !CryptHashCertificate2(L"SHA256",0,nullptr,bytes.data(),n,digest,&len) || len!=sizeof(digest)) return false;
    constexpr auto hex=L"0123456789ABCDEF";
    for(auto b:digest) if(*expected++!=hex[b>>4] || *expected++!=hex[b&15]) return false;
    return true;
}

bool package(const wstring& dir) {
    return pinned(dir+inf,infHash) && pinned(dir+sys,sysHash) &&
           pinned(dir+L"ProtonVPN.CalloutDriver.cat",catHash);
}

bool absent(SC_HANDLE scm, const wchar_t* name) {
    Service svc(OpenServiceW(scm,name,SERVICE_QUERY_STATUS),CloseServiceHandle);
    return !svc && GetLastError()==ERROR_SERVICE_DOES_NOT_EXIST;
}

// Refuse ambiguous stores, including a staged package without a service.
// Windows supplies the published INF name. Never accept one from the MSI caller.
bool published(wstring& name, const wchar_t*& step) {
    step=L"enumerate";
    wchar_t win[MAX_PATH]{};
    if(!GetWindowsDirectoryW(win,MAX_PATH)) return false;
    auto root=wstring(win)+L"\\INF\\";
    WIN32_FIND_DATAW entry{};
    auto h=FindFirstFileW((root+L"oem*.inf").c_str(),&entry);
    if(h==INVALID_HANDLE_VALUE) return GetLastError()==ERROR_FILE_NOT_FOUND;
    std::unique_ptr<void,decltype(&FindClose)> close(h,FindClose);
    do {
        auto file=root+entry.cFileName;
        wchar_t result[MAX_PATH]{};
        if(!SetupGetInfDriverStoreLocationW(file.c_str(),nullptr,nullptr,result,MAX_PATH,nullptr)) {
            if(pinned(file,infHash)) return false;
            continue;
        }
        auto slash=wcsrchr(result,L'\\');
        if(!slash || _wcsicmp(slash+1,inf)) continue;
        step=L"multiple";
        if(!name.empty()) return false;
        step=L"oemHash";
        if(!pinned(file,infHash)) return false;
        step=L"store";
        if(!package(wstring(result,slash+1))) return false;
        name=file;
    } while(FindNextFileW(h,&entry));
    return GetLastError()==ERROR_NO_MORE_FILES;
}

bool correctService(SC_HANDLE svc, const wstring& image) {
    alignas(QUERY_SERVICE_CONFIGW) BYTE data[8192]{};
    DWORD size{};
    auto cfg=reinterpret_cast<QUERY_SERVICE_CONFIGW*>(data);
    if(!QueryServiceConfigW(svc,cfg,sizeof(data),&size) ||
       cfg->dwServiceType!=SERVICE_KERNEL_DRIVER || cfg->dwStartType!=SERVICE_DEMAND_START ||
       !cfg->lpBinaryPathName || !pinned(image,sysHash)) return false;
    auto rel=wstring(L"System32\\drivers\\")+sys;
    for(const auto& allowed:{image,L"\\??\\"+image,rel,L"\\SystemRoot\\"+rel,L"%SystemRoot%\\"+rel})
        if(!_wcsicmp(allowed.c_str(),cfg->lpBinaryPathName)) return true;
    return false;
}

bool report(MSIHANDLE h, const wchar_t* step, DWORD code, bool fatal=true) {
    if(!h) return false; // on-demand service operation
    auto r=MsiCreateRecord(3);
    MsiRecordSetInteger(r,1,25002);
    MsiRecordSetStringW(r,2,step);
    MsiRecordSetInteger(r,3,static_cast<int>(code));
    MsiProcessMessage(h,fatal?INSTALLMESSAGE_ERROR:INSTALLMESSAGE_WARNING,r);
    MsiCloseHandle(r);
    return !fatal;
}

bool stopDriver(SC_HANDLE svc) {
    SERVICE_STATUS state{};
    if(!QueryServiceStatus(svc,&state)) return false;
    if(state.dwCurrentState==SERVICE_STOPPED) return true;
    if(state.dwCurrentState!=SERVICE_RUNNING || !ControlService(svc,SERVICE_CONTROL_STOP,&state)) return false;
    for(int i=0;i<50 && state.dwCurrentState==SERVICE_STOP_PENDING;i++) {
        Sleep(100);
        if(!QueryServiceStatus(svc,&state)) return false;
    }
    return state.dwCurrentState==SERVICE_STOPPED;
}
}

bool manageDriver(MSIHANDLE h, const wstring& path, const wstring& product, bool install) {
#ifndef ZAKOPW_PILOT
    wchar_t host[MAX_COMPUTERNAME_LENGTH+1]{};
    DWORD len=ARRAYSIZE(host);
    if(!GetComputerNameW(host,&len) || _wcsicmp(host,L"ZAKOPW-LAB") ||
       GetFileAttributesW(L"C:\\Lab\\guest.marker")==INVALID_FILE_ATTRIBUTES)
        return report(h,L"guest",ERROR_ACCESS_DENIED);
#endif
    wchar_t buffer[MAX_PATH]{};
    if(!GetSystemDirectoryW(buffer,MAX_PATH)) return report(h,L"system",GetLastError());
    const wstring system=buffer;
    const auto image=system+L"\\drivers\\"+sys;
    Service scm(OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT),CloseServiceHandle);
    if(!scm) return report(h,L"SCM",GetLastError());
    BOOL reboot=FALSE;
    wstring oem;
    const wchar_t* step=L"store";
    if(!install) {
        // A missing marker is normal when rolling back before DiInstallDriver.
        wchar_t owner[512]{};
        DWORD size=sizeof(owner);
        if(RegGetValueW(HKEY_LOCAL_MACHINE,key,L"ZakopWOwner",RRF_RT_REG_SZ,nullptr,owner,&size)!=ERROR_SUCCESS ||
           wstring(owner).compare(0,39,product+L"|")!=0) return true;
        Service svc(OpenServiceW(scm.get(),L"ProtonVPNCallout",
            SERVICE_QUERY_STATUS|SERVICE_QUERY_CONFIG|SERVICE_STOP|DELETE),CloseServiceHandle);
        if(!svc || !correctService(svc.get(),image) || !published(oem,step) || oem.empty() ||
           product+L"|"+oem!=owner || !absent(scm.get(),L"ProtonVPNService") ||
           !absent(scm.get(),L"ProtonVPN Service"))
            return report(h,L"preserved",ERROR_SHARING_VIOLATION,false);
        if(!stopDriver(svc.get())) return report(h,L"stop",GetLastError());
        if(!DiUninstallDriverW(nullptr,oem.c_str(),0,&reboot)) return report(h,L"uninstall",GetLastError());
        // Some installations leave the stopped service after removing
        // the package. Only touch the verified handle opened before removal.
        if(!reboot && !DeleteService(svc.get()) && GetLastError()!=ERROR_SERVICE_MARKED_FOR_DELETE)
            return report(h,L"delete",GetLastError());
        svc.reset();
        if(reboot) return report(h,L"restart",ERROR_SUCCESS_REBOOT_REQUIRED,false);
        return true;
    }

    auto dir=path+L"\\driver\\";
    if(!package(dir)) return report(h,L"SHA256",ERROR_INVALID_DATA);
    if(!absent(scm.get(),L"ProtonVPNCallout") || !absent(scm.get(),L"ProtonVPNService") ||
       !absent(scm.get(),L"ProtonVPN Service") || GetFileAttributesW(image.c_str())!=INVALID_FILE_ATTRIBUTES ||
       GetLastError()!=ERROR_FILE_NOT_FOUND || !published(oem,step) || !oem.empty())
        return report(h,L"existing",ERROR_ALREADY_EXISTS);
    auto source=dir+inf;
    if(!DiInstallDriverW(nullptr,source.c_str(),0,&reboot)) return report(h,L"install",GetLastError());
    // Until the ownership record is durable, compensate locally on failure.
    DWORD error=ERROR_INVALID_DATA;
    step=L"store";
    if(!reboot && published(oem,step) && !oem.empty()) {
        step=L"service";
        Service svc(OpenServiceW(scm.get(),L"ProtonVPNCallout",SERVICE_QUERY_CONFIG),CloseServiceHandle);
        if(svc && correctService(svc.get(),image)) {
            step=L"owner";
            auto owner=product+L"|"+oem;
            error=RegSetKeyValueW(HKEY_LOCAL_MACHINE,key,L"ZakopWOwner",REG_SZ,owner.c_str(),
                                  static_cast<DWORD>((owner.size()+1)*sizeof(wchar_t)));
            if(error==ERROR_SUCCESS) return true;
        }
    }
    if(reboot) error=ERROR_SUCCESS_REBOOT_REQUIRED;
    else if(GetLastError()) error=GetLastError();
    if(!DiUninstallDriverW(nullptr,source.c_str(),0,&reboot)) return report(h,L"undo",GetLastError());
    return report(h,step,error);
}

#ifdef ZAKOPW_PILOT
// The service loads this DLL by absolute path from its protected directory.
// Derive the package location from the service executable, never from IPC.
extern "C" __declspec(dllexport) BOOL __stdcall PortableDriver(const wchar_t* product, BOOL install) {
    wchar_t file[MAX_PATH]{};
    const auto n=GetModuleFileNameW(nullptr,file,MAX_PATH);
    auto slash=wcsrchr(file,L'\\');
    if(!n || n>=MAX_PATH || !slash || _wcsicmp(slash+1,L"zakopw.exe") ||
       !product || wcslen(product)!=38) return FALSE;
    *slash=0;
    try {return manageDriver(0,file,product,install!=FALSE);}
    catch (...) {return FALSE;}
}
#endif
