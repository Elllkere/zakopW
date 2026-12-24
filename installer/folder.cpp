// Called by Windows Installer before any zakopW executable is copied.
// Refuse unsafe paths. Never rewrite permissions on existing directories.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <msiquery.h>
#include <string>
#include <memory>

#pragma comment(lib,"advapi32.lib")
#pragma comment(lib,"msi.lib")

bool manageDriver(MSIHANDLE h, const std::wstring& path, const std::wstring& product, bool install);

namespace {
using Local = std::unique_ptr<void, decltype(&LocalFree)>;

bool trusted(PSID sid) {
    if (!sid || !IsValidSid(sid)) return false;
    if (IsWellKnownSid(sid, WinLocalSystemSid) ||
        IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) return true;
    PSID ti{};
    if (!ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", &ti))
        return false;
    Local release(ti, LocalFree);
    return EqualSid(sid, ti) != FALSE; // TrustedInstaller
}

bool safeObject(const std::wstring& path, bool target, bool directory=true) {
    const auto attr=GetFileAttributesW(path.c_str());
    if (attr==INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_REPARSE_POINT) ||
        bool(attr & FILE_ATTRIBUTE_DIRECTORY)!=directory) return false;
    PSECURITY_DESCRIPTOR sd{};
    PSID owner{};
    PACL acl{};
    auto rc=GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
        &owner, nullptr, &acl, nullptr, &sd);
    Local release(sd,LocalFree);
    if (rc!=ERROR_SUCCESS || !trusted(owner) || !acl || !IsValidAcl(acl)) return false;
    // A user may create a sibling on a data drive, but must never be able
    // to replace the service directory or change an ancestor's protection.
    DWORD unsafe=WRITE_DAC|WRITE_OWNER|FILE_DELETE_CHILD|GENERIC_ALL;
    if (path.size()>3) unsafe|=DELETE|FILE_WRITE_ATTRIBUTES|GENERIC_WRITE;
    if (target) unsafe|=FILE_GENERIC_WRITE & ~READ_CONTROL & ~SYNCHRONIZE;
    for (DWORD i=0;i<acl->AceCount;i++) {
        void* item{};
        if (!GetAce(acl,i,&item)) return false;
        const auto ace=static_cast<ACCESS_ALLOWED_ACE*>(item);
        if ((ace->Header.AceFlags & INHERIT_ONLY_ACE) && !target) continue;
        if (ace->Header.AceType==ACCESS_DENIED_ACE_TYPE) continue;
        if (ace->Header.AceType!=ACCESS_ALLOWED_ACE_TYPE) return false;
        if ((ace->Mask & unsafe) && !trusted(&ace->SidStart)) return false;
    }
    return true;
}

bool folder(MSIHANDLE h, std::wstring path, wchar_t mode, const std::wstring& product) {
    if (!path.empty() && path.back()==L'\\') path.pop_back();
    if (path.size()<4 || path.size()>180 || path[1]!=L':' || path[2]!=L'\\' ||
        path.find_first_of(L"/:*?\"<>|",2)!=std::wstring::npos) return false;
    const auto root=path.substr(0,3);
    wchar_t fs[MAX_PATH]{};
    if (GetDriveTypeW(root.c_str())!=DRIVE_FIXED ||
        !GetVolumeInformationW(root.c_str(),nullptr,0,nullptr,nullptr,nullptr,fs,MAX_PATH) ||
        _wcsicmp(fs,L"NTFS") || !safeObject(root,false)) return false;
    for (size_t start=3;;) {
        const auto end=path.find(L'\\',start);
        auto part=path.substr(start,end-start);
        if (part.empty() || part.back()==L'.' || part.back()==L' ') return false;
        if (end==std::wstring::npos) break;
        if (!safeObject(path.substr(0,end),false)) return false;
        start=end+1;
    }
    // Keep an empty, protected marker for the lifetime of the installation.
    // On rollback or committed uninstall only remove our own empty directory.
    if (product.size()!=38 || product.front()!=L'{' || product.back()!=L'}' ||
        product.find_first_not_of(L"{}0123456789ABCDEFabcdef-")!=std::wstring::npos) return false;
    const auto marker=path+L"\\.zakopW-setup-"+product;
    if (mode==L'D') {
        return safeObject(path,true) && safeObject(marker,true) && safeObject(path+L"\\driver",true) &&
               manageDriver(h,path,product,true);
    }
    if (mode==L'R' || mode==L'C') {
        if (!safeObject(path,true) || !safeObject(marker,true)) return true;
        if (!manageDriver(h,path,product,false)) return false;
        if (!RemoveDirectoryW(marker.c_str())) return false;
        return RemoveDirectoryW(path.c_str())!=FALSE || GetLastError()==ERROR_DIR_NOT_EMPTY;
    }
    if (GetFileAttributesW(path.c_str())==INVALID_FILE_ATTRIBUTES) {
        if (GetLastError()!=ERROR_FILE_NOT_FOUND) return false;
        PSECURITY_DESCRIPTOR sd{};
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)",
            SDDL_REVISION_1,&sd,nullptr)) return false;
        Local release(sd,LocalFree);
        SECURITY_ATTRIBUTES attr{sizeof(attr),sd,FALSE};
        // Another process winning the race is an error, never a reason to
        // continue with an existing directory.
        if (!CreateDirectoryW(path.c_str(),&attr)) return false;
        if (!CreateDirectoryW(marker.c_str(),nullptr)) {
            RemoveDirectoryW(path.c_str());
            return false;
        }
    } else if (mode!=L'1') {
        return false;
    }
    if (!safeObject(path,true) || !safeObject(marker,true)) return false;
    if (!SetFileAttributesW(marker.c_str(),FILE_ATTRIBUTE_HIDDEN)) return false;
    for (auto relative : {L"bin",L"driver",L"client-runtime",L"zakopw.exe",L"zakopW-Desktop.exe",
                          L"wfp-route.exe",L"bin\\xray.exe",L"bin\\wintun.dll",
                          L"bin\\roots.pem",L"bin\\Xray-LICENSE.txt",L"bin\\Wintun-LICENSE.txt"}) {
        const auto child=path+L"\\"+relative;
        if (GetFileAttributesW(child.c_str())==INVALID_FILE_ATTRIBUTES) {
            if (GetLastError()!=ERROR_FILE_NOT_FOUND && GetLastError()!=ERROR_PATH_NOT_FOUND) return false;
        } else if (!safeObject(child,true,!wcschr(relative,L'.'))) return false;
    }
    return true;
}
}

// Run once after InstallServices. A restarted controller recovers its NRPT
// journal even if the DNS guard died in the same crash. Bound crash loops.
extern "C" __declspec(dllexport) UINT __stdcall ConfigureNetworkRecovery(MSIHANDLE h) {
    wchar_t exe[512]{};
    DWORD size=ARRAYSIZE(exe);
    if (MsiGetPropertyW(h,L"CustomActionData",exe,&size)!=ERROR_SUCCESS || !size)
        return ERROR_INSTALL_FAILURE;
    using Service=std::unique_ptr<SC_HANDLE__, decltype(&CloseServiceHandle)>;
    Service scm(OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT),CloseServiceHandle);
    if (!scm) return ERROR_INSTALL_FAILURE;
    Service svc(OpenServiceW(scm.get(),L"ZakopWNetwork",
        SERVICE_QUERY_CONFIG|SERVICE_CHANGE_CONFIG|SERVICE_START),CloseServiceHandle);
    if (!svc) return ERROR_INSTALL_FAILURE;
    alignas(QUERY_SERVICE_CONFIGW) BYTE buffer[8192]{};
    auto cfg=reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer);
    if (!QueryServiceConfigW(svc.get(),cfg,sizeof(buffer),&size) || !cfg->lpBinaryPathName)
        return ERROR_INSTALL_FAILURE;
    wchar_t expected[550]{};
    if (swprintf_s(expected,L"\"%s\" msi-service",exe)<0) return ERROR_INSTALL_FAILURE;
    if (_wcsicmp(cfg->lpBinaryPathName,expected)!=0) {
        if (wcschr(exe,L' ') || swprintf_s(expected,L"%s msi-service",exe)<0 ||
            _wcsicmp(cfg->lpBinaryPathName,expected)!=0) return ERROR_INSTALL_FAILURE;
    }
    SC_ACTION actions[]={{SC_ACTION_RESTART,3000},{SC_ACTION_RESTART,10000},{SC_ACTION_NONE,0}};
    SERVICE_FAILURE_ACTIONSW recovery{3600,nullptr,nullptr,ARRAYSIZE(actions),actions};
    return ChangeServiceConfig2W(svc.get(),SERVICE_CONFIG_FAILURE_ACTIONS,&recovery)
        ? ERROR_SUCCESS : ERROR_INSTALL_FAILURE;
}

extern "C" __declspec(dllexport) UINT __stdcall PrepareZakopFolder(MSIHANDLE h) {
    wchar_t data[512]{};
    DWORD size=ARRAYSIZE(data);
    try {
        if (MsiGetPropertyW(h,L"CustomActionData",data,&size)==ERROR_SUCCESS &&
            size>41 && data[1]==L'|' && data[40]==L'|' && folder(h,data+41,data[0],std::wstring(data+2,38))) return ERROR_SUCCESS;
    } catch (...) {}
    if(data[0]==L'D' || data[0]==L'C') return ERROR_INSTALL_FAILURE;
    auto record=MsiCreateRecord(1);
    MsiRecordSetInteger(record,1,25001);
    MsiProcessMessage(h,INSTALLMESSAGE_ERROR,record);
    MsiCloseHandle(record);
    return ERROR_INSTALL_FAILURE;
}
