#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#include <cwctype>
#include <mutex>
#include <string>

#include "../intercept/ProcessClassifier.hpp"

// ============================================================================
// UserEnvShim.cpp —— Codex CLI (codex.exe) 专用 userenv.dll 侧载代理垫片
//
// 设计说明：
//   - codex.exe（Rust 原生二进制）静态导入 userenv.dll（GetUserProfileDirectoryW 等），
//     且不导入 version.dll / dbghelp.dll；userenv.dll 不在 Windows KnownDLLs 列表中。
//   - 本垫片部署到 codex.exe 同目录后，仅在当前宿主为 Codex 进程时加载同目录的 codex_proxy.dll；
//     若同目录（如 ~/.local/bin）存在其它工具也加载了本 DLL，仅透明转发至 System32\userenv.dll，
//     不注入、不干扰任何非 Codex 进程。
//   - 所有系统导出均按需懒加载 System32\userenv.dll，避免 DllMain Loader Lock。
// ============================================================================

namespace {

HMODULE g_shimModule = nullptr;
HMODULE g_systemUserEnv = nullptr;
HMODULE g_proxyModule = nullptr;
std::once_flag g_systemUserEnvOnce;
std::once_flag g_proxyModuleOnce;

std::wstring GetModuleDirectory(HMODULE module) {
    wchar_t path[MAX_PATH] = {};
    const DWORD len = GetModuleFileNameW(module, path, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return L"";

    std::wstring result(path, len);
    const size_t slash = result.find_last_of(L"\\/");
    return slash == std::wstring::npos ? L"" : result.substr(0, slash);
}

std::string GetCurrentProcessBaseNameAscii() {
    char path[MAX_PATH] = {};
    const DWORD len = GetModuleFileNameA(nullptr, path, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return "";
    return codex_proxy::ExtractProcessLeaf(std::string(path, len));
}

bool IsCodexTargetProcess() {
    const std::string name = GetCurrentProcessBaseNameAscii();
    return codex_proxy::IsCodexCliExecutable(name) || codex_proxy::IsCodexDesktopExecutable(name);
}

void EnsureProxyLoadedForCodex() {
    if (!IsCodexTargetProcess()) return;

    std::call_once(g_proxyModuleOnce, []() {
        const std::wstring directory = GetModuleDirectory(g_shimModule);
        if (directory.empty()) return;

        const std::wstring path = directory + L"\\codex_proxy.dll";
        g_proxyModule = LoadLibraryExW(path.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
    });
}

HMODULE LoadSystemUserEnv() {
    std::call_once(g_systemUserEnvOnce, []() {
        wchar_t systemDirectory[MAX_PATH] = {};
        const UINT len = GetSystemDirectoryW(systemDirectory, MAX_PATH);
        if (len == 0 || len >= MAX_PATH) return;

        const std::wstring path = std::wstring(systemDirectory, len) + L"\\userenv.dll";
        g_systemUserEnv = LoadLibraryExW(path.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
    });
    return g_systemUserEnv;
}

template <typename Function>
Function ResolveSystemExport(const char* name) {
    EnsureProxyLoadedForCodex();
    const HMODULE module = LoadSystemUserEnv();
    if (!module) return nullptr;

    const FARPROC address = GetProcAddress(module, name);
    if (!address) SetLastError(ERROR_PROC_NOT_FOUND);
    return reinterpret_cast<Function>(address);
}

#define RESOLVE_OR_RETURN(name, type, fallback) \
    const auto function = ResolveSystemExport<type>(#name); \
    if (!function) return fallback

}  // namespace

extern "C" {

BOOL WINAPI UserEnvProxy_GetUserProfileDirectoryA(HANDLE hToken, LPSTR lpProfileDir, LPDWORD lpcchSize) {
    using Fn = BOOL(WINAPI*)(HANDLE, LPSTR, LPDWORD);
    RESOLVE_OR_RETURN(GetUserProfileDirectoryA, Fn, FALSE);
    return function(hToken, lpProfileDir, lpcchSize);
}

BOOL WINAPI UserEnvProxy_GetUserProfileDirectoryW(HANDLE hToken, LPWSTR lpProfileDir, LPDWORD lpcchSize) {
    using Fn = BOOL(WINAPI*)(HANDLE, LPWSTR, LPDWORD);
    RESOLVE_OR_RETURN(GetUserProfileDirectoryW, Fn, FALSE);
    return function(hToken, lpProfileDir, lpcchSize);
}

BOOL WINAPI UserEnvProxy_GetAllUsersProfileDirectoryA(LPSTR lpProfileDir, LPDWORD lpcchSize) {
    using Fn = BOOL(WINAPI*)(LPSTR, LPDWORD);
    RESOLVE_OR_RETURN(GetAllUsersProfileDirectoryA, Fn, FALSE);
    return function(lpProfileDir, lpcchSize);
}

BOOL WINAPI UserEnvProxy_GetAllUsersProfileDirectoryW(LPWSTR lpProfileDir, LPDWORD lpcchSize) {
    using Fn = BOOL(WINAPI*)(LPWSTR, LPDWORD);
    RESOLVE_OR_RETURN(GetAllUsersProfileDirectoryW, Fn, FALSE);
    return function(lpProfileDir, lpcchSize);
}

BOOL WINAPI UserEnvProxy_GetDefaultUserProfileDirectoryA(LPSTR lpProfileDir, LPDWORD lpcchSize) {
    using Fn = BOOL(WINAPI*)(LPSTR, LPDWORD);
    RESOLVE_OR_RETURN(GetDefaultUserProfileDirectoryA, Fn, FALSE);
    return function(lpProfileDir, lpcchSize);
}

BOOL WINAPI UserEnvProxy_GetDefaultUserProfileDirectoryW(LPWSTR lpProfileDir, LPDWORD lpcchSize) {
    using Fn = BOOL(WINAPI*)(LPWSTR, LPDWORD);
    RESOLVE_OR_RETURN(GetDefaultUserProfileDirectoryW, Fn, FALSE);
    return function(lpProfileDir, lpcchSize);
}

BOOL WINAPI UserEnvProxy_GetProfilesDirectoryA(LPSTR lpProfileDir, LPDWORD lpcchSize) {
    using Fn = BOOL(WINAPI*)(LPSTR, LPDWORD);
    RESOLVE_OR_RETURN(GetProfilesDirectoryA, Fn, FALSE);
    return function(lpProfileDir, lpcchSize);
}

BOOL WINAPI UserEnvProxy_GetProfilesDirectoryW(LPWSTR lpProfileDir, LPDWORD lpcchSize) {
    using Fn = BOOL(WINAPI*)(LPWSTR, LPDWORD);
    RESOLVE_OR_RETURN(GetProfilesDirectoryW, Fn, FALSE);
    return function(lpProfileDir, lpcchSize);
}

BOOL WINAPI UserEnvProxy_GetProfileType(DWORD* dwFlags) {
    using Fn = BOOL(WINAPI*)(DWORD*);
    RESOLVE_OR_RETURN(GetProfileType, Fn, FALSE);
    return function(dwFlags);
}

BOOL WINAPI UserEnvProxy_CreateEnvironmentBlock(LPVOID* lpEnvironment, HANDLE hToken, BOOL bInherit) {
    using Fn = BOOL(WINAPI*)(LPVOID*, HANDLE, BOOL);
    RESOLVE_OR_RETURN(CreateEnvironmentBlock, Fn, FALSE);
    return function(lpEnvironment, hToken, bInherit);
}

BOOL WINAPI UserEnvProxy_DestroyEnvironmentBlock(LPVOID lpEnvironment) {
    using Fn = BOOL(WINAPI*)(LPVOID);
    RESOLVE_OR_RETURN(DestroyEnvironmentBlock, Fn, FALSE);
    return function(lpEnvironment);
}

BOOL WINAPI UserEnvProxy_ExpandEnvironmentStringsForUserA(HANDLE hToken, LPCSTR lpSrc, LPSTR lpDest, DWORD dwSize) {
    using Fn = BOOL(WINAPI*)(HANDLE, LPCSTR, LPSTR, DWORD);
    RESOLVE_OR_RETURN(ExpandEnvironmentStringsForUserA, Fn, FALSE);
    return function(hToken, lpSrc, lpDest, dwSize);
}

BOOL WINAPI UserEnvProxy_ExpandEnvironmentStringsForUserW(HANDLE hToken, LPCWSTR lpSrc, LPWSTR lpDest, DWORD dwSize) {
    using Fn = BOOL(WINAPI*)(HANDLE, LPCWSTR, LPWSTR, DWORD);
    RESOLVE_OR_RETURN(ExpandEnvironmentStringsForUserW, Fn, FALSE);
    return function(hToken, lpSrc, lpDest, dwSize);
}

BOOL WINAPI UserEnvProxy_LoadUserProfileA(HANDLE hToken, void* lpProfileInfo) {
    using Fn = BOOL(WINAPI*)(HANDLE, void*);
    RESOLVE_OR_RETURN(LoadUserProfileA, Fn, FALSE);
    return function(hToken, lpProfileInfo);
}

BOOL WINAPI UserEnvProxy_LoadUserProfileW(HANDLE hToken, void* lpProfileInfo) {
    using Fn = BOOL(WINAPI*)(HANDLE, void*);
    RESOLVE_OR_RETURN(LoadUserProfileW, Fn, FALSE);
    return function(hToken, lpProfileInfo);
}

BOOL WINAPI UserEnvProxy_UnloadUserProfile(HANDLE hToken, HANDLE hProfile) {
    using Fn = BOOL(WINAPI*)(HANDLE, HANDLE);
    RESOLVE_OR_RETURN(UnloadUserProfile, Fn, FALSE);
    return function(hToken, hProfile);
}

HRESULT WINAPI UserEnvProxy_CreateProfile(LPCWSTR pszUserSid, LPCWSTR pszUserName, LPWSTR pszProfilePath, DWORD cchProfilePath) {
    using Fn = HRESULT(WINAPI*)(LPCWSTR, LPCWSTR, LPWSTR, DWORD);
    RESOLVE_OR_RETURN(CreateProfile, Fn, E_FAIL);
    return function(pszUserSid, pszUserName, pszProfilePath, cchProfilePath);
}

BOOL WINAPI UserEnvProxy_DeleteProfileA(LPCSTR lpSidString, LPCSTR lpProfilePath, LPCSTR lpComputerName) {
    using Fn = BOOL(WINAPI*)(LPCSTR, LPCSTR, LPCSTR);
    RESOLVE_OR_RETURN(DeleteProfileA, Fn, FALSE);
    return function(lpSidString, lpProfilePath, lpComputerName);
}

BOOL WINAPI UserEnvProxy_DeleteProfileW(LPCWSTR lpSidString, LPCWSTR lpProfilePath, LPCWSTR lpComputerName) {
    using Fn = BOOL(WINAPI*)(LPCWSTR, LPCWSTR, LPCWSTR);
    RESOLVE_OR_RETURN(DeleteProfileW, Fn, FALSE);
    return function(lpSidString, lpProfilePath, lpComputerName);
}

HRESULT WINAPI UserEnvProxy_CreateAppContainerProfile(
    PCWSTR pszAppContainerName, PCWSTR pszDisplayName, PCWSTR pszDescription,
    void* pCapabilities, DWORD dwCapabilityCount, PSID* ppSidAppContainerSid) {
    using Fn = HRESULT(WINAPI*)(PCWSTR, PCWSTR, PCWSTR, void*, DWORD, PSID*);
    RESOLVE_OR_RETURN(CreateAppContainerProfile, Fn, E_FAIL);
    return function(pszAppContainerName, pszDisplayName, pszDescription, pCapabilities, dwCapabilityCount, ppSidAppContainerSid);
}

HRESULT WINAPI UserEnvProxy_DeleteAppContainerProfile(PCWSTR pszAppContainerName) {
    using Fn = HRESULT(WINAPI*)(PCWSTR);
    RESOLVE_OR_RETURN(DeleteAppContainerProfile, Fn, E_FAIL);
    return function(pszAppContainerName);
}

HRESULT WINAPI UserEnvProxy_DeriveAppContainerSidFromAppContainerName(PCWSTR pszAppContainerName, PSID* ppsidAppContainerSid) {
    using Fn = HRESULT(WINAPI*)(PCWSTR, PSID*);
    RESOLVE_OR_RETURN(DeriveAppContainerSidFromAppContainerName, Fn, E_FAIL);
    return function(pszAppContainerName, ppsidAppContainerSid);
}

HRESULT WINAPI UserEnvProxy_DeriveRestrictedAppContainerSidFromAppContainerSidAndRestrictedName(
    PSID psidAppContainerSid, PCWSTR pszRestrictedAppContainerName, PSID* ppsidRestrictedAppContainerSid) {
    using Fn = HRESULT(WINAPI*)(PSID, PCWSTR, PSID*);
    RESOLVE_OR_RETURN(DeriveRestrictedAppContainerSidFromAppContainerSidAndRestrictedName, Fn, E_FAIL);
    return function(psidAppContainerSid, pszRestrictedAppContainerName, ppsidRestrictedAppContainerSid);
}

HRESULT WINAPI UserEnvProxy_GetAppContainerFolderPath(PCWSTR pszAppContainerSid, PWSTR* ppszPath) {
    using Fn = HRESULT(WINAPI*)(PCWSTR, PWSTR*);
    RESOLVE_OR_RETURN(GetAppContainerFolderPath, Fn, E_FAIL);
    return function(pszAppContainerSid, ppszPath);
}

HRESULT WINAPI UserEnvProxy_GetAppContainerRegistryLocation(REGSAM desiredAccess, PHKEY phAppContainerKey) {
    using Fn = HRESULT(WINAPI*)(REGSAM, PHKEY);
    RESOLVE_OR_RETURN(GetAppContainerRegistryLocation, Fn, E_FAIL);
    return function(desiredAccess, phAppContainerKey);
}

HANDLE WINAPI UserEnvProxy_EnterCriticalPolicySection(BOOL bMachine) {
    using Fn = HANDLE(WINAPI*)(BOOL);
    RESOLVE_OR_RETURN(EnterCriticalPolicySection, Fn, nullptr);
    return function(bMachine);
}

BOOL WINAPI UserEnvProxy_LeaveCriticalPolicySection(HANDLE hSection) {
    using Fn = BOOL(WINAPI*)(HANDLE);
    RESOLVE_OR_RETURN(LeaveCriticalPolicySection, Fn, FALSE);
    return function(hSection);
}

BOOL WINAPI UserEnvProxy_FreeGPOListA(void* pGPOList) {
    using Fn = BOOL(WINAPI*)(void*);
    RESOLVE_OR_RETURN(FreeGPOListA, Fn, FALSE);
    return function(pGPOList);
}

BOOL WINAPI UserEnvProxy_FreeGPOListW(void* pGPOList) {
    using Fn = BOOL(WINAPI*)(void*);
    RESOLVE_OR_RETURN(FreeGPOListW, Fn, FALSE);
    return function(pGPOList);
}

BOOL WINAPI UserEnvProxy_GetGPOListA(HANDLE hToken, LPCSTR lpName, LPCSTR lpHostName, LPCSTR lpComputerName, DWORD dwFlags, void** pGPOList) {
    using Fn = BOOL(WINAPI*)(HANDLE, LPCSTR, LPCSTR, LPCSTR, DWORD, void**);
    RESOLVE_OR_RETURN(GetGPOListA, Fn, FALSE);
    return function(hToken, lpName, lpHostName, lpComputerName, dwFlags, pGPOList);
}

BOOL WINAPI UserEnvProxy_GetGPOListW(HANDLE hToken, LPCWSTR lpName, LPCWSTR lpHostName, LPCWSTR lpComputerName, DWORD dwFlags, void** pGPOList) {
    using Fn = BOOL(WINAPI*)(HANDLE, LPCWSTR, LPCWSTR, LPCWSTR, DWORD, void**);
    RESOLVE_OR_RETURN(GetGPOListW, Fn, FALSE);
    return function(hToken, lpName, lpHostName, lpComputerName, dwFlags, pGPOList);
}

DWORD WINAPI UserEnvProxy_GetAppliedGPOListA(DWORD dwFlags, LPCSTR pMachineName, PSID pSidUser, GUID* pGuidExtension, void** ppGPOList) {
    using Fn = DWORD(WINAPI*)(DWORD, LPCSTR, PSID, GUID*, void**);
    RESOLVE_OR_RETURN(GetAppliedGPOListA, Fn, ERROR_PROC_NOT_FOUND);
    return function(dwFlags, pMachineName, pSidUser, pGuidExtension, ppGPOList);
}

DWORD WINAPI UserEnvProxy_GetAppliedGPOListW(DWORD dwFlags, LPCWSTR pMachineName, PSID pSidUser, GUID* pGuidExtension, void** ppGPOList) {
    using Fn = DWORD(WINAPI*)(DWORD, LPCWSTR, PSID, GUID*, void**);
    RESOLVE_OR_RETURN(GetAppliedGPOListW, Fn, ERROR_PROC_NOT_FOUND);
    return function(dwFlags, pMachineName, pSidUser, pGuidExtension, ppGPOList);
}

BOOL WINAPI UserEnvProxy_RefreshPolicy(BOOL bMachine) {
    using Fn = BOOL(WINAPI*)(BOOL);
    RESOLVE_OR_RETURN(RefreshPolicy, Fn, FALSE);
    return function(bMachine);
}

BOOL WINAPI UserEnvProxy_RefreshPolicyEx(BOOL bMachine, DWORD dwOptions) {
    using Fn = BOOL(WINAPI*)(BOOL, DWORD);
    RESOLVE_OR_RETURN(RefreshPolicyEx, Fn, FALSE);
    return function(bMachine, dwOptions);
}

BOOL WINAPI UserEnvProxy_RegisterGPNotification(HANDLE hEvent, BOOL bMachine) {
    using Fn = BOOL(WINAPI*)(HANDLE, BOOL);
    RESOLVE_OR_RETURN(RegisterGPNotification, Fn, FALSE);
    return function(hEvent, bMachine);
}

BOOL WINAPI UserEnvProxy_UnregisterGPNotification(HANDLE hEvent) {
    using Fn = BOOL(WINAPI*)(HANDLE);
    RESOLVE_OR_RETURN(UnregisterGPNotification, Fn, FALSE);
    return function(hEvent);
}

DWORD WINAPI UserEnvProxy_ProcessGroupPolicyCompleted(void* extensionId, void* pAsyncHandle, DWORD dwStatus) {
    using Fn = DWORD(WINAPI*)(void*, void*, DWORD);
    RESOLVE_OR_RETURN(ProcessGroupPolicyCompleted, Fn, ERROR_PROC_NOT_FOUND);
    return function(extensionId, pAsyncHandle, dwStatus);
}

DWORD WINAPI UserEnvProxy_ProcessGroupPolicyCompletedEx(void* extensionId, void* pAsyncHandle, DWORD dwStatus, HRESULT RsopStatus) {
    using Fn = DWORD(WINAPI*)(void*, void*, DWORD, HRESULT);
    RESOLVE_OR_RETURN(ProcessGroupPolicyCompletedEx, Fn, ERROR_PROC_NOT_FOUND);
    return function(extensionId, pAsyncHandle, dwStatus, RsopStatus);
}

HRESULT WINAPI UserEnvProxy_RsopAccessCheckByType(
    PSECURITY_DESCRIPTOR pSecurityDescriptor, PSID pPrincipalSelfSid, void* pRsopToken,
    DWORD dwDesiredAccessMask, POBJECT_TYPE_LIST pObjectTypeList, DWORD ObjectTypeListLength,
    PGENERIC_MAPPING pGenericMapping, PPRIVILEGE_SET pPrivilegeSet, LPDWORD pdwPrivilegeSetLength,
    LPDWORD pdwGrantedAccessMask, LPBOOL pbAccessStatus) {
    using Fn = HRESULT(WINAPI*)(PSECURITY_DESCRIPTOR, PSID, void*, DWORD, POBJECT_TYPE_LIST, DWORD,
                                PGENERIC_MAPPING, PPRIVILEGE_SET, LPDWORD, LPDWORD, LPBOOL);
    RESOLVE_OR_RETURN(RsopAccessCheckByType, Fn, E_FAIL);
    return function(pSecurityDescriptor, pPrincipalSelfSid, pRsopToken, dwDesiredAccessMask,
                    pObjectTypeList, ObjectTypeListLength, pGenericMapping, pPrivilegeSet,
                    pdwPrivilegeSetLength, pdwGrantedAccessMask, pbAccessStatus);
}

HRESULT WINAPI UserEnvProxy_RsopFileAccessCheck(
    LPWSTR pszFileName, void* pRsopToken, DWORD dwDesiredAccessMask,
    LPDWORD pdwGrantedAccessMask, LPBOOL pbAccessStatus) {
    using Fn = HRESULT(WINAPI*)(LPWSTR, void*, DWORD, LPDWORD, LPBOOL);
    RESOLVE_OR_RETURN(RsopFileAccessCheck, Fn, E_FAIL);
    return function(pszFileName, pRsopToken, dwDesiredAccessMask, pdwGrantedAccessMask, pbAccessStatus);
}

BOOL WINAPI UserEnvProxy_RsopLoggingEnabled() {
    using Fn = BOOL(WINAPI*)();
    RESOLVE_OR_RETURN(RsopLoggingEnabled, Fn, FALSE);
    return function();
}

HRESULT WINAPI UserEnvProxy_RsopResetPolicySettingStatus(DWORD dwFlags, void* pServices, void* pSettingInstance) {
    using Fn = HRESULT(WINAPI*)(DWORD, void*, void*);
    RESOLVE_OR_RETURN(RsopResetPolicySettingStatus, Fn, E_FAIL);
    return function(dwFlags, pServices, pSettingInstance);
}

HRESULT WINAPI UserEnvProxy_RsopSetPolicySettingStatus(
    DWORD dwFlags, void* pServices, void* pSettingInstance, DWORD nInfo, void* pStatus) {
    using Fn = HRESULT(WINAPI*)(DWORD, void*, void*, DWORD, void*);
    RESOLVE_OR_RETURN(RsopSetPolicySettingStatus, Fn, E_FAIL);
    return function(dwFlags, pServices, pSettingInstance, nInfo, pStatus);
}

DWORD WINAPI UserEnvProxy_ForceSyncFgPolicy(LPWSTR szUserSid) {
    using Fn = DWORD(WINAPI*)(LPWSTR);
    RESOLVE_OR_RETURN(ForceSyncFgPolicy, Fn, ERROR_PROC_NOT_FOUND);
    return function(szUserSid);
}

DWORD WINAPI UserEnvProxy_GenerateGPNotification(BOOL bMachine, LPCWSTR lpwszMgmtProduct, DWORD dwMgmtProductOptions) {
    using Fn = DWORD(WINAPI*)(BOOL, LPCWSTR, DWORD);
    RESOLVE_OR_RETURN(GenerateGPNotification, Fn, ERROR_PROC_NOT_FOUND);
    return function(bMachine, lpwszMgmtProduct, dwMgmtProductOptions);
}

DWORD WINAPI UserEnvProxy_WaitForMachinePolicyForegroundProcessing() {
    using Fn = DWORD(WINAPI*)();
    RESOLVE_OR_RETURN(WaitForMachinePolicyForegroundProcessing, Fn, ERROR_PROC_NOT_FOUND);
    return function();
}

DWORD WINAPI UserEnvProxy_WaitForUserPolicyForegroundProcessing() {
    using Fn = DWORD(WINAPI*)();
    RESOLVE_OR_RETURN(WaitForUserPolicyForegroundProcessing, Fn, ERROR_PROC_NOT_FOUND);
    return function();
}

BOOL WINAPI UserEnvProxy_AreThereVisibleLogoffScripts(BOOL* pbScripts) {
    using Fn = BOOL(WINAPI*)(BOOL*);
    RESOLVE_OR_RETURN(AreThereVisibleLogoffScripts, Fn, FALSE);
    return function(pbScripts);
}

BOOL WINAPI UserEnvProxy_AreThereVisibleShutdownScripts(BOOL* pbScripts) {
    using Fn = BOOL(WINAPI*)(BOOL*);
    RESOLVE_OR_RETURN(AreThereVisibleShutdownScripts, Fn, FALSE);
    return function(pbScripts);
}

BOOL WINAPI UserEnvProxy_HasPolicyForegroundProcessingCompleted(BOOL bMachine, void* pAsyncHandle) {
    using Fn = BOOL(WINAPI*)(BOOL, void*);
    RESOLVE_OR_RETURN(HasPolicyForegroundProcessingCompleted, Fn, FALSE);
    return function(bMachine, pAsyncHandle);
}

DWORD WINAPI UserEnvProxy_GetNextFgPolicyRefreshInfo(LPWSTR szUserSid, void* pInfo) {
    using Fn = DWORD(WINAPI*)(LPWSTR, void*);
    RESOLVE_OR_RETURN(GetNextFgPolicyRefreshInfo, Fn, ERROR_PROC_NOT_FOUND);
    return function(szUserSid, pInfo);
}

DWORD WINAPI UserEnvProxy_GetPreviousFgPolicyRefreshInfo(LPWSTR szUserSid, void* pInfo) {
    using Fn = DWORD(WINAPI*)(LPWSTR, void*);
    RESOLVE_OR_RETURN(GetPreviousFgPolicyRefreshInfo, Fn, ERROR_PROC_NOT_FOUND);
    return function(szUserSid, pInfo);
}

HRESULT WINAPI UserEnvProxy_DllCanUnloadNow() {
    using Fn = HRESULT(WINAPI*)();
    RESOLVE_OR_RETURN(DllCanUnloadNow, Fn, S_FALSE);
    return function();
}

HRESULT WINAPI UserEnvProxy_DllGetClassObject(REFCLSID rclsid, REFIID riid, LPVOID* ppv) {
    using Fn = HRESULT(WINAPI*)(REFCLSID, REFIID, LPVOID*);
    RESOLVE_OR_RETURN(DllGetClassObject, Fn, CLASS_E_CLASSNOTAVAILABLE);
    return function(rclsid, riid, ppv);
}

HRESULT WINAPI UserEnvProxy_DllRegisterServer() {
    using Fn = HRESULT(WINAPI*)();
    RESOLVE_OR_RETURN(DllRegisterServer, Fn, E_FAIL);
    return function();
}

HRESULT WINAPI UserEnvProxy_DllUnregisterServer() {
    using Fn = HRESULT(WINAPI*)();
    RESOLVE_OR_RETURN(DllUnregisterServer, Fn, E_FAIL);
    return function();
}

}  // extern "C"

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_shimModule = module;
        DisableThreadLibraryCalls(module);
        // 在 DLL 注入阶段同步装载 Codex 代理主体，确保即使宿主尚未调用 userenv 导出也会提前安装 Winsock Hook。
        EnsureProxyLoadedForCodex();
    }
    return TRUE;
}
