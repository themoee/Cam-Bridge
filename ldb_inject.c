/* ldb_inject.c - inject ldb_focus.dll into LockDownBrowser.exe.
 *
 * usage: ldb_inject.exe            (run ELEVATED - LDB runs as admin)
 * Waits up to 5 minutes for LockDownBrowser.exe to appear, injects
 * ldb_focus.dll (which must sit next to this exe), then exits.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <tlhelp32.h>

typedef DWORD (WINAPI *GetPidFn)(const char *name);

static DWORD FindPid(const char *name)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32 pe;
    pe.dwSize = sizeof pe;
    DWORD pid = 0;
    if (Process32First(snap, &pe)) {
        do {
            if (!_stricmp(pe.szExeFile, name)) { pid = pe.th32ProcessID; break; }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

int main(void)
{
    char dll[MAX_PATH];
    GetModuleFileNameA(NULL, dll, MAX_PATH);
    char *slash = strrchr(dll, '\\');
    if (slash) *(slash + 1) = '\0';
    strcat_s(dll, sizeof dll, "ldb_focus.dll");
    if (GetFileAttributesA(dll) == INVALID_FILE_ATTRIBUTES) {
        printf("ldb_focus.dll not found next to ldb_inject.exe\n");
        return 1;
    }

    printf("waiting for LockDownBrowser.exe (up to 5 min)...\n");
    DWORD pid = 0;
    for (int i = 0; i < 300; i++) {
        pid = FindPid("LockDownBrowser.exe");
        if (pid) break;
        Sleep(1000);
    }
    if (!pid) { printf("LockDownBrowser.exe never appeared\n"); return 1; }
    printf("found LDB pid %lu - injecting %s\n", pid, dll);

    HANDLE h = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                           PROCESS_VM_OPERATION  | PROCESS_VM_WRITE |
                           PROCESS_VM_READ, FALSE, pid);
    if (!h) { printf("OpenProcess failed gle=%lu (are we elevated?)\n", GetLastError()); return 1; }

    SIZE_T len = strlen(dll) + 1;
    void *remote = VirtualAllocEx(h, NULL, len, MEM_COMMIT, PAGE_READWRITE);
    if (!remote) { printf("VirtualAllocEx failed\n"); CloseHandle(h); return 1; }
    if (!WriteProcessMemory(h, remote, dll, len, NULL)) {
        printf("WriteProcessMemory failed\n"); VirtualFreeEx(h, remote, 0, MEM_RELEASE); CloseHandle(h); return 1;
    }
    HANDLE th = CreateRemoteThread(h, NULL, 0,
        (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleA("kernel32"), "LoadLibraryA"),
        remote, 0, NULL);
    if (!th) { printf("CreateRemoteThread failed gle=%lu\n", GetLastError()); return 1; }
    WaitForSingleObject(th, 10000);
    DWORD rc = 0;
    GetExitCodeThread(th, &rc);
    CloseHandle(th);
    VirtualFreeEx(h, remote, 0, MEM_RELEASE);
    CloseHandle(h);
    if (rc) printf("injected OK (LoadLibrary returned %lu)\n", rc);
    else   printf("injection FAILED (LoadLibrary returned 0)\n");
    return rc ? 0 : 1;
}
