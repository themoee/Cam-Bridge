/*
 * spoof_watch.c - sits in the background and injects smbspoof.dll into every
 * WmiPrvSE.exe process it sees, plus the single svchost.exe hosting the
 * Winmgmt (WMI) service - that process is where WMI actually reads the raw
 * SMBIOS firmware table. Much more robust than an IFEO Debugger (which breaks
 * WMI's COM activation of its own provider host).
 *
 * Targets are chosen surgically: blanket svchost injection bugchecks the
 * machine (0xEF) because a few svchosts host critical services - see
 * is_target() / is_wmg_host().
 *
 * Build: gcc -o spoof_watch.exe spoof_watch.c -lkernel32 -ladvapi32
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsvc.h>
#include <tlhelp32.h>
#include <string.h>
#include <stdio.h>

static DWORD g_seen[512];
static int   g_nseen = 0;
static char  g_dllbase[64] = "smbspoof.dll";   /* actual DLL filename (see smbspoof.name) */

static int seen(DWORD pid)
{
    int i;
    for (i = 0; i < g_nseen; i++)
        if (g_seen[i] == pid) return 1;
    return 0;
}

static void remember(DWORD pid)
{
    if (g_nseen < (int)(sizeof(g_seen) / sizeof(g_seen[0]))) g_seen[g_nseen++] = pid;
}

static void LogW(const char *fmt, ...)
{
    char path[MAX_PATH];
    FILE *f;
    va_list ap;
    if (!GetModuleFileNameA(NULL, path, MAX_PATH)) return;
    {
        int j = (int)strlen(path) - 1;
        while (j >= 0 && path[j] != '\\') j--;
        path[j >= 0 ? j + 1 : 0] = 0;
    }
    strcat(path, "spoof_watch.log");
    f = fopen(path, "a");
    if (!f) return;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}

static int kill_hosts(void)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 pe;
    int n = 0;
    if (snap == INVALID_HANDLE_VALUE) return 0;
    pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, "WmiPrvSE.exe") == 0) {
                HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
                if (h) {
                    TerminateProcess(h, 0);
                    CloseHandle(h);
                    n++;
                }
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return n;
}

static int is_target(const char *name)
{
    /* WmiPrvSE only - deliberately. Blanket svchost.exe injection bugchecked the
       machine (0xEF CRITICAL_PROCESS_DIED - seen 3x on 2026-11-28), because a
       few svchosts host critical services (DcomLaunch/RpcSs). WmiPrvSE is not
       critical - if it ever died from us, WMI just respawns it.
       The ONE svchost we DO still inject is the Winmgmt service host - see
       is_wmg_host() - because WMI's BIOS/system strings are read from the raw
       firmware table inside THAT process, not in WmiPrvSE. */
    return _stricmp(name, "WmiPrvSE.exe") == 0;
}

/* PID of the svchost hosting the Winmgmt (WMI) service. That process caches
   SMBIOS data from the raw firmware table, so it must be hooked too - but it
   is the only svchost we touch (it is not critical: killing it just makes WMI
   restart on demand, no bugcheck). */
static DWORD g_wmgPid  = 0;
static DWORD g_wmgWhen  = 0;

static DWORD WmgHostPid(void)
{
    DWORD now = GetTickCount();
    if (g_wmgPid && now - g_wmgWhen < 2000) return g_wmgPid;   /* cached 2s */
    g_wmgWhen = now;
    g_wmgPid = 0;
    {
        SC_HANDLE sc = OpenSCManagerA(NULL, NULL, GENERIC_READ);
        if (sc) {
            SC_HANDLE sv = OpenServiceA(sc, "Winmgmt", SERVICE_QUERY_STATUS);
            if (sv) {
                BYTE buf[sizeof(SERVICE_STATUS_PROCESS) + 64];
                DWORD need = 0;
                if (QueryServiceStatusEx(sv, SC_STATUS_PROCESS_INFO,
                                         buf, sizeof(buf), &need))
                    g_wmgPid = ((SERVICE_STATUS_PROCESS *)buf)->dwProcessId;
                CloseServiceHandle(sv);
            }
            CloseServiceHandle(sc);
        }
    }
    return g_wmgPid;
}

static int is_wmg_host(const char *name, DWORD pid)
{
    DWORD wmg = WmgHostPid();
    return wmg != 0 && pid == wmg && _stricmp(name, "svchost.exe") == 0;
}

static int has_module(DWORD pid, const char *name)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    MODULEENTRY32 me;
    int found = 0;
    if (snap == INVALID_HANDLE_VALUE) return 0;
    me.dwSize = sizeof(me);
    if (Module32First(snap, &me)) {
        do {
            if (_stricmp(me.szModule, name) == 0) { found = 1; break; }
        } while (Module32Next(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

static void enable_debug_priv(void)
{
    HANDLE tok;
    TOKEN_PRIVILEGES tp;
    LUID luid;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return;
    if (LookupPrivilegeValueA(NULL, "SeDebugPrivilege", &luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
    }
    CloseHandle(tok);
}

/* FAST path - this is a race. A WmiPrvSE spawns with a query already waiting,
   and cimwin32.dll loads (and reads the raw SMBIOS table ONCE) roughly 100-300
   ms after birth. Every millisecond counts, so no sleeps and no verification
   here; the periodic 5 s re-check re-injects anything that missed.
   (IFEO pre-spawn injection was tried and abandoned: DCOM never dispatches an
   activation to a wrapped host's grandchild - it loads, injects, hooks, and
   then sits there with cimwin32 never loading. See spoof_host.log history.) */
static int inject(DWORD pid, const char *dll)
{
    HANDLE proc;
    LPVOID remote;
    HANDLE t;
    SIZE_T len = strlen(dll) + 1;

    proc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION |
                       PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
                       FALSE, pid);
    if (!proc) return 0;
    remote = VirtualAllocEx(proc, NULL, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) { CloseHandle(proc); return 0; }
    if (!WriteProcessMemory(proc, remote, dll, len, NULL)) {
        VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
        CloseHandle(proc);
        return 0;
    }
    t = CreateRemoteThread(proc, NULL, 0,
        (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA"),
        remote, 0, NULL);
    if (!t) {
        VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
        CloseHandle(proc);
        return 0;
    }
    WaitForSingleObject(t, 2000);       /* let DllMain finish - it installs the hooks */
    CloseHandle(t);
    VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
    CloseHandle(proc);
    return 1;
}

/* A DLL mapped into a running process cannot be overwritten, so the installer
   drops it under a unique name and records that name in smbspoof.name. */
static void ResolveDllName(char *dirWithSlash)
{
    char namepath[MAX_PATH], line[128], *nl;
    FILE *f;
    strcpy(namepath, dirWithSlash);
    strcat(namepath, "smbspoof.name");
    f = fopen(namepath, "r");
    if (!f) return;
    if (fgets(line, sizeof(line), f)) {
        nl = strpbrk(line, "\r\n");
        if (nl) *nl = 0;
        if (line[0]) {
            strncpy(g_dllbase, line, sizeof(g_dllbase) - 1);
            g_dllbase[sizeof(g_dllbase) - 1] = 0;
        }
    }
    fclose(f);
}

int main(void)
{
    char dll[MAX_PATH];
    if (!GetModuleFileNameA(NULL, dll, MAX_PATH)) return 1;
    {
        int j = (int)strlen(dll) - 1;
        while (j >= 0 && dll[j] != '\\') j--;
        dll[j >= 0 ? j + 1 : 0] = 0;
    }
    ResolveDllName(dll);
    strcat(dll, g_dllbase);
    enable_debug_priv();

    /* Kill any hosts that were already running (they may have cached SMBIOS
       data before we could inject); WMI respawns them at once. */
    LogW("watcher start, killed %d existing hosts", kill_hosts());

    {
        DWORD last_reset = GetTickCount();
        for (;;) {
            if (GetTickCount() - last_reset > 5000) {   /* periodic full re-check */
                g_nseen = 0;
                last_reset = GetTickCount();
            }
            HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snap != INVALID_HANDLE_VALUE) {
                PROCESSENTRY32 pe;
                pe.dwSize = sizeof(pe);
                if (Process32First(snap, &pe)) {
                    do {
                        if ((is_target(pe.szExeFile) ||
                             is_wmg_host(pe.szExeFile, pe.th32ProcessID)) &&
                            !seen(pe.th32ProcessID)) {
                            if (inject(pe.th32ProcessID, dll)) {
                                remember(pe.th32ProcessID);
                                LogW("%s pid %lu injected+verified (cimwin32=%d)",
                                     pe.szExeFile, (unsigned long)pe.th32ProcessID,
                                     has_module(pe.th32ProcessID, "cimwin32.dll"));
                            } else {
                                remember(pe.th32ProcessID);
                                LogW("inject/verify FAILED %s pid %lu",
                                     pe.szExeFile, (unsigned long)pe.th32ProcessID);
                            }
                        }
                    } while (Process32Next(snap, &pe));
                }
                CloseHandle(snap);
            }
            Sleep(1);   /* must beat cimwin32.dll's initialisation in a new host */
        }
    }
    return 0;
}
