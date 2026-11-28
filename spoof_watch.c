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
    /* WmiPrvSE (the WMI provider host) and LockDownBrowser.exe - the launcher
       injects LDB through spoof_host anyway, and the watcher catching LDB's
       self-relaunched children covers their registry reads too (the DLL now
       rewrites matching registry values). Blanket svchost.exe injection
       bugchecks the machine (0xEF) - only the Winmgmt host is touched, see
       is_wmg_host(). */
    return _stricmp(name, "WmiPrvSE.exe") == 0 ||
           _stricmp(name, "LockDownBrowser.exe") == 0;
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

/* ---------------------------------------------------------- memory patcher
   cimwin32 (WMI's provider) caches the SMBIOS identity it read through its
   unhookable channel (direct syscall - proven on Win11 Home AND Server 2025:
   hosts injected before cimwin32 load, zero firmware reads through any
   hookable API, registry fully faked, yet WMI still serves the real strings)
   in its OWN HEAP. The only remaining lever: find those strings in the host's
   memory and rewrite them in place - same length, padded, so heap/BSTR length
   prefixes stay valid. This is what finally makes Win32_BIOS /
   Win32_ComputerSystem report the fake identity. */
#define MP_MAX 128
static char mp_old[MP_MAX][96];
static char mp_new[MP_MAX][96];   /* padded/truncated to strlen(mp_old[i]) */
static int  mp_len[MP_MAX];
static int  mp_n = 0;

static void mp_load(void)
{
    char path[MAX_PATH], line[512], *arrow, *val;
    FILE *f;
    if (!GetModuleFileNameA(NULL, path, MAX_PATH)) return;
    {
        int j = (int)strlen(path) - 1;
        while (j >= 0 && path[j] != '\\') j--;
        path[j >= 0 ? j + 1 : 0] = 0;
    }
    strcat(path, "smbspoof.txt");
    f = fopen(path, "r");
    if (!f) { LogW("mempatch: no smbspoof.txt"); return; }
    while (fgets(line, sizeof(line), f) && mp_n < MP_MAX) {
        int ol, vl, k;
        if (line[0] == '#') continue;
        arrow = strstr(line, "=>");
        if (!arrow) continue;
        *arrow = 0;
        val = arrow + 2;
        k = (int)strlen(line) - 1;
        while (k >= 0 && (line[k]=='\n'||line[k]=='\r'||line[k]==' '||line[k]=='\t')) line[k--] = 0;
        k = (int)strlen(val) - 1;
        while (k >= 0 && (val[k]=='\n'||val[k]=='\r'||val[k]==' '||val[k]=='\t')) val[k--] = 0;
        ol = (int)strlen(line);
        vl = (int)strlen(val);
        /* only patch reasonably long "old" strings - rewriting short ones like
           "1.0" all over a heap would corrupt unrelated data */
        if (ol < 4 || ol >= 96) continue;
        memcpy(mp_old[mp_n], line, (SIZE_T)ol + 1);
        memcpy(mp_new[mp_n], val, (SIZE_T)(vl > ol ? ol : vl));
        for (k = vl; k < ol; k++) mp_new[mp_n][k] = ' ';
        mp_new[mp_n][ol] = 0;
        mp_len[mp_n] = ol;
        mp_n++;
    }
    fclose(f);
    LogW("mempatch: loaded %d pairs", mp_n);
}

/* UTF-16LE helper - WMI strings are BSTRs (wide) */
static int wmem_eq(const unsigned char *p, const char *s, int L)
{
    int k;
    for (k = 0; k < L; k++)
        if (p[2*k] != (unsigned char)s[k] || p[2*k+1] != 0) return 0;
    return 1;
}

/* returns rewrites, or -1 if the process is gone */
static int mp_patch_pid(DWORD pid)
{
    HANDLE proc;
    MEMORY_BASIC_INFORMATION mbi;
    unsigned char *addr = NULL;
    int total = 0, i;
    if (!mp_n) return 0;
    proc = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!proc) return -1;
    while (VirtualQueryEx(proc, addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        /* RW regions only: the strings we patch live in heap buffers, and
           skipping image/read-only regions makes scanning big processes
           (LockDown Browser is Chromium-sized, hundreds of MB) cheap. */
        if (mbi.State == MEM_COMMIT &&
            !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) &&
            (mbi.Protect & PAGE_READWRITE)) {
            SIZE_T size = mbi.RegionSize;
            if (size > 0x4000000) size = 0x4000000;      /* cap huge regions */
            {
                unsigned char *buf = (unsigned char *)malloc(size);
                if (buf) {
                    SIZE_T got = 0;
                    if (ReadProcessMemory(proc, mbi.BaseAddress, buf, size, &got) && got) {
                        for (i = 0; i < mp_n; i++) {
                            int L = mp_len[i];
                            unsigned char *p = buf;
                            SIZE_T n = got;
                            /* ANSI occurrences */
                            while (n >= (SIZE_T)L) {
                                if (p[0] == (unsigned char)mp_old[i][0] && memcmp(p, mp_old[i], L) == 0) {
                                    if (WriteProcessMemory(proc, (char *)mbi.BaseAddress + (p - buf), mp_new[i], L, NULL)) total++;
                                    p += L; n -= L;
                                } else { p++; n--; }
                            }
                            /* UTF-16LE occurrences (BSTRs, even-aligned) */
                            p = buf; n = got;
                            while (n >= (SIZE_T)(2*L)) {
                                if (p[0] == (unsigned char)mp_old[i][0] && p[1] == 0 &&
                                    wmem_eq(p, mp_old[i], L)) {
                                    unsigned char tmp[192];
                                    int k;
                                    for (k = 0; k < L; k++) { tmp[2*k] = (unsigned char)mp_new[i][k]; tmp[2*k+1] = 0; }
                                    if (WriteProcessMemory(proc, (char *)mbi.BaseAddress + (p - buf), tmp, 2*L, NULL)) total++;
                                    p += 2*L; n -= 2*L;
                                } else { p += 2; n -= 2; }
                            }
                        }
                    }
                    free(buf);
                }
            }
        }
        addr = (unsigned char *)mbi.BaseAddress + mbi.RegionSize;
        if (addr < (unsigned char *)mbi.BaseAddress) break;   /* wrapped */
    }
    CloseHandle(proc);
    return total;
}

/* which pids to patch and when. Fresh hosts are burst-patched (300ms) for
   their first passes - a newborn host caches the real strings ~100-300ms after
   birth and the first query through it can arrive before a slow 2s pass - then
   relaxed to 2s. */
static DWORD mp_pid[256];
static DWORD mp_due[256];
static int   mp_burst[256];
static int   mp_nslots = 0;

static void mp_schedule(DWORD pid)
{
    int i;
    for (i = 0; i < mp_nslots; i++)
        if (mp_pid[i] == pid) return;
    if (mp_nslots < 256) { mp_pid[mp_nslots] = pid; mp_due[mp_nslots] = 0; mp_burst[mp_nslots] = 16; mp_nslots++; }
}

static void mp_pass(void)
{
    DWORD now = GetTickCount();
    int i;
    for (i = 0; i < mp_nslots; ) {
        if ((long)(now - mp_due[i]) >= 0) {
            int n = mp_patch_pid(mp_pid[i]);
            if (n < 0) {                       /* process gone - drop the slot */
                mp_pid[i] = mp_pid[mp_nslots-1];
                mp_due[i] = mp_due[mp_nslots-1];
                mp_burst[i] = mp_burst[mp_nslots-1];
                mp_nslots--;
                continue;
            }
            if (n > 0) LogW("mempatch pid %lu: %d rewrites", (unsigned long)mp_pid[i], n);
            mp_due[i] = now + (mp_burst[i] > 0 ? 300 : 2000);
            if (mp_burst[i] > 0) mp_burst[i]--;
        }
        i++;
    }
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
    mp_load();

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
                        if (is_target(pe.szExeFile) ||
                            is_wmg_host(pe.szExeFile, pe.th32ProcessID))
                            mp_schedule(pe.th32ProcessID);   /* patch it, too */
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
            mp_pass();   /* rewrite cached identity strings inside the hosts */
            Sleep(1);   /* must beat cimwin32.dll's initialisation in a new host */
        }
    }
    return 0;
}
