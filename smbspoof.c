/*
 * smbspoof.c - injectable DLL that rewrites VM-identifying strings in the
 * SMBIOS data returned by NtQuerySystemInformation / NtQuerySystemInformationEx,
 * so an Amazon EC2 machine presents as an ordinary Dell PC to everything that
 * reads the firmware table (WMI's cimwin32, GetSystemFirmwareTable, ...).
 *
 * Mechanism: IAT patching - for every loaded module that imports
 * NtQuerySystemInformation(/Ex) from ntdll.dll, the import-table entry is
 * redirected to our hook. No code bytes are modified, so it is stable across
 * Windows versions. A poll thread re-patches modules that load later
 * (e.g. cimwin32.dll inside WmiPrvSE.exe).
 *
 * Config: smbspoof.txt next to this DLL - one "old=>new" pair per line,
 * '#' starts a comment. Replacements are padded/truncated to the old length
 * (SMBIOS string indexes must not shift).
 *
 * Build: gcc -shared -o smbspoof.dll smbspoof.c
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>

#define MAX_PAIRS 128
#define MAX_STR   96

typedef struct { char old[MAX_STR]; char new[MAX_STR]; int len; } Pair;
static Pair    g_pairs[MAX_PAIRS];
static int     g_npairs  = 0;
static HMODULE g_self    = NULL;

static void DllLog(const char *fmt, ...)
{
    char path[MAX_PATH];
    FILE *f;
    va_list ap;
    const char *base;
    if (!g_self) return;
    if (!GetModuleFileNameA(g_self, path, MAX_PATH)) return;
    base = strrchr(path, '\\');
    if (base) { strcpy((char *)base + 1, "smbspoof.log"); }
    f = fopen(path, "a");
    if (!f) return;
    fprintf(f, "[%lu] ", (unsigned long)GetCurrentProcessId());
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}

typedef LONG (WINAPI *NtQsi_t)   (ULONG, PVOID, ULONG, PULONG);
typedef LONG (WINAPI *NtQsiEx_t) (ULONG, PVOID, ULONG, PVOID, ULONG, PULONG);
static NtQsi_t   g_origQsi;
static NtQsiEx_t  g_origQsiEx;
/* ntdll exports Nt* and Zw* as SEPARATE stubs. cimwin32 is known to call the
   Zw* names, so hooking only Nt* misses it entirely. */
static PVOID     g_zwQsi   = NULL;
static PVOID     g_zwQsiEx = NULL;
static PVOID     g_tr1, g_tr2, g_tr3, g_tr4;   /* trampolines - must stay alive */

/* ------------------------------------------------------- string rewriting */

/* returns the number of replacements made (so a caller can log only the calls
   that actually carried a spoofed string) */
static int Rewrite(unsigned char *buf, SIZE_T len)
{
    int i, hits = 0;
    if (!buf || !g_npairs) return 0;
    for (i = 0; i < g_npairs; i++) {
        unsigned char *p = buf;
        SIZE_T n = len;
        int L = g_pairs[i].len;
        while (n >= (SIZE_T)L) {
            if (p[0] == (unsigned char)g_pairs[i].old[0] &&
                memcmp(p, g_pairs[i].old, L) == 0) {
                memcpy(p, g_pairs[i].new, L);
                p += L; n -= L;
                hits++;
            } else { p++; n--; }
        }
    }
    return hits;
}

static void LogCall(ULONG cls, PVOID ret)
{
    HMODULE m = NULL;
    char nm[MAX_PATH] = "?";
    if (ret && GetModuleHandleExA(0x6 /*FROM_ADDRESS|UNCHANGED_REFCOUNT*/, (LPCSTR)ret, &m) && m)
        GetModuleFileNameA(m, nm, MAX_PATH);
    DllLog("qsi cls=%lu from %s", cls, nm);
}

static __declspec(thread) int t_inHook = 0;

static void HexLog(const char *tag, BYTE *p, int n);

/* firmware-read tripwire: pure-memory counters bumped by the hook (NEVER file
   I/O there - cimwin32's loader-lock deadlock, see HookQsi). The poll thread
   dumps them when they change, so we can see whether a host reads RSMB at all. */
static volatile LONG g_cls76 = 0, g_rsmb = 0, g_hits = 0;

static LONG WINAPI HookQsi(ULONG cls, PVOID buf, ULONG len, PULONG retLen)
{
    LONG st;
    if (t_inHook) return g_origQsi(cls, buf, len, retLen);   /* re-entrancy guard */
    t_inHook = 1;
    st = g_origQsi(cls, buf, len, retLen);
    if (cls == 76) {                                          /* tripwire */
        InterlockedIncrement(&g_cls76);
        /* 'RSMB' = 0x52534D42 -> LE bytes 'B','M','S','R' (see hex dumps) */
        if (buf && len >= 4 &&
            ((unsigned char *)buf)[0]=='B' && ((unsigned char *)buf)[1]=='M' &&
            ((unsigned char *)buf)[2]=='S' && ((unsigned char *)buf)[3]=='R')
            InterlockedIncrement(&g_rsmb);
    }
    if (st == 0 && buf && len) {
        /* match on content, any class. NO LOGGING in the hook: cimwin32 reads
           the firmware during its own DllMain (i.e. under the loader lock), and
           fopen() from the hook can deadlock the host - it then comes up alive
           but never answers WMI (the "deaf host" of 2026-11-28). Pure memory. */
        int h = Rewrite((unsigned char *)buf, len);
        if (h) InterlockedIncrement(&g_hits);
    }
    t_inHook = 0;
    return st;
}

static LONG WINAPI HookQsiEx(ULONG cls, PVOID inb, ULONG inl,
                              PVOID outb, ULONG outl, PULONG retLen)
{
    LONG st;
    if (t_inHook) return g_origQsiEx(cls, inb, inl, outb, outl, retLen);
    t_inHook = 1;
    st = g_origQsiEx(cls, inb, inl, outb, outl, retLen);
    if (st == 0 && outb && outl) {
        SIZE_T n = outl;
        if (retLen && *retLen && (SIZE_T)*retLen < n) n = *retLen;
        Rewrite((unsigned char *)outb, n);   /* no logging here either - see HookQsi */
    }
    t_inHook = 0;
    return st;
}

/* ------------------------------------------------- registry read tracing
   WMI's cimwin32 never read the SMBIOS table (proven: fully-hooked fresh
   service + provider hosts made zero firmware reads yet still served real
   strings). So it reads the registry - and we have been blind to that. Hook
   NtQueryValueKey and log every read of an identity value, so the actual
   source finally shows up in the log. */

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } MY_US;
typedef struct { ULONG TitleIndex; ULONG Type; ULONG DataLength; UCHAR Data[1]; } MY_KVPI;
typedef LONG (WINAPI *NtQvk_t)(HANDLE, PVOID, ULONG, PVOID, ULONG, PULONG);
static NtQvk_t g_origQvk;
static PVOID  g_zwQvk;
static PVOID  g_tr5, g_tr6;

static int ContainsCI(const char *hay, const char *needle)
{
    size_t nl = strlen(needle), hl = strlen(hay), i, j;
#define LC(c) (((c) >= 'A' && (c) <= 'Z') ? (c) - 'A' + 'a' : (c))
    if (nl == 0 || hl < nl) return 0;
    for (i = 0; i + nl <= hl; i++) {
        int ok = 1;
        for (j = 0; j < nl; j++)
            if (LC(hay[i + j]) != LC(needle[j])) { ok = 0; break; }
        if (ok) return 1;
    }
    return 0;
#undef LC
}

static int InterestingName(const char *nm)
{
    return _stricmp(nm, "Identifier") == 0 ||
           ContainsCI(nm, "bios") || ContainsCI(nm, "manufactur") ||
           ContainsCI(nm, "board") || ContainsCI(nm, "sku");
    /* NOTE: no 'model'/'vendor'/'product'/'family' - they matched
       ThreadingModel etc. on every COM activation and drowned the log
       (and the machine) in fopen+NtQueryObject traffic. */
}

/* full key path of a registry handle, for the trace log */
typedef LONG (WINAPI *NtQo_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
static void LogKeyPath(HANDLE key)
{
    static NtQo_t qo;
    BYTE buf[1024];
    ULONG rl = 0;
    MY_US *name;
    char path[256];
    int i, l;
    if (!qo) qo = (NtQo_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryObject");
    if (!qo) return;
    memset(buf, 0, sizeof(buf));
    if (qo(key, 1 /*ObjectNameInformation*/, buf, sizeof(buf) - 2, &rl) != 0) return;
    name = (MY_US *)buf;
    if (!name->Length || !name->Buffer) return;
    l = name->Length / 2;
    if (l > 250) l = 250;
    for (i = 0; i < l; i++) path[i] = (char)name->Buffer[i];
    path[l] = 0;
    DllLog("     key: %s", path);
}

static LONG WINAPI HookQvk(HANDLE key, PVOID valNameU, ULONG cls,
                           PVOID info, ULONG len, PULONG retLen)
{
    LONG st = g_origQvk(key, valNameU, cls, info, len, retLen);
    /* REWRITE: any string registry value whose data contains a pair gets it
       faked in the caller's buffer. This is how LockDown Browser's own reads
       of the device ENUM (disk / network / PnP names like "Amazon Elastic B..."
       or "Amazon EC2 <type>") come back already disguised. Pure memory - no
       file I/O here (loader-lock safe; see HookQsi). */
    if (st == 0 && info && cls == 2 /*KEY_VALUE_PARTIAL_INFORMATION*/ && g_npairs) {
        MY_KVPI *kv = (MY_KVPI *)info;
        if (kv->Type == 1 /*REG_SZ*/ || kv->Type == 2 /*REG_EXPAND_SZ*/ ||
            kv->Type == 7 /*REG_MULTI_SZ*/) {
            int wlen = (int)(kv->DataLength / 2);
            WCHAR *w = (WCHAR *)kv->Data;
            int pi;
            for (pi = 0; pi < g_npairs; pi++) {
                int L = g_pairs[pi].len;
                int k;
                if (L < 4) continue;            /* skip short/generic pairs */
                for (k = 0; k + L <= wlen; k++) {
                    int m, ok = 1;
                    for (m = 0; m < L; m++)
                        if (w[k + m] != (WCHAR)(unsigned char)g_pairs[pi].old[m]) { ok = 0; break; }
                    if (ok) {
                        for (m = 0; m < L; m++)
                            w[k + m] = (WCHAR)(unsigned char)g_pairs[pi].new[m];
                        k += L - 1;
                    }
                }
            }
        }
    }
    if (t_inHook || !valNameU) return st;
    {
        MY_US *n = (MY_US *)valNameU;
        if (n->Length && n->Buffer) {
            char nm[64]; int i, l = n->Length / 2;
            if (l > 60) l = 60;
            for (i = 0; i < l; i++) nm[i] = (char)n->Buffer[i];
            nm[l] = 0;
            if (InterestingName(nm)) {
                char data[96]; data[0] = 0;
                if (st == 0 && info && cls == 2 /*KEY_VALUE_PARTIAL_INFORMATION*/) {
                    MY_KVPI *kv = (MY_KVPI *)info;
                    if ((kv->Type == 1 /*REG_SZ*/ || kv->Type == 7 /*REG_MULTI_SZ*/) &&
                        kv->DataLength > 4) {
                        int j = 0, maxd = kv->DataLength / 2;
                        WCHAR *w = (WCHAR *)kv->Data;
                        if (maxd > 60) maxd = 60;
                        for (; j < maxd && w[j]; j++) data[j] = (char)w[j];
                        data[j] = 0;
                    }
                }
                t_inHook = 1;
                DllLog("qvk %s = '%s'", nm, data);
                LogKeyPath(key);
                t_inHook = 0;
            }
        }
    }
    return st;
}

/* Batch registry reads (RegQueryMultipleValues) bypass NtQueryValueKey - hook
   them too, or the provider's real source stays invisible. */
typedef struct { MY_US ValueName; ULONG DataLength; ULONG DataOffset; ULONG Type; } MY_KVE;
typedef LONG (WINAPI *NtQmvk_t)(HANDLE, PVOID, ULONG, PVOID, ULONG, PULONG);
static NtQmvk_t g_origQmvk;
static PVOID  g_zwQmvk;
static PVOID  g_tr7, g_tr8;

static LONG WINAPI HookQmvk(HANDLE key, PVOID entries, ULONG count,
                            PVOID buf, ULONG buflen, PULONG retLen)
{
    LONG st = g_origQmvk(key, entries, count, buf, buflen, retLen);
    if (t_inHook) return st;
    {
        MY_KVE *e = (MY_KVE *)entries;
        ULONG k;
        char nm[64];
        int i, l;
        for (k = 0; k < count && k < 16; k++) {
            if (!e[k].ValueName.Length || !e[k].ValueName.Buffer) continue;
            l = e[k].ValueName.Length / 2;
            if (l > 60) l = 60;
            for (i = 0; i < l; i++) nm[i] = (char)e[k].ValueName.Buffer[i];
            nm[l] = 0;
            if (InterestingName(nm)) {
                char data[96]; data[0] = 0;
                if (st == 0 && e[k].DataLength > 4 && (e[k].Type == 1 || e[k].Type == 7)) {
                    int j = 0, maxd = e[k].DataLength / 2;
                    WCHAR *w = (WCHAR *)((BYTE *)buf + e[k].DataOffset);
                    if (maxd > 60) maxd = 60;
                    for (; j < maxd && w[j]; j++) data[j] = (char)w[j];
                    data[j] = 0;
                }
                t_inHook = 1;
                DllLog("qmvk %s = '%s'", nm, data);
                LogKeyPath(key);
                t_inHook = 0;
            }
        }
    }
    return st;
}

/* --------------------------------------------------------- IAT patching */

static void PatchModule(PVOID base)
{
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS *nt;
    IMAGE_IMPORT_DESCRIPTOR *imp;
    DWORD rva, oldprot;
    int i, n1 = 0, n2 = 0;
    (void)n1; (void)n2;
    if (!base) return;
    dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    nt = (IMAGE_NT_HEADERS *)((BYTE *)base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return;
    rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!rva) return;
    imp = (IMAGE_IMPORT_DESCRIPTOR *)((BYTE *)base + rva);
    for (; imp->Name; imp++) {
        ULONGLONG *iat, *names;
        if (!imp->FirstThunk) continue;
        iat    = (ULONGLONG *)((BYTE *)base + imp->FirstThunk);
        names  = imp->OriginalFirstThunk
                     ? (ULONGLONG *)((BYTE *)base + imp->OriginalFirstThunk)
                     : iat;
        for (i = 0; names[i]; i++) {
            char *fname;
            if (names[i] & IMAGE_ORDINAL_FLAG64) continue;
            fname = (char *)((BYTE *)base + (DWORD)(names[i] & 0x7fffffff)) + 2;
            if (g_origQsi && (strcmp(fname, "NtQuerySystemInformation") == 0 ||
                              strcmp(fname, "ZwQuerySystemInformation") == 0)) {
                if (iat[i] != (ULONGLONG)HookQsi) {
                    VirtualProtect(&iat[i], sizeof(ULONGLONG), PAGE_READWRITE, &oldprot);
                    iat[i] = (ULONGLONG)HookQsi;
                    VirtualProtect(&iat[i], sizeof(ULONGLONG), oldprot, &oldprot);
                    n1++;
                }
            } else if (g_origQsiEx && (strcmp(fname, "NtQuerySystemInformationEx") == 0 ||
                                       strcmp(fname, "ZwQuerySystemInformationEx") == 0)) {
                if (iat[i] != (ULONGLONG)HookQsiEx) {
                    VirtualProtect(&iat[i], sizeof(ULONGLONG), PAGE_READWRITE, &oldprot);
                    iat[i] = (ULONGLONG)HookQsiEx;
                    VirtualProtect(&iat[i], sizeof(ULONGLONG), oldprot, &oldprot);
                    n2++;
                }
            }
        }
    }
    if (n1 || n2) {
        /* NOTE: no logging here - PatchModule also runs from a loader
           notification callback, i.e. under the loader lock, where fopen()
           (and anything that might load a DLL) is risky. */
    }
}

/* PEB pointer from the TEB (gs:0x60 on x64) - avoids TEB struct headers. */
static BYTE *GetPEB(void)
{
    BYTE *peb;
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
    return peb;
}

static void PatchAllModules(void)
{
    /* Walk the loader's module list via the PEB (loader-lock safe).
       PEB->Ldr at 0x18; PEB_LDR_DATA.InLoadOrderModuleList at 0x10;
       LDR_DATA_TABLE_ENTRY: InLoadOrderLinks at 0, DllBase at 0x30. */
    BYTE *peb = GetPEB();
    LIST_ENTRY *ldr = *(LIST_ENTRY **)(peb + 0x18);
    LIST_ENTRY *head = (LIST_ENTRY *)((BYTE *)ldr + 0x10);
    LIST_ENTRY *cur;
    for (cur = head->Flink; cur != head; cur = cur->Flink)
        PatchModule(*(PVOID *)((BYTE *)cur + 0x30));
}

/* Patch a module the moment it loads (cimwin32 loads lazily inside WmiPrvSE,
   and it caches SMBIOS data at init - so we must beat its first query). */
typedef struct { ULONG Flags; MY_US FullDllName; MY_US BaseDllName; PVOID DllBase; ULONG SizeOfImage; } MY_LDR_NOTIFY;

static void PatchModule(PVOID base);
static void InstallCmHooks(void);   /* loader-notify needs it early */

static VOID CALLBACK DllLoadNotify(ULONG reason, MY_LDR_NOTIFY *data, PVOID ctx)
{
    (void)ctx;
    if (reason == 1 && data && data->DllBase) {
        PatchModule((PVOID)data->DllBase);
        /* Install the CM/SetupAPI hooks the MOMENT those DLLs load - a caller
           can make its first device call right after load, before a poll-tick
           would land. NOTE: no DllLog in here (loader lock; fopen = the
           deaf-host bug) - the poll thread logs the completion instead. */
        InstallCmHooks();
    }
}

static void RegisterDllNotify(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    FARPROC p;
    if (!ntdll) return;
    p = GetProcAddress(ntdll, "LdrRegisterDllNotification");
    if (p) {
        PVOID cookie = NULL;
        typedef LONG (NTAPI *reg_t)(ULONG, PVOID, PVOID, PVOID *);
        ((reg_t)p)(0, (PVOID)DllLoadNotify, NULL, &cookie);
    }
}

/* Inline hook of the ntdll NtQuerySystemInformation(/Ex) entry points. IAT
   patching is too late for cimwin32 (it reads SMBIOS in its DllMain, before
   our loader notification patches its imports), so patch the function itself;
   then every caller in the process is covered no matter when it runs.

   Stub shape expected (x64): 4C 8B D1 (mov r10,rcx) B8 imm32 (mov eax,..)
   then a test/jne/syscall. We steal 16 bytes (ends on an instruction boundary)
   into an executable trampoline and write a 12-byte absolute jmp. */

static BYTE *InstallInline(PVOID target, PVOID hook)
{
    BYTE *t;
    BYTE *fn = (BYTE *)target;
    DWORD old;
    const int steal = 16;
    if (!fn) return NULL;
    t = (BYTE *)VirtualAlloc(NULL, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!t) return NULL;
    memcpy(t, fn, steal);                       /* stolen prologue */
    /* Jump back must NOT use rax: the stolen prologue sets eax to the SYSCALL
       NUMBER, and clobbering eax would make the syscall below fail. Use r11
       (volatile, not used by the stub). */
    t[steal] = 0x49; t[steal + 1] = 0xBB;       /* mov r11, fn+16 */
    *(PVOID *)(t + steal + 2) = fn + steal;
    t[steal + 10] = 0x41; t[steal + 11] = 0xFF; t[steal + 12] = 0xE3; /* jmp r11 */
    if (!VirtualProtect(fn, steal, PAGE_EXECUTE_READWRITE, &old)) {
        VirtualFree(t, 0, MEM_RELEASE);
        return NULL;
    }
    fn[0] = 0x48; fn[1] = 0xB8;                 /* mov rax, hook */
    *(PVOID *)(fn + 2) = hook;
    fn[10] = 0xFF; fn[11] = 0xE0;               /* jmp rax */
    VirtualProtect(fn, steal, old, &old);
    return t;                                   /* trampoline = new "original" */
}

static void HexLog(const char *tag, BYTE *p, int n)
{
    char buf[192];
    int i;
    buf[0] = 0;
    for (i = 0; i < n && i < 24; i++) sprintf(buf + strlen(buf), "%02x ", p[i]);
    DllLog("%s %s", tag, buf);
}

/* ---------------- CM / SetupAPI device-ID rewriting ----------------
   Device instance IDs ("SCSI\DISK&VEN_NVME&PROD_AMAZON_ELASTIC_B\...")
   come from the kernel PnP manager via cfgmgr32/setupapi - the registry-value
   hook cannot see them and heap patching loses the race (the reader consumes
   them the instant they arrive), so rewrite them AT the API boundary, in the
   caller's own buffer. Pure memory (loader-lock safe). */

static int RewWideBuf(WCHAR *s, SIZE_T nch)
{
    int i, hits = 0;
    if (!s || !nch) return 0;
    for (i = 0; i < g_npairs; i++) {
        int L = g_pairs[i].len, k;
        if (L < 4) continue;
        for (k = 0; k + L <= (int)nch; k++) {
            int m, ok = 1;
            for (m = 0; m < L; m++)
                if (s[k + m] != (WCHAR)(unsigned char)g_pairs[i].old[m]) { ok = 0; break; }
            if (ok) {
                for (m = 0; m < L; m++) s[k + m] = (WCHAR)(unsigned char)g_pairs[i].new[m];
                k += L - 1; hits++;
            }
        }
    }
    return hits;
}
static int RewAnsiBuf(char *s, SIZE_T nch)
{
    int i, hits = 0;
    if (!s || !nch) return 0;
    for (i = 0; i < g_npairs; i++) {
        int L = g_pairs[i].len, k;
        if (L < 4) continue;
        for (k = 0; k + L <= (int)nch; k++) {
            if (s[k] == g_pairs[i].old[0] && memcmp(s + k, g_pairs[i].old, L) == 0) {
                memcpy(s + k, g_pairs[i].new, L);
                k += L - 1; hits++;
            }
        }
    }
    return hits;
}

/* cfgmgr32 / setupapi signatures - args passed through positionally, outputs
   rewritten after the original call (CONFIGRET 0 == CR_SUCCESS). */
typedef DWORD (WINAPI *CMGIDLW_t)(LPCWSTR, DWORD, LPWSTR, ULONG, ULONG);
typedef DWORD (WINAPI *CMGIDLA_t)(LPCSTR,  DWORD, LPSTR,  ULONG, ULONG);
typedef DWORD (WINAPI *CMGIDW_t) (DWORD, LPWSTR, ULONG, ULONG);
typedef DWORD (WINAPI *CMGIDA_t) (DWORD, LPSTR,  ULONG, ULONG);
typedef BOOL  (WINAPI *SDGIIW_t) (HANDLE, PVOID, LPWSTR, DWORD, LPDWORD);
typedef BOOL  (WINAPI *SDGIIA_t) (HANDLE, PVOID, LPSTR,  DWORD, LPDWORD);

static CMGIDLW_t g_oGIDLW; static PVOID g_tr9;
static CMGIDLA_t g_oGIDLA; static PVOID g_tr10;
static CMGIDW_t  g_oGIDW;  static PVOID g_tr11;
static CMGIDA_t  g_oGIDA;  static PVOID g_tr12;
static SDGIIW_t  g_oSIIW;  static PVOID g_tr13;
static SDGIIA_t  g_oSIIA;  static PVOID g_tr14;

static DWORD WINAPI HookGIDLW(LPCWSTR f, DWORD dn, LPWSTR buf, ULONG blen, ULONG fl)
{
    DWORD r = g_oGIDLW(f, dn, buf, blen, fl);
    if (r == 0 && buf && blen) RewWideBuf(buf, blen);
    return r;
}
static DWORD WINAPI HookGIDLA(LPCSTR f, DWORD dn, LPSTR buf, ULONG blen, ULONG fl)
{
    DWORD r = g_oGIDLA(f, dn, buf, blen, fl);
    if (r == 0 && buf && blen) RewAnsiBuf(buf, blen);
    return r;
}
static DWORD WINAPI HookGIDW(DWORD dn, LPWSTR buf, ULONG blen, ULONG fl)
{
    DWORD r = g_oGIDW(dn, buf, blen, fl);
    if (r == 0 && buf && blen) RewWideBuf(buf, blen);
    return r;
}
static DWORD WINAPI HookGIDA(DWORD dn, LPSTR buf, ULONG blen, ULONG fl)
{
    DWORD r = g_oGIDA(dn, buf, blen, fl);
    if (r == 0 && buf && blen) RewAnsiBuf(buf, blen);
    return r;
}
static BOOL WINAPI HookSIIW(HANDLE set, PVOID dat, LPWSTR id, DWORD idsz, LPDWORD req)
{
    BOOL r = g_oSIIW(set, dat, id, idsz, req);
    if (r && id && idsz) RewWideBuf(id, idsz);
    return r;
}
static BOOL WINAPI HookSIIA(HANDLE set, PVOID dat, LPSTR id, DWORD idsz, LPDWORD req)
{
    BOOL r = g_oSIIA(set, dat, id, idsz, req);
    if (r && id && idsz) RewAnsiBuf(id, idsz);
    return r;
}

/* installed once cfgmgr32/setupapi are loaded - they may load after us, so
   the poll thread retries until both are present (cheap check). */
static int g_cmDone = 0;
static int g_cmLogged = 0;
static void InstallCmHooks(void)
{
    HMODULE cm, su;
    if (g_cmDone) return;
    cm = GetModuleHandleA("cfgmgr32.dll");
    su = GetModuleHandleA("setupapi.dll");
    if (!cm || !su) return;
    g_oGIDLW = (CMGIDLW_t)GetProcAddress(cm, "CM_Get_Device_ID_ListW");
    g_oGIDLA = (CMGIDLA_t)GetProcAddress(cm, "CM_Get_Device_ID_ListA");
    g_oGIDW  = (CMGIDW_t)GetProcAddress(cm, "CM_Get_Device_IDW");
    g_oGIDA  = (CMGIDA_t)GetProcAddress(cm, "CM_Get_Device_IDA");
    g_oSIIW  = (SDGIIW_t)GetProcAddress(su, "SetupDiGetDeviceInstanceIdW");
    g_oSIIA  = (SDGIIA_t)GetProcAddress(su, "SetupDiGetDeviceInstanceIdA");
    if (g_oGIDLW) { g_tr9  = InstallInline((PVOID)g_oGIDLW, (PVOID)HookGIDLW); if (g_tr9)  g_oGIDLW = (CMGIDLW_t)g_tr9; }
    if (g_oGIDLA) { g_tr10 = InstallInline((PVOID)g_oGIDLA, (PVOID)HookGIDLA); if (g_tr10) g_oGIDLA = (CMGIDLA_t)g_tr10; }
    if (g_oGIDW)  { g_tr11 = InstallInline((PVOID)g_oGIDW,  (PVOID)HookGIDW);  if (g_tr11) g_oGIDW  = (CMGIDW_t)g_tr11; }
    if (g_oGIDA)  { g_tr12 = InstallInline((PVOID)g_oGIDA,  (PVOID)HookGIDA);  if (g_tr12) g_oGIDA  = (CMGIDA_t)g_tr12; }
    if (g_oSIIW)  { g_tr13 = InstallInline((PVOID)g_oSIIW,  (PVOID)HookSIIW);  if (g_tr13) g_oSIIW  = (SDGIIW_t)g_tr13; }
    if (g_oSIIA)  { g_tr14 = InstallInline((PVOID)g_oSIIA,  (PVOID)HookSIIA);  if (g_tr14) g_oSIIA  = (SDGIIA_t)g_tr14; }
    g_cmDone = 1;    /* logging happens in the poll thread (loader-lock safety) */
}

/* ---------------- VM/cloud driver-FILE hiding ----------------
   The 2nd ProcMon trace (ldb2.csv, 2026-11-28) shows LockDownBrowser.exe
   opening C:\Windows\System32\drivers\ena.sys (Amazon EC2 network driver)
   40 times: it sweeps the loaded-driver list AND probes driver files. The
   smbspoof.txt pairs rename ena/awsnvme inside enumerations (SystemModule-
   Information lands in the NtQsi content rewrite), but a hardcoded
   CreateFile("...ena.sys") probe would still succeed - so make the open
   itself fail with STATUS_OBJECT_NAME_NOT_FOUND, exactly like a plain
   desktop that never had the driver.

   Gated to LockDownBrowser.exe hosts ONLY: smbspoof also lives inside
   WmiPrvSE/Winmgmt, and faking file-opens there could starve WMI of driver
   info (the blanket-svchost lesson: touch only what LDB touches). */

typedef struct { ULONG Length; HANDLE RootDirectory; MY_US *ObjectName;
                 ULONG Attributes; PVOID Sd, Sqs; } MY_OA;
typedef struct { volatile LONG Status; PVOID Information; } MY_IOSB;
typedef LONG (WINAPI *NtCf_t)(PHANDLE, ULONG, MY_OA*, MY_IOSB*, PVOID,
                             ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef LONG (WINAPI *NtOf_t)(PHANDLE, ULONG, MY_OA*, MY_IOSB*, ULONG, ULONG);
static NtCf_t g_origCf;
static NtOf_t g_origOf;
static PVOID g_zwCf, g_zwOf, g_tr15, g_tr16, g_tr17, g_tr18;
static int   g_hideFiles = 0;   /* set in DllMain when host is LockDownBrowser.exe */
#define STATUS_OBJ_NAME_NOT_FOUND 0xC0000034L

/* case-insensitive wide substring search (no CRT locale games) */
static int WFindCI(const WCHAR *hay, int hn, const WCHAR *nd, int nl)
{
    int i, j;
    if (nl <= 0 || hn < nl) return 0;
    for (i = 0; i + nl <= hn; i++) {
        int ok = 1;
        for (j = 0; j < nl; j++) {
            WCHAR a = hay[i + j], b = nd[j];
            if (a >= 'A' && a <= 'Z') a = a - 'A' + 'a';
            if (b >= 'A' && b <= 'Z') b = b - 'A' + 'a';
            if (a != b) { ok = 0; break; }
        }
        if (ok) return 1;
    }
    return 0;
}

static int HideThisFile(MY_OA *oa)
{
    WCHAR low[512];
    MY_US *n;
    int i, l;
    if (!oa || !oa->ObjectName) return 0;
    n = oa->ObjectName;
    if (!n->Buffer || n->Length < 8) return 0;
    l = (int)(n->Length / 2);
    if (l > 500) l = 500;
    for (i = 0; i < l; i++) low[i] = n->Buffer[i];
    low[l] = 0;
    return WFindCI(low, l, L"ena.sys", 7)          ||
           WFindCI(low, l, L"awsnvme.sys", 11)     ||
           WFindCI(low, l, L"amazonssmagent", 14)  ||
           WFindCI(low, l, L"awsliteagent", 12);
}

static LONG WINAPI HookCreateFile(PHANDLE fh, ULONG access, MY_OA *oa,
                                  MY_IOSB *iosb, PVOID asz, ULONG fattr,
                                  ULONG share, ULONG disp, ULONG opts,
                                  PVOID ea, ULONG ealen)
{
    if (g_hideFiles && !t_inHook && HideThisFile(oa)) {
        if (iosb) { iosb->Status = STATUS_OBJ_NAME_NOT_FOUND; iosb->Information = NULL; }
        return STATUS_OBJ_NAME_NOT_FOUND;   /* caller sees: file does not exist */
    }
    return g_origCf(fh, access, oa, iosb, asz, fattr, share, disp, opts, ea, ealen);
}

static LONG WINAPI HookOpenFile(PHANDLE fh, ULONG access, MY_OA *oa,
                                MY_IOSB *iosb, ULONG share, ULONG opts)
{
    if (g_hideFiles && !t_inHook && HideThisFile(oa)) {
        if (iosb) { iosb->Status = STATUS_OBJ_NAME_NOT_FOUND; iosb->Information = NULL; }
        return STATUS_OBJ_NAME_NOT_FOUND;
    }
    return g_origOf(fh, access, oa, iosb, share, opts);
}

static void InstallInlineHooks(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return;
    if (g_origQsi) {
        BYTE *fn = (BYTE *)g_origQsi;
        g_tr1 = InstallInline((PVOID)g_origQsi, (PVOID)HookQsi);
        if (g_tr1) {
            ULONG rl = 0;
            BYTE probe[128];
            LONG st;
            g_origQsi = (NtQsi_t)g_tr1;              /* trampoline */
            HexLog("fn bytes now:", fn, 16);
            HexLog("trampoline  :", g_tr1, 28);
            st = g_origQsi(5 /*SystemProcessInformation*/, probe, sizeof(probe), &rl);
            DllLog("inline hook installed: Nt*Qsi (probe=0x%lx)", (unsigned long)st);
        } else DllLog("inline hook FAILED: NtQuerySystemInformation");
    }
    if (g_origQsiEx) {
        g_tr2 = InstallInline((PVOID)g_origQsiEx, (PVOID)HookQsiEx);
        if (g_tr2) g_origQsiEx = (NtQsiEx_t)g_tr2;
    }
    if (g_zwQsi)   { g_tr3 = InstallInline(g_zwQsi,   (PVOID)HookQsi); }
    if (g_zwQsiEx) { g_tr4 = InstallInline(g_zwQsiEx, (PVOID)HookQsiEx); }
    /* registry-read tracing (see HookQvk) - Nt + Zw variants */
    g_origQvk = (NtQvk_t)GetProcAddress(ntdll, "NtQueryValueKey");
    g_zwQvk   = (PVOID)GetProcAddress(ntdll, "ZwQueryValueKey");
    if (g_origQvk) { g_tr5 = InstallInline((PVOID)g_origQvk, (PVOID)HookQvk); if (g_tr5) g_origQvk = (NtQvk_t)g_tr5; }
    if (g_zwQvk)   { g_tr6 = InstallInline(g_zwQvk, (PVOID)HookQvk); }
    g_origQmvk = (NtQmvk_t)GetProcAddress(ntdll, "NtQueryMultipleValueKey");
    g_zwQmvk   = (PVOID)GetProcAddress(ntdll, "ZwQueryMultipleValueKey");
    if (g_origQmvk) { g_tr7 = InstallInline((PVOID)g_origQmvk, (PVOID)HookQmvk); if (g_tr7) g_origQmvk = (NtQmvk_t)g_tr7; }
    if (g_zwQmvk)   { g_tr8 = InstallInline(g_zwQmvk, (PVOID)HookQmvk); }
    DllLog("hooks: nt=%d ntex=%d zw=%d zwex=%d qvk=%d zwqvk=%d qmvk=%d zwqmvk=%d",
           g_tr1 != NULL, g_tr2 != NULL, g_tr3 != NULL, g_tr4 != NULL,
           g_tr5 != NULL, g_tr6 != NULL, g_tr7 != NULL, g_tr8 != NULL);
    InstallCmHooks();          /* if cfgmgr32/setupapi are already loaded */
    /* driver-file hiding - only armed in LockDownBrowser.exe hosts, so the
       WMI svchosts keep their normal view of the world */
    if (g_hideFiles) {
        g_origCf = (NtCf_t)GetProcAddress(ntdll, "NtCreateFile");
        g_origOf = (NtOf_t)GetProcAddress(ntdll, "NtOpenFile");
        g_zwCf   = (PVOID)GetProcAddress(ntdll, "ZwCreateFile");
        g_zwOf   = (PVOID)GetProcAddress(ntdll, "ZwOpenFile");
        if (g_origCf) { g_tr15 = InstallInline((PVOID)g_origCf, (PVOID)HookCreateFile); if (g_tr15) g_origCf = (NtCf_t)g_tr15; }
        if (g_origOf) { g_tr16 = InstallInline((PVOID)g_origOf,  (PVOID)HookOpenFile);  if (g_tr16) g_origOf  = (NtOf_t)g_tr16; }
        if (g_zwCf)   { g_tr17 = InstallInline(g_zwCf, (PVOID)HookCreateFile); }
        if (g_zwOf)   { g_tr18 = InstallInline(g_zwOf, (PVOID)HookOpenFile); }
        DllLog("file hooks: ntcf=%d ntof=%d zwcf=%d zwof=%d",
               g_tr15 != NULL, g_tr16 != NULL, g_tr17 != NULL, g_tr18 != NULL);
    }
}

static DWORD WINAPI PollThread(LPVOID arg)
{
    LONG last76 = -1, lastrsmb = -1;
    (void)arg;
    for (;;) {
        InstallCmHooks();       /* retry until cfgmgr32/setupapi load */
        if (g_cmDone && !g_cmLogged) {   /* log from a normal thread, not the
                                            loader-notification callback */
            g_cmLogged = 1;
            DllLog("cm hooks: idlistw=%d idlista=%d idw=%d ida=%d siiw=%d siia=%d",
                   g_tr9!=NULL, g_tr10!=NULL, g_tr11!=NULL, g_tr12!=NULL, g_tr13!=NULL, g_tr14!=NULL);
        }
        PatchAllModules();
        Sleep(500);
        if (g_cls76 != last76 || g_rsmb != lastrsmb) {   /* tripwire dump */
            last76 = g_cls76; lastrsmb = g_rsmb;
            DllLog("stats cls76=%ld rsmb=%ld hits=%ld pairs=%d", (long)g_cls76, (long)g_rsmb, (long)g_hits, g_npairs);
        }
    }
    return 0;
}

/* ------------------------------------------------------------ config/DllMain */

static void rstrip(char *s)
{
    int i = (int)strlen(s);
    while (i > 0 && (s[i-1] == '\n' || s[i-1] == '\r' || s[i-1] == ' ' || s[i-1] == '\t'))
        s[--i] = 0;
}

static void LoadConfig(void)
{
    char path[MAX_PATH], line[512], *arrow, *val;
    FILE *f;
    if (!GetModuleFileNameA(g_self, path, MAX_PATH)) return;
    {
        int i = (int)strlen(path) - 1;
        while (i >= 0 && path[i] != '\\') i--;
        path[i >= 0 ? i + 1 : 0] = 0;
    }
    strcat(path, "smbspoof.txt");
    f = fopen(path, "r");
    if (!f) return;
    while (fgets(line, sizeof(line), f)) {
        int ol, vl, k;
        if (line[0] == '#') continue;
        arrow = strstr(line, "=>");
        if (!arrow) continue;
        *arrow = 0;
        val = arrow + 2;
        rstrip(line);
        rstrip(val);
        ol = (int)strlen(line);
        vl = (int)strlen(val);
        if (ol <= 0 || ol >= MAX_STR || g_npairs >= MAX_PAIRS) continue;
        memcpy(g_pairs[g_npairs].old, line, (SIZE_T)ol + 1);
        memcpy(g_pairs[g_npairs].new, val, (SIZE_T)(vl > ol ? ol : vl));
        for (k = vl; k < ol; k++) g_pairs[g_npairs].new[k] = ' ';   /* pad - never NUL inside */
        g_pairs[g_npairs].new[ol] = 0;
        g_pairs[g_npairs].len = ol;
        g_npairs++;
    }
    fclose(f);
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    HMODULE ntdll;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        char exe[MAX_PATH];
        DWORD el;
        g_self = (HMODULE)hinst;
        DisableThreadLibraryCalls(hinst);
        ntdll = GetModuleHandleA("ntdll.dll");
        if (!ntdll) return TRUE;
        g_origQsi   = (NtQsi_t)GetProcAddress(ntdll, "NtQuerySystemInformation");
        g_origQsiEx = (NtQsiEx_t)GetProcAddress(ntdll, "NtQuerySystemInformationEx");
        g_zwQsi     = (PVOID)GetProcAddress(ntdll, "ZwQuerySystemInformation");
        g_zwQsiEx   = (PVOID)GetProcAddress(ntdll, "ZwQuerySystemInformationEx");
        /* the file-hiding hooks must NOT run in the WMI hosts - LDB only */
        el = GetModuleFileNameA(NULL, exe, MAX_PATH);
        g_hideFiles = (el > 0 && ContainsCI(exe, "LockDownBrowser")) ? 1 : 0;
        LoadConfig();
        InstallInlineHooks();
        PatchAllModules();
        RegisterDllNotify();
        DllLog("DLL loaded into pid=%lu, pairs=%d, hidefiles=%d, cimwin32alreadyloaded=%s",
               (unsigned long)GetCurrentProcessId(), g_npairs, g_hideFiles,
               GetModuleHandleA("cimwin32.dll") ? "yes" : "no");
        CreateThread(NULL, 0, PollThread, NULL, 0, NULL);
    }
    return TRUE;
}
