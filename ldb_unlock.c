/* ldb_unlock.c v2 - make LockDown Browser's forced-fullscreen window a
 * normal, resizable window so it can share the screen with another app.
 *
 * v2 changes:
 *   - finds LDB windows by PROCESS IMAGE NAME (LockDownBrowser.exe /
 *     LockDownBrowserOEM.exe), not window title - works on both the
 *     school build (v2.1.3.06) and the OEM build (v2.1.3.07), and with
 *     any page title LDB shows
 *   - full logging to ldb_unlock.log next to the exe: every candidate
 *     window, every style change (before -> after), every re-park, plus
 *     a status line every 5 s so tug-of-war with LDB is visible
 *   - when several LDB windows are open it picks the biggest visible one
 *
 * Usage: ldb_unlock.exe   (start before or while LockDown Browser runs;
 *                         close the console to stop.)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include <share.h>
#include <string.h>

static FILE *g_log;

static void L(const char *fmt, ...)
{
    va_list ap;
    SYSTEMTIME st;
    GetLocalTime(&st);
    fprintf(g_log, "%04u-%02u-%02u %02u:%02u:%02u.%03u ",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute,
            st.wSecond, st.wMilliseconds);
    va_start(ap, fmt);
    vfprintf(g_log, fmt, ap);
    va_end(ap);
    fputc('\n', g_log);
    fflush(g_log);
}

/* is this window owned by LockDownBrowser.exe / LockDownBrowserOEM.exe? */
static int IsLdbProcess(HWND w)
{
    DWORD pid = 0;
    GetWindowThreadProcessId(w, &pid);
    if (!pid) return 0;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;
    char name[MAX_PATH];
    DWORD sz = sizeof name;
    int ok = QueryFullProcessImageNameA(h, 0, name, &sz);
    CloseHandle(h);
    if (!ok) return 0;
    const char *base = name + strlen(name);
    while (base > name && base[-1] != '\\') base--;
    return !_stricmp(base, "LockDownBrowser.exe") ||
           !_stricmp(base, "LockDownBrowserOEM.exe");
}

static HWND FindLdbWindow(int verbose)
{
    HWND best = NULL;
    LONG64 bestArea = 0;
    HWND w = GetTopWindow(NULL);
    while (w) {
        if (IsWindowVisible(w) && !GetWindow(w, GW_OWNER) && IsLdbProcess(w)) {
            RECT rc;
            GetWindowRect(w, &rc);
            LONG64 area = (LONG64)(rc.right - rc.left) * (rc.bottom - rc.top);
            if (verbose) {
                char title[256] = "", cls[64] = "";
                GetWindowTextA(w, title, sizeof title);
                GetClassNameA(w, cls, sizeof cls);
                L("candidate 0x%p area=%lld title='%.80s' class='%.32s'",
                  (void *)w, area, title, cls);
            }
            if (area > bestArea) { bestArea = area; best = w; }
        }
        w = GetWindow(w, GW_HWNDNEXT);
    }
    return best;
}

/* stealth mode (-stealth): while LDB is running, mark every OTHER visible
 * top-level window as WS_EX_TOOLWINDOW. Tool windows don't appear in the
 * taskbar, Alt+Tab, or app enumerations - which is exactly the list LDB
 * shows in its "close the following applications" dialog - but they stay
 * visible on screen and clickable. When LDB closes (window gone) the
 * original styles are restored.
 *
 * Skips: LDB itself, explorer.exe/dwm.exe (shell), and our own console. */
typedef struct { HWND w; LONG_PTR ex; } Saved;
static Saved g_saved[256];
static int   g_savedN = 0;
static int   g_stealth = 0;

static void L(const char *fmt, ...); /* fwd */

/* image-name check helper shared by both uses */
static int ProcNameIs(HWND w, const char *a, const char *b, const char *c)
{
    DWORD pid = 0;
    GetWindowThreadProcessId(w, &pid);
    if (!pid) return 0;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;
    char name[MAX_PATH];
    DWORD sz = sizeof name;
    int ok = QueryFullProcessImageNameA(h, 0, name, &sz);
    CloseHandle(h);
    if (!ok) return 0;
    const char *base = name + strlen(name);
    while (base > name && base[-1] != '\\') base--;
    return !_stricmp(base, a) || (b && !_stricmp(base, b)) || (c && !_stricmp(base, c));
}

static int AlreadySaved(HWND w)
{
    for (int i = 0; i < g_savedN; i++)
        if (g_saved[i].w == w) return 1;
    return 0;
}

static void StealthOthers(HWND ldb)
{
    HWND w = GetTopWindow(NULL);
    while (w) {
        if (w != ldb && IsWindowVisible(w) && !GetWindow(w, GW_OWNER)) {
            char title[128];
            GetWindowTextA(w, title, sizeof title);
            LONG_PTR ex = GetWindowLongPtrA(w, GWL_EXSTYLE);
            if (title[0] && !(ex & WS_EX_TOOLWINDOW) && !AlreadySaved(w) &&
                !ProcNameIs(w, "LockDownBrowser.exe", "LockDownBrowserOEM.exe",
                               "explorer.exe") &&
                !ProcNameIs(w, "dwm.exe", "ldb_unlock.exe", NULL)) {
                if (g_savedN < 256) {
                    g_saved[g_savedN].w = w;
                    g_saved[g_savedN].ex = ex;
                    g_savedN++;
                    SetWindowLongPtrA(w, GWL_EXSTYLE, ex | WS_EX_TOOLWINDOW);
                    L("stealth 0x%p title='%.60s'", (void *)w, title);
                }
            }
        }
        w = GetWindow(w, GW_HWNDNEXT);
    }
}

static void RestoreStealth(void)
{
    for (int i = 0; i < g_savedN; i++) {
        if (IsWindow(g_saved[i].w))
            SetWindowLongPtrA(g_saved[i].w, GWL_EXSTYLE, g_saved[i].ex);
    }
    if (g_savedN) L("restored %d windows from stealth", g_savedN);
    g_savedN = 0;
}

/* console closed / logoff: put the taskbar buttons back before dying */
static BOOL WINAPI OnConsoleCtrl(DWORD type)
{
    RestoreStealth();
    return FALSE;
}

int main(int argc, char **argv)
{
    g_stealth = (argc > 1 && !_stricmp(argv[1], "-stealth"));

    /* log next to the exe, not in the (arbitrary) working directory */
    char exePath[MAX_PATH], logPath[MAX_PATH];
    GetModuleFileNameA(NULL, exePath, MAX_PATH);
    char *slash = strrchr(exePath, '\\');
    if (slash) { *(slash + 1) = '\0'; }
    else        { exePath[0] = '\0'; }
    strcpy_s(logPath, sizeof logPath, exePath);
    strcat_s(logPath, sizeof logPath, "ldb_unlock.log");

    g_log = _fsopen(logPath, "a", _SH_DENYNO); /* shared: two instances OK */
    if (!g_log) { /* main log held by a stale instance? use a fallback */
        strcpy_s(logPath, sizeof logPath, exePath);
        strcat_s(logPath, sizeof logPath, "ldb_unlock2.log");
        g_log = _fsopen(logPath, "a", _SH_DENYNO);
    }
    if (!g_log) { puts("cannot open ldb_unlock.log"); return 1; }

    /* are we elevated? LDB runs as admin, and an unelevated unlocker
     * cannot touch its window (UIPI) - every style call silently fails */
    BOOL elevated = FALSE;
    HANDLE tok = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        TOKEN_ELEVATION te; DWORD sz = 0;
        if (GetTokenInformation(tok, TokenElevation, &te, sizeof te, &sz))
            elevated = te.TokenIsElevated;
        CloseHandle(tok);
    }
    L("=== ldb_unlock v4 starting (pid %lu, elevated=%d, stealth=%d) ===",
      GetCurrentProcessId(), elevated, g_stealth);
    if (!elevated)
        L("WARNING: not elevated - LockDown Browser runs as admin; "
          "style changes on its window WILL fail. Run as administrator.");
    puts(elevated ? "ldb_unlock v4 running (elevated) - close this console to stop"
                  : "ldb_unlock v4 running (NOT elevated - LDB needs admin, so do we!)");
    if (g_stealth) {
        puts("stealth mode: ALL other apps stay hidden from LDB's app-scan");
        puts("for the whole session (even ones you open later). Close THIS");
        puts("console to stop and restore your taskbar icons.");
        SetConsoleCtrlHandler(OnConsoleCtrl, TRUE);
        StealthOthers(NULL); /* hide everything BEFORE LDB starts scanning */
    }

    RECT wa;
    SystemParametersInfoA(SPI_GETWORKAREA, 0, &wa, 0);
    const int halfW   = (wa.right - wa.left) / 2;
    const int fullH   = wa.bottom - wa.top;
    const int screenW = GetSystemMetrics(SM_CXSCREEN);
    int fixes = 0;
    DWORD lastStatus = GetTickCount();
    HWND cur = NULL;

    for (;;) {
        HWND w = FindLdbWindow(cur == NULL);
        if (w && w != cur) {
            L("tracking window 0x%p (switched)", (void *)w);
            cur = w;
        }
        if (w) {
            LONG_PTR style = GetWindowLongPtrA(w, GWL_STYLE);
            LONG_PTR ex    = GetWindowLongPtrA(w, GWL_EXSTYLE);

            int fullscreen = (style & WS_POPUP) && !(style & WS_CAPTION);
            if (fullscreen) {
                LONG_PTR ns = (style & ~WS_POPUP) | WS_OVERLAPPEDWINDOW;
                SetWindowLongPtrA(w, GWL_STYLE, ns);
                LONG_PTR chk = GetWindowLongPtrA(w, GWL_STYLE);
                L("style  0x%llx -> 0x%llx (want 0x%llx) stick=%d",
                  (unsigned long long)style, (unsigned long long)chk,
                  (unsigned long long)ns, chk == ns);
            }
            if (ex & WS_EX_TOPMOST) {
                SetWindowLongPtrA(w, GWL_EXSTYLE, ex & ~WS_EX_TOPMOST);
                L("cleared WS_EX_TOPMOST (ex 0x%llx)",
                  (unsigned long long)ex);
            }

            RECT rc;
            GetWindowRect(w, &rc);
            if (fullscreen || rc.right - rc.left >= screenW - 8) {
                BOOL ok = SetWindowPos(w, HWND_NOTOPMOST, wa.left, wa.top,
                            halfW, fullH, SWP_FRAMECHANGED | SWP_NOACTIVATE);
                GetWindowRect(w, &rc);
                L("park #%d ok=%d now=(%ld,%ld)-(%ld,%ld) %ldx%ld", ++fixes,
                  ok, rc.left, rc.top, rc.right, rc.bottom,
                  rc.right - rc.left, rc.bottom - rc.top);
            }

            /* periodic status so tug-of-war is visible in the log */
            if (GetTickCount() - lastStatus >= 5000) {
                lastStatus = GetTickCount();
                char title[128] = "";
                GetWindowTextA(w, title, sizeof title);
                L("status: title='%.60s' style=0x%llx ex=0x%llx fixes=%d stealthed=%d",
                  title,
                  (unsigned long long)GetWindowLongPtrA(w, GWL_STYLE),
                  (unsigned long long)GetWindowLongPtrA(w, GWL_EXSTYLE),
                  fixes, g_savedN);
            }
        } else if (cur) {
            L("window gone - waiting for a new one");
            cur = NULL;
            /* NOTE: do NOT restore stealth here anymore. LDB relaunches
             * (exam retries) need apps hidden again, and apps opened while
             * LDB is closed would otherwise show in the next scan. Stealth
             * now runs the whole session; everything is restored when you
             * close this console window. */
        }
        if (g_stealth) StealthOthers(w); /* continuous: hide new apps too */
        ClipCursor(NULL); /* free the mouse from any clip rectangle */
        Sleep(100);
    }
}

