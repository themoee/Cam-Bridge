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

int main(void)
{
    /* log next to the exe, not in the (arbitrary) working directory */
    char exePath[MAX_PATH], logPath[MAX_PATH];
    GetModuleFileNameA(NULL, exePath, MAX_PATH);
    char *slash = strrchr(exePath, '\\');
    if (slash) { *(slash + 1) = '\0'; }
    else        { exePath[0] = '\0'; }
    strcpy_s(logPath, sizeof logPath, exePath);
    strcat_s(logPath, sizeof logPath, "ldb_unlock.log");

    fopen_s(&g_log, logPath, "a");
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
    L("=== ldb_unlock v3 starting (pid %lu, elevated=%d) ===",
      GetCurrentProcessId(), elevated);
    if (!elevated)
        L("WARNING: not elevated - LockDown Browser runs as admin; "
          "style changes on its window WILL fail. Run as administrator.");
    puts(elevated ? "ldb_unlock v3 running (elevated) - close this console to stop"
                  : "ldb_unlock v3 running (NOT elevated - LDB needs admin, so do we!)");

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
                L("status: title='%.60s' style=0x%llx ex=0x%llx fixes=%d",
                  title,
                  (unsigned long long)GetWindowLongPtrA(w, GWL_STYLE),
                  (unsigned long long)GetWindowLongPtrA(w, GWL_EXSTYLE),
                  fixes);
            }
        } else if (cur) {
            L("window gone - waiting for a new one");
            cur = NULL;
        }
        ClipCursor(NULL); /* free the mouse from any clip rectangle */
        Sleep(100);
    }
}

