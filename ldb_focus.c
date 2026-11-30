/* ldb_focus.c - DLL injected into LockDownBrowser.exe.
 *
 * Defeats LDB's focus-loss detection: LDB notices when you click another
 * window (it gets WM_KILLFOCUS / WM_ACTIVATE-deactivate, and the exam
 * page's JS sees the blur) and reacts by showing a warning and closing the
 * other app / the session. This DLL subclasses LDB's main window and:
 *   - eats WM_KILLFOCUS            (page never sees blur)
 *   - rewrites WM_ACTIVATE inactive as active
 *   - keeps WM_NCACTIVATE looking active (title bar)
 *
 * A monitor thread re-subclasses if LDB recreates its window. Logs to
 * ldb_focus.log next to the DLL.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>

static FILE    *g_log;
static HMODULE  g_self;
static HWND     g_subclassed;      /* window we currently own the proc of */
static WNDPROC  g_orig;

static void L(const char *fmt, ...)
{
    SYSTEMTIME st;
    if (!g_log) return;
    GetLocalTime(&st);
    fprintf(g_log, "%02u:%02u:%02u.%03u ",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(g_log, fmt, ap);
    va_end(ap);
    fputc('\n', g_log);
    fflush(g_log);
}

static LRESULT CALLBACK OurProc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_KILLFOCUS:
        L("ate WM_KILLFOCUS");
        return 0;                              /* focus never left us */
    case WM_ACTIVATE:
        if (LOWORD(w) == WA_INACTIVE) {
            L("WM_ACTIVATE inactive -> active");
            w = MAKEWPARAM(WA_ACTIVE, HIWORD(w));
        }
        break;
    case WM_NCACTIVATE:
        if (w == FALSE) {
            L("WM_NCACTIVATE kept active");
            w = TRUE;
        }
        break;
    }
    return CallWindowProcA(g_orig, h, m, w, l);
}

/* biggest visible top-level window of OUR process = the LDB main window */
static HWND FindMainWindow(void)
{
    HWND best = NULL;
    LONG64 bestArea = 0;
    HWND w = GetTopWindow(NULL);
    while (w) {
        DWORD pid = 0;
        GetWindowThreadProcessId(w, &pid);
        if (pid == GetCurrentProcessId() && IsWindowVisible(w) &&
            !GetWindow(w, GW_OWNER)) {
            RECT rc;
            GetWindowRect(w, &rc);
            LONG64 area = (LONG64)(rc.right - rc.left) * (rc.bottom - rc.top);
            if (area > bestArea) { bestArea = area; best = w; }
        }
        w = GetWindow(w, GW_HWNDNEXT);
    }
    return best;
}

static DWORD WINAPI InitThread(LPVOID unused)
{
    /* log next to the DLL itself */
    char path[MAX_PATH];
    GetModuleFileNameA(g_self, path, MAX_PATH);
    char *slash = strrchr(path, '\\');
    if (slash) *(slash + 1) = '\0';
    strcat_s(path, sizeof path, "ldb_focus.log");
    fopen_s(&g_log, path, "a");
    if (!g_log) return 0;

    L("=== ldb_focus loaded in pid %lu ===", GetCurrentProcessId());
    for (;;) {
        HWND w = FindMainWindow();
        if (w && w != g_subclassed) {
            g_orig = (WNDPROC)SetWindowLongPtrA(w, GWLP_WNDPROC, (LONG_PTR)OurProc);
            if (g_orig) {
                g_subclassed = w;
                L("subclassed main window 0x%p", (void *)w);
            } else {
                L("subclass FAILED gle=%lu", GetLastError());
            }
        } else if (!w && g_subclassed) {
            L("main window gone");
            g_subclassed = NULL;
        }
        Sleep(500);
    }
    (void)unused;
    return 0;
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID unused)
{
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        g_self = h;
        CreateThread(NULL, 0, InitThread, NULL, 0, NULL);
    }
    (void)unused;
    return TRUE;
}
