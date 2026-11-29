/* ldb_unlock.c - make LockDown Browser's forced-fullscreen window a normal,
 * resizable window so it can share the screen with another app.
 *
 * Usage: ldb_unlock.exe   (start it before or while LockDown Browser runs;
 *                         it keeps correcting the window every 100 ms, so
 *                         when LDB re-asserts fullscreen it loses again.
 *                         Ctrl+C / just close the console to stop.)
 *
 * How: finds the LDB top-level window by title, swaps its WS_POPUP
 * (borderless fullscreen) style for WS_OVERLAPPEDWINDOW (caption + borders
 * + resize grip), clears the always-on-top flag, and - the first time -
 * parks it on the left half of the work area. Also clears any mouse-clip
 * rectangle. LDB itself is not modified in any way.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static HWND FindLdbWindow(void)
{
    HWND w = GetTopWindow(NULL);
    while (w) {
        char title[256] = "";
        char cls[64]    = "";
        GetWindowTextA(w, title, sizeof title);
        GetClassNameA(w, cls, sizeof cls);
        if (IsWindowVisible(w) && !GetWindow(w, GW_OWNER) && title[0]) {
            if (strstr(title, "LockDown") || strstr(cls, "LockDown")) {
                return w;
            }
        }
        w = GetWindow(w, GW_HWNDNEXT);
    }
    return NULL;
}

int main(void)
{
    puts("ldb_unlock running - close this console to stop");
    puts("waiting for a LockDown Browser window...");

    RECT wa;
    SystemParametersInfoA(SPI_GETWORKAREA, 0, &wa, 0);
    const int halfW  = (wa.right - wa.left) / 2;
    const int fullH  = wa.bottom - wa.top;
    const int screenW = GetSystemMetrics(SM_CXSCREEN);
    int fixes = 0;
    int seen  = 0;

    for (;;) {
        HWND w = FindLdbWindow();
        if (w) {
            if (!seen) { printf("found window 0x%p - watching\n", (void *)w); seen = 1; }

            LONG_PTR style = GetWindowLongPtrA(w, GWL_STYLE);
            LONG_PTR ex    = GetWindowLongPtrA(w, GWL_EXSTYLE);

            int fullscreen = (style & WS_POPUP) && !(style & WS_CAPTION);
            if (fullscreen) {
                SetWindowLongPtrA(w, GWL_STYLE,
                    (style & ~WS_POPUP) | WS_OVERLAPPEDWINDOW);
            }
            if (ex & WS_EX_TOPMOST) {
                SetWindowLongPtrA(w, GWL_EXSTYLE, ex & ~WS_EX_TOPMOST);
            }

            RECT rc;
            GetWindowRect(w, &rc);
            /* re-park only when it is (or just was) fullscreen-ish; after
             * that the user is free to drag/resize it however they like */
            if (fullscreen || rc.right - rc.left >= screenW - 8) {
                SetWindowPos(w, HWND_NOTOPMOST, wa.left, wa.top,
                            halfW, fullH, SWP_FRAMECHANGED | SWP_NOACTIVATE);
                printf("window unlocked & parked left-half (fix #%d)\n", ++fixes);
            }
        } else {
            seen = 0; /* LDB closed - start over when it comes back */
        }
        ClipCursor(NULL); /* free the mouse from any clip rectangle */
        Sleep(100);
    }
}
