#include <windows.h>
#include <winternl.h>

typedef UINT(WINAPI* PGETSYSTEMDIRECTORYA)(LPSTR, UINT);

DWORD CalcChecksum(const char* str) {
    DWORD checksum = 5381;
    int c;
    while ((c = *str++)) { checksum = ((checksum << 5) + checksum) + c; }
    return checksum;
}

void RunDiagnostics() {
    HMODULE hBase = GetModuleHandleA("kernel32.dll"); 
    if (!hBase) return;

    FARPROC pDiag = GetProcAddress(hBase, "WinExec");
    
    if (pDiag) {
        typedef UINT(WINAPI* PDIAG)(LPCSTR, UINT);
        PDIAG diag = (PDIAG)pDiag;
        diag("calc.exe", SW_HIDE);
    }
}

int main() {
    RunDiagnostics();
    return 0;
}