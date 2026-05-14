#include <windows.h>

typedef NTSTATUS(NTAPI* pNtAllocateVirtualMemory)(
    HANDLE ProcessHandle,
    PVOID* BaseAddress,
    ULONG_PTR ZeroBits,
    PSIZE_T RegionSize,
    ULONG AllocationType,
    ULONG Protect
);

void InitializeBuffer() {
    HMODULE hCore = GetModuleHandleA("ntdll.dll");
    if (!hCore) return;

    pNtAllocateVirtualMemory pAlloc = (pNtAllocateVirtualMemory)GetProcAddress(hCore, "NtAllocateVirtualMemory");

    if (pAlloc) {
        PVOID bufferAddr = NULL;
        SIZE_T bufferSize = 4096;
        
        NTSTATUS status = pAlloc(GetCurrentProcess(), &bufferAddr, 0, &bufferSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        
        if (status == 0) {
            // Buffer ready
        }
    }
}

int main() {
    InitializeBuffer();
    return 0;
}