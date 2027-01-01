#include "ProcessDetection.h"
#include <intrin.h>

typedef LONG(NTAPI* NtQueryInformationProcess_t)(HANDLE, int, PVOID, ULONG, PULONG);

static bool CheckKernel()
{
	HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
	if (!ntdll) { return false; }

	auto pQuery = (NtQueryInformationProcess_t)GetProcAddress(ntdll, "NtQueryInformationProcess");
	if (!pQuery) { return false; }

	HANDLE eu = GetCurrentProcess();

	DWORD_PTR port = 0;
	if (pQuery(eu, 7, &port, sizeof(port), nullptr) >= 0 && port != 0) { return true; }

	HANDLE debugObject = nullptr;
	if (pQuery(eu, 0x1E, &debugObject, sizeof(debugObject), nullptr) >= 0 && debugObject)
	{
		CloseHandle(debugObject);
		return true;
	}

	DWORD flags = 1;
	if (pQuery(eu, 0x1F, &flags, sizeof(flags), nullptr) >= 0 && flags == 0) { return true; }

	return false;
}

static BYTE* GetPeb()
{
#ifdef _WIN64
	return (BYTE*)__readgsqword(0x60);
#else
	return (BYTE*)__readfsdword(0x30);
#endif
}

static bool CheckPeb()
{
	return *(GetPeb() + 0x02) != 0; 
}

bool ProcessDetection::Initialization()
{
	return CheckKernel() || CheckPeb();
}

bool ProcessDetection::HeapDebugFlags()
{
#ifdef _WIN64
	constexpr size_t offset = 0xBC;
#else
	constexpr size_t offset = 0x68;
#endif
	return (*(DWORD*)(GetPeb() + offset) & 0x70) != 0;
}
