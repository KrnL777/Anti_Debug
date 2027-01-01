#include "ThreadDetection.h"
#include <tlhelp32.h>

bool ThreadDetection::Initialization()
{
	bool Found = false;
	DWORD MyProcessPid = GetCurrentProcessId();

	HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0); 
	if (hSnapshot == INVALID_HANDLE_VALUE) { return false; }

	THREADENTRY32 T32{};
	T32.dwSize = sizeof(T32);

	if (Thread32First(hSnapshot, &T32))
	{
		do
		{
			if (T32.th32OwnerProcessID == MyProcessPid)
			{
				CONTEXT ctx{};
				ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;   

				if (T32.th32ThreadID == GetCurrentThreadId())   
				{
					if (GetThreadContext(GetCurrentThread(), &ctx))
					{
						if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3) { Found = true; }
					}
				}
				else
				{
					HANDLE hThread = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, T32.th32ThreadID);
					if (hThread)   
					{
						if (SuspendThread(hThread) != (DWORD)-1)   
						{
							if (GetThreadContext(hThread, &ctx))
							{
								if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3) { Found = true; }
							}
							ResumeThread(hThread);   
						}
						CloseHandle(hThread);
					}
				}
			}
		} while (Thread32Next(hSnapshot, &T32));
	}

	CloseHandle(hSnapshot);
	return Found;
}