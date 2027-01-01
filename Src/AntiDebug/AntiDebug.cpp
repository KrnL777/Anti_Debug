#include "AntiDebug.h"
#include <tlhelp32.h>
#include <string_view>
#include <vector>

static constexpr std::wstring_view ProcessName[] =
{
	L"x64dbg.exe", L"x32dbg.exe", L"windbg.exe", L"windbgx.exe", L"dbgx.shell.exe",
	L"msvsmon.exe", L"vsjitdebugger.exe",
	L"ollydbg.exe", L"immunitydebugger.exe", L"gdb.exe", L"lldb.exe",
	L"frida.exe", L"frida-server.exe", L"scylla.exe", L"scylla_x64.exe", L"scylla_x86.exe",

	L"ida.exe", L"ida64.exe", L"idaq.exe", L"idaq64.exe",
	L"ghidra.exe", L"ghidrarun.exe", L"binaryninja.exe",
	L"radare2.exe", L"r2.exe", L"cutter.exe", L"hopper.exe",
	L"dnspy.exe", L"dnspy-x86.exe", L"ilspy.exe", L"jadx-gui.exe", L"dotpeek64.exe",

	L"processhacker.exe", L"systeminformer.exe", L"procexp.exe", L"procexp64.exe",
	L"cheatengine-x86_64.exe", L"cheatengine-i386.exe", L"cheatengine-x86_64-sse4-avx2.exe",
	L"hxd.exe", L"vmmap.exe", L"vmmap64.exe", L"procmon.exe", L"procmon64.exe",

	L"wireshark.exe", L"fiddler.exe", L"charles.exe", L"mitmproxy.exe",
	L"mitmweb.exe", L"httptoolkit.exe", L"apimonitor-x64.exe", L"apimonitor-x86.exe",

	L"die.exe", L"diel.exe", L"peid.exe", L"pe-bear.exe",
	L"cff explorer.exe", L"resourcehacker.exe", L"exeinfope.exe", L"pestudio.exe"
};

static constexpr std::wstring_view WindowClass[] =
{
	L"OLLYDBG", L"WinDbgFrameClass", L"PROCEXPL", L"PROCMON_WINDOW_CLASS"
};

static constexpr std::wstring_view JavaProcess[] = { L"java.exe", L"javaw.exe" };
static constexpr std::wstring_view JavaTitle[] = { L"Ghidra", L"CodeBrowser" };

struct WindowSearch
{
	std::vector<DWORD> JavaPids;
	bool Found = false;
};

template <size_t N>
static bool MatchesAny(const wchar_t* text, const std::wstring_view(&list)[N])
{
	for (std::wstring_view item : list)
	{
		if (_wcsicmp(text, item.data()) == 0) { return true; }
	}
	return false;
}

bool BasicDetection::Initialization()
{
	if (IsDebuggerPresent()) { return true; }

	BOOL isRemoteDebugger = FALSE;
	CheckRemoteDebuggerPresent(GetCurrentProcess(), &isRemoteDebugger);
	return isRemoteDebugger != FALSE;
}

static BOOL CALLBACK EnumWindowsProc(HWND hWnd, LPARAM lParam)
{
	WindowSearch* search = reinterpret_cast<WindowSearch*>(lParam);

	if (!IsWindowVisible(hWnd)) { return TRUE; }

	wchar_t buf[256]{};
	GetClassNameW(hWnd, buf, 256);
	if (MatchesAny(buf, WindowClass))
	{
		search->Found = true;
		return FALSE;
	}

	DWORD pid = 0;
	GetWindowThreadProcessId(hWnd, &pid);
	for (DWORD javaPid : search->JavaPids)
	{
		if (pid != javaPid) { continue; }

		buf[0] = L'\0';
		GetWindowTextW(hWnd, buf, 256);
		for (std::wstring_view title : JavaTitle)
		{
			if (std::wstring_view(buf).starts_with(title))
			{
				search->Found = true;
				return FALSE;
			}
		}
	}
	return TRUE;
}

bool BasicDetection::DetectionTool()
{
	HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (hSnapshot == INVALID_HANDLE_VALUE) { return false; }

	WindowSearch search;
	bool processFound = false;

	PROCESSENTRY32W M32{};
	M32.dwSize = sizeof(M32);

	if (Process32FirstW(hSnapshot, &M32))
	{
		do
		{
			if (MatchesAny(M32.szExeFile, ProcessName))
			{
				processFound = true;
				break;
			}
			if (MatchesAny(M32.szExeFile, JavaProcess)) { search.JavaPids.push_back(M32.th32ProcessID); }
		} while (Process32NextW(hSnapshot, &M32));
	}
	CloseHandle(hSnapshot);

	if (processFound) { return true; }

	EnumWindows(EnumWindowsProc, reinterpret_cast<LPARAM>(&search));
	return search.Found;
}
