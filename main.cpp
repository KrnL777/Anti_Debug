#include "include.h"

struct Check
{
	const char* Name;
	bool (*Run)();
	bool Found;
};

int main()
{
	Check debugger[] =
	{
		{ "Basic (IsDebuggerPresent / CheckRemoteDebuggerPresent)", BasicDetection::Initialization, false },
		{ "Process (DebugPort / DebugObject / DebugFlags / PEB)", ProcessDetection::Initialization, false },
		{ "Thread (hardware breakpoints)", ThreadDetection::Initialization, false },
	};

	Check suspicious[] =
	{
		{ "Analysis tool running", BasicDetection::DetectionTool, false },
		{ "NtGlobalFlag (heap debug flags)", ProcessDetection::HeapDebugFlags, false },
	};

	const LONGLONG start = TimingDetection::Begin();
	for (Check& c : debugger) { c.Found = c.Run(); }
	const bool slow = TimingDetection::Exceeded(start, 2000.0);

	for (Check& c : suspicious) { c.Found = c.Run(); }

	bool isDebugged = slow;
	bool isSuspicious = false;

	std::cout << "== Debugger ==\n";
	for (const Check& c : debugger)
	{
		std::cout << (c.Found ? "[DETECTED] " : "[ok]       ") << c.Name << '\n';
		isDebugged |= c.Found;
	}
	std::cout << (slow ? "[DETECTED] " : "[ok]       ") << "Timing (checks took too long)\n";

	std::cout << "== Suspicious environment ==\n";
	for (const Check& c : suspicious)
	{
		std::cout << (c.Found ? "[DETECTED] " : "[ok]       ") << c.Name << '\n';
		isSuspicious |= c.Found;
	}

	if (isDebugged) { return 1; }
	return isSuspicious ? 2 : 0;
}
