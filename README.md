# AntiDebug

![Language](https://img.shields.io/badge/Language-C++-blue)
![Platform](https://img.shields.io/badge/Platform-Windows-purple)
![Arch](https://img.shields.io/badge/Arch-x64%20|%20x86-orange)

## Detections

> - IsDebuggerPresent / CheckRemoteDebuggerPresent
> - NtQueryInformationProcess (DebugPort, DebugObjectHandle, DebugFlags)
> - PEB (BeingDebugged, NtGlobalFlag)
> - Hardware breakpoints (Dr0 - Dr3)
> - Timing (QueryPerformanceCounter)
> - Analysis tools (process name and window class)

## Exit Codes

> - 0: clean
> - 1: debugger detected
> - 2: suspicious environment only

## Setup

> - Visual Studio 2026 (v145)
> - C++20

## Notes

> - User mode only, checks run once at startup
> - Not tested against x64dbg or ScyllaHide yet

## Resources

> - https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntqueryinformationprocess
> - https://anti-debug.checkpoint.com/
