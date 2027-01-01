#include "TimingDetection.h"

LONGLONG TimingDetection::Begin()
{
	LARGE_INTEGER now;
	QueryPerformanceCounter(&now);
	return now.QuadPart;
}

bool TimingDetection::Exceeded(LONGLONG start, double limitMs)
{
	LARGE_INTEGER freq, now;
	QueryPerformanceCounter(&now);
	QueryPerformanceFrequency(&freq);

	return (now.QuadPart - start) * 1000.0 / freq.QuadPart > limitMs;
}
