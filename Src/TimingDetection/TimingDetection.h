#pragma once
#include <Windows.h>


namespace TimingDetection
{
	LONGLONG Begin();
	bool Exceeded(LONGLONG start, double limitMs);
}
