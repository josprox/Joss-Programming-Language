#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#ifdef _WIN32
#include <windows.h>
static double seconds(void) {
    LARGE_INTEGER t, freq;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t);
    return (double)t.QuadPart / freq.QuadPart;
}
#else
#include <time.h>
static double seconds(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) abort();
    return (double)t.tv_sec + t.tv_nsec / 1e9;
}
#endif

int main(void) {
    int64_t x = atoll(getenv("BENCH_SEED")), n = atoll(getenv("BENCH_N"));
    int64_t a[4096];
    for (int i = 0; i < 4096; ++i) a[i] = i;
    double start = seconds();
    for (int64_t i = 0; i < n; ++i) x = (x * 48271 + i) % 2147483647;
    double mid = seconds();
    int64_t scalar = x;
    for (int64_t i = 0; i < n; ++i) {
        int64_t j = x % 4096;
        x = (x + a[j] + i) % 2147483647;
        a[j] = x;
    }
    double end = seconds();
    printf("%lld %lld %.9f %.9f\n", (long long)scalar, (long long)x, mid-start, end-mid);
    return 0;
}
