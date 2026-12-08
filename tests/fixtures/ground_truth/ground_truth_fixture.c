#if defined(_WIN32)
#include <windows.h>
#else
#include <stdio.h>
#endif

#if defined(_MSC_VER)
#define GF_EXPORT __declspec(dllexport)
#define GF_NOINLINE __declspec(noinline)
#elif defined(_WIN32)
#define GF_EXPORT __declspec(dllexport)
#define GF_NOINLINE __attribute__((noinline))
#else
#define GF_EXPORT __attribute__((visibility("default")))
#define GF_NOINLINE __attribute__((noinline))
#endif

volatile int gf_global_value = 17;

GF_EXPORT GF_NOINLINE
int gf_add(int left, int right) {
    return left + right + gf_global_value;
}

GF_EXPORT GF_NOINLINE
int gf_multiply(int left, int right) {
    return left * right;
}

GF_EXPORT GF_NOINLINE
int gf_dispatch(int (*operation)(int, int), int left, int right) {
    if (operation != 0) {
        return operation(left, right);
    }
    return gf_add(left, right);
}

GF_EXPORT GF_NOINLINE
int gf_import_probe(const char *message) {
#if defined(_WIN32)
    (void)message;
    return (int)GetCurrentProcessId();
#else
    return puts(message);
#endif
}

GF_EXPORT GF_NOINLINE
int gf_entry(int value) {
    int result = gf_add(value, 3);
    result += gf_dispatch(gf_multiply, result, 2);
    result += gf_import_probe("Abyssal Forge ground-truth fixture");
    return result;
}
