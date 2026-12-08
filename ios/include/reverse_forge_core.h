#ifndef REVERSE_FORGE_CORE_H
#define REVERSE_FORGE_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

const char *rf_native_backend_identity(void);
double rf_rust_entropy(const uint8_t *ptr, size_t len);
uint16_t rf_rust_flirt_crc16(const uint8_t *ptr, size_t len);
uint64_t rf_rust_fnv1a_64(const uint8_t *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif
