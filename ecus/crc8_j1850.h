#ifndef CRC8_J1850_H
#define CRC8_J1850_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Compute CRC-8 SAE J1850 (poly 0x1D, init 0xFF, xor-out 0xFF, non-reflected)
 * over data[0 .. len - 1].
 */
uint8_t crc8_j1850(const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* CRC8_J1850_H */
