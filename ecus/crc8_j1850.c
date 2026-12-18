#include "crc8_j1850.h"

#define CRC8_J1850_POLY 0x1Du
#define CRC8_J1850_INIT 0xFFu
#define CRC8_J1850_XOR  0xFFu

uint8_t crc8_j1850(const uint8_t *data, size_t len) {
    uint8_t crc = CRC8_J1850_INIT;
    if (data == NULL) {
        return crc ^ CRC8_J1850_XOR;
    }

    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; ++bit) {
            if ((crc & 0x80u) != 0u) {
                crc = (uint8_t)((crc << 1) ^ CRC8_J1850_POLY);
            } else {
                crc = (uint8_t)(crc << 1);
            }
        }
    }
    return (uint8_t)(crc ^ CRC8_J1850_XOR);
}
