#include "crc8_j1850.h"

#include <stdint.h>
#include <stdio.h>

int main(void) {
    const uint8_t vec1[] = "123456789";
    uint8_t got1 = crc8_j1850(vec1, 9u);
    int ok1 = (got1 == 0x4Bu);
    printf("crc8(\"123456789\") = 0x%02X (expected 0x4B) [%s]\n",
           got1, ok1 ? "PASS" : "FAIL");

    const uint8_t zeros[7] = {0};
    uint8_t got2 = crc8_j1850(zeros, 7u);
    int ok2 = (got2 == 0x0Au);
    printf("crc8(zeros[7]) = 0x%02X (expected 0x0A) [%s]\n",
           got2, ok2 ? "PASS" : "FAIL");

    return (ok1 && ok2) ? 0 : 1;
}
