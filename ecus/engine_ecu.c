#define _POSIX_C_SOURCE 200809L

#include "can_transport.h"
#include "crc8_j1850.h"
#include "ecu_common.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

#define ENGINE_CAN_ID     0x0C0u
#define ENGINE_DLC        8u
#define ENGINE_PERIOD_NS  10000000ull /* 10 ms -> 100 fps */
#define TWO_PI            6.28318530717958647692

int main(int argc, char **argv) {
    const char *endpoint = (argc > 1) ? argv[1] : "vcan0";
    ecu_install_signals();

    can_ctx_t ctx;
    int rc = can_open(&ctx, endpoint, 0);
    if (rc < 0) {
        fprintf(stderr, "engine_ecu: can_open(%s) failed: %s\n", endpoint, strerror(-rc));
        return 1;
    }

    uint8_t alive = 0u;
    uint64_t start_ns = ecu_now_ns();
    uint64_t next_ns = start_ns + ENGINE_PERIOD_NS;

    while (g_ecu_running) {
        ecu_sleep_until_ns(next_ns);
        if (!g_ecu_running) {
            break;
        }

        double t_s = (double)(ecu_now_ns() - start_ns) / 1e9;
        /* Smooth RPM in [800, 4500] rpm (max rate ~580 rpm/s << 4000 rpm/s) */
        double rpm_d = 2650.0 + 1850.0 * sin(TWO_PI * t_s / 20.0);
        uint16_t rpm = (uint16_t)llround(rpm_d);

        /* Smooth CoolantTemp in [70, 95] degC (max rate ~0.26 degC/s << 2 degC/s) */
        double temp_c = 82.5 + 12.5 * sin(TWO_PI * t_s / 300.0);
        uint8_t coolant_raw = (uint8_t)llround(temp_c + 40.0);

        can_msg_t msg;
        memset(&msg, 0, sizeof(msg));
        msg.can_id = ENGINE_CAN_ID;
        msg.dlc = ENGINE_DLC;
        ecu_pack_le16(&msg.data[0], rpm);
        msg.data[2] = coolant_raw;
        /* msg.data[3..5] stay zero-padded */
        msg.data[6] = (uint8_t)(alive & 0x0Fu);
        msg.data[7] = crc8_j1850(msg.data, 7u);

        rc = can_send(&ctx, &msg);
        if (rc < 0 && g_ecu_running) {
            fprintf(stderr, "engine_ecu: can_send failed: %s\n", strerror(-rc));
        }

        alive = (uint8_t)((alive + 1u) & 0x0Fu);
        next_ns = ecu_advance_deadline(next_ns, ENGINE_PERIOD_NS);
    }

    can_close(&ctx);
    return 0;
}
