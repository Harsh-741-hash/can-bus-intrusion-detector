#define _POSIX_C_SOURCE 200809L

#include "can_transport.h"
#include "crc8_j1850.h"
#include "ecu_common.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

#define SPEED_CAN_ID   0x1A0u
#define BRAKE_CAN_ID   0x1B0u
#define ABS_DLC        4u
#define ABS_PERIOD_NS  20000000ull /* 20 ms -> 50 fps per message */
#define TWO_PI         6.28318530717958647692

int main(int argc, char **argv) {
    const char *endpoint = (argc > 1) ? argv[1] : "vcan0";
    ecu_install_signals();

    can_ctx_t ctx;
    int rc = can_open(&ctx, endpoint, 0);
    if (rc < 0) {
        fprintf(stderr, "abs_ecu: can_open(%s) failed: %s\n", endpoint, strerror(-rc));
        return 1;
    }

    uint8_t speed_alive = 0u;
    uint8_t brake_alive = 0u;
    uint64_t start_ns = ecu_now_ns();
    uint64_t next_ns = start_ns + ABS_PERIOD_NS;

    while (g_ecu_running) {
        ecu_sleep_until_ns(next_ns);
        if (!g_ecu_running) {
            break;
        }

        double t_s = (double)(ecu_now_ns() - start_ns) / 1e9;
        double phase = TWO_PI * t_s / 24.0;

        /* Smooth drive-cycle speed in [0, 120] km/h (max slope ~15.7 km/h/s <= 40) */
        double speed_kmh = 60.0 - 60.0 * cos(phase);
        uint16_t speed_raw = (uint16_t)llround(speed_kmh / 0.01);

        /* Brake rises smoothly during deceleration half-cycle (max slope << 500 bar/s) */
        double decel = sin(phase);
        double brake_bar = (decel < 0.0) ? (-decel * 90.0) : 0.0;
        uint16_t brake_raw = (uint16_t)llround(brake_bar / 0.1);
        uint8_t pedal_pressed = (brake_bar > 2.0) ? 1u : 0u;

        can_msg_t speed_msg;
        memset(&speed_msg, 0, sizeof(speed_msg));
        speed_msg.can_id = SPEED_CAN_ID;
        speed_msg.dlc = ABS_DLC;
        ecu_pack_le16(&speed_msg.data[0], speed_raw);
        speed_msg.data[2] = (uint8_t)(speed_alive & 0x0Fu);
        speed_msg.data[3] = crc8_j1850(speed_msg.data, 3u);

        rc = can_send(&ctx, &speed_msg);
        if (rc < 0 && g_ecu_running) {
            fprintf(stderr, "abs_ecu: can_send(0x1A0) failed: %s\n", strerror(-rc));
        }
        speed_alive = (uint8_t)((speed_alive + 1u) & 0x0Fu);

        can_msg_t brake_msg;
        memset(&brake_msg, 0, sizeof(brake_msg));
        brake_msg.can_id = BRAKE_CAN_ID;
        brake_msg.dlc = ABS_DLC;
        brake_msg.data[0] = (uint8_t)(brake_raw & 0xFFu);
        brake_msg.data[1] = (uint8_t)(((brake_raw >> 8) & 0x0Fu) | ((pedal_pressed & 0x01u) << 4));
        brake_msg.data[2] = (uint8_t)(brake_alive & 0x0Fu);
        brake_msg.data[3] = crc8_j1850(brake_msg.data, 3u);

        rc = can_send(&ctx, &brake_msg);
        if (rc < 0 && g_ecu_running) {
            fprintf(stderr, "abs_ecu: can_send(0x1B0) failed: %s\n", strerror(-rc));
        }
        brake_alive = (uint8_t)((brake_alive + 1u) & 0x0Fu);

        next_ns = ecu_advance_deadline(next_ns, ABS_PERIOD_NS);
    }

    can_close(&ctx);
    return 0;
}
