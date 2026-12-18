#define _POSIX_C_SOURCE 200809L

#include "can_transport.h"
#include "crc8_j1850.h"
#include "ecu_common.h"

#include <stdio.h>
#include <string.h>

#define ENGINE_CAN_ID      0x0C0u
#define SPEED_CAN_ID       0x1A0u
#define BRAKE_CAN_ID       0x1B0u
#define CLUSTER_CAN_ID     0x3E0u
#define CLUSTER_DLC        3u
#define CLUSTER_PERIOD_NS  100000000ull /* 100 ms -> 10 fps */

typedef struct {
    uint16_t rpm;
    double   coolant_c;
    double   speed_kmh;
    double   brake_bar;
    uint8_t  pedal_pressed;
    uint8_t  has_engine;
    uint8_t  has_speed;
    uint8_t  has_brake;
} cluster_state_t;

static void handle_rx_frame(const can_msg_t *msg, cluster_state_t *st) {
    if (msg->dlc < 2u || msg->dlc > 8u) {
        return;
    }
    uint8_t expected_crc = crc8_j1850(msg->data, (size_t)(msg->dlc - 1u));
    if (msg->data[msg->dlc - 1u] != expected_crc) {
        return;
    }

    if (msg->can_id == ENGINE_CAN_ID && msg->dlc == 8u) {
        st->rpm = ecu_unpack_le16(&msg->data[0]);
        st->coolant_c = (double)msg->data[2] - 40.0;
        st->has_engine = 1u;
    } else if (msg->can_id == SPEED_CAN_ID && msg->dlc == 4u) {
        st->speed_kmh = (double)ecu_unpack_le16(&msg->data[0]) * 0.01;
        st->has_speed = 1u;
    } else if (msg->can_id == BRAKE_CAN_ID && msg->dlc == 4u) {
        uint16_t bp_raw = (uint16_t)msg->data[0] | ((uint16_t)(msg->data[1] & 0x0Fu) << 8);
        st->brake_bar = (double)bp_raw * 0.1;
        st->pedal_pressed = (uint8_t)((msg->data[1] >> 4) & 0x01u);
        st->has_brake = 1u;
    }
}

int main(int argc, char **argv) {
    const char *endpoint = (argc > 1) ? argv[1] : "vcan0";
    ecu_install_signals();

    can_ctx_t ctx;
    int rc = can_open(&ctx, endpoint, 10);
    if (rc < 0) {
        fprintf(stderr, "cluster_ecu: can_open(%s) failed: %s\n", endpoint, strerror(-rc));
        return 1;
    }

    cluster_state_t st;
    memset(&st, 0, sizeof(st));
    uint8_t alive = 0u;
    uint64_t next_tx_ns = ecu_now_ns() + CLUSTER_PERIOD_NS;

    while (g_ecu_running) {
        can_msg_t rx;
        rc = can_recv(&ctx, &rx);
        if (rc == 1) {
            handle_rx_frame(&rx, &st);
        } else if (rc < 0 && g_ecu_running && rc != -EINTR) {
            fprintf(stderr, "cluster_ecu: can_recv failed: %s\n", strerror(-rc));
        }

        uint64_t now_ns = ecu_now_ns();
        if (now_ns < next_tx_ns) {
            continue;
        }

        uint8_t check_engine = (st.has_engine && st.rpm > 6500u) ? 1u : 0u;
        uint8_t abs_lamp = (st.has_speed && st.speed_kmh > 250.0) ? 1u : 0u;
        uint8_t brake_lamp = (st.has_brake && st.brake_bar > 200.0) ? 1u : 0u;
        uint8_t coolant_lamp = (st.has_engine && st.coolant_c > 115.0) ? 1u : 0u;

        can_msg_t tx;
        memset(&tx, 0, sizeof(tx));
        tx.can_id = CLUSTER_CAN_ID;
        tx.dlc = CLUSTER_DLC;
        tx.data[0] = (uint8_t)((check_engine & 0x01u) |
                               ((abs_lamp & 0x01u) << 1) |
                               ((brake_lamp & 0x01u) << 2) |
                               ((coolant_lamp & 0x01u) << 3));
        tx.data[1] = (uint8_t)(alive & 0x0Fu);
        tx.data[2] = crc8_j1850(tx.data, 2u);

        rc = can_send(&ctx, &tx);
        if (rc < 0 && g_ecu_running) {
            fprintf(stderr, "cluster_ecu: can_send failed: %s\n", strerror(-rc));
        }

        printf("[CLUSTER] Speed=%6.2f km/h | RPM=%4u | Coolant=%5.1f C | Brake=%5.1f bar (%s)\n",
               st.speed_kmh, st.rpm, st.coolant_c, st.brake_bar,
               st.pedal_pressed ? "Pressed" : "Released");
        fflush(stdout);

        alive = (uint8_t)((alive + 1u) & 0x0Fu);
        next_tx_ns = ecu_advance_deadline(next_tx_ns, CLUSTER_PERIOD_NS);
    }

    can_close(&ctx);
    return 0;
}
