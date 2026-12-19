#include "can_transport.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int expect_equal_msg(const can_msg_t *expected, const can_msg_t *actual) {
    if (expected->can_id != actual->can_id) {
        fprintf(stderr, "can_id mismatch: expected 0x%X got 0x%X\n",
                expected->can_id, actual->can_id);
        return -1;
    }
    if (expected->dlc != actual->dlc) {
        fprintf(stderr, "dlc mismatch: expected %u got %u\n",
                expected->dlc, actual->dlc);
        return -1;
    }
    if (expected->flags != actual->flags) {
        fprintf(stderr, "flags mismatch: expected 0x%X got 0x%X\n",
                expected->flags, actual->flags);
        return -1;
    }
    if (memcmp(expected->data, actual->data, expected->dlc) != 0) {
        fprintf(stderr, "payload mismatch\n");
        return -1;
    }
    return 0;
}

static int drain_bus(can_ctx_t *rx) {
    can_msg_t scratch;
    for (int i = 0; i < 64; ++i) {
        int rc = can_recv(rx, &scratch);
        if (rc == 0) {
            return 0;
        }
        if (rc < 0) {
            return rc;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *endpoint = (argc > 1) ? argv[1] : "vcan0";

    can_ctx_t rx;
    can_ctx_t tx;
    int rc = can_open(&rx, endpoint, 80);
    if (rc < 0) {
        if (strchr(endpoint, ':') == NULL &&
            (rc == -ENODEV || rc == -EAFNOSUPPORT || rc == -EPROTONOSUPPORT || rc == -ENETDOWN)) {
            printf("SKIP: %s not available (run scripts/setup_vcan0.sh)\n", endpoint);
            return 0;
        }
        fprintf(stderr, "can_open(rx, %s) failed: %d (%s)\n", endpoint, rc, strerror(-rc));
        return 1;
    }

    rc = can_open(&tx, endpoint, 80);
    if (rc < 0) {
        fprintf(stderr, "can_open(tx, %s) failed: %d (%s)\n", endpoint, rc, strerror(-rc));
        can_close(&rx);
        return 1;
    }

    if (drain_bus(&rx) < 0) {
        fprintf(stderr, "drain_bus failed\n");
        can_close(&tx);
        can_close(&rx);
        return 1;
    }

    /* 1. Verify idle timeout returns 0 */
    can_msg_t idle_msg;
    rc = can_recv(&rx, &idle_msg);
    if (rc != 0) {
        fprintf(stderr, "expected idle timeout (0), got %d\n", rc);
        can_close(&tx);
        can_close(&rx);
        return 1;
    }

    /* 2. Verify 8-byte EngineData (0x0C0) send/recv loopback */
    can_msg_t frames[3] = {
        {
            .can_id = 0x0C0u,
            .dlc = 8u,
            .flags = 0u,
            .data = {0xB8u, 0x0Bu, 0x82u, 0x00u, 0x00u, 0x00u, 0x05u, 0x4Bu}
        },
        {
            .can_id = 0x1A0u,
            .dlc = 4u,
            .flags = 0u,
            .data = {0x88u, 0x13u, 0x07u, 0xA1u, 0, 0, 0, 0}
        },
        {
            .can_id = 0x3E0u,
            .dlc = 3u,
            .flags = 0u,
            .data = {0x02u, 0x09u, 0x7Cu, 0, 0, 0, 0, 0}
        }
    };

    for (size_t i = 0; i < sizeof(frames) / sizeof(frames[0]); ++i) {
        rc = can_send(&tx, &frames[i]);
        if (rc != 0) {
            fprintf(stderr, "can_send[%zu] failed: %d\n", i, rc);
            can_close(&tx);
            can_close(&rx);
            return 1;
        }

        can_msg_t got;
        rc = can_recv(&rx, &got);
        if (rc != 1) {
            fprintf(stderr, "can_recv[%zu] expected 1, got %d\n", i, rc);
            can_close(&tx);
            can_close(&rx);
            return 1;
        }
        if (expect_equal_msg(&frames[i], &got) != 0) {
            can_close(&tx);
            can_close(&rx);
            return 1;
        }
    }

    /* 3. Verify invalid DLC rejection */
    can_msg_t bad = {.can_id = 0x0C0u, .dlc = 9u, .flags = 0u};
    rc = can_send(&tx, &bad);
    if (rc != -EINVAL) {
        fprintf(stderr, "expected -EINVAL for dlc=9, got %d\n", rc);
        can_close(&tx);
        can_close(&rx);
        return 1;
    }

    can_close(&tx);
    can_close(&rx);
    printf("PASS (%s)\n", endpoint);
    return 0;
}
