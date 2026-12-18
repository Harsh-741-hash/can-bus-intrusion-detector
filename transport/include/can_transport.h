#ifndef CAN_TRANSPORT_H
#define CAN_TRANSPORT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CAN_FLAG_EXT 0x01u
#define CAN_FLAG_RTR 0x02u

typedef struct {
    uint32_t can_id;
    uint8_t  dlc;
    uint8_t  flags;
    uint8_t  data[8];
} can_msg_t;

typedef enum {
    CAN_BACKEND_NONE = 0,
    CAN_BACKEND_SOCKETCAN = 1,
    CAN_BACKEND_UDP = 2
} can_backend_t;

typedef struct can_ctx {
    can_backend_t backend;
    int           fd;
    int           timeout_ms;
    uint32_t      mcast_addr_be;
    uint16_t      mcast_port_be;
} can_ctx_t;

/*
 * Open a CAN transport endpoint:
 *   - "<ip>:<port>" selects the UDP multicast backend (e.g. "239.255.0.1:5000")
 *   - "<ifname>" selects the Linux SocketCAN backend (e.g. "vcan0")
 * Returns 0 on success, or -errno (< 0) on error.
 */
int can_open(can_ctx_t *ctx, const char *endpoint, int timeout_ms);

/*
 * Send one CAN message. Returns 0 on success, or -errno (< 0) on error.
 */
int can_send(can_ctx_t *ctx, const can_msg_t *msg);

/*
 * Receive one CAN message respecting ctx->timeout_ms.
 * Returns 1 when a frame is read, 0 on timeout, or -errno (< 0) on error.
 */
int can_recv(can_ctx_t *ctx, can_msg_t *msg);

/*
 * Close the transport context and release socket resources.
 */
void can_close(can_ctx_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* CAN_TRANSPORT_H */
