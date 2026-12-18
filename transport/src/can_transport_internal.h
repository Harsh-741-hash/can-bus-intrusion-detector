#ifndef CAN_TRANSPORT_INTERNAL_H
#define CAN_TRANSPORT_INTERNAL_H

#include "can_transport.h"

int  sc_open(can_ctx_t *ctx, const char *ifname, int timeout_ms);
int  sc_send(can_ctx_t *ctx, const can_msg_t *msg);
int  sc_recv(can_ctx_t *ctx, can_msg_t *msg);
void sc_close(can_ctx_t *ctx);

int  udp_open(can_ctx_t *ctx, const char *endpoint, int timeout_ms);
int  udp_send(can_ctx_t *ctx, const can_msg_t *msg);
int  udp_recv(can_ctx_t *ctx, can_msg_t *msg);
void udp_close(can_ctx_t *ctx);

/* Wait for fd readability up to timeout_ms; returns 1 ready, 0 timeout, -errno on error. */
int  can_wait_readable(int fd, int timeout_ms);

#endif /* CAN_TRANSPORT_INTERNAL_H */
