#define _POSIX_C_SOURCE 200809L

#include "can_transport_internal.h"

#include <errno.h>
#include <poll.h>
#include <string.h>

int can_wait_readable(int fd, int timeout_ms) {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;

    int rc = poll(&pfd, 1, timeout_ms);
    if (rc < 0) {
        return -errno;
    }
    if (rc == 0) {
        return 0;
    }
    if ((pfd.revents & (POLLERR | POLLNVAL | POLLHUP)) != 0 && (pfd.revents & POLLIN) == 0) {
        return -EIO;
    }
    return 1;
}

int can_open(can_ctx_t *ctx, const char *endpoint, int timeout_ms) {
    if (ctx == NULL || endpoint == NULL || endpoint[0] == '\0') {
        return -EINVAL;
    }

    memset(ctx, 0, sizeof(*ctx));
    ctx->backend = CAN_BACKEND_NONE;
    ctx->fd = -1;
    ctx->timeout_ms = timeout_ms;

    if (strchr(endpoint, ':') != NULL) {
        return udp_open(ctx, endpoint, timeout_ms);
    }
    return sc_open(ctx, endpoint, timeout_ms);
}

int can_send(can_ctx_t *ctx, const can_msg_t *msg) {
    if (ctx == NULL || msg == NULL || ctx->fd < 0 || msg->dlc > 8u) {
        return -EINVAL;
    }

    switch (ctx->backend) {
    case CAN_BACKEND_SOCKETCAN:
        return sc_send(ctx, msg);
    case CAN_BACKEND_UDP:
        return udp_send(ctx, msg);
    default:
        return -EINVAL;
    }
}

int can_recv(can_ctx_t *ctx, can_msg_t *msg) {
    if (ctx == NULL || msg == NULL || ctx->fd < 0) {
        return -EINVAL;
    }

    switch (ctx->backend) {
    case CAN_BACKEND_SOCKETCAN:
        return sc_recv(ctx, msg);
    case CAN_BACKEND_UDP:
        return udp_recv(ctx, msg);
    default:
        return -EINVAL;
    }
}

void can_close(can_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }

    switch (ctx->backend) {
    case CAN_BACKEND_SOCKETCAN:
        sc_close(ctx);
        break;
    case CAN_BACKEND_UDP:
        udp_close(ctx);
        break;
    default:
        break;
    }

    ctx->backend = CAN_BACKEND_NONE;
    ctx->fd = -1;
}
