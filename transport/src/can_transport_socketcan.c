#define _DEFAULT_SOURCE

#include "can_transport_internal.h"

#include <errno.h>
#include <linux/can.h>
#include <linux/can/raw.h>
#include <net/if.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static int apply_rcv_timeout(int fd, int timeout_ms) {
    if (timeout_ms <= 0) {
        return 0;
    }
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (suseconds_t)(timeout_ms % 1000) * 1000;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
        return -errno;
    }
    return 0;
}

int sc_open(can_ctx_t *ctx, const char *ifname, int timeout_ms) {
    if (strlen(ifname) >= IFNAMSIZ) {
        return -ENAMETOOLONG;
    }

    int fd = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    if (fd < 0) {
        return -errno;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    struct sockaddr_can addr;
    memset(&addr, 0, sizeof(addr));
    addr.can_family = AF_CAN;
    addr.can_ifindex = ifr.ifr_ifindex;

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    int rc = apply_rcv_timeout(fd, timeout_ms);
    if (rc < 0) {
        close(fd);
        return rc;
    }

    ctx->backend = CAN_BACKEND_SOCKETCAN;
    ctx->fd = fd;
    ctx->timeout_ms = timeout_ms;
    return 0;
}

int sc_send(can_ctx_t *ctx, const can_msg_t *msg) {
    struct can_frame frame;
    memset(&frame, 0, sizeof(frame));

    if ((msg->flags & CAN_FLAG_EXT) != 0u) {
        frame.can_id = (msg->can_id & CAN_EFF_MASK) | CAN_EFF_FLAG;
    } else {
        frame.can_id = msg->can_id & CAN_SFF_MASK;
    }
    if ((msg->flags & CAN_FLAG_RTR) != 0u) {
        frame.can_id |= CAN_RTR_FLAG;
    }

    frame.can_dlc = msg->dlc;
    if (msg->dlc > 0u) {
        memcpy(frame.data, msg->data, msg->dlc);
    }

    ssize_t n = write(ctx->fd, &frame, sizeof(frame));
    if (n < 0) {
        return -errno;
    }
    if ((size_t)n != sizeof(frame)) {
        return -EIO;
    }
    return 0;
}

int sc_recv(can_ctx_t *ctx, can_msg_t *msg) {
    int ready = can_wait_readable(ctx->fd, ctx->timeout_ms);
    if (ready <= 0) {
        return ready;
    }

    struct can_frame frame;
    ssize_t n = read(ctx->fd, &frame, sizeof(frame));
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;
        }
        return -errno;
    }
    if ((size_t)n != sizeof(frame)) {
        return -EIO;
    }

    memset(msg, 0, sizeof(*msg));
    if ((frame.can_id & CAN_EFF_FLAG) != 0u) {
        msg->flags |= CAN_FLAG_EXT;
        msg->can_id = frame.can_id & CAN_EFF_MASK;
    } else {
        msg->can_id = frame.can_id & CAN_SFF_MASK;
    }
    if ((frame.can_id & CAN_RTR_FLAG) != 0u) {
        msg->flags |= CAN_FLAG_RTR;
    }

    msg->dlc = frame.can_dlc <= 8u ? frame.can_dlc : 8u;
    if (msg->dlc > 0u) {
        memcpy(msg->data, frame.data, msg->dlc);
    }
    return 1;
}

void sc_close(can_ctx_t *ctx) {
    if (ctx->fd >= 0) {
        close(ctx->fd);
        ctx->fd = -1;
    }
}
