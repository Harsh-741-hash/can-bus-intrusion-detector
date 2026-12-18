#define _DEFAULT_SOURCE

#include "can_transport_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define UDP_WIRE_FRAME_SIZE 16u

static int parse_endpoint(const char *endpoint, struct in_addr *out_addr, uint16_t *out_port_be) {
    const char *colon = strchr(endpoint, ':');
    if (colon == NULL || colon == endpoint || strchr(colon + 1, ':') != NULL) {
        return -EINVAL;
    }

    size_t ip_len = (size_t)(colon - endpoint);
    if (ip_len >= INET_ADDRSTRLEN) {
        return -EINVAL;
    }

    char ip_buf[INET_ADDRSTRLEN];
    memcpy(ip_buf, endpoint, ip_len);
    ip_buf[ip_len] = '\0';

    if (inet_pton(AF_INET, ip_buf, out_addr) != 1) {
        return -EINVAL;
    }
    if (!IN_MULTICAST(ntohl(out_addr->s_addr))) {
        return -EINVAL;
    }

    char *endptr = NULL;
    errno = 0;
    unsigned long port = strtoul(colon + 1, &endptr, 10);
    if (errno != 0 || endptr == colon + 1 || *endptr != '\0' || port == 0ul || port > 65535ul) {
        return -EINVAL;
    }

    *out_port_be = htons((uint16_t)port);
    return 0;
}

int udp_open(can_ctx_t *ctx, const char *endpoint, int timeout_ms) {
    struct in_addr mcast_addr;
    uint16_t port_be = 0;
    int rc = parse_endpoint(endpoint, &mcast_addr, &port_be);
    if (rc < 0) {
        return rc;
    }

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return -errno;
    }

    int reuse = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0) {
        int err = -errno;
        close(fd);
        return err;
    }
#ifdef SO_REUSEPORT
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse)) < 0) {
        int err = -errno;
        close(fd);
        return err;
    }
#endif

    struct sockaddr_in bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    bind_addr.sin_port = port_be;

    if (bind(fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    struct ip_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    mreq.imr_multiaddr = mcast_addr;
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);
    if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    unsigned char loop = 1;
    if (setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop)) < 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    unsigned char ttl = 1;
    if (setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl)) < 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    if (timeout_ms > 0) {
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (suseconds_t)(timeout_ms % 1000) * 1000;
        if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
            int err = -errno;
            close(fd);
            return err;
        }
    }

    ctx->backend = CAN_BACKEND_UDP;
    ctx->fd = fd;
    ctx->timeout_ms = timeout_ms;
    ctx->mcast_addr_be = mcast_addr.s_addr;
    ctx->mcast_port_be = port_be;
    return 0;
}

int udp_send(can_ctx_t *ctx, const can_msg_t *msg) {
    uint8_t wire[UDP_WIRE_FRAME_SIZE];
    memset(wire, 0, sizeof(wire));

    uint32_t id_be = htonl(msg->can_id);
    memcpy(&wire[0], &id_be, sizeof(id_be));
    wire[4] = msg->dlc;
    wire[5] = msg->flags;
    /* wire[6..7] reserved = 0x0000 */
    if (msg->dlc > 0u) {
        memcpy(&wire[8], msg->data, msg->dlc);
    }

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = ctx->mcast_addr_be;
    dst.sin_port = ctx->mcast_port_be;

    ssize_t n = sendto(ctx->fd, wire, sizeof(wire), 0, (struct sockaddr *)&dst, sizeof(dst));
    if (n < 0) {
        return -errno;
    }
    if ((size_t)n != sizeof(wire)) {
        return -EIO;
    }
    return 0;
}

int udp_recv(can_ctx_t *ctx, can_msg_t *msg) {
    int ready = can_wait_readable(ctx->fd, ctx->timeout_ms);
    if (ready <= 0) {
        return ready;
    }

    uint8_t wire[UDP_WIRE_FRAME_SIZE];
    ssize_t n = recvfrom(ctx->fd, wire, sizeof(wire), 0, NULL, NULL);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;
        }
        return -errno;
    }
    if ((size_t)n != sizeof(wire)) {
        return -EPROTO;
    }

    uint8_t dlc = wire[4];
    if (dlc > 8u) {
        return -EPROTO;
    }

    uint32_t id_be = 0;
    memcpy(&id_be, &wire[0], sizeof(id_be));

    memset(msg, 0, sizeof(*msg));
    msg->can_id = ntohl(id_be);
    msg->dlc = dlc;
    msg->flags = wire[5];
    if (dlc > 0u) {
        memcpy(msg->data, &wire[8], dlc);
    }
    return 1;
}

void udp_close(can_ctx_t *ctx) {
    if (ctx->fd >= 0) {
        struct ip_mreq mreq;
        memset(&mreq, 0, sizeof(mreq));
        mreq.imr_multiaddr.s_addr = ctx->mcast_addr_be;
        mreq.imr_interface.s_addr = htonl(INADDR_ANY);
        (void)setsockopt(ctx->fd, IPPROTO_IP, IP_DROP_MEMBERSHIP, &mreq, sizeof(mreq));
        close(ctx->fd);
        ctx->fd = -1;
    }
}
