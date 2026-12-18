#ifndef ECU_COMMON_H
#define ECU_COMMON_H

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <time.h>

static volatile sig_atomic_t g_ecu_running = 1;

static void ecu_handle_sig(int sig) {
    (void)sig;
    g_ecu_running = 0;
}

static inline void ecu_install_signals(void) {
    struct sigaction sa;
    sa.sa_handler = ecu_handle_sig;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
}

static inline uint64_t ecu_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static inline void ecu_sleep_until_ns(uint64_t target_ns) {
    struct timespec ts;
    ts.tv_sec = (time_t)(target_ns / 1000000000ull);
    ts.tv_nsec = (long)(target_ns % 1000000000ull);
    while (g_ecu_running) {
        int rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL);
        if (rc == 0) {
            break;
        }
        if (rc != EINTR) {
            break;
        }
    }
}

/*
 * Advance absolute deadline by period_ns, resynchronizing forward if we missed
 * deadlines (e.g., after SIGSTOP/SIGCONT) so we never emit a catch-up burst.
 */
static inline uint64_t ecu_advance_deadline(uint64_t next_ns, uint64_t period_ns) {
    uint64_t now_ns = ecu_now_ns();
    next_ns += period_ns;
    if (now_ns > next_ns) {
        next_ns = now_ns + period_ns;
    }
    return next_ns;
}

static inline void ecu_pack_le16(uint8_t *dst, uint16_t val) {
    dst[0] = (uint8_t)(val & 0xFFu);
    dst[1] = (uint8_t)((val >> 8) & 0xFFu);
}

static inline uint16_t ecu_unpack_le16(const uint8_t *src) {
    return (uint16_t)src[0] | ((uint16_t)src[1] << 8);
}

#endif /* ECU_COMMON_H */
