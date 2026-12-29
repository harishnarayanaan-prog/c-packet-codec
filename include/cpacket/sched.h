#ifndef CPACKET_SCHED_H
#define CPACKET_SCHED_H

#include <stddef.h>
#include <stdint.h>

#include "cpacket/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PKT_SCHED_MAX_TASKS 8u

typedef void (*pkt_task_fn)(void *ctx, uint32_t now_tick);

typedef struct pkt_sched_task {
    uint8_t     active;
    uint8_t     periodic;
    uint32_t    period_ticks;
    uint32_t    next_tick;
    pkt_task_fn fn;
    void       *ctx;
} pkt_sched_task_t;

typedef struct pkt_sched {
    pkt_sched_task_t tasks[PKT_SCHED_MAX_TASKS];
    uint32_t         now_tick;
} pkt_sched_t;

pkt_status_t pkt_sched_init(pkt_sched_t *s);
pkt_status_t pkt_sched_add_timer(
    pkt_sched_t *s,
    pkt_task_fn fn,
    void *ctx,
    uint32_t delay_ticks,
    uint32_t period_ticks,
    uint8_t periodic,
    size_t *out_id
);
pkt_status_t pkt_sched_cancel(pkt_sched_t *s, size_t task_id);
pkt_status_t pkt_sched_tick(pkt_sched_t *s, uint32_t ticks_elapsed, size_t *out_ran);

#ifdef __cplusplus
}
#endif

#endif /* CPACKET_SCHED_H */
