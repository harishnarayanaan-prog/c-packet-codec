#include "cpacket/sched.h"

#include <string.h>

pkt_status_t pkt_sched_init(pkt_sched_t *s) {
    if (s == NULL) {
        return PKT_ERR_NULL_PTR;
    }
    memset(s, 0, sizeof(*s));
    return PKT_OK;
}

pkt_status_t pkt_sched_add_timer(
    pkt_sched_t *s,
    pkt_task_fn fn,
    void *ctx,
    uint32_t delay_ticks,
    uint32_t period_ticks,
    uint8_t periodic,
    size_t *out_id
) {
    size_t i;

    if (s == NULL || fn == NULL) {
        return PKT_ERR_NULL_PTR;
    }
    if (periodic != 0u && period_ticks == 0u) {
        return PKT_ERR_INVALID_ARG;
    }

    for (i = 0u; i < (size_t)PKT_SCHED_MAX_TASKS; ++i) {
        if (s->tasks[i].active == 0u) {
            s->tasks[i].active = 1u;
            s->tasks[i].periodic = periodic ? 1u : 0u;
            s->tasks[i].period_ticks = period_ticks;
            s->tasks[i].next_tick = s->now_tick + delay_ticks;
            s->tasks[i].fn = fn;
            s->tasks[i].ctx = ctx;
            if (out_id != NULL) {
                *out_id = i;
            }
            return PKT_OK;
        }
    }

    return PKT_ERR_FRAG_POOL_FULL;
}

pkt_status_t pkt_sched_cancel(pkt_sched_t *s, size_t task_id) {
    if (s == NULL) {
        return PKT_ERR_NULL_PTR;
    }
    if (task_id >= (size_t)PKT_SCHED_MAX_TASKS) {
        return PKT_ERR_INVALID_ARG;
    }
    memset(&s->tasks[task_id], 0, sizeof(s->tasks[task_id]));
    return PKT_OK;
}

pkt_status_t pkt_sched_tick(pkt_sched_t *s, uint32_t ticks_elapsed, size_t *out_ran) {
    size_t i;
    size_t ran = 0u;

    if (s == NULL) {
        return PKT_ERR_NULL_PTR;
    }

    s->now_tick += ticks_elapsed;

    for (i = 0u; i < (size_t)PKT_SCHED_MAX_TASKS; ++i) {
        pkt_sched_task_t *t = &s->tasks[i];
        if (t->active != 0u && (int32_t)(s->now_tick - t->next_tick) >= 0) {
            pkt_task_fn fn = t->fn;
            void *ctx = t->ctx;
            if (t->periodic != 0u) {
                t->next_tick += t->period_ticks;
            } else {
                t->active = 0u;
            }
            fn(ctx, s->now_tick);
            ran += 1u;
        }
    }

    if (out_ran != NULL) {
        *out_ran = ran;
    }
    return PKT_OK;
}
