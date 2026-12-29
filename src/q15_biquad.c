#include "cpacket/q15_biquad.h"

static int16_t sat16(int32_t v) {
    if (v > 32767) {
        return 32767;
    }
    if (v < -32768) {
        return -32768;
    }
    return (int16_t)v;
}

pkt_status_t pkt_q15_biquad_init(
    pkt_q15_biquad_t *f,
    int16_t b0,
    int16_t b1,
    int16_t b2,
    int16_t a1,
    int16_t a2,
    uint8_t coeff_shift
) {
    if (f == NULL) {
        return PKT_ERR_NULL_PTR;
    }
    if (coeff_shift > 15u) {
        return PKT_ERR_INVALID_ARG;
    }
    f->b0 = b0;
    f->b1 = b1;
    f->b2 = b2;
    f->a1 = a1;
    f->a2 = a2;
    f->coeff_shift = coeff_shift;
    pkt_q15_biquad_reset(f);
    return PKT_OK;
}

void pkt_q15_biquad_reset(pkt_q15_biquad_t *f) {
    if (f == NULL) {
        return;
    }
    f->x1 = 0;
    f->x2 = 0;
    f->y1 = 0;
    f->y2 = 0;
}

int16_t pkt_q15_biquad_step(pkt_q15_biquad_t *f, int16_t x) {
    int64_t acc;
    int32_t scaled;
    int16_t y;

    if (f == NULL) {
        return 0;
    }

    acc = (int64_t)f->b0 * (int64_t)x
        + (int64_t)f->b1 * (int64_t)f->x1
        + (int64_t)f->b2 * (int64_t)f->x2
        - (int64_t)f->a1 * (int64_t)f->y1
        - (int64_t)f->a2 * (int64_t)f->y2;

    if (f->coeff_shift > 0u) {
        int64_t round_bias = (int64_t)1 << (f->coeff_shift - 1u);
        if (acc >= 0) {
            acc = (acc + round_bias) >> f->coeff_shift;
        } else {
            acc = -((-acc + round_bias) >> f->coeff_shift);
        }
    }

    if (acc > 32767) {
        scaled = 32767;
    } else if (acc < -32768) {
        scaled = -32768;
    } else {
        scaled = (int32_t)acc;
    }

    y = sat16(scaled);

    f->x2 = f->x1;
    f->x1 = x;
    f->y2 = f->y1;
    f->y1 = y;

    return y;
}

pkt_status_t pkt_q15_biquad_process(
    pkt_q15_biquad_t *f,
    const int16_t *in,
    int16_t *out,
    size_t count
) {
    size_t i;
    if (f == NULL || (count > 0u && (in == NULL || out == NULL))) {
        return PKT_ERR_NULL_PTR;
    }
    for (i = 0u; i < count; ++i) {
        out[i] = pkt_q15_biquad_step(f, in[i]);
    }
    return PKT_OK;
}
