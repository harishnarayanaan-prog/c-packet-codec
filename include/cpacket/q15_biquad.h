#ifndef CPACKET_Q15_BIQUAD_H
#define CPACKET_Q15_BIQUAD_H

#include <stddef.h>
#include <stdint.h>

#include "cpacket/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Direct Form I Q15 biquad filter with saturating arithmetic.
 *
 * Difference equation:
 *   y[n] = sat16((b0*x[n] + b1*x[n-1] + b2*x[n-2] - a1*y[n-1] - a2*y[n-2]) >> coeff_shift)
 *
 * Using coeff_shift = 14 (Q14 coefficients, scale 2^14 = 16384) allows |a1| < 2.0
 * while keeping coefficients in int16_t. coeff_shift must be in [0, 15].
 */
typedef struct pkt_q15_biquad {
    int16_t b0;
    int16_t b1;
    int16_t b2;
    int16_t a1;
    int16_t a2;
    uint8_t coeff_shift;
    int16_t x1;
    int16_t x2;
    int16_t y1;
    int16_t y2;
} pkt_q15_biquad_t;

pkt_status_t pkt_q15_biquad_init(
    pkt_q15_biquad_t *f,
    int16_t b0,
    int16_t b1,
    int16_t b2,
    int16_t a1,
    int16_t a2,
    uint8_t coeff_shift
);

void pkt_q15_biquad_reset(pkt_q15_biquad_t *f);
int16_t pkt_q15_biquad_step(pkt_q15_biquad_t *f, int16_t x);
pkt_status_t pkt_q15_biquad_process(
    pkt_q15_biquad_t *f,
    const int16_t *in,
    int16_t *out,
    size_t count
);

#ifdef __cplusplus
}
#endif

#endif /* CPACKET_Q15_BIQUAD_H */
