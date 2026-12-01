/*
 * The end of FrodoKEM decapsulation, alone in one unit together with the helpers of
 * vendor/frodokem, so that the compiler is free to inline them: compare, then pick the
 * shared secret or the rejection value.
 *
 * scripts/check-constant-time.sh compiles this for each target and optimisation level and
 * fails if the selection has become a conditional instruction.
 */

#include "util.c"

void ecpqai_ct_finish(uint8_t *out, const uint16_t *bp, const uint16_t *bbp, const uint16_t *c, const uint16_t *cc,
                      const uint8_t *kprime, const uint8_t *sk_s)
{
    int8_t selector = ct_verify(bp, bbp, 1344 * 8) | ct_verify(c, cc, 64);
    ct_select(out, kprime, sk_s, 32, selector);
}
