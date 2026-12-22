#ifndef KSL_REFERENCE_DECODER_H
#define KSL_REFERENCE_DECODER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KSL_DER_MAX_DEPTH 16

typedef enum {
  KSL_DER_OK = 0,
  KSL_DER_ERR_EMPTY = -1,
  KSL_DER_ERR_TRUNCATED = -2,
  KSL_DER_ERR_INDEFINITE_LEN = -3,
  KSL_DER_ERR_NON_CANONICAL_LEN = -4,
  KSL_DER_ERR_LEN_OVERFLOW = -5,
  KSL_DER_ERR_MAX_DEPTH = -6,
  KSL_DER_ERR_TRAILING_BYTES = -7
} ksl_der_status_t;

typedef struct {
  size_t nodes_visited;
  size_t max_depth_seen;
} ksl_der_stats_t;

/*
 * Validates a canonical DER TLV buffer without dynamic allocation.
 * Enforces bounded recursion (KSL_DER_MAX_DEPTH), remaining-byte cursor checks
 * (avoiding pointer addition wraparound), and rejects non-canonical or
 * indefinite BER length encodings.
 */
ksl_der_status_t ksl_der_validate(const uint8_t *buf, size_t len, ksl_der_stats_t *stats);

/* Compatibility entry point referenced by KSL-2026-02 harness */
int target_x509_parse(const uint8_t *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* KSL_REFERENCE_DECODER_H */
