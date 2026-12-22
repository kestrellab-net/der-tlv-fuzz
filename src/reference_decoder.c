#include "reference_decoder.h"

static ksl_der_status_t parse_node(const uint8_t *buf, size_t rem,
                                   size_t *consumed, size_t depth,
                                   ksl_der_stats_t *stats) {
  if (depth > KSL_DER_MAX_DEPTH) {
    return KSL_DER_ERR_MAX_DEPTH;
  }
  if (rem < 2) {
    return KSL_DER_ERR_TRUNCATED;
  }

  uint8_t tag = buf[0];
  uint8_t len_b = buf[1];
  size_t hdr = 2;
  size_t val_len = 0;

  if ((len_b & 0x80u) == 0) {
    val_len = (size_t)len_b;
  } else {
    size_t octets = (size_t)(len_b & 0x7Fu);
    if (octets == 0) {
      return KSL_DER_ERR_INDEFINITE_LEN;
    }
    if (octets > sizeof(size_t)) {
      return KSL_DER_ERR_LEN_OVERFLOW;
    }
    if (octets > rem - hdr) {
      return KSL_DER_ERR_TRUNCATED;
    }
    /* Canonical DER forbids leading 0x00 in long-form length */
    if (buf[hdr] == 0x00u) {
      return KSL_DER_ERR_NON_CANONICAL_LEN;
    }
    for (size_t i = 0; i < octets; ++i) {
      val_len = (val_len << 8) | (size_t)buf[hdr + i];
    }
    hdr += octets;
    /* Canonical DER forbids long-form encoding for lengths < 128 */
    if (val_len < 0x80u) {
      return KSL_DER_ERR_NON_CANONICAL_LEN;
    }
  }

  /* Remaining-byte subtraction check avoids ptr + val_len overflow on 32-bit targets */
  if (val_len > rem - hdr) {
    return KSL_DER_ERR_TRUNCATED;
  }

  if (stats) {
    stats->nodes_visited += 1;
    if (depth > stats->max_depth_seen) {
      stats->max_depth_seen = depth;
    }
  }

  /* Constructed bit (bit 5) indicates nested TLV elements */
  if ((tag & 0x20u) != 0) {
    size_t off = 0;
    const uint8_t *child = buf + hdr;
    while (off < val_len) {
      size_t child_used = 0;
      ksl_der_status_t st = parse_node(child + off, val_len - off, &child_used, depth + 1, stats);
      if (st != KSL_DER_OK) {
        return st;
      }
      if (child_used == 0 || child_used > val_len - off) {
        return KSL_DER_ERR_TRUNCATED;
      }
      off += child_used;
    }
  }

  *consumed = hdr + val_len;
  return KSL_DER_OK;
}

ksl_der_status_t ksl_der_validate(const uint8_t *buf, size_t len, ksl_der_stats_t *stats) {
  if (!buf || len == 0) {
    return KSL_DER_ERR_EMPTY;
  }
  if (stats) {
    stats->nodes_visited = 0;
    stats->max_depth_seen = 0;
  }
  size_t consumed = 0;
  ksl_der_status_t st = parse_node(buf, len, &consumed, 0, stats);
  if (st != KSL_DER_OK) {
    return st;
  }
  if (consumed != len) {
    return KSL_DER_ERR_TRAILING_BYTES;
  }
  return KSL_DER_OK;
}

int target_x509_parse(const uint8_t *buf, size_t len) {
  ksl_der_stats_t stats;
  return (int)ksl_der_validate(buf, len, &stats);
}
