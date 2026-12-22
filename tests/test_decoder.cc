#include <cassert>
#include <cstdint>
#include <cstdio>
#include <vector>

#include "reference_decoder.h"

int main() {
  ksl_der_stats_t stats{};

  // 1. Valid minimal DER SEQUENCE { INTEGER 1, NULL }
  const uint8_t valid_seq[] = {0x30, 0x05, 0x02, 0x01, 0x01, 0x05, 0x00};
  assert(ksl_der_validate(valid_seq, sizeof(valid_seq), &stats) == KSL_DER_OK);
  assert(stats.nodes_visited == 3);
  assert(stats.max_depth_seen == 1);

  // 2. Reject BER indefinite length (0x80)
  const uint8_t indef[] = {0x30, 0x80, 0x05, 0x00, 0x00, 0x00};
  assert(ksl_der_validate(indef, sizeof(indef), &stats) == KSL_DER_ERR_INDEFINITE_LEN);

  // 3. Reject non-canonical long-form length (< 128 encoded in 2 bytes)
  const uint8_t non_canon[] = {0x04, 0x81, 0x02, 0xAA, 0xBB};
  assert(ksl_der_validate(non_canon, sizeof(non_canon), &stats) == KSL_DER_ERR_NON_CANONICAL_LEN);

  // 4. Reject leading zero in long-form length
  const uint8_t lead_zero[] = {0x04, 0x82, 0x00, 0x80};
  assert(ksl_der_validate(lead_zero, sizeof(lead_zero), &stats) == KSL_DER_ERR_NON_CANONICAL_LEN);

  // 5. Reject truncated value (CWE-125 guard)
  const uint8_t trunc[] = {0x04, 0x10, 0x01, 0x02, 0x03};
  assert(ksl_der_validate(trunc, sizeof(trunc), &stats) == KSL_DER_ERR_TRUNCATED);

  // 6. Reject excessive nesting depth > KSL_DER_MAX_DEPTH (CWE-674 guard)
  std::vector<uint8_t> deep;
  const size_t depth = KSL_DER_MAX_DEPTH + 2;
  for (size_t i = 0; i < depth; ++i) {
    deep.push_back(0x30);
    deep.push_back(static_cast<uint8_t>((depth - 1 - i) * 2));
  }
  assert(ksl_der_validate(deep.data(), deep.size(), &stats) == KSL_DER_ERR_MAX_DEPTH);

  // 7. Reject trailing garbage bytes
  const uint8_t trailing[] = {0x05, 0x00, 0xFF};
  assert(ksl_der_validate(trailing, sizeof(trailing), &stats) == KSL_DER_ERR_TRAILING_BYTES);

  std::puts("der-tlv-fuzz: all 7 reference decoder tests passed.");
  return 0;
}
