#include <cstddef>
#include <cstdint>
#include <vector>
#include <fuzzer/FuzzedDataProvider.h>

#include "reference_decoder.h"

static void encode_length(std::vector<uint8_t> &out, size_t len, bool overlong) {
  if (len < 0x80 && !overlong) {
    out.push_back(static_cast<uint8_t>(len));
    return;
  }
  uint8_t tmp[sizeof(size_t)];
  size_t n = 0;
  size_t v = len;
  do {
    tmp[n++] = static_cast<uint8_t>(v & 0xFF);
    v >>= 8;
  } while (v);
  size_t pad = (overlong && n < sizeof(size_t)) ? 1 : 0;
  out.push_back(static_cast<uint8_t>(0x80 | (n + pad)));
  if (pad) {
    out.push_back(0x00);
  }
  while (n--) {
    out.push_back(tmp[n]);
  }
}

static void build_tlv(FuzzedDataProvider &fdp, std::vector<uint8_t> &out, int depth) {
  static constexpr uint8_t kTags[] = {0x02, 0x03, 0x04, 0x05, 0x06, 0x30, 0x31, 0xA0, 0xA3};
  uint8_t tag = (depth == 0) ? 0x30 : fdp.PickValueInArray(kTags);
  std::vector<uint8_t> body;

  if ((tag & 0x20) && depth < 24 && fdp.remaining_bytes() > 4) {
    size_t children = fdp.ConsumeIntegralInRange<size_t>(1, 4);
    for (size_t i = 0; i < children && fdp.remaining_bytes() > 2; ++i) {
      build_tlv(fdp, body, depth + 1);
    }
  } else {
    body = fdp.ConsumeBytes<uint8_t>(fdp.ConsumeIntegralInRange<size_t>(0, 64));
  }

  out.push_back(tag);
  // Keep root envelope synchronised; inject edge-case lengths on inner nodes
  if (depth > 0 && fdp.ConsumeProbability<float>() > 0.92f) {
    out.push_back(0x80); // BER indefinite-length edge case
  } else {
    bool skew = depth > 0 && fdp.ConsumeProbability<float>() > 0.95f;
    size_t declared = skew ? body.size() + 32 : body.size();
    encode_length(out, declared, depth > 0 && fdp.ConsumeBool());
  }
  out.insert(out.end(), body.begin(), body.end());
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  std::vector<uint8_t> der;
  der.reserve(512);
  build_tlv(fdp, der, 0);
  target_x509_parse(der.data(), der.size());
  return 0;
}
