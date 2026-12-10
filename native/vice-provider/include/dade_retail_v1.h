#ifndef DADE_RETAIL_V1_H
#define DADE_RETAIL_V1_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct dade_temporary_policy_v1 {
    uint64_t now, minimum_sequence, last_seen_time, accepted_sequence, accepted_expiry;
} dade_temporary_policy_v1;
/* 0 = allowed; nonzero = denied. Strings must be valid NUL-terminated UTF-8.
 * The host must pin issuer and asset metadata and securely persist lease state
 * before enabling editing. Permanent ownership must not require a lease. */
uint32_t dade_verify_retail_v1(const char *home, const char *asset_id,
    const char *platform, const char *issuer_pin_hex);
uint32_t dade_verify_temporary_v1(const char *home, const char *asset_id,
    const char *platform, const char *issuer_pin_hex, dade_temporary_policy_v1 *policy);
#ifdef __cplusplus
}
#endif
#endif
