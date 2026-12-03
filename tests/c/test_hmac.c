/* HMAC-SHA256 of bc-crypto-base against RFC 4231 and Wycheproof (V2-48).
 *
 * bc-shamir derives its share digests with this HMAC, and the 2017 ROS audit
 * covered bc-shamir only, not bc-crypto-base. Reads "key msg tag expect" lines
 * from hmac_vectors.py on stdin ("-" for empty), compares the first
 * len(tag) bytes of the HMAC, and exits non-zero on the first mismatch.
 * Built and run under ASan and UBSan by the sanitize stage of tests/Dockerfile.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hmac.h"

static size_t unhex(const char *s, uint8_t **out) {
    if (strcmp(s, "-") == 0) {
        *out = malloc(1);
        return 0;
    }
    size_t n = strlen(s) / 2;
    *out = malloc(n ? n : 1);
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) {
            fprintf(stderr, "bad hex\n");
            exit(2);
        }
        (*out)[i] = (uint8_t)v;
    }
    return n;
}

int main(void) {
    static char k[8192], m[8192], t[256];
    int expect, count = 0;
    while (scanf("%8191s %8191s %255s %d", k, m, t, &expect) == 4) {
        uint8_t *key, *msg, *tag, mac[32];
        size_t kl = unhex(k, &key), ml = unhex(m, &msg), tl = unhex(t, &tag);
        hmac_sha256(key, (uint32_t)kl, msg, (uint32_t)ml, mac);
        int same = tl <= sizeof mac && memcmp(mac, tag, tl) == 0;
        free(key); free(msg); free(tag);
        if (same != expect) {
            fprintf(stderr, "vector %d: expected %s, key=%s\n", count + 1,
                    expect ? "match" : "mismatch", k);
            return 1;
        }
        count++;
    }
    if (count < 100) {
        fprintf(stderr, "only %d vectors read\n", count);
        return 1;
    }
    printf("hmac_sha256: %d vectors OK\n", count);
    return 0;
}
