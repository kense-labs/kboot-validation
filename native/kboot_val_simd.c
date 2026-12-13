/* ARM64 NEON SIMD-accelerated validators for kboot_validation (email, slug, hardened SSRF PublicUrl).
 * Portable scalar fallback on non-AArch64 targets. Zero heap allocation, zero bounds traps. */
#include "klang.h"
#include <stdint.h>
#include <string.h>

#if defined(__aarch64__)
#include <arm_neon.h>
#define KBOOT_VAL_NEON 1
#define KBOOT_VAL_SSE2 0
#elif defined(__SSE2__) || defined(_M_X64)
#include <emmintrin.h>
#define KBOOT_VAL_NEON 0
#define KBOOT_VAL_SSE2 1
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
static inline int kboot_ctz32(uint32_t x) { unsigned long r; _BitScanForward(&r, x); return (int)r; }
static inline int kboot_clz32(uint32_t x) { unsigned long r; _BitScanReverse(&r, x); return 31 - (int)r; }
#else
static inline int kboot_ctz32(uint32_t x) { return __builtin_ctz(x); }
static inline int kboot_clz32(uint32_t x) { return __builtin_clz(x); }
#endif
#else
#define KBOOT_VAL_NEON 0
#define KBOOT_VAL_SSE2 0
#endif

typedef struct {
    const uint8_t *data;
    int64_t len;
} k_sl_u8;

#if KBOOT_VAL_NEON
static inline uint64_t neon_nibble_mask(uint8x16_t m) {
    return vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(m), 4)), 0);
}
#endif

int32_t kboot_val_email_trimmed(k_sl_u8 s) {
    if (!s.data || s.len < 3 || s.len > 127) return 0;
    const uint8_t *p = s.data;
    int64_t n = s.len;
    if (p[0] == '@' || p[n - 1] == '.') return 0;

#if KBOOT_VAL_NEON
    if (n <= 16) {
        uint8_t tmp[16];
        uint8x16_t v;
        if (n == 16) {
            v = vld1q_u8(p);
        } else {
            /* Safe zero-overread copy into 16-byte stack vector filled with 'a' */
            memset(tmp, 'a', 16);
            memcpy(tmp, p, (size_t)n);
            v = vld1q_u8(tmp);
        }
        uint8x16_t bad = vorrq_u8(vcleq_u8(v, vdupq_n_u8(32)), vcgeq_u8(v, vdupq_n_u8(127)));
        if (vmaxvq_u8(bad) != 0) return 0;
        uint64_t at_m = neon_nibble_mask(vceqq_u8(v, vdupq_n_u8('@')));
        if (at_m == 0) return 0;
        int at0 = __builtin_ctzll(at_m) >> 2;
        int at1 = (63 - __builtin_clzll(at_m)) >> 2;
        if (at0 != at1 || at0 == 0) return 0;
        uint64_t dot_m = neon_nibble_mask(vceqq_u8(v, vdupq_n_u8('.')));
        /* Mask off dots at or before '@' */
        if (at0 < 15) {
            uint64_t after_at = dot_m >> ((at0 + 1) * 4);
            if (after_at == 0) return 0;
            /* Reject dot immediately after '@' (e.g. a@.b) */
            if ((after_at & 0xFULL) != 0) return 0;
            return 1;
        }
        return 0;
    }
#elif KBOOT_VAL_SSE2
    if (n <= 16) {
        uint8_t tmp[16];
        __m128i v;
        if (n == 16) {
            v = _mm_loadu_si128((const __m128i *)p);
        } else {
            memset(tmp, 'a', 16);
            memcpy(tmp, p, (size_t)n);
            v = _mm_loadu_si128((const __m128i *)tmp);
        }
        __m128i vx = _mm_xor_si128(v, _mm_set1_epi8((char)0x80));
        __m128i bad = _mm_or_si128(
            _mm_cmplt_epi8(vx, _mm_set1_epi8((char)(33 ^ 0x80))),
            _mm_cmpgt_epi8(vx, _mm_set1_epi8((char)(126 ^ 0x80)))
        );
        if (_mm_movemask_epi8(bad) != 0) return 0;
        uint32_t at_m = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(v, _mm_set1_epi8('@')));
        if (at_m == 0) return 0;
        int at0 = kboot_ctz32(at_m);
        int at1 = 31 - kboot_clz32(at_m);
        if (at0 != at1 || at0 == 0 || at0 >= 15) return 0;
        uint32_t dot_m = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(v, _mm_set1_epi8('.')));
        uint32_t after_at = dot_m >> (at0 + 1);
        if (after_at == 0 || (after_at & 1u) != 0) return 0;
        return 1;
    }
#endif

    int64_t at = -1, dot = -1;
    for (int64_t i = 0; i < n; i++) {
        uint8_t c = p[i];
        if (c <= 32 || c >= 127) return 0;
        if (c == '@') {
            if (at >= 0) return 0;
            at = i;
        } else if (c == '.' && at >= 0) {
            if (i == at + 1) return 0;
            dot = i;
        }
    }
    return (at > 0 && dot > at + 1 && dot < n - 1) ? 1 : 0;
}

#if KBOOT_VAL_NEON
static inline int32_t neon_check_slug_16(uint8x16_t v) {
    uint8x16_t is_lo = vcleq_u8(vsubq_u8(v, vdupq_n_u8('a')), vdupq_n_u8(25));
    uint8x16_t is_dg = vcleq_u8(vsubq_u8(v, vdupq_n_u8('0')), vdupq_n_u8(9));
    uint8x16_t is_up = vcleq_u8(vsubq_u8(v, vdupq_n_u8('A')), vdupq_n_u8(25));
    uint8x16_t is_us = vceqq_u8(v, vdupq_n_u8('_'));
    uint8x16_t is_da = vceqq_u8(v, vdupq_n_u8('-'));
    uint8x16_t ok = vorrq_u8(vorrq_u8(is_lo, is_dg), vorrq_u8(vorrq_u8(is_up, is_us), is_da));
    if (vminvq_u8(ok) == 0) return 0;
    uint64_t dm = neon_nibble_mask(is_da);
    if ((dm & (dm >> 4)) != 0) return 0;
    return 1;
}
#elif KBOOT_VAL_SSE2
static inline int32_t sse2_check_slug_16(__m128i v) {
    __m128i is_lo = _mm_and_si128(_mm_cmpgt_epi8(v, _mm_set1_epi8('a' - 1)), _mm_cmplt_epi8(v, _mm_set1_epi8('z' + 1)));
    __m128i is_dg = _mm_and_si128(_mm_cmpgt_epi8(v, _mm_set1_epi8('0' - 1)), _mm_cmplt_epi8(v, _mm_set1_epi8('9' + 1)));
    __m128i is_up = _mm_and_si128(_mm_cmpgt_epi8(v, _mm_set1_epi8('A' - 1)), _mm_cmplt_epi8(v, _mm_set1_epi8('Z' + 1)));
    __m128i is_us = _mm_cmpeq_epi8(v, _mm_set1_epi8('_'));
    __m128i is_da = _mm_cmpeq_epi8(v, _mm_set1_epi8('-'));
    __m128i ok = _mm_or_si128(_mm_or_si128(is_lo, is_dg), _mm_or_si128(_mm_or_si128(is_up, is_us), is_da));
    if (_mm_movemask_epi8(ok) != 0xFFFF) return 0;
    uint32_t dm = (uint32_t)_mm_movemask_epi8(is_da);
    if ((dm & (dm >> 1)) != 0) return 0;
    return 1;
}
#endif

int32_t kboot_val_slug_trimmed(k_sl_u8 s) {
    if (!s.data || s.len < 2 || s.len > 63) return 0;
    const uint8_t *p = s.data;
    int64_t n = s.len;
    if (p[0] == '-' || p[n - 1] == '-') return 0;

#if KBOOT_VAL_NEON
    if (n >= 16 && n <= 32) {
        /* Two overlapping 16-byte NEON loads cover 16..32 byte slugs (zero loop!) */
        if (!neon_check_slug_16(vld1q_u8(p))) return 0;
        if (n > 16 && !neon_check_slug_16(vld1q_u8(p + n - 16))) return 0;
        return 1;
    }
    if (n < 16) {
        uint8_t tmp[16];
        memset(tmp, 'a', 16);
        memcpy(tmp, p, (size_t)n);
        return neon_check_slug_16(vld1q_u8(tmp));
    }
#elif KBOOT_VAL_SSE2
    if (n >= 16 && n <= 32) {
        if (!sse2_check_slug_16(_mm_loadu_si128((const __m128i *)p))) return 0;
        if (n > 16 && !sse2_check_slug_16(_mm_loadu_si128((const __m128i *)(p + n - 16)))) return 0;
        return 1;
    }
    if (n < 16) {
        uint8_t tmp[16];
        memset(tmp, 'a', 16);
        memcpy(tmp, p, (size_t)n);
        return sse2_check_slug_16(_mm_loadu_si128((const __m128i *)tmp));
    }
#endif

    int prev_dash = 0;
    for (int64_t i = 0; i < n; i++) {
        uint8_t c = p[i];
        if ((uint8_t)(c - 'a') <= 25u || (uint8_t)(c - '0') <= 9u || (uint8_t)(c - 'A') <= 25u || c == '_') {
            prev_dash = 0;
        } else if (c == '-') {
            if (prev_dash) return 0;
            prev_dash = 1;
        } else {
            return 0;
        }
    }
    return 1;
}

static inline int ends_with_lit(const uint8_t *h, int64_t hlen, const char *suf, int64_t slen) {
    return hlen >= slen && memcmp(h + hlen - slen, suf, (size_t)slen) == 0;
}

/* Returns: 1 = definitely valid public DNS URL (fast path), 0 = definitely invalid, 2 = full K fallback. */
int32_t kboot_val_public_url_trimmed(k_sl_u8 s) {
    if (!s.data || s.len < 10) return 2;
    const uint8_t *p = s.data;
    int64_t n = s.len;
    uint64_t head8;
    memcpy(&head8, p, 8);
    /* Little-endian "https://" == 0x2f2f3a7370747468ULL */
    if (head8 == 0x2f2f3a7370747468ULL) {
        p += 8; n -= 8;
    } else if (memcmp(p, "http://", 7) == 0) {
        p += 7; n -= 7;
    } else {
        return 2;
    }
    if (n == 0 || p[0] == '[' || p[0] == '.') return 0;

#if KBOOT_VAL_NEON
    if (n >= 16) {
        uint8x16_t v = vld1q_u8(p);
        uint8x16_t delim = vorrq_u8(vorrq_u8(vceqq_u8(v, vdupq_n_u8('/')),
                                             vceqq_u8(v, vdupq_n_u8('?'))),
                                    vceqq_u8(v, vdupq_n_u8('#')));
        uint64_t dmask = neon_nibble_mask(delim);
        if (dmask != 0) {
            int hlen = __builtin_ctzll(dmask) >> 2;
            if (hlen == 0 || p[hlen - 1] == '.') return 2;
            uint64_t active = (1ULL << (hlen * 4)) - 1ULL;

            uint8x16_t is_lo = vcleq_u8(vsubq_u8(v, vdupq_n_u8('a')), vdupq_n_u8(25));
            uint8x16_t is_dg = vcleq_u8(vsubq_u8(v, vdupq_n_u8('0')), vdupq_n_u8(9));
            uint8x16_t is_dot = vceqq_u8(v, vdupq_n_u8('.'));
            uint8x16_t is_da = vceqq_u8(v, vdupq_n_u8('-'));
            uint8x16_t ok = vorrq_u8(vorrq_u8(is_lo, is_dg), vorrq_u8(is_dot, is_da));
            uint64_t ok_m = neon_nibble_mask(ok);
            if ((ok_m & active) != active) return 2;

            uint64_t dot_m = neon_nibble_mask(is_dot) & active;
            if (dot_m == 0) return 0;
            if ((dot_m & (dot_m >> 4)) != 0) return 0;

            /* Non-IP char: ('g'..'z' except 'x') or '-' */
            uint8x16_t is_gz = vcleq_u8(vsubq_u8(v, vdupq_n_u8('g')), vdupq_n_u8(19));
            uint8x16_t not_x = vmvnq_u8(vceqq_u8(v, vdupq_n_u8('x')));
            uint8x16_t non_ip = vorrq_u8(vandq_u8(is_gz, not_x), is_da);
            if ((neon_nibble_mask(non_ip) & active) == 0) return 2;

            uint8_t last = p[hlen - 1];
            if (last == 't' && ((hlen == 9 && memcmp(p, "localhost", 9) == 0) || ends_with_lit(p, hlen, ".localhost", 10))) return 0;
            if (last == 'l' && (ends_with_lit(p, hlen, ".local", 6) || ends_with_lit(p, hlen, ".internal", 9))) return 0;
            if (last == 'a' && ends_with_lit(p, hlen, ".home.arpa", 10)) return 0;
            return 1;
        }
    }
#endif

    int64_t hlen = n;
    int has_non_ip = 0, has_dot = 0, prev_dot = 0;
    for (int64_t i = 0; i < n; i++) {
        uint8_t c = p[i];
        if (c == '/' || c == '?' || c == '#') { hlen = i; break; }
        if ((uint8_t)(c - 'a') <= 25u) {
            if (c > 'f' && c != 'x') has_non_ip = 1;
            prev_dot = 0;
        } else if ((uint8_t)(c - '0') <= 9u) {
            prev_dot = 0;
        } else if (c == '.') {
            if (prev_dot) return 0;
            has_dot = 1;
            prev_dot = 1;
        } else if (c == '-') {
            has_non_ip = 1;
            prev_dot = 0;
        } else {
            return 2;
        }
    }
    if (hlen == 0 || hlen > 253 || p[hlen - 1] == '.') return 2;
    if (!has_non_ip) return 2;
    if (!has_dot) return 0;
    uint8_t last = p[hlen - 1];
    if (last == 't' && ((hlen == 9 && memcmp(p, "localhost", 9) == 0) || ends_with_lit(p, hlen, ".localhost", 10))) return 0;
    if (last == 'l' && (ends_with_lit(p, hlen, ".local", 6) || ends_with_lit(p, hlen, ".internal", 9))) return 0;
    if (last == 'a' && ends_with_lit(p, hlen, ".home.arpa", 10)) return 0;
    return 1;
}
