// SPDX-License-Identifier: AGPL-3.0-only
#include "nro.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---- SHA-256 (FIPS 180-4) -------------------------------------------------------------- */

static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

static void sha256_transform(fd_sha256_ctx *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)block[i*4] << 24) | ((uint32_t)block[i*4+1] << 16) |
               ((uint32_t)block[i*4+2] << 8) | (uint32_t)block[i*4+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

void fd_sha256_init(fd_sha256_ctx *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667; ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372; ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f; ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab; ctx->state[7] = 0x5be0cd19;
}

void fd_sha256_update(fd_sha256_ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

void fd_sha256_final(fd_sha256_ctx *ctx, uint8_t out[32]) {
    size_t i = ctx->datalen;
    ctx->bitlen += (uint64_t)ctx->datalen * 8ULL;
    ctx->data[i++] = 0x80;
    if (i > 56) {
        while (i < 64) ctx->data[i++] = 0;
        sha256_transform(ctx, ctx->data);
        i = 0;
    }
    while (i < 56) ctx->data[i++] = 0;
    for (int k = 0; k < 8; k++) ctx->data[56 + k] = (uint8_t)(ctx->bitlen >> (56 - 8 * k));
    sha256_transform(ctx, ctx->data);
    for (int k = 0; k < 8; k++) {
        out[k*4]     = (uint8_t)(ctx->state[k] >> 24);
        out[k*4 + 1] = (uint8_t)(ctx->state[k] >> 16);
        out[k*4 + 2] = (uint8_t)(ctx->state[k] >> 8);
        out[k*4 + 3] = (uint8_t)(ctx->state[k]);
    }
}

void fd_sha256_hex(const uint8_t hash[32], char out[65]) {
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[i*2]     = hx[hash[i] >> 4];
        out[i*2 + 1] = hx[hash[i] & 0x0f];
    }
    out[64] = '\0';
}

/* ---- validators ------------------------------------------------------------------------ */

bool fd_nro_hex_valid(const char *s, size_t want_len) {
    if (!s) return false;
    size_t n = strlen(s);
    if (n != want_len) return false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

static bool has_prefix_ci(const char *s, const char *pref) {
    while (*pref) {
        if (tolower((unsigned char)*s) != tolower((unsigned char)*pref)) return false;
        s++; pref++;
    }
    return true;
}

static bool eq_ci(const char *a, const char *b) {
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
        a++; b++;
    }
    return *a == '\0' && *b == '\0';
}

bool fd_nro_path_safe(const char *path) {
    if (!path || !path[0]) return false;
    size_t n = strlen(path);
    if (n > FD_NRO_PATH_MAX || path[0] == '/' || path[n - 1] == '/') return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20 || c == 0x7f || c == '\\') return false;
    }
    const char *p = path;
    while (*p) {
        const char *slash = strchr(p, '/');
        size_t slen = slash ? (size_t)(slash - p) : strlen(p);
        if (slen == 0) return false;
        if ((slen == 1 && p[0] == '.') || (slen == 2 && p[0] == '.' && p[1] == '.')) return false;
        if (!slash) break;
        p = slash + 1;
    }
    static const char *const bad_prefixes[] = {
        "atmosphere/", "bootloader/", "sept/", "emummc/", "nintendo/", "switch/.openpak-store/"
    };
    for (size_t i = 0; i < sizeof(bad_prefixes) / sizeof(*bad_prefixes); i++) {
        if (has_prefix_ci(path, bad_prefixes[i])) return false;
    }
    static const char *const bad_files[] = {
        "hbmenu.nro", "payload.bin", "hekate_ipl.ini", "exosphere.ini",
        "boot.dat", "boot.ini", "info.json", "manifest.install", "switch/.openpak-store"
    };
    for (size_t i = 0; i < sizeof(bad_files) / sizeof(*bad_files); i++) {
        if (eq_ci(path, bad_files[i])) return false;
    }
    return true;
}

bool fd_nro_parse_ipv4(const char *s, uint8_t out[4]) {
    if (!s || !s[0]) return false;
    unsigned v[4];
    int idx = 0;
    const char *p = s;
    while (idx < 4) {
        if (*p < '0' || *p > '9') return false;
        if (*p == '0' && p[1] >= '0' && p[1] <= '9') return false;
        unsigned val = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            val = val * 10 + (unsigned)(*p - '0');
            if (++digits > 3 || val > 255) return false;
            p++;
        }
        v[idx++] = val;
        if (idx < 4) {
            if (*p != '.') return false;
            p++;
        }
    }
    if (*p != '\0') return false;
    for (int i = 0; i < 4; i++) out[i] = (uint8_t)v[i];
    return true;
}

static void copy_str(char *dst, size_t cap, const char *src) {
    if (cap == 0) return;
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

/* ---- manifest parser ------------------------------------------------------------------- */

bool fd_nro_parse_manifest(const char *text, size_t len, fd_nro_page *out, char *err, int errlen) {
    memset(out, 0, sizeof(*out));
    const char *p = text, *end = text + len;
    int got_count = 0;

    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t llen = nl ? (size_t)(nl - p) : (size_t)(end - p);
        while (llen > 0 && (p[llen - 1] == '\r' || p[llen - 1] == '\n')) llen--;
        char line[512];
        if (llen >= sizeof(line)) {
            if (err) snprintf(err, (size_t)errlen, "manifest line too long");
            return false;
        }
        memcpy(line, p, llen);
        line[llen] = '\0';
        p = nl ? nl + 1 : end;
        if (llen == 0) continue;

        if (llen < 2 || line[1] != ' ') {
            if (err) snprintf(err, (size_t)errlen, "malformed manifest line");
            return false;
        }
        const char *val = line + 2;
        switch (line[0]) {
            case 'V': out->protocol = atoi(val); break;
            case 'A': copy_str(out->action, sizeof(out->action), val); break;
            case 'T': copy_str(out->title_id, sizeof(out->title_id), val); break;
            case 'R': out->version = (uint32_t)strtoul(val, NULL, 10); break;
            case 'S': copy_str(out->stamp, sizeof(out->stamp), val); break;
            case 'B': copy_str(out->binary_path, sizeof(out->binary_path), val); break;
            case 'N': out->total_files = atoi(val); break;
            case 'Z': out->total_bytes = strtoll(val, NULL, 10); break;
            case 'O': out->offset = atoi(val); break;
            case 'C': out->count = atoi(val); break;
            case 'M': out->has_more = (atoi(val) != 0); break;
            case 'F': {
                if (got_count >= FD_NRO_PAGE_MAX) {
                    if (err) snprintf(err, (size_t)errlen, "too many files in manifest page");
                    return false;
                }
                fd_nro_file *f = &out->files[got_count];
                char *sp1 = strchr((char *)val, ' ');
                if (!sp1) { if (err) snprintf(err, (size_t)errlen, "bad F record"); return false; }
                *sp1++ = '\0';
                char *sp2 = strchr(sp1, ' ');
                if (!sp2) { if (err) snprintf(err, (size_t)errlen, "bad F record"); return false; }
                *sp2++ = '\0';
                char *sp3 = strchr(sp2, ' ');
                if (!sp3) { if (err) snprintf(err, (size_t)errlen, "bad F record"); return false; }
                *sp3++ = '\0';
                char *sp4 = strchr(sp3, ' ');
                if (!sp4) { if (err) snprintf(err, (size_t)errlen, "bad F record"); return false; }
                *sp4++ = '\0';

                f->index = atoi(val);
                f->size = strtoll(sp1, NULL, 10);
                f->preserve = (atoi(sp2) != 0);
                if (!fd_nro_hex_valid(sp3, 64)) {
                    if (err) snprintf(err, (size_t)errlen, "invalid file sha256");
                    return false;
                }
                memcpy(f->sha256, sp3, 65);
                if (!fd_nro_path_safe(sp4)) {
                    if (err) snprintf(err, (size_t)errlen, "unsafe file path: %s", sp4);
                    return false;
                }
                if (f->size < 0 || f->index < 0) {
                    if (err) snprintf(err, (size_t)errlen, "negative size/index");
                    return false;
                }
                copy_str(f->path, sizeof(f->path), sp4);
                got_count++;
                break;
            }
            default:
                break;
        }
    }

    if (out->protocol != FD_NRO_PROTOCOL) {
        if (err) snprintf(err, (size_t)errlen, "unsupported manifest protocol %d", out->protocol);
        return false;
    }
    if (!fd_nro_hex_valid(out->title_id, 16)) {
        if (err) snprintf(err, (size_t)errlen, "invalid title_id in manifest");
        return false;
    }
    if (strcmp(out->action, "install") != 0 && strcmp(out->action, "uninstall") != 0) {
        if (err) snprintf(err, (size_t)errlen, "invalid action %s", out->action);
        return false;
    }
    if (strcmp(out->action, "install") == 0) {
        if (!fd_nro_path_safe(out->binary_path) || !fd_nro_hex_valid(out->stamp, 64)) {
            if (err) snprintf(err, (size_t)errlen, "invalid binary_path or stamp");
            return false;
        }
        if (got_count != out->count) {
            if (err) snprintf(err, (size_t)errlen, "file count mismatch (%d != %d)", got_count, out->count);
            return false;
        }
    }
    return true;
}

/* ---- local filesystem helpers ---------------------------------------------------------- */

bool fd_nro_mkdirs_for(const char *sd_root, const char *rel_path) {
    char buf[512];
    int n = snprintf(buf, sizeof(buf), "%s/%s", sd_root, rel_path);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return false;
    size_t root_len = strlen(sd_root);
    for (char *p = buf + root_len + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(buf, 0777) != 0 && errno != EEXIST) {
                struct stat st;
                if (stat(buf, &st) != 0 || !S_ISDIR(st.st_mode)) return false;
            }
            *p = '/';
        }
    }
    return true;
}

size_t fd_nro_build_probe_json(const char *manifest_dir, char *out, size_t cap) {
    int n = snprintf(out, cap, "{\"fetchd_version\":%d,\"protocol\":%d,\"installed\":{",
                     FD_FETCHD_VERSION, FD_NRO_PROTOCOL);
    if (n <= 0 || (size_t)n >= cap) return 0;
    size_t pos = (size_t)n;
    bool first = true;

    DIR *d = opendir(manifest_dir);
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            size_t nl = strlen(e->d_name);
            if (nl != 25 || strcmp(e->d_name + 16, ".manifest") != 0) continue;
            char tid[17];
            memcpy(tid, e->d_name, 16);
            tid[16] = '\0';
            if (!fd_nro_hex_valid(tid, 16)) continue;

            char mpath[512];
            snprintf(mpath, sizeof(mpath), "%s/%s", manifest_dir, e->d_name);
            FILE *f = fopen(mpath, "rb");
            if (!f) continue;
            uint32_t ver = 0;
            char stamp[65] = {0};
            char line[320];
            while (fgets(line, sizeof(line), f)) {
                line[strcspn(line, "\r\n")] = '\0';
                if (line[0] == 'R' && line[1] == ' ') ver = (uint32_t)strtoul(line + 2, NULL, 10);
                else if (line[0] == 'S' && line[1] == ' ' && fd_nro_hex_valid(line + 2, 64))
                    memcpy(stamp, line + 2, 65);
                else if (line[0] == 'P') break;
            }
            fclose(f);

            char entry[160];
            int en = snprintf(entry, sizeof(entry), "%s\"%s\":{\"version\":%u,\"stamp\":\"%s\"}",
                              first ? "" : ",", tid, ver, stamp);
            if (en <= 0 || pos + (size_t)en + 4 >= cap) break;
            memcpy(out + pos, entry, (size_t)en);
            pos += (size_t)en;
            first = false;
        }
        closedir(d);
    }

    if (pos + 3 >= cap) return 0;
    out[pos++] = '}';
    out[pos++] = '}';
    out[pos] = '\0';
    return pos;
}

static void prune_empty_parents(const char *sd_root, const char *rel_path) {
    char buf[512];
    int n = snprintf(buf, sizeof(buf), "%s/%s", sd_root, rel_path);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return;
    size_t root_len = strlen(sd_root);
    char *slash;
    while ((slash = strrchr(buf, '/')) != NULL && (size_t)(slash - buf) > root_len) {
        *slash = '\0';
        const char *rel = buf + root_len + 1;
        // Never remove top-level "switch" directory itself.
        if (eq_ci(rel, "switch") || !strchr(rel, '/')) break;
        if (rmdir(buf) != 0) break;
    }
}

bool fd_nro_uninstall_local(const char *sd_root, const char *store_dir, const char *tid,
                            int *removed_files, char *err, int errlen) {
    if (removed_files) *removed_files = 0;
    if (!fd_nro_hex_valid(tid, 16)) {
        if (err) snprintf(err, (size_t)errlen, "invalid title_id");
        return false;
    }
    char mpath[512], spath[512];
    snprintf(mpath, sizeof(mpath), "%s/nro/%s.manifest", store_dir, tid);
    snprintf(spath, sizeof(spath), "%s/%s.stamp", store_dir, tid);

    FILE *f = fopen(mpath, "rb");
    if (!f) {
        remove(spath);
        return true;
    }
    char line[320];
    int removed = 0;
    while (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] != 'P' || line[1] != ' ' || (line[2] != '0' && line[2] != '1') || line[3] != ' ')
            continue;
        bool preserve = (line[2] == '1');
        const char *rel = line + 4;
        if (preserve || !fd_nro_path_safe(rel)) continue;
        char full[512];
        int fn = snprintf(full, sizeof(full), "%s/%s", sd_root, rel);
        if (fn > 0 && (size_t)fn < sizeof(full)) {
            if (remove(full) == 0) {
                removed++;
                prune_empty_parents(sd_root, rel);
            }
        }
    }
    fclose(f);
    remove(mpath);
    remove(spath);
    if (removed_files) *removed_files = removed;
    return true;
}
