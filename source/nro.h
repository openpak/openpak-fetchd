// SPDX-License-Identifier: AGPL-3.0-only
// openpak-fetchd NRO (Homebrew Menu) installer core: portable C, host-testable without libnx.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FD_FETCHD_VERSION    3
#define FD_NRO_PROTOCOL      1
#define FD_NRO_PATH_MAX      240
#define FD_NRO_PAGE_MAX      64
#define FD_NRO_IO_BUF_SIZE   0x4000  // 16 KiB streaming buffer

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} fd_sha256_ctx;

void fd_sha256_init(fd_sha256_ctx *ctx);
void fd_sha256_update(fd_sha256_ctx *ctx, const uint8_t *data, size_t len);
void fd_sha256_final(fd_sha256_ctx *ctx, uint8_t out[32]);
void fd_sha256_hex(const uint8_t hash[32], char out[65]);

bool fd_nro_hex_valid(const char *s, size_t want_len);
bool fd_nro_path_safe(const char *path);
bool fd_nro_parse_ipv4(const char *s, uint8_t out[4]);

typedef struct {
    int      index;
    int64_t  size;
    bool     preserve;
    char     sha256[65];
    char     path[FD_NRO_PATH_MAX + 1];
} fd_nro_file;

typedef struct {
    int         protocol;
    char        action[16];     // "install" or "uninstall"
    char        title_id[17];
    uint32_t    version;
    char        stamp[65];
    char        binary_path[FD_NRO_PATH_MAX + 1];
    int         total_files;
    int64_t     total_bytes;
    int         offset;
    int         count;
    bool        has_more;
    fd_nro_file files[FD_NRO_PAGE_MAX];
} fd_nro_page;

// Parse a plain-text paginated manifest returned by /ashigaru/api/v1/nro-fetchd/claim/<tok>/manifest.
bool fd_nro_parse_manifest(const char *text, size_t len, fd_nro_page *out, char *err, int errlen);

// Create all parent directories for "<sd_root>/<rel_path>".
bool fd_nro_mkdirs_for(const char *sd_root, const char *rel_path);

// Build the probe JSON payload by scanning "<manifest_dir>/*.manifest".
size_t fd_nro_build_probe_json(const char *manifest_dir, char *out, size_t cap);

// Remove all non-preserved files listed in "<store_dir>/nro/<tid>.manifest" and prune empty dirs.
// Returns true on success (including if the manifest was already absent).
bool fd_nro_uninstall_local(const char *sd_root, const char *store_dir, const char *tid,
                            int *removed_files, char *err, int errlen);
