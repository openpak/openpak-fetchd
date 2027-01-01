// Host-side checks for openpak-fetchd's core (make test). Optional arguments:
//   core_test <ceiling.json> <profile.json>   also verify a live envelope under the REAL pinned key
//                                             and build its block
#include "../source/core.h"
#include "../source/nro.h"
#include "fixtures.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int passed, failed;
#define CHECK(c) do { if (c) passed++; else { failed++; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

static char *dupstr(const char *s) { char *d = malloc(strlen(s) + 16); strcpy(d, s); return d; }
static char *slurp(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    char *b = malloc(1 << 20);
    *len = fread(b, 1, (1 << 20) - 1, f);
    b[*len] = 0;
    fclose(f);
    return b;
}

static fd_pinned_key test_key;
static const fd_pinned_key *real_keys;
static int real_count;
static void use_real_keys(void) { fd_keys = real_keys; fd_key_count = real_count; }

static void use_test_key(void) {
    test_key.keyid = test_keyid;
    memcpy(test_key.pub, test_pub, 32);
    fd_keys = &test_key;
    fd_key_count = 1;
}

static void test_envelope(void) {
    use_test_key();
    char err[200];
    fd_ceiling c;
    char *e = dupstr(ENV_V3);
    CHECK(fd_ceiling_verify(e, strlen(ENV_V3), &c, err, sizeof(err)));
    CHECK(c.version == 3 && c.count == 3 && strcmp(c.families[2], ".demonware.net") == 0);
    CHECK(fd_ceiling_covers(&c, "x.demonware.net") && fd_ceiling_covers(&c, "demonware.net") && !fd_ceiling_covers(&c, "evil.example.com"));
    free(e);

    // tampered payload (one family changed after signing) and the other bad envelopes
    e = dupstr(ENV_V3_TAMPERED); CHECK(!fd_ceiling_verify(e, strlen(e), &c, err, sizeof(err))); free(e);
    e = dupstr(ENV_V3_OTHER_KEY); CHECK(!fd_ceiling_verify(e, strlen(e), &c, err, sizeof(err))); free(e);
    e = dupstr(ENV_V3_WRONG_KEYID); CHECK(!fd_ceiling_verify(e, strlen(e), &c, err, sizeof(err))); free(e);
    e = dupstr(ENV_V4_BAD_FAMILY); CHECK(!fd_ceiling_verify(e, strlen(e), &c, err, sizeof(err))); free(e);
    // one flipped base64 character of an otherwise untouched, validly signed envelope
    e = dupstr(ENV_V3);
    char *p = strstr(e, "eyJ0eXBl");
    p[40] = p[40] == 'A' ? 'B' : 'A';
    CHECK(!fd_ceiling_verify(e, strlen(e), &c, err, sizeof(err)));
    free(e);
    // the real pinned key must not accept the test key's envelope
    use_real_keys();
    e = dupstr(ENV_V3);
    CHECK(!fd_ceiling_verify(e, strlen(e), &c, err, sizeof(err)));
    free(e);
    use_test_key();
    // garbage
    e = dupstr("{\"payload\":"); CHECK(!fd_ceiling_verify(e, strlen(e), &c, err, sizeof(err))); free(e);
    e = dupstr("not json"); CHECK(!fd_ceiling_verify(e, strlen(e), &c, err, sizeof(err)));
    CHECK(!fd_ceiling_verify(e, 0, &c, err, sizeof(err)));
    free(e);
}

static void test_ip_redirects(void) {
    use_test_key();
    char err[200];
    fd_ceiling c;
    char *e = dupstr(ENV_V12_IP);
    CHECK(fd_ceiling_verify(e, strlen(e), &c, err, sizeof(err)));
    CHECK(c.ip_count == 2 && c.ip[0].tcp && strcmp(c.ip[0].from, "192.0.2.7:23001") == 0 &&
          strcmp(c.ip[0].to, "203.0.113.10:22690") == 0 && strcmp(c.ip[0].title, "0100C6800B934000") == 0 &&
          !c.ip[1].tcp && c.ip[1].title[0] == '\0');
    char text[512];
    size_t n = fd_ip_redirects_text(&c, text, sizeof(text));
    CHECK(n > 0 && strstr(text, "\ntcp 0100C6800B934000 192.0.2.7:23001 203.0.113.10:22690\n") != NULL);
    CHECK(strstr(text, "192.0.2.8") == NULL);   // a rule without a title is not a console rule
    free(e);
    // The production v18 ceiling has 74 entries. Exercise the full file budget
    // with maximum-width IPv4 endpoints and a 19-digit version.
    c.version = 9223372036854775807LL;
    c.ip_count = FD_IP_MAX;
    CHECK(c.ip_count >= 74);
    for (int i = 0; i < c.ip_count; ++i) {
        c.ip[i] = c.ip[0];
        snprintf(c.ip[i].from, sizeof(c.ip[i].from), "255.255.255.%d:65535", 100+i);
        strcpy(c.ip[i].to, "255.255.255.255:65535");
    }
    char full[FD_IP_TEXT_CAP];
    size_t bytes = fd_ip_redirects_text(&c, full, sizeof(full));
    CHECK(bytes > 0 && bytes < sizeof(full));
    CHECK(fd_ip_redirects_text(&c, full, bytes) == 0);
    e = dupstr(ENV_V12_IP_BAD); CHECK(!fd_ceiling_verify(e, strlen(e), &c, err, sizeof(err))); free(e);
    e = dupstr(ENV_V12_IP_DUP); CHECK(!fd_ceiling_verify(e, strlen(e), &c, err, sizeof(err))); free(e);
    e = dupstr(ENV_V3);
    CHECK(fd_ceiling_verify(e, strlen(e), &c, err, sizeof(err)) && c.ip_count == 0 && fd_ip_redirects_text(&c, text, sizeof(text)) == 0);
    free(e);
    CHECK(fd_ip_endpoint_valid("255.0.0.1:65535") && !fd_ip_endpoint_valid("256.0.0.1:1") &&
          !fd_ip_endpoint_valid("1.2.3.4") && !fd_ip_endpoint_valid("1.2.3.4:0") && !fd_ip_endpoint_valid("1.2.3.4:65536") &&
          !fd_ip_endpoint_valid("1.2.3.4:080") && !fd_ip_endpoint_valid("a.b.c.d:1"));
}

static void test_version_rule(void) {
    use_test_key();
    char err[200];
    fd_ceiling c;
    char *e = dupstr(ENV_V2);
    CHECK(fd_ceiling_check(e, strlen(e), 0, &c, err, sizeof(err)) && c.version == 2);
    free(e); e = dupstr(ENV_V2);
    CHECK(!fd_ceiling_check(e, strlen(e), 3, &c, err, sizeof(err)));      // regression: 2 < 3
    CHECK(c.version == 0 && c.count == 0);                                // nothing leaks out
    free(e); e = dupstr(ENV_V3);
    CHECK(fd_ceiling_check(e, strlen(e), 3, &c, err, sizeof(err)));       // equal is fine
    free(e); e = dupstr(ENV_V3);
    CHECK(!fd_ceiling_check(e, strlen(e), 4, &c, err, sizeof(err)));
    free(e);
}

static const char *SAMPLE_HOSTS =
    "# my own hosts\n"
    "127.0.0.1 example.test\n"
    "#openpak-off# 10.9.9.9 *.nintendo.net\n"
    "\n"
    "# >>> openpak >>>\n"
    "1.1.1.1 old.example.com\n"
    "1.1.1.1 *.nintendo.net\n"
    "# <<< openpak <<<\n"
    "192.0.2.5 after.example.test\n"
    "# tail without newline";

static void test_block(void) {
    use_test_key();
    char err[200], block[0x6000];
    fd_ceiling c;
    char *e = dupstr(ENV_V3);
    CHECK(fd_ceiling_verify(e, strlen(e), &c, err, sizeof(err)));
    free(e);
    // the NRO test PROFILE: .nintendo.net not in this ceiling's... it is; .newfamily.org/.com/evil are not
    char *prof = dupstr(PROFILE);
    size_t bl = 0;
    fd_stats st;
    CHECK(fd_build_block(prof, strlen(PROFILE), &c, NULL, block, sizeof(block), &bl, &st, err, sizeof(err)));
    CHECK(strncmp(block, FD_BEGIN "\n", strlen(FD_BEGIN) + 1) == 0);
    CHECK(strcmp(block + bl - strlen(FD_END) - 1, FD_END "\n") == 0);
    CHECK(strcmp(st.server, "198.51.100.7") == 0);
    CHECK(strstr(block, "198.51.100.7 *.nintendo.net\n") != NULL);            // whole family redirected
    CHECK(strstr(block, "198.51.100.7 nintendo.net\n") != NULL);              // apex
    CHECK(strstr(block, "203.0.113.9 nncs2-lp1.n.n.srv.nintendo.net\n") > strstr(block, "198.51.100.7 *.nintendo.net\n"));
    CHECK(strstr(block, "newfamily") == NULL && strstr(block, "evil.example") == NULL);
    CHECK(strstr(st.dropped, ".newfamily.org") && strstr(st.dropped, "bad name.nintendo.net"));
    CHECK(strstr(block, "x.com") == NULL);                                    // injected line dropped
    free(prof);

    // server.txt wins over the profile address
    prof = dupstr(PROFILE);
    CHECK(fd_build_block(prof, strlen(PROFILE), &c, "10.1.2.3", block, sizeof(block), &bl, &st, err, sizeof(err)));
    CHECK(strstr(block, "10.1.2.3 x.demonware.net\n") && !strstr(block, "198.51.100.7"));
    free(prof);

    // refusals: empty rule set, wrong platform, wrong schema, not json
    prof = dupstr("{\"version\":1,\"platform\":\"switch\",\"redirect\":{\"suffixes\":[\".nope.org\"],\"exact\":[]}}");
    CHECK(!fd_build_block(prof, strlen(prof), &c, NULL, block, sizeof(block), &bl, &st, err, sizeof(err)));
    free(prof);
    prof = dupstr("{\"version\":1,\"platform\":\"wiiu\",\"redirect\":{\"suffixes\":[\".nintendo.net\"]}}");
    CHECK(!fd_build_block(prof, strlen(prof), &c, NULL, block, sizeof(block), &bl, &st, err, sizeof(err)));
    free(prof);
    prof = dupstr("{\"version\":2,\"platform\":\"switch\",\"redirect\":{\"suffixes\":[\".nintendo.net\"]}}");
    CHECK(!fd_build_block(prof, strlen(prof), &c, NULL, block, sizeof(block), &bl, &st, err, sizeof(err)));
    free(prof);
    prof = dupstr("{\"version\":1,\"platform\":\"switch\",\"redirect\":");
    CHECK(!fd_build_block(prof, strlen(prof), &c, NULL, block, sizeof(block), &bl, &st, err, sizeof(err)));
    free(prof);

    // overrides come after the wildcards
    prof = dupstr("{\"version\":1,\"platform\":\"switch\",\"redirect\":{\"suffixes\":[\".demonware.net\"],"
                  "\"overrides\":{\"a.demonware.net\":\"9.9.9.9\"}}}");
    CHECK(fd_build_block(prof, strlen(prof), &c, NULL, block, sizeof(block), &bl, &st, err, sizeof(err)));
    CHECK(strstr(block, "9.9.9.9 a.demonware.net\n") > strstr(block, "*.demonware.net\n"));
    free(prof);

    // too small a buffer is an error, not a truncated block
    prof = dupstr(PROFILE);
    CHECK(!fd_build_block(prof, strlen(PROFILE), &c, NULL, block, 80, &bl, &st, err, sizeof(err)));
    free(prof);
}

static void test_replace(void) {
    static char out[0x8000], out2[0x8000];
    char err[200];
    size_t ol = 0, o2 = 0;
    const char *block = FD_BEGIN "\n9.9.9.9 new.example.com\n9.9.9.9 *.nintendo.com\n" FD_END "\n";
    size_t bl = strlen(block);
    const char *in = SAMPLE_HOSTS;

    CHECK(fd_apply_block(in, strlen(in), block, bl, out, sizeof(out), &ol, err, sizeof(err)) == FD_APPLY_OK);
    // every foreign line survives, in place and byte for byte
    CHECK(strncmp(out, "# my own hosts\n127.0.0.1 example.test\n#openpak-off# 10.9.9.9 *.nintendo.net\n\n", 77) == 0);
    CHECK(strstr(out, "192.0.2.5 after.example.test\n# tail without newline") != NULL);
    CHECK(strstr(out, "old.example.com") == NULL && strstr(out, "9.9.9.9 new.example.com\n") != NULL);
    const char *tailpos = strstr(out, "192.0.2.5");
    CHECK(tailpos && strcmp(tailpos, "192.0.2.5 after.example.test\n# tail without newline") == 0);
    // idempotent: applying the same block again changes nothing
    CHECK(fd_apply_block(out, ol, block, bl, out2, sizeof(out2), &o2, err, sizeof(err)) == FD_APPLY_OK);
    CHECK(o2 == ol && memcmp(out, out2, ol) == 0);
    // diff summary
    int rem, add, kept; size_t oldb;
    fd_block_diff(in, strlen(in), block, bl, &rem, &add, &kept, &oldb);
    CHECK(rem == 2 && add == 2 && kept == 2 && oldb == strlen("# >>> openpak >>>\n1.1.1.1 old.example.com\n1.1.1.1 *.nintendo.net\n# <<< openpak <<<\n"));
    fd_block_diff(out, ol, block, bl, &rem, &add, &kept, &oldb);
    CHECK(rem == 0 && add == 0 && kept == 4);

    // a file with the block at the very end without a trailing newline
    const char *in2 = "127.0.0.1 a.test\n" FD_BEGIN "\n1.1.1.1 x\n" FD_END;
    CHECK(fd_apply_block(in2, strlen(in2), block, bl, out, sizeof(out), &ol, err, sizeof(err)) == FD_APPLY_OK);
    CHECK(strncmp(out, "127.0.0.1 a.test\n", 17) == 0 && strcmp(out + 17, block) == 0);

    // no block: left alone (the console never chose OpenPak); empty and missing-end/duplicate: refused
    CHECK(fd_apply_block("127.0.0.1 a\n", 12, block, bl, out, sizeof(out), &ol, err, sizeof(err)) == FD_APPLY_NO_BLOCK && ol == 0);
    CHECK(fd_apply_block("", 0, block, bl, out, sizeof(out), &ol, err, sizeof(err)) == FD_APPLY_NO_BLOCK);
    const char *noend = "x\n" FD_BEGIN "\n1.1.1.1 x\n";
    CHECK(fd_apply_block(noend, strlen(noend), block, bl, out, sizeof(out), &ol, err, sizeof(err)) == FD_APPLY_ERROR);
    const char *dup = FD_BEGIN "\na\n" FD_END "\n" FD_BEGIN "\nb\n" FD_END "\n";
    CHECK(fd_apply_block(dup, strlen(dup), block, bl, out, sizeof(out), &ol, err, sizeof(err)) == FD_APPLY_ERROR);
    const char *twobegin = FD_BEGIN "\n" FD_BEGIN "\n" FD_END "\n";
    CHECK(fd_apply_block(twobegin, strlen(twobegin), block, bl, out, sizeof(out), &ol, err, sizeof(err)) == FD_APPLY_ERROR);
}

static void test_oversize(void) {
    static char big[0x9000], out[0x9000];
    char err[200];
    size_t ol = 0;
    const char *block = FD_BEGIN "\n9.9.9.9 new.example.com\n" FD_END "\n";
    size_t bl = strlen(block);
    // foreign lines make the result land just under the safe limit: accepted
    size_t n = 0;
    while (n < FD_HOSTS_SAFE - 200) n += (size_t)sprintf(big + n, "127.0.0.1 filler%05zu.example.test\n", n);
    n += (size_t)sprintf(big + n, "%s\n1.1.1.1 old\n%s\n", FD_BEGIN, FD_END);
    CHECK(n < FD_HOSTS_SAFE);
    CHECK(fd_apply_block(big, n, block, bl, out, sizeof(out), &ol, err, sizeof(err)) == FD_APPLY_OK && ol < FD_HOSTS_SAFE);
    // one more filler line pushes it to the limit: refused, nothing produced
    n = 0;
    while (n < FD_HOSTS_SAFE) n += (size_t)sprintf(big + n, "127.0.0.1 filler%05zu.example.test\n", n);
    n += (size_t)sprintf(big + n, "%s\n1.1.1.1 old\n%s\n", FD_BEGIN, FD_END);
    CHECK(fd_apply_block(big, n, block, bl, out, sizeof(out), &ol, err, sizeof(err)) == FD_APPLY_ERROR && ol == 0);
    // at and beyond 0x8000
    n = 0;
    while (n < FD_HOSTS_MAX + 100) n += (size_t)sprintf(big + n, "127.0.0.1 filler%05zu.example.test\n", n);
    n += (size_t)sprintf(big + n, "%s\n1.1.1.1 old\n%s\n", FD_BEGIN, FD_END);
    CHECK(fd_apply_block(big, n, block, bl, out, 0x8100, &ol, err, sizeof(err)) == FD_APPLY_ERROR);
    printf("  (oversize error text: %s)\n", err);
}


static int g_commits;
static void commit_count(void) { g_commits++; }
static void quiet(const char *fmt, ...) { (void)fmt; }

static void wr(const char *path, const char *data) { FILE *f = fopen(path, "wb"); fputs(data, f); fclose(f); }
static char *rd(const char *path) { size_t n; return slurp(path, &n); }

static void test_update_hosts(void) {
    char dir[512], d[600], e[600], dp[640], ep[640];
    const char *tmp = getenv("TMPDIR");
    snprintf(dir, sizeof(dir), "%s/fd_core_test_XXXXXX", tmp ? tmp : ".");
    if (!mkdtemp(dir)) { perror("mkdtemp"); failed++; return; }
    snprintf(d, sizeof(d), "%s/default.txt", dir);
    snprintf(e, sizeof(e), "%s/emummc.txt", dir);
    snprintf(dp, sizeof(dp), "%s.openpak-prev", d);
    snprintf(ep, sizeof(ep), "%s.openpak-prev", e);
    const char *paths[2] = {d, e};
    const char *block = FD_BEGIN "\n9.9.9.9 new.example.com\n" FD_END "\n";
    size_t bl = strlen(block);
    bool changed;
    char *got;

    // dry: nothing may change, the summary is only logged
    wr(d, SAMPLE_HOSTS);
    CHECK(fd_update_hosts(paths, 2, block, bl, NULL, false, &changed, quiet, commit_count) == 0 && !changed);
    got = rd(d); CHECK(strcmp(got, SAMPLE_HOSTS) == 0); free(got);
    CHECK(access(dp, F_OK) != 0 && access(ep, F_OK) != 0);

    // real, emummc.txt absent: default.txt rewritten, previous kept, foreign lines intact
    CHECK(fd_update_hosts(paths, 2, block, bl, NULL, true, &changed, quiet, commit_count) == 1 && changed);
    got = rd(d);
    CHECK(strstr(got, "9.9.9.9 new.example.com\n") && !strstr(got, "old.example.com"));
    CHECK(strstr(got, "127.0.0.1 example.test\n#openpak-off# 10.9.9.9 *.nintendo.net\n") && strstr(got, "192.0.2.5 after.example.test\n# tail without newline"));
    free(got);
    got = rd(dp); CHECK(strcmp(got, SAMPLE_HOSTS) == 0); free(got);
    CHECK(access(ep, F_OK) != 0);
    char tmpf[700]; snprintf(tmpf, sizeof(tmpf), "%s.openpak-tmp", d);
    CHECK(access(tmpf, F_OK) != 0);                                       // no temp file left

    // idempotent: the same block again writes nothing and keeps the first .openpak-prev
    CHECK(fd_update_hosts(paths, 2, block, bl, NULL, true, &changed, quiet, commit_count) == 0 && !changed);
    got = rd(dp); CHECK(strcmp(got, SAMPLE_HOSTS) == 0); free(got);

    // both files: each gets the block, a file without a block is skipped untouched
    wr(e, "127.0.0.1 only.foreign\n");
    CHECK(fd_update_hosts(paths, 2, FD_BEGIN "\n8.8.8.8 other.example.com\n" FD_END "\n", strlen(FD_BEGIN "\n8.8.8.8 other.example.com\n" FD_END "\n"), NULL, true, &changed, quiet, commit_count) == 1);
    got = rd(e); CHECK(strcmp(got, "127.0.0.1 only.foreign\n") == 0); free(got);
    CHECK(access(ep, F_OK) != 0);

    // refusal in one file leaves BOTH alone: emummc.txt has a damaged block
    wr(d, SAMPLE_HOSTS);
    wr(e, "x\n" FD_BEGIN "\n1.1.1.1 broken\n");
    CHECK(fd_update_hosts(paths, 2, block, bl, NULL, true, &changed, quiet, commit_count) == -1 && !changed);
    got = rd(d); CHECK(strcmp(got, SAMPLE_HOSTS) == 0); free(got);
    got = rd(e); CHECK(strcmp(got, "x\n" FD_BEGIN "\n1.1.1.1 broken\n") == 0); free(got);

    // oversize in one file: same
    static char big[0x9000];
    size_t n = 0;
    while (n < FD_HOSTS_SAFE + 100) n += (size_t)sprintf(big + n, "127.0.0.1 filler%05zu.example.test\n", n);
    sprintf(big + n, "%s\n1.1.1.1 old\n%s\n", FD_BEGIN, FD_END);
    wr(e, big);
    CHECK(fd_update_hosts(paths, 2, block, bl, NULL, true, &changed, quiet, commit_count) == -1 && !changed);
    got = rd(d); CHECK(strcmp(got, SAMPLE_HOSTS) == 0); free(got);
    CHECK(access(dp, F_OK) == 0);   // the earlier, unrelated prev is still there; d itself unchanged
    CHECK(g_commits > 0);

    char cmd[700];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    if (system(cmd) != 0) failed++;
}

// Conflict neutralisation (hosts.c line_targets_ours): foreign lines for managed names are commented out.
static void test_conflicts(void) {
    static char out[0x8000], out2[0x8000];
    char err[200];
    size_t ol = 0, o2 = 0;
    int neut = 0;
    const char *block = FD_BEGIN "\n9.9.9.9 *.demonware.net\n9.9.9.9 demonware.net\n9.9.9.9 exact.example.com\n" FD_END "\n";
    size_t bl = strlen(block);
    const char *in =
        "# keep\n"
        "1.1.1.1 a.demonware.net\n"            // wildcard suffix: neutralised, before the block
        "1.1.1.1 demonware.net\n"              // apex
        "1.1.1.1 exact.example.com extra\n"    // exact name, more tokens after
        "1.1.1.1 Exact.Example.com\n"          // case differs: neutralised (dns_mitm is case-insensitive)
        "1.1.1.1 A.DEMONWARE.NET\n"            // case differs: neutralised
        "  2.2.2.2\tb.demonware.net\r\n"       // leading blanks, tab, CRLF
        "1.1.1.1 exact.example.com.evil\n"     // longer name: untouched
        "1.1.1.1 notdemonware.net\n"           // not a subdomain of the family: untouched
        "1.1.1.1 other.example.org\n"          // unrelated
        "#1.1.1.1 c.demonware.net\n"           // comment
        "#openpak-off# 1.1.1.1 d.demonware.net\n"   // already prefixed
        "\n"
        "1.1.1.1 demonware.net extra.example.org\n"   // only the first hostname counts
        "# >>> openpak >>>\n1.1.1.1 old.example.com\n# <<< openpak <<<\n"
        "3.3.3.3 after.demonware.net\n"        // after the block: neutralised too
        "4.4.4.4 last.demonware.net";           // last line, no newline
    CHECK(fd_apply_block_ex(in, strlen(in), block, bl, NULL, out, sizeof(out), &ol, &neut, err, sizeof(err)) == FD_APPLY_OK);
    CHECK(neut == 9);
    CHECK(strstr(out, "# keep\n#openpak-off# 1.1.1.1 a.demonware.net\n#openpak-off# 1.1.1.1 demonware.net\n#openpak-off# 1.1.1.1 exact.example.com extra\n"));
    CHECK(strstr(out, "#openpak-off# 1.1.1.1 Exact.Example.com\n#openpak-off# 1.1.1.1 A.DEMONWARE.NET\n#openpak-off# "));
    CHECK(strstr(out, "#openpak-off#   2.2.2.2\tb.demonware.net\r\n"));
    CHECK(strstr(out, "\n1.1.1.1 exact.example.com.evil\n1.1.1.1 notdemonware.net\n1.1.1.1 other.example.org\n#1.1.1.1 c.demonware.net\n"));
    CHECK(strstr(out, "\n#openpak-off# 1.1.1.1 d.demonware.net\n\n") && !strstr(out, "#openpak-off# #openpak-off#"));
    CHECK(strstr(out, "#openpak-off# 1.1.1.1 demonware.net extra.example.org\n"));
    CHECK(strstr(out, "#openpak-off# 3.3.3.3 after.demonware.net\n#openpak-off# 4.4.4.4 last.demonware.net") );
    CHECK(strlen(out) == ol && strstr(out, "old.example.com") == NULL && strstr(out, "9.9.9.9 exact.example.com\n"));
    CHECK(out[ol - 1] == 't');                                              // no newline invented
    // the block's own lines are never prefixed
    CHECK(strstr(out, FD_BEGIN "\n9.9.9.9 *.demonware.net\n"));
    // idempotent
    int n2 = -1;
    CHECK(fd_apply_block_ex(out, ol, block, bl, NULL, out2, sizeof(out2), &o2, &n2, err, sizeof(err)) == FD_APPLY_OK);
    CHECK(n2 == 0 && o2 == ol && memcmp(out, out2, ol) == 0);
    // explicit patterns (policy hostnames, wider than the block's lines) are honoured
    const char *pin = "1.1.1.1 q.nintendo.net\n1.1.1.1 nintendo.net\n# >>> openpak >>>\n# <<< openpak <<<\n";
    CHECK(fd_apply_block_ex(pin, strlen(pin), block, bl, "*.nintendo.net\nnintendo.net\n", out, sizeof(out), &ol, &neut, err, sizeof(err)) == FD_APPLY_OK && neut == 2);
    CHECK(fd_apply_block_ex(pin, strlen(pin), block, bl, NULL, out, sizeof(out), &ol, &neut, err, sizeof(err)) == FD_APPLY_OK && neut == 0);
    // standard HATS / 90DNS wildcards (*nintendo.*, *nintendo.net, *nintendowifi.net) must be
    // neutralised so they never intercept nncs1/nncs2; unrelated Nintendo regions stay untouched.
    const char *hats =
        "127.0.0.1 *nintendo.*\n"
        "127.0.0.1 *nintendo.net\n"
        "127.0.0.1 *nintendowifi.net\n"
        "127.0.0.1 *nintendo-europe.com\n"
        "127.0.0.1 *nintendoswitch.*\n"
        "# >>> openpak >>>\n# <<< openpak <<<\n";
    CHECK(fd_apply_block_ex(hats, strlen(hats), block, bl, "*.nintendo.net\nnintendo.net\n*.nintendowifi.net\nnintendowifi.net\n",
                            out, sizeof(out), &ol, &neut, err, sizeof(err)) == FD_APPLY_OK && neut == 3);
    CHECK(strstr(out, "#openpak-off# 127.0.0.1 *nintendo.*\n") &&
          strstr(out, "#openpak-off# 127.0.0.1 *nintendo.net\n") &&
          strstr(out, "#openpak-off# 127.0.0.1 *nintendowifi.net\n"));
    CHECK(strstr(out, "\n127.0.0.1 *nintendo-europe.com\n127.0.0.1 *nintendoswitch.*\n"));
    // no block: nothing at all is touched
    CHECK(fd_apply_block_ex("1.1.1.1 a.demonware.net\n", 25, block, bl, NULL, out, sizeof(out), &ol, &neut, err, sizeof(err)) == FD_APPLY_NO_BLOCK && neut == 0);

    // size guard counts the prefixes: a file just under the limit without them is refused with them
    static char big[0x9000];
    size_t n = 0;
    int k = 0;
    while (n + 40 < FD_HOSTS_SAFE - 300) n += (size_t)sprintf(big + n, "1.1.1.1 f%05d.demonware.net\n", k++);
    n += (size_t)sprintf(big + n, "%s\n1.1.1.1 old\n%s\n", FD_BEGIN, FD_END);
    CHECK(n < FD_HOSTS_SAFE - bl);
    CHECK(fd_apply_block_ex(big, n, block, bl, NULL, out, sizeof(out), &ol, &neut, err, sizeof(err)) == FD_APPLY_ERROR && ol == 0 && neut == 0);
    CHECK(fd_apply_block_ex(big, n, block, bl, "unrelated.example\n", out, sizeof(out), &ol, &neut, err, sizeof(err)) == FD_APPLY_OK && neut == 0);

    // fd_update_hosts: dry reports without writing, real writes, repeat is a no-op, .openpak-prev kept
    char dir[512], d[600], e[600], dp[640];
    const char *tmp = getenv("TMPDIR");
    snprintf(dir, sizeof(dir), "%s/fd_core_test_XXXXXX", tmp ? tmp : ".");
    if (!mkdtemp(dir)) { perror("mkdtemp"); failed++; return; }
    snprintf(d, sizeof(d), "%s/default.txt", dir);
    snprintf(e, sizeof(e), "%s/emummc.txt", dir);
    snprintf(dp, sizeof(dp), "%s.openpak-prev", d);
    const char *paths[2] = {d, e};
    bool changed;
    char *got;
    wr(d, in);
    wr(e, "1.1.1.1 z.demonware.net\n" FD_BEGIN "\n1.1.1.1 old\n" FD_END "\n");
    CHECK(fd_update_hosts(paths, 2, block, bl, NULL, false, &changed, quiet, commit_count) == 0 && !changed);
    got = rd(d); CHECK(strcmp(got, in) == 0); free(got);
    CHECK(access(dp, F_OK) != 0);
    CHECK(fd_update_hosts(paths, 2, block, bl, NULL, true, &changed, quiet, commit_count) == 2 && changed);
    got = rd(d); CHECK(strstr(got, "#openpak-off# 1.1.1.1 a.demonware.net\n") && strcmp(got, out2) == 0); free(got);
    got = rd(e); CHECK(strncmp(got, "#openpak-off# 1.1.1.1 z.demonware.net\n", 38) == 0); free(got);
    got = rd(dp); CHECK(strcmp(got, in) == 0); free(got);
    CHECK(fd_update_hosts(paths, 2, block, bl, NULL, true, &changed, quiet, commit_count) == 0 && !changed);
    // a refusal (size) with conflicting lines leaves every file alone
    wr(e, big);
    CHECK(fd_update_hosts(paths, 2, block, bl, NULL, true, &changed, quiet, commit_count) == -1 && !changed);
    got = rd(d); CHECK(strcmp(got, out2) == 0); free(got);
    char cmd[700];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    if (system(cmd) != 0) failed++;
}

static void test_http(void) {
    char err[100];
    int status; char *body; size_t bl;
    char a[512];
    strcpy(a, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 5\r\n\r\nhello");
    CHECK(fd_http_body(a, strlen(a), &status, &body, &bl, err, sizeof(err)) && status == 200 && bl == 5 && memcmp(body, "hello", 5) == 0);
    strcpy(a, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n");
    CHECK(fd_http_body(a, strlen(a), &status, &body, &bl, err, sizeof(err)) && bl == 11 && memcmp(body, "hello world", 11) == 0);
    strcpy(a, "HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort");
    CHECK(!fd_http_body(a, strlen(a), &status, &body, &bl, err, sizeof(err)));
    strcpy(a, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel");
    CHECK(!fd_http_body(a, strlen(a), &status, &body, &bl, err, sizeof(err)));
    strcpy(a, "HTTP/1.1 301 Moved\r\nLocation: https://x\r\n\r\n");
    CHECK(fd_http_body(a, strlen(a), &status, &body, &bl, err, sizeof(err)) && status == 301);
    strcpy(a, "garbage");
    CHECK(!fd_http_body(a, strlen(a), &status, &body, &bl, err, sizeof(err)));
}

static void test_json_escapes(void) {
    // escapes in a string value reach the block exactly like json-c would deliver them
    use_test_key();
    char err[200], block[0x6000];
    fd_ceiling c;
    char *e = dupstr(ENV_V3);
    CHECK(fd_ceiling_verify(e, strlen(e), &c, err, sizeof(err)));
    free(e);
    char *prof = dupstr("{\"version\":1,\"platform\":\"switch\",\"redirect\":{\"suffixes\":[\".demon\\u0077are.net\"],\"exact\":[\"a\\/b.demonware.net\"]}}");
    size_t bl;
    fd_stats st;
    CHECK(fd_build_block(prof, strlen(prof), &c, NULL, block, sizeof(block), &bl, &st, err, sizeof(err)));
    CHECK(strstr(block, "*.demonware.net\n") != NULL);
    CHECK(strstr(st.dropped, "a/b.demonware.net") != NULL);      // '/' is not a hostname character
    free(prof);
}

// Live data under the REAL pinned key: argv[1] envelope, argv[2] profile, optional argv[3]
// receives the generated block (for the comparison against the NRO's own code).
static void test_live(const char *cpath, const char *ppath, const char *blockpath) {
    use_real_keys();
    size_t cl = 0, pl = 0;
    char *prof = slurp(ppath, &pl);
    char err[200], block[0x6000];
    fd_ceiling c;
    char *env = slurp(cpath, &cl);
    CHECK(env && prof);
    if (!env || !prof) return;
    bool accepted = fd_ceiling_check(env, cl, 0, &c, err, sizeof(err));
    CHECK(accepted);
    if (!accepted) {
        fprintf(stderr, "live ceiling: %s\n", err);
        free(prof);
        free(env);
        return;
    }
    printf("  live ceiling: version %lld, %d switch families\n", c.version, c.count);
    free(env);
    // the same bytes must be refused once a higher version has been seen
    env = slurp(cpath, &cl);
    fd_ceiling c2;
    CHECK(!fd_ceiling_check(env, cl, c.version + 1, &c2, err, sizeof(err)));
    free(env);
    // one flipped payload character of the live envelope
    env = slurp(cpath, &cl);
    char *p = strstr(env, "\"payload\"");
    p[20] = p[20] == 'A' ? 'B' : 'A';
    CHECK(!fd_ceiling_verify(env, cl, &c2, err, sizeof(err)));
    free(env);
    size_t bl = 0;
    fd_stats st;
    CHECK(fd_build_block(prof, pl, &c, NULL, block, sizeof(block), &bl, &st, err, sizeof(err)));
    printf("  live block: %zu bytes, %d host lines from %d rules, server %s, dropped: [%s]\n", bl, st.lines, st.rules, st.server, st.dropped);
    CHECK(bl < FD_HOSTS_SAFE);
    free(prof);
    if (blockpath) {
        FILE *f = fopen(blockpath, "wb");
        CHECK(f != NULL);
        if (f) { fwrite(block, 1, bl, f); fclose(f); }
    }
}

static void test_nro(void) {
    // SHA-256 of "abc" = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    fd_sha256_ctx ctx;
    uint8_t digest[32];
    char hex[65];
    fd_sha256_init(&ctx);
    fd_sha256_update(&ctx, (const uint8_t *)"abc", 3);
    fd_sha256_final(&ctx, digest);
    fd_sha256_hex(digest, hex);
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    // Path safety
    CHECK(fd_nro_path_safe("switch/JKSV/JKSV.nro"));
    CHECK(fd_nro_path_safe("retroarch/cores/snes.nro"));
    CHECK(!fd_nro_path_safe(""));
    CHECK(!fd_nro_path_safe("/switch/a.nro"));
    CHECK(!fd_nro_path_safe("../switch/a.nro"));
    CHECK(!fd_nro_path_safe("switch/../atmosphere/x"));
    CHECK(!fd_nro_path_safe("atmosphere/contents/0100/exefs.nsp"));
    CHECK(!fd_nro_path_safe("Bootloader/hekate_ipl.ini"));
    CHECK(!fd_nro_path_safe("hbmenu.nro"));
    CHECK(!fd_nro_path_safe("switch/.openpak-store/nro/01fe.manifest"));

    // IPv4 parser
    uint8_t ip[4];
    CHECK(fd_nro_parse_ipv4("145.241.199.19", ip) && ip[0] == 145 && ip[3] == 19);
    CHECK(!fd_nro_parse_ipv4("01.2.3.4", ip));
    CHECK(!fd_nro_parse_ipv4("256.1.1.1", ip));
    CHECK(!fd_nro_parse_ipv4("openpak.org", ip));

    // Manifest parser
    const char *man =
        "V 1\n"
        "A install\n"
        "T 01fe111122220000\n"
        "R 65536\n"
        "S 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        "B switch/demo/demo.nro\n"
        "N 2\n"
        "Z 10\n"
        "O 0\n"
        "C 2\n"
        "M 0\n"
        "F 0 3 0 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad switch/demo/demo.nro\n"
        "F 1 7 1 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad switch/demo/cfg.ini\n";
    fd_nro_page pg;
    char err[128];
    CHECK(fd_nro_parse_manifest(man, strlen(man), &pg, err, sizeof(err)));
    CHECK(pg.count == 2 && pg.total_files == 2 && pg.total_bytes == 10);
    CHECK(pg.files[0].preserve == false && strcmp(pg.files[0].path, "switch/demo/demo.nro") == 0);
    CHECK(pg.files[1].preserve == true && strcmp(pg.files[1].path, "switch/demo/cfg.ini") == 0);

    // Reject manifest with forbidden path
    const char *bad_man =
        "V 1\nA install\nT 01fe111122220000\nR 65536\n"
        "S 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        "B switch/demo/demo.nro\nN 1\nZ 3\nO 0\nC 1\nM 0\n"
        "F 0 3 0 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad atmosphere/evil\n";
    CHECK(!fd_nro_parse_manifest(bad_man, strlen(bad_man), &pg, err, sizeof(err)));

    // Local probe scan + uninstall preserving user config
    char root[] = "nro_test_XXXXXX";
    CHECK(mkdtemp(root) != NULL);
    char store[256], ndir[320], mpath[384], f1[384], f2[384];
    snprintf(store, sizeof(store), "%s/switch/.openpak-store", root);
    snprintf(ndir, sizeof(ndir), "%s/nro", store);
    CHECK(fd_nro_mkdirs_for(root, "switch/demo/demo.nro"));
    CHECK(fd_nro_mkdirs_for(root, "switch/.openpak-store/nro/x"));
    snprintf(f1, sizeof(f1), "%s/switch/demo/demo.nro", root);
    snprintf(f2, sizeof(f2), "%s/switch/demo/cfg.ini", root);
    snprintf(mpath, sizeof(mpath), "%s/01fe111122220000.manifest", ndir);
    FILE *fp = fopen(f1, "wb"); CHECK(fp != NULL); if (fp) { fputs("nro", fp); fclose(fp); }
    fp = fopen(f2, "wb"); CHECK(fp != NULL); if (fp) { fputs("usercfg", fp); fclose(fp); }
    fp = fopen(mpath, "wb"); CHECK(fp != NULL);
    if (fp) {
        fputs("V 1\nT 01fe111122220000\nR 65536\n"
              "S 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
              "B switch/demo/demo.nro\n"
              "P 0 switch/demo/demo.nro\nP 1 switch/demo/cfg.ini\n", fp);
        fclose(fp);
    }
    char json[1024];
    size_t jn = fd_nro_build_probe_json(ndir, json, sizeof(json));
    CHECK(jn > 0 && strstr(json, "\"fetchd_version\":3") != NULL && strstr(json, "\"01fe111122220000\":{\"version\":65536") != NULL);

    int removed = 0;
    CHECK(fd_nro_uninstall_local(root, store, "01fe111122220000", &removed, err, sizeof(err)));
    CHECK(removed == 1);
    struct stat st;
    CHECK(stat(f1, &st) != 0);          // binary removed
    CHECK(stat(f2, &st) == 0);          // preserved config kept
    CHECK(stat(mpath, &st) != 0);       // manifest removed
    // cleanup temp dir
    remove(f2);
    char d1[320];
    snprintf(d1, sizeof(d1), "%s/switch/demo", root); rmdir(d1);
    rmdir(ndir); rmdir(store);
    snprintf(d1, sizeof(d1), "%s/switch", root); rmdir(d1);
    rmdir(root);
}

static void test_glob(void) {
    CHECK(fd_glob("*.ea.com", "accounts.ea.com"));
    CHECK(fd_glob("*.ea.com", "spring18.gosredirector.ea.com"));
    CHECK(fd_glob("*.ea.com", "a.ea.com.ea.com"));
    CHECK(!fd_glob("*.ea.com", "ea.com"));
    CHECK(!fd_glob("*.ea.com", "accounts.ea.com.evil.org"));
    // Regressions for the clibs/wildcardcmp subsequence-matching bug:
    CHECK(!fd_glob("*.ea.com", "themezer.369b61bc4ba6857084011528601a3a1d.r2.cloudflarestorage.com"));
    CHECK(!fd_glob("*.ea.com", "www.steamgriddb.com"));
    CHECK(!fd_glob("*.ea.com", "cdn2.steamgriddb.com"));
    CHECK(!fd_glob("*.ea.com", "storage.googleapis.com"));
    CHECK(!fd_glob("*.ea.com", "s3.us-east-1.amazonaws.com"));
    CHECK(!fd_glob("*.ea.com", "store.steampowered.com"));
    CHECK(fd_glob("*ooba*", "foobar"));
    CHECK(fd_glob("*.nintendo.net", "nncs1-lp1.n.n.srv.nintendo.net"));
    CHECK(!fd_glob("*.s.n.srv.nintendo.net", "nncs1-lp1.n.n.srv.nintendo.net"));
    CHECK(fd_glob("", ""));
    CHECK(fd_glob("*", ""));
    CHECK(fd_glob("***", "anything"));
    CHECK(!fd_glob(NULL, "a"));
    CHECK(!fd_glob("a", NULL));
}

static void test_online_counts(void) {
    fd_online_count out[8];
    fd_home_event evs[4];
    size_t n = 99, en = 99;
    char *s = dupstr(
        "{\"networks\":[{\"namespace\":\"switch\",\"players\":12}],\"players_online\":12,\"titles\":["
        "{\"namespace\":\"switch\",\"players\":7,\"title_id\":\"01006a800016e000\"},"
        "{\"namespace\":\"wiiu\",\"players\":5,\"title_id\":\"000500001010ec00\"},"
        "{\"namespace\":\"switch\",\"players\":0,\"title_id\":\"0100152000022000\"},"
        "{\"namespace\":\"switch\",\"players\":3,\"title_id\":\"01006A800016E000\"},"
        "{\"namespace\":\"switch\",\"players\":2,\"title_id\":\"01009b90006dc000\"},"
        "{\"namespace\":\"switch\",\"players\":4,\"title_id\":\"bad\"}"
        "]}");
    CHECK(fd_parse_online_counts(s, strlen(s), out, 8, &n));
    CHECK(n == 2);
    CHECK(out[0].title_id == 0x01006a800016e000ULL && out[0].players == 10 && out[0].flags == FD_TILE_SUPPORTED);
    CHECK(out[1].title_id == 0x01009b90006dc000ULL && out[1].players == 2 && out[1].friends == 0);
    free(s);

    // Rich /api/v1/switch/home feed parsing
    s = dupstr(
        "{\"players_online\":15,\"titles\":["
        "{\"title_id\":\"0100152000022000\",\"players\":12,\"supported\":true,\"event\":true},"
        "{\"title_id\":\"01fe000000000000\",\"players\":0,\"ver\":\"0.7.1\"},"
        "{\"title_id\":\"0100c2500fc20000\",\"players\":0,\"supported\":true}"
        "],\"events\":[{\"id\":\"ev-1\",\"title_id\":\"0100152000022000\",\"title\":\"Weekend Cup\"}]}");
    uint32_t patches[8];
    CHECK(fd_parse_switch_home(s, strlen(s), patches, out, 8, &n, evs, 4, &en));
    CHECK(n == 3 && en == 1);
    CHECK(out[0].title_id == 0x0100152000022000ULL && out[0].players == 12 &&
          (out[0].flags & FD_TILE_EVENT_LIVE) && (out[0].flags & FD_TILE_SUPPORTED));
    CHECK(out[1].title_id == 0x01fe000000000000ULL && out[1].min_ver == fd_pack_version("0.7.1"));
    CHECK(out[2].title_id == 0x0100c2500fc20000ULL && out[2].players == 0 && (out[2].flags & FD_TILE_SUPPORTED));
    CHECK(strcmp(evs[0].id, "ev-1") == 0 && strcmp(evs[0].title, "Weekend Cup") == 0);
    free(s);

    // Split every token, including escaped quotes and braces, across reads.
    const char *catalogue = "{\"titles\":["
        "{\"console\":\"switch\",\"name\":\"a \\\"} b\",\"status\":\"live\","
        "\"title_ids\":[\"0100726014352000\",\"010001300D14A000\"]},"
        "{\"console\":\"wii\",\"status\":\"beta\",\"title_ids\":[\"0100152000022000\"]}]}";
    fd_catalogue cat = {0};
    char row[256];
    bool complete = true;
    for (const char *c = catalogue; *c; ++c)
        if (!fd_catalogue_feed(&cat, row, sizeof(row), c, 1)) { complete = false; break; }
    CHECK(complete && cat.done && cat.count == 2);
    CHECK(cat.ids[1] == 0x010001300D14A000ULL && cat.flags[1] == FD_TILE_LIVE);
    memset(&cat, 0, sizeof(cat));
    CHECK(!fd_catalogue_feed(&cat, row, 12, catalogue, strlen(catalogue)) && !cat.done);

    // Catalogue status is independent of online activity and legacy support flags.
    s = dupstr("{\"titles\":["
        "{\"title_id\":\"0100152000022000\",\"status\":\"live\",\"players\":12,\"event\":true},"
        "{\"title_id\":\"0100152000032000\",\"status\":\"beta\"},"
        "{\"title_id\":\"0100152000042000\",\"status\":\"alpha\"},"
        "{\"title_id\":\"0100152000052000\",\"status\":\"planned\",\"supported\":true}]}");
    CHECK(fd_parse_switch_home(s, strlen(s), patches, out, 8, &n, evs, 4, &en));
    CHECK(n == 4 && out[0].players == 12 && out[0].flags == (FD_TILE_LIVE | FD_TILE_EVENT_LIVE));
    CHECK(out[1].flags == FD_TILE_BETA && out[2].flags == FD_TILE_ALPHA);
    CHECK(out[3].flags == FD_TILE_SUPPORTED);
    free(s);

    // Version packing
    CHECK(fd_pack_version("0.7.0") < fd_pack_version("0.7.1"));
    CHECK(fd_pack_version("v1.10.0") > fd_pack_version("1.9.9"));
    CHECK(fd_pack_version("invalid") == 0);

    // Home settings INI parser & feature mask
    fd_home_settings hs;
    fd_home_settings_defaults(&hs);
    CHECK(fd_home_settings_feature_mask(&hs) == FD_FEAT_DEFAULT);
    CHECK(hs.supported_marks && (FD_FEAT_DEFAULT & FD_FEAT_SUPPORTED_MARK));
    fd_parse_home_settings("friends=0\n", &hs);
    CHECK(hs.supported_marks);
    fd_parse_home_settings("supported_marks=0\n", &hs);
    CHECK(!hs.supported_marks && !(fd_home_settings_feature_mask(&hs) & FD_FEAT_SUPPORTED_MARK));
    fd_parse_home_settings(
        "# comment\nbadges=0\nfriends=false\ntitle_banner=1\nevent_tags=yes\n"
        "update_badges=off\nsupported_marks=1\ntoasts=0\nhome_theme=neon\n", &hs);
    CHECK(!hs.badges && !hs.friends && hs.event_tags &&
          !hs.update_badges && hs.supported_marks && !hs.toasts && hs.home_theme == 2);
    // A legacy title_banner setting cannot re-enable reserved bit 1.
    CHECK(fd_home_settings_feature_mask(&hs) == (FD_FEAT_EVENT_TAG | FD_FEAT_SUPPORTED_MARK));

    s = dupstr("{\"players_online\":0,\"titles\":[]}");
    CHECK(fd_parse_online_counts(s, strlen(s), out, 8, &n) && n == 0);
    free(s);

    s = dupstr("{\"players_online\":0}");
    CHECK(!fd_parse_online_counts(s, strlen(s), out, 8, &n));
    free(s);

    s = dupstr("not json");
    CHECK(!fd_parse_online_counts(s, strlen(s), out, 8, &n));
    free(s);
}

int main(int argc, char **argv) {
    real_keys = fd_keys;
    real_count = fd_key_count;
    if (argc >= 3) test_live(argv[1], argv[2], argc >= 4 ? argv[3] : NULL);
    test_envelope();
    test_ip_redirects();
    test_version_rule();
    test_block();
    test_replace();
    test_oversize();
    test_update_hosts();
    test_conflicts();
    test_glob();
    test_http();
    test_json_escapes();
    test_nro();
    test_online_counts();
    printf("core_test: %d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
