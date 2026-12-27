// Exercise the shipped entry point with a private SD tree and fixture HTTP responses.
#define main fetchd_main
#include "../source/main.c"
#undef main
#include "fixtures.h"
#include <unistd.h>

#define GATE ATM "openpak-fetchd."
static void put(const char *path, const char *text) {
    FILE *f = fopen(path, "wb");
    assert(f && fputs(text, f) >= 0 && fclose(f) == 0);
}

static void read_text(const char *path, char *out, size_t cap) {
    FILE *f = fopen(path, "rb");
    assert(f);
    size_t n = fread(out, 1, cap, f);
    assert(n < cap && feof(f) && fclose(f) == 0);
    out[n] = 0;
}

static void boot(unsigned expected_requests, unsigned expected_reloads) {
    starts = requests = reloads = 0;
    ticks = 0;
    alarm(60); // fail rather than hang if the stop gate breaks
    assert(fetchd_main(0, NULL) == 0);
    alarm(0);
    assert(requests == expected_requests && reloads == expected_reloads);
}

int main(void) {
    __libnx_initheap();
    fd_pinned_key key = {.keyid = test_keyid};
    memcpy(key.pub, test_pub, sizeof(test_pub));
    fd_keys = &key;
    fd_key_count = 1;
    envelope = ENV_V3;
    profile = PROFILE;
    online = true;
    assert(mkdir("sdmc:", 0700) == 0);
    assert(mkdir(ATM, 0700) == 0);
    assert(mkdir(ATM "hosts", 0700) == 0);
    assert(mkdir("sdmc:/switch", 0700) == 0);
    assert(mkdir("sdmc:/switch/openpak", 0700) == 0);
    const char *prior = "127.0.0.1 local.test\n" FD_BEGIN "\n192.0.2.1 old.test\n" FD_END "\n";
    const char *foreign = "127.0.0.1 private.test\n";
    put(HOSTS_FILES[0], prior);
    put(HOSTS_FILES[1], foreign);
    put(GATE "stop", ""); // leave after one cycle, including on retry
    boot(0, 0);
    assert(!starts);
    put(GATE "auto", "");
    put(RUNNING_PATH, "running");
    boot(0, 0);
    assert(!starts && file_exists(RUNNING_PATH));
    assert(remove(RUNNING_PATH) == 0);
    online = false;
    boot(0, 0);
    assert(starts == 1);
    online = true;
    envelope = ENV_V3_TAMPERED;
    boot(1, 0);
    assert(!file_exists(VERSION_PATH));
    put(NRO_VERSION, "3\n");
    envelope = ENV_V2;
    boot(1, 0);
    envelope = ENV_V3;
    profile = NULL;
    boot(2, 0);
    profile = PROFILE;
    put(GATE "dry", "");
    boot(2, 0);
    char text[FD_HOSTS_MAX], accepted[FD_HOSTS_MAX];
    read_text(HOSTS_FILES[0], text, sizeof(text));
    assert(!strcmp(text, prior) && file_exists(DRYBLOCK_PATH));
    assert(remove(GATE "dry") == 0);
    put(NRO_VERSION, "2\n");
    boot(2, 1);
    read_text(VERSION_PATH, text, sizeof(text));
    assert(!strcmp(text, "3\n"));
    read_text(HOSTS_FILES[0], accepted, sizeof(accepted));
    assert(strstr(accepted, "127.0.0.1 local.test\n") && !strstr(accepted, "old.test"));
    assert(strstr(accepted, "198.51.100.7 x.demonware.net") && !strstr(accepted, "evil.example"));
    read_text(HOSTS_FILES[1], text, sizeof(text));
    assert(!strcmp(text, foreign));
    boot(2, 0); // idempotent
    envelope = ENV_V2;
    boot(1, 0); // updater floor now exceeds the patcher floor
    envelope = ENV_V3;
    profile = "not json";
    boot(2, 0);
    read_text(HOSTS_FILES[0], text, sizeof(text));
    assert(!strcmp(text, accepted));
    // The profile can change independently of the signed ceiling.
    char revised[sizeof(PROFILE)];
    memcpy(revised, PROFILE, sizeof(revised));
    char *entry = strstr(revised, "x.demonware.net");
    assert(entry);
    *entry = 'y';
    profile = revised;
    boot(2, 1);
    read_text(HOSTS_FILES[0], accepted, sizeof(accepted));
    assert(strstr(accepted, "198.51.100.7 y.demonware.net"));
    assert(!strstr(accepted, "x.demonware.net") && !strstr(accepted, "evil.example"));
    // An address override under the same signed ceiling must update only opted-in files.
    profile = PROFILE;
    put(SERVER_TXT, "192.0.2.77\n");
    put(GATE "dry", "");
    boot(2, 0);
    read_text(DRYBLOCK_PATH, text, sizeof(text));
    assert(strstr(text, "192.0.2.77 x.demonware.net"));
    read_text(HOSTS_FILES[0], text, sizeof(text));
    assert(!strcmp(text, accepted));
    assert(remove(GATE "dry") == 0);
    boot(2, 1);
    read_text(HOSTS_FILES[0], accepted, sizeof(accepted));
    assert(strstr(accepted, "192.0.2.77 x.demonware.net"));
    read_text(HOSTS_FILES[1], text, sizeof(text));
    assert(!strcmp(text, foreign));
    assert(remove(GATE "auto") == 0);
    // Exercise NRO wake path: probe + install + uninstall end-to-end.
    nro_file_resp = "abc";
    nro_manifest_resp =
        "V 1\nA install\nT 01fe111122220000\nR 65536\n"
        "S 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        "B switch/demo/demo.nro\nN 1\nZ 3\nO 0\nC 1\nM 0\n"
        "F 0 3 0 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad switch/demo/demo.nro\n";
    put(NRO_PROBE_WAKE, "0123456789abcdef0123456789abcdef\n");
    put(NRO_CLAIM_WAKE, "fedcba9876543210fedcba9876543210\n");
    check_nro_wakes();
    assert(nro_probe_posts == 1 && nro_status_posts == 1);
    assert(strstr(last_post_body, "\"state\":\"completed\"") != NULL);
    read_text("sdmc:/switch/demo/demo.nro", text, sizeof(text));
    assert(strcmp(text, "abc") == 0);
    assert(file_exists(NRO_MAN_DIR "/01fe111122220000.manifest"));
    // Verify kernel wake event path was exercised during auto boots, and test fallback mode.
    assert(wake_event_waits > 0);
    wake_event_supported = false;
    put(GATE "auto", "");
    boot(2, 0);
    assert(remove(GATE "auto") == 0);
    wake_event_supported = true;
    // Uninstall via claim wake removes the binary and manifest.
    nro_manifest_resp = "V 1\nA uninstall\nT 01fe111122220000\nR 0\nS \nB \nN 0\nZ 0\nO 0\nC 0\nM 0\n";
    put(NRO_CLAIM_WAKE, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n");
    check_nro_wakes();
    assert(!file_exists("sdmc:/switch/demo/demo.nro"));
    assert(!file_exists(NRO_MAN_DIR "/01fe111122220000.manifest"));
    put(GATE "enable", "");
    assert(remove(SERVER_TXT) == 0);
    boot(2, 0); // one-shot without .write remains dry
    assert(!file_exists(GATE "enable") && !file_exists(RUNNING_PATH));
    boot(0, 0);
    assert(!starts);
    read_text(HOSTS_FILES[0], text, sizeof(text));
    assert(!strcmp(text, accepted));
    puts("boot_test: offline, opt-in, crash, stop, signed update, rollback and reload passed");
    return 0;
}
