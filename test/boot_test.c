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
    status_resp = "{\"players_online\":3,\"titles\":[{\"namespace\":\"switch\",\"players\":3,\"title_id\":\"0100152000022000\"}]}";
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
    assert(online_pushes > 0 && last_online_bytes == 4 * sizeof(fd_online_count));
    {
        fd_online_count got[2];
        memcpy(got, last_online_buf, sizeof(got));
        assert(got[0].title_id == 0 && got[0].players == FD_FEAT_DEFAULT);
        assert(got[1].title_id == 0x0100152000022000ULL && got[1].players == 3);
    }
    // Exercise rich /api/v1/switch/home + local friend merge + silent seed + new event toast.
    home_resp = "{\"players_online\":5,\"titles\":[{\"title_id\":\"0100152000022000\",\"players\":5,\"supported\":true,\"event\":true}],\"events\":[{\"id\":\"ev-seed\",\"title_id\":\"0100152000022000\",\"title\":\"Seeded Cup\"}]}";
    mock_friend_title_id = 0x0100152000022000ULL;
    toasts_sent = 0;
    g_events_seeded = false;
    sync_online_counts();
    assert(toasts_sent == 0); /* boot seed never spams a toast */
    {
        fd_online_count got[2];
        memcpy(got, last_online_buf, sizeof(got));
        assert(got[1].title_id == 0x0100152000022000ULL && got[1].players == 5 && got[1].friends == 1 && (got[1].flags & FD_TILE_EVENT_LIVE));
    }
    home_resp = "{\"players_online\":5,\"titles\":[{\"title_id\":\"0100152000022000\",\"players\":5,\"supported\":true,\"event\":true}],\"events\":[{\"id\":\"ev-seed\",\"title_id\":\"0100152000022000\",\"title\":\"Seeded Cup\"},{\"id\":\"ev-new\",\"title_id\":\"0100152000022000\",\"title\":\"Big Run Live\"}]}";
    sync_online_counts();
    assert(toasts_sent == 1 && strstr(last_toast_text, "Big Run Live") != NULL);
    // GET supplies public versions only. The installed mock patch is 65536.
    fd_home_settings settings;
    fd_home_settings_defaults(&settings);
    char feed[256];
    home_resp = feed;
    const char *versions[] = {"131072", "65536", "1", "0", "4294967296", "-1", "null"};
    for (size_t i = 0; i < sizeof(versions) / sizeof(*versions); i++) {
        snprintf(feed, sizeof(feed), "{\"titles\":[{\"title_id\":\"0100726014352000\","
                 "\"supported\":true,\"update\":true,\"patch_ver\":%s}]}", versions[i]);
        assert(sync_online_counts_connected(&settings));
        assert(!!(g_online_counts[1].flags & FD_TILE_UPDATE_READY) == (i == 0));
    }
    home_resp = "{\"titles\":[{\"title_id\":\"0100726014352000\",\"patch_ver\":131072}]}";
    metadata_error = true;
    assert(sync_online_counts_connected(&settings));
    assert(!(g_online_counts[1].flags & FD_TILE_UPDATE_READY));
    metadata_error = false;
    unsigned reads = inventory_reads;
    settings.update_badges = false;
    assert(sync_online_counts_connected(&settings));
    assert(inventory_reads == reads && !(g_online_counts[1].flags & FD_TILE_UPDATE_READY));
    assert(settings.supported_marks && catalogue_requests == 1);
    settings.supported_marks = false;
    g_catalogue_retry = 0;
    assert(sync_online_counts_connected(&settings));
    assert(catalogue_requests == 1 && !(g_online_counts[1].flags & FD_TILE_BETA));
    mock_friend_title_id = 0;
    settings.supported_marks = true;
    assert(sync_online_counts_connected(&settings));
    assert(g_online_counts[1].flags & FD_TILE_BETA);
    assert(g_online_counts[2].title_id == 0x010001300D14A000ULL);
    assert(g_online_counts[2].flags == FD_TILE_ALPHA);
    assert(sync_online_counts_connected(&settings));
    assert(catalogue_requests == 2);
    settings.supported_marks = false;
    home_resp = NULL;
    mock_friend_title_id = 0;
    // With .nobadges present, online count sync is skipped completely.
    put(GATE "nobadges", "");
    unsigned pushes_before = online_pushes;
    put(GATE "auto", "");
    boot(2, 0);
    assert(online_pushes == pushes_before);
    assert(remove(GATE "nobadges") == 0);
    assert(remove(GATE "auto") == 0);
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
