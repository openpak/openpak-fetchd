// Host-only libnx substitute. No actual sockets, TLS, system clock or SD hardware.
#pragma once
#include <assert.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32, Result, Handle;
typedef int32_t s32;
typedef uint64_t u64;
typedef int NifmInternetConnectionType, NifmInternetConnectionStatus, NifmRequest;
typedef int SslContext, SslConnection, Service;
typedef struct { u64 uid[2]; } AccountUid;
typedef struct { u64 application_id; u8 last_event, attributes, reserved[6]; u64 last_updated; } NsApplicationRecord;
typedef struct { u8 meta_type, storageID, rights_check, reserved; u32 version; u64 application_id; } NsApplicationContentMetaStatus;
enum { NcmContentMetaType_Application = 0x80, NcmContentMetaType_Patch = 0x81 };
typedef struct { Handle revent, wevent; bool autoclear; } Event;
#define INVALID_HANDLE ((Handle)0)
#define ACC_USER_LIST_SIZE 8
enum { AccountServiceType_System = 1, FriendsServiceType_Viewer = 1 };
enum { SfOutHandleAttr_HipcCopy = 1, SfBufferAttr_HipcMapAlias = 1, SfBufferAttr_In = 2, SfBufferAttr_Out = 4 };
typedef struct {
    const void *ptr;
    size_t size;
} _HostBuf;
typedef struct {
    int out_handle_attrs[1];
    Handle *out_handles;
    int buffer_attrs[1];
    _HostBuf buffers[1];
    bool in_send_pid;
    u32 out_num_objects;
    Service *out_objects;
} _HostDispatchOpts;
typedef struct { int major, minor, micro; } SetSysFirmwareVersion;
typedef struct {
    void *tmem_buffer;
    u32 tmem_buffer_size, version, tcp_tx_buf_size, tcp_rx_buf_size;
    u32 tcp_tx_buf_max_size, tcp_rx_buf_max_size, sb_efficiency;
} BsdInitConfig;

static bool online;
static bool wake_event_supported = true;
static unsigned wake_event_waits;
static unsigned starts, reloads, requests, online_pushes, toasts_sent;
static u64 ticks;
static unsigned catalogue_requests;
static const char *envelope, *profile, *response, *status_resp, *home_resp;
static const char *nro_manifest_resp, *nro_file_resp;
static char last_post_body[1024];
static char last_toast_text[0x40];
static unsigned nro_probe_posts, nro_status_posts;
static size_t last_online_bytes;
static u8 last_online_buf[4096];
static u64 mock_friend_title_id;
static BsdInitConfig config;
void *fake_heap_start, *fake_heap_end;

enum { AppletType_None, Module_Libnx, Module_Kernel, NifmServiceType_User,
       NifmInternetConnectionStatus_Connected };
#define R_FAILED(rc) ((rc) != 0)
#define R_SUCCEEDED(rc) ((rc) == 0)
#define R_MODULE(rc) 0
#define R_DESCRIPTION(rc) 0
#define g_bsdErrno 0
#define smInitialize() 0
#define setsysInitialize() 0
#define setsysGetFirmwareVersion(fw) 0
#define hosversionSet(v) ((void)0)
#define HOSVER_MAJOR(v) 23
#define HOSVER_MINOR(v) 5
#define HOSVER_MICRO(v) 0
#define setsysExit() ((void)0)
#define smExit() ((void)0)
#define fsInitialize() 0
#define fsdevMountSdmc() ((void)0)
#define fsdevUnmountAll() ((void)0)
#define fsExit() ((void)0)
#define fsdevCommitDevice(d) ((void)0)
#define armGetSystemTick() ticks
#define armTicksToNs(t) (t)
#define svcSleepThread(ns) (ticks += (ns))
#define nifmInitialize(type) (starts++, 0)
#define nifmExit() ((void)0)
#define nifmCreateRequest(req, flag) 0
#define nifmRequestSubmit(req) 0
#define nifmRequestClose(req) ((void)0)
#define nifmGetInternetConnectionStatus(t,str,s) (*(s) = online ? NifmInternetConnectionStatus_Connected : 0, 0)
#define sfdnsresGetHostByNameRequest(a,b,c,d,e,buf,cap,len) (memcpy(buf, "\0\0\0\1\x7f\0\0\1", 8), *(len) = 8, 0)
#define bsdGetDefaultInitConfig() (&config)
#define bsdInitialize(cfg,n,type) 0
#define bsdExit() ((void)0)
#define bsdSocket(a,b,c) 1
#define bsdConnect(a,b,c) 0
#define bsdClose(fd) ((void)0)
#define sslInitialize(n) 0
#define sslExit() ((void)0)
#define sslCreateContext(ctx,ver) 0
#define sslContextCreateConnection(ctx,Conn) 0
#define sslConnectionSetSocketDescriptor(conn,fd,out) 0
#define sslConnectionSetHostName(conn,host,len) 0
#define sslConnectionSetIoMode(conn,mode) 0
#define sslConnectionDoHandshake(conn,hs,count,buf,len) 0
#define sslConnectionGetVerifyCertError(conn) 0
#define sslConnectionPoll(conn,event,out,timeout) 0
#define sslConnectionClose(conn) ((void)0)
#define sslContextClose(ctx) ((void)0)

static Service _host_friends_srv = 200;
static inline Result accountInitialize(int st) { (void)st; return 0; }
static inline void accountExit(void) {}
static inline bool accountUidIsValid(const AccountUid *u) { return u->uid[0] != 0 || u->uid[1] != 0; }
static inline Result accountListAllUsers(AccountUid *uids, s32 max_uids, s32 *actual) {
    if (max_uids > 0) { uids[0].uid[0] = 1; uids[0].uid[1] = 2; *actual = 1; } else *actual = 0;
    return 0;
}
static inline Result friendsInitialize(int st) { (void)st; return 0; }
static inline void friendsExit(void) {}
static inline Service *friendsGetServiceSession_IFriendsService(void) { return &_host_friends_srv; }
static unsigned inventory_reads;
static bool metadata_error;
static inline Result nsInitialize(void) { inventory_reads++; return 0; }
static inline void nsExit(void) {}
static inline Result nsListApplicationRecord(NsApplicationRecord *recs, s32 count, s32 off, s32 *out) {
    (void)off;
    if (count > 0) { memset(recs, 0, sizeof(*recs)); recs[0].application_id = 0x0100726014352000ULL; *out = 1; }
    else *out = 0;
    return 0;
}
static inline Result nsListApplicationContentMetaStatus(u64 tid, s32 idx, NsApplicationContentMetaStatus *list, s32 count, s32 *out) {
    (void)idx;
    if (metadata_error) return 1;
    if (count > 0) {
        memset(list, 0, sizeof(*list));
        list[0].meta_type = NcmContentMetaType_Patch;
        list[0].version = 65536;
        list[0].application_id = tid;
        *out = 1;
    } else *out = 0;
    return 0;
}

static inline Result smGetService(Service *srv, const char *name) {
    if (strcmp(name, "sfdnsres") == 0) *srv = 1;
    else if (strcmp(name, "ovln:snd") == 0) *srv = 2;
    else *srv = 3;
    return 0;
}
static inline Result _host_serviceDispatch(Service *srv, u32 cmd, const void *in, size_t in_sz, void *out, size_t out_sz, _HostDispatchOpts opts) {
    (void)in_sz; (void)out_sz;
    if (*srv == 1) {
        if (cmd == 65000) { reloads++; return 0; }
        if (cmd == 65001) {
            if (!wake_event_supported) return 1;
            if (opts.out_handles) *opts.out_handles = 0x1234;
            return 0;
        }
        if (cmd == 65002) {
            online_pushes++;
            size_t sz = opts.buffers[0].size;
            if (sz > sizeof(last_online_buf)) sz = sizeof(last_online_buf);
            if (sz > 0 && opts.buffers[0].ptr) memcpy(last_online_buf, opts.buffers[0].ptr, sz);
            last_online_bytes = sz;
            return 0;
        }
    } else if (*srv == 2 && cmd == 0) {
        if (opts.out_objects) *opts.out_objects = 3;
        return 0;
    } else if (*srv == 3 && cmd == 0) {
        toasts_sent++;
        if (in && in_sz >= 0x50) {
            memcpy(last_toast_text, (const u8 *)in + 16, sizeof(last_toast_text) - 1);
            last_toast_text[sizeof(last_toast_text) - 1] = '\0';
        }
        return 0;
    } else if (*srv == 200 && (cmd == 20105 || cmd == 20108)) {
        s32 cnt = 0;
        if (mock_friend_title_id != 0 && opts.buffers[0].ptr && opts.buffers[0].size >= 0x200) {
            u8 *f = (u8 *)opts.buffers[0].ptr;
            memset(f, 0, 0x200);
            u64 nsa = 0x1122334455667788ULL;
            memcpy(f + 0x10, &nsa, sizeof(nsa));
            memcpy(f + 0xE0, &mock_friend_title_id, sizeof(mock_friend_title_id));
            f[0x100] = 2;
            cnt = 1;
        }
        if (out && out_sz == sizeof(s32)) memcpy(out, &cnt, sizeof(cnt));
        return 0;
    }
    assert(!"unexpected IPC command");
    return 1;
}
#define serviceDispatch(srv, cmd, ...) _host_serviceDispatch((srv), (cmd), NULL, 0, NULL, 0, (_HostDispatchOpts){ __VA_ARGS__ })
#define serviceDispatchIn(srv, cmd, in, ...) _host_serviceDispatch((srv), (cmd), &(in), sizeof(in), NULL, 0, (_HostDispatchOpts){ __VA_ARGS__ })
#define serviceDispatchInOut(srv, cmd, in, out, ...) _host_serviceDispatch((srv), (cmd), &(in), sizeof(in), &(out), sizeof(out), (_HostDispatchOpts){ __VA_ARGS__ })
#define serviceClose(srv) ((void)0)
static inline void eventLoadRemote(Event *t, Handle h, bool autoclear) {
    t->revent = h; t->wevent = INVALID_HANDLE; t->autoclear = autoclear;
}
static inline void eventClose(Event *t) { t->revent = INVALID_HANDLE; }
static inline Result eventWait(Event *t, u64 timeout_ns) {
    (void)t;
    wake_event_waits++;
    ticks += timeout_ns;
    return 1; /* timeout */
}

static Result sslConnectionWrite(SslConnection *conn, const char *req, u32 size, u32 *written) {
    if (size > 0 && req[0] == '{') {
        size_t cp = size < sizeof(last_post_body) - 1 ? size : sizeof(last_post_body) - 1;
        memcpy(last_post_body, req, cp);
        last_post_body[cp] = '\0';
        *written = size;
        return 0;
    }
    if (strstr(req, "GET /api/v1/titles HTTP/1.0") == req) {
        ++catalogue_requests;
        assert(!strstr(req, "0100726014352000"));
        response = "{\"titles\":[{\"console\":\"switch\",\"title_ids\":[\"0100726014352000\"],\"status\":\"beta\"},"
                   "{\"console\":\"Switch\",\"title_ids\":[\"010001300D14A000\"],\"status\":\"alpha\"}]}";
        *written = size;
        return 0;
    }
    if (strstr(req, "/api/v1/switch/home")) {
        assert(strstr(req, "GET /api/v1/switch/home HTTP/1.1") == req);
        assert(!strstr(req, "0100726014352000") && !strstr(req, "Content-Length:"));
        response = home_resp;
        *written = size;
        return response ? 0 : 1;
    }
    if (strstr(req, "GET /api/v1/status ")) {
        response = status_resp;
        *written = size;
        return response ? 0 : 1;
    }
    requests++;
    if (strstr(req, "GET /api/v1/network/ceiling ")) response = envelope;
    else if (strstr(req, "GET /api/v1/network/profile?platform=switch ")) response = profile;
    else if (strstr(req, "POST /ashigaru/api/v1/nro-fetchd/probe/")) { nro_probe_posts++; response = "{\"ok\":true}"; }
    else if (strstr(req, "GET /ashigaru/api/v1/nro-fetchd/claim/") && strstr(req, "/manifest")) response = nro_manifest_resp;
    else if (strstr(req, "GET /ashigaru/api/v1/nro-fetchd/claim/") && strstr(req, "/file/")) response = nro_file_resp;
    else if (strstr(req, "POST /ashigaru/api/v1/nro-fetchd/claim/") && strstr(req, "/status")) { nro_status_posts++; response = "{\"ok\":true}"; }
    else {
        assert(!"unexpected request");
    }
    *written = size;
    return response ? 0 : 1;
}

static Result sslConnectionRead(SslConnection *conn, char *buf, u32 capacity, u32 *count) {
    if (!response) { *count = 0; return 0; }
    int n = snprintf(buf, capacity, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n%s",
                     strlen(response), response);
    assert(n > 0 && (u32)n < capacity);
    *count = n;
    response = NULL;
    return 0;
}
