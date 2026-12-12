// Host-only libnx substitute. No actual sockets, TLS, system clock or SD hardware.
#pragma once
#include <assert.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32, Result;
typedef uint64_t u64;
typedef int NifmInternetConnectionType, NifmInternetConnectionStatus, NifmRequest;
typedef int SslContext, SslConnection, Service;
typedef struct { int major, minor, micro; } SetSysFirmwareVersion;
typedef struct {
    void *tmem_buffer;
    u32 tmem_buffer_size, version, tcp_tx_buf_size, tcp_rx_buf_size;
    u32 tcp_tx_buf_max_size, tcp_rx_buf_max_size, sb_efficiency;
} BsdInitConfig;

static bool online;
static unsigned starts, reloads, requests;
static u64 ticks;
static const char *envelope, *profile, *response;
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
#define smGetService(srv,name) 0
#define serviceDispatch(srv,cmd) (assert((cmd) == 65000), reloads++, 0)
#define serviceClose(srv) ((void)0)

static Result sslConnectionWrite(SslConnection *conn, const char *req, u32 size, u32 *written) {
    requests++;
    if (strstr(req, "GET /api/v1/network/ceiling ")) response = envelope;
    else {
        assert(strstr(req, "GET /api/v1/network/profile?platform=switch "));
        response = profile;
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
