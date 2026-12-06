/* downgrade.c
 *
 * Protocol version negotiation downgrade detection, alerting and event
 * recording.
 *
 * The module is intentionally independent of the version enforcement knobs
 * (wolfSSL_CTX_SetMinVersion() and friends): an application declares a floor
 * with wolfSSL_CTX_SetDowngradeFloor()/wolfSSL_SetDowngradeFloor(), and each
 * completed or rejected negotiation is judged against that floor with the
 * pure, allocation-free wolfSSL_DowngradeDecide() comparator. Every attempt
 * is stored as a WOLFSSL_DowngradeRecord carrying the connection, the
 * declared floor, the negotiated result and the downgrade marker, and an
 * optional callback raises an alert.
 *
 * The decision hot path (wolfSSL_DowngradeVersionRank /
 * wolfSSL_DowngradeDecide) performs only integer comparisons so that tens of
 * thousands of judgments cost microseconds; all allocation and locking is
 * confined to the per-event recording path.
 *
 * This file is part of wolfSSL.
 */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#ifndef WOLFCRYPT_ONLY

#include <wolfssl/internal.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/logging.h>

#define WOLFSSL_DOWNGRADE_DEFAULT_CAPACITY 32u

/* CTX-owned ring log and alert configuration. The type is opaque in
 * wolfssl/internal.h (WOLFSSL_CTX.downgradeMonitor). */
struct WOLFSSL_DowngradeMonitor {
    WOLFSSL_DowngradeRecord* records;   /* ring storage */
    unsigned int              capacity; /* number of slots */
    unsigned int              count;     /* cumulative events recorded */
    unsigned int              seq;       /* global sequence counter */
    int                       ownStorage;/* records[] was allocated here */
    int                       lockOk;    /* mutex initialized */
    wolfSSL_Mutex             lock;
    WOLFSSL_DowngradeCb       cb;        /* alert callback */
    void*                     cbArg;
    int                       floor;     /* CTX declared floor, as supplied */
};

/* Best-effort per-connection serial for records whose WOLFSSL* is NULL or
 * whose id has not been assigned yet. The full connection pointer is always
 * stored in record.connection. */
static unsigned int Downgrade_ConnSerial;

static void Downgrade_Lock(struct WOLFSSL_DowngradeMonitor* mon)
{
    if (mon != NULL && mon->lockOk) {
        (void)wc_LockMutex(&mon->lock);
    }
}

static void Downgrade_Unlock(struct WOLFSSL_DowngradeMonitor* mon)
{
    if (mon != NULL && mon->lockOk) {
        (void)wc_UnLockMutex(&mon->lock);
    }
}

/* Monotonic rank for a version value. Public WOLFSSL_* enumerators map to
 * their wire-style order; raw wire encodings are accepted as well. The TLS
 * and DTLS families use disjoint rank ranges so same-family comparisons
 * are strictly ordered. */
int wolfSSL_DowngradeVersionRank(int version)
{
    switch (version) {
        case WOLFSSL_SSLV3:    return 0x0300;
        case WOLFSSL_TLSV1:    return 0x0301;
        case WOLFSSL_TLSV1_1:  return 0x0302;
        case WOLFSSL_TLSV1_2:  return 0x0303;
        case WOLFSSL_TLSV1_3:  return 0x0304;
        case WOLFSSL_DTLSV1:   return 0xD101;
        case WOLFSSL_DTLSV1_2: return 0xD102;
        case WOLFSSL_DTLSV1_3: return 0xD103;
        default:
            break;
    }

    switch (version) {
        case 0x0300: /* SSLv3 / TLS 1.0 legacy wire major.minor */
        case 0x0301:
        case 0x0302:
        case 0x0303:
        case 0x0304:
        case 0x0305: /* newer than TLS 1.3, treated as ordered */
            return version;
        case 0xfeff: /* DTLS 1.0 */
            return 0xD101;
        case 0xfefd: /* DTLS 1.2 */
            return 0xD102;
        case 0xfefc: /* DTLS 1.3 */
            return 0xD103;
        case WOLFSSL_DOWNGRADE_VERSION_NONE:
            return -1;
        default:
            return -1;
    }
}

WOLFSSL_DowngradeVerdict wolfSSL_DowngradeDecide(int declaredMin,
                                                  int negotiated)
{
    int floorRank = wolfSSL_DowngradeVersionRank(declaredMin);
    int resultRank = wolfSSL_DowngradeVersionRank(negotiated);

    if (floorRank < 0 || resultRank < 0) {
        return WOLFSSL_DOWNGRADE_VERDICT_NONE;
    }
    if (resultRank < floorRank) {
        return WOLFSSL_DOWNGRADE_VERDICT_BELOW_FLOOR;
    }
    if (resultRank == floorRank) {
        return WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR;
    }
    return WOLFSSL_DOWNGRADE_VERDICT_ABOVE_FLOOR;
}

const char* wolfSSL_DowngradeVerdictString(WOLFSSL_DowngradeVerdict verdict)
{
    switch (verdict) {
        case WOLFSSL_DOWNGRADE_VERDICT_NONE:
            return "none";
        case WOLFSSL_DOWNGRADE_VERDICT_ABOVE_FLOOR:
            return "above floor";
        case WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR:
            return "at floor";
        case WOLFSSL_DOWNGRADE_VERDICT_BELOW_FLOOR:
            return "below floor (downgrade)";
        default:
            return "unknown";
    }
}

const char* wolfSSL_DowngradeVersionString(int version)
{
    switch (version) {
        case WOLFSSL_SSLV3:
        case 0x0300:
            return "SSLv3";
        case WOLFSSL_TLSV1:
        case 0x0301:
            return "TLS 1.0";
        case WOLFSSL_TLSV1_1:
        case 0x0302:
            return "TLS 1.1";
        case WOLFSSL_TLSV1_2:
        case 0x0303:
            return "TLS 1.2";
        case WOLFSSL_TLSV1_3:
        case 0x0304:
            return "TLS 1.3";
        case 0x0305:
            return "TLS 1.4? (0x0305)";
        case WOLFSSL_DTLSV1:
        case 0xfeff:
            return "DTLS 1.0";
        case WOLFSSL_DTLSV1_2:
        case 0xfefd:
            return "DTLS 1.2";
        case WOLFSSL_DTLSV1_3:
        case 0xfefc:
            return "DTLS 1.3";
        case WOLFSSL_DOWNGRADE_VERSION_NONE:
            return "none (rejected)";
        default:
            return "unknown version";
    }
}

/* Create the CTX monitor with its built-in ring. Returns NULL on failure. */
static struct WOLFSSL_DowngradeMonitor* Downgrade_CreateMonitor(WOLFSSL_CTX* ctx)
{
    struct WOLFSSL_DowngradeMonitor* mon;

    mon = (struct WOLFSSL_DowngradeMonitor*)XMALLOC(sizeof(*mon), ctx->heap,
                                                    DYNAMIC_TYPE_CTX);
    if (mon == NULL) {
        return NULL;
    }
    XMEMSET(mon, 0, sizeof(*mon));
    mon->floor = WOLFSSL_DOWNGRADE_VERSION_NONE;
    mon->capacity = WOLFSSL_DOWNGRADE_DEFAULT_CAPACITY;
    mon->records = (WOLFSSL_DowngradeRecord*)XMALLOC(
        sizeof(WOLFSSL_DowngradeRecord) * mon->capacity, ctx->heap,
        DYNAMIC_TYPE_TLSX);
    if (mon->records == NULL) {
        XFREE(mon, ctx->heap, DYNAMIC_TYPE_CTX);
        return NULL;
    }
    XMEMSET(mon->records, 0,
            sizeof(WOLFSSL_DowngradeRecord) * mon->capacity);
    mon->ownStorage = 1;
    if (wc_InitMutex(&mon->lock) == 0) {
        mon->lockOk = 1;
    }
    ctx->downgradeMonitor = mon;
    return mon;
}

static struct WOLFSSL_DowngradeMonitor* Downgrade_GetMonitor(WOLFSSL_CTX* ctx,
                                                              int create)
{
    struct WOLFSSL_DowngradeMonitor* mon;

    if (ctx == NULL) {
        return NULL;
    }
    mon = ctx->downgradeMonitor;
    if (mon != NULL || !create) {
        return mon;
    }
    return Downgrade_CreateMonitor(ctx);
}

void Downgrade_FreeCtx(WOLFSSL_CTX* ctx)
{
    struct WOLFSSL_DowngradeMonitor* mon;

    if (ctx == NULL) {
        return;
    }
    mon = ctx->downgradeMonitor;
    if (mon == NULL) {
        return;
    }
    if (mon->ownStorage && mon->records != NULL) {
        XFREE(mon->records, ctx->heap, DYNAMIC_TYPE_TLSX);
    }
    if (mon->lockOk) {
        (void)wc_FreeMutex(&mon->lock);
    }
    XFREE(mon, ctx->heap, DYNAMIC_TYPE_CTX);
    ctx->downgradeMonitor = NULL;
}

int wolfSSL_CTX_SetDowngradeFloor(WOLFSSL_CTX* ctx, int version)
{
    struct WOLFSSL_DowngradeMonitor* mon;

    WOLFSSL_ENTER("wolfSSL_CTX_SetDowngradeFloor");
    if (ctx == NULL) {
        WOLFSSL_MSG("Bad function argument");
        return BAD_FUNC_ARG;
    }
    if (wolfSSL_DowngradeVersionRank(version) < 0) {
        WOLFSSL_MSG("Bad downgrade floor version");
        return BAD_FUNC_ARG;
    }
    mon = Downgrade_GetMonitor(ctx, 1);
    if (mon == NULL) {
        WOLFSSL_MSG("Downgrade monitor allocation failed");
        return MEMORY_E;
    }
    Downgrade_Lock(mon);
    mon->floor = version;
    Downgrade_Unlock(mon);
    return WOLFSSL_SUCCESS;
}

int wolfSSL_SetDowngradeFloor(WOLFSSL* ssl, int version)
{
    WOLFSSL_ENTER("wolfSSL_SetDowngradeFloor");
    if (ssl == NULL) {
        WOLFSSL_MSG("Bad function argument");
        return BAD_FUNC_ARG;
    }
    if (wolfSSL_DowngradeVersionRank(version) < 0) {
        WOLFSSL_MSG("Bad downgrade floor version");
        return BAD_FUNC_ARG;
    }
    ssl->dgFloor = version;
    return WOLFSSL_SUCCESS;
}

int wolfSSL_GetDowngradeFloor(const WOLFSSL* ssl)
{
    if (ssl == NULL) {
        return WOLFSSL_DOWNGRADE_VERSION_NONE;
    }
    if (ssl->dgFloor != WOLFSSL_DOWNGRADE_VERSION_NONE) {
        return ssl->dgFloor;
    }
    if (ssl->ctx != NULL && ssl->ctx->downgradeMonitor != NULL) {
        return ssl->ctx->downgradeMonitor->floor;
    }
    return WOLFSSL_DOWNGRADE_VERSION_NONE;
}

int wolfSSL_CTX_SetDowngradeCb(WOLFSSL_CTX* ctx, WOLFSSL_DowngradeCb cb,
                               void* arg)
{
    struct WOLFSSL_DowngradeMonitor* mon;

    WOLFSSL_ENTER("wolfSSL_CTX_SetDowngradeCb");
    if (ctx == NULL) {
        WOLFSSL_MSG("Bad function argument");
        return BAD_FUNC_ARG;
    }
    mon = Downgrade_GetMonitor(ctx, 1);
    if (mon == NULL) {
        WOLFSSL_MSG("Downgrade monitor allocation failed");
        return MEMORY_E;
    }
    Downgrade_Lock(mon);
    mon->cb = cb;
    mon->cbArg = arg;
    Downgrade_Unlock(mon);
    return WOLFSSL_SUCCESS;
}

int wolfSSL_CTX_SetDowngradeLog(WOLFSSL_CTX* ctx,
                                 WOLFSSL_DowngradeRecord* storage,
                                 unsigned int capacity)
{
    struct WOLFSSL_DowngradeMonitor* mon;
    WOLFSSL_DowngradeRecord* newRing = NULL;

    WOLFSSL_ENTER("wolfSSL_CTX_SetDowngradeLog");
    if (ctx == NULL) {
        WOLFSSL_MSG("Bad function argument");
        return BAD_FUNC_ARG;
    }
    if ((storage == NULL) != (capacity == 0u)) {
        WOLFSSL_MSG("Downgrade log storage and capacity must both be set");
        return BAD_FUNC_ARG;
    }
    mon = Downgrade_GetMonitor(ctx, 1);
    if (mon == NULL) {
        WOLFSSL_MSG("Downgrade monitor allocation failed");
        return MEMORY_E;
    }

    if (storage == NULL) {
        /* Restore the built-in ring, allocating it if the monitor currently
         * uses caller storage or has no ring. */
        if (!mon->ownStorage || mon->records == NULL) {
            newRing = (WOLFSSL_DowngradeRecord*)XMALLOC(
                sizeof(WOLFSSL_DowngradeRecord) *
                    WOLFSSL_DOWNGRADE_DEFAULT_CAPACITY,
                ctx->heap, DYNAMIC_TYPE_TLSX);
            if (newRing == NULL) {
                return MEMORY_E;
            }
            XMEMSET(newRing, 0,
                    sizeof(WOLFSSL_DowngradeRecord) *
                        WOLFSSL_DOWNGRADE_DEFAULT_CAPACITY);
        }
    }
    else {
        XMEMSET(storage, 0, sizeof(WOLFSSL_DowngradeRecord) * capacity);
    }

    Downgrade_Lock(mon);
    if (storage != NULL) {
        if (mon->ownStorage && mon->records != NULL) {
            XFREE(mon->records, ctx->heap, DYNAMIC_TYPE_TLSX);
        }
        mon->records = storage;
        mon->capacity = capacity;
        mon->ownStorage = 0;
        mon->count = 0;
    }
    else if (newRing != NULL) {
        if (mon->ownStorage && mon->records != NULL) {
            XFREE(mon->records, ctx->heap, DYNAMIC_TYPE_TLSX);
        }
        mon->records = newRing;
        mon->capacity = WOLFSSL_DOWNGRADE_DEFAULT_CAPACITY;
        mon->ownStorage = 1;
        mon->count = 0;
    }
    else {
        /* Already on the built-in ring: reset the window. */
        mon->count = 0;
    }
    Downgrade_Unlock(mon);
    return WOLFSSL_SUCCESS;
}

unsigned int wolfSSL_CTX_GetDowngradeEventCount(const WOLFSSL_CTX* ctx)
{
    const struct WOLFSSL_DowngradeMonitor* mon;
    unsigned int count = 0;

    if (ctx == NULL) {
        return 0;
    }
    mon = ctx->downgradeMonitor;
    if (mon != NULL) {
        Downgrade_Lock((struct WOLFSSL_DowngradeMonitor*)mon);
        count = mon->count;
        Downgrade_Unlock((struct WOLFSSL_DowngradeMonitor*)mon);
    }
    return count;
}

int wolfSSL_CTX_GetDowngradeRecord(const WOLFSSL_CTX* ctx, unsigned int index,
                                   WOLFSSL_DowngradeRecord* out)
{
    struct WOLFSSL_DowngradeMonitor* mon;
    unsigned int retained;
    unsigned int slot;
    int ret = WOLFSSL_SUCCESS;

    if (ctx == NULL || out == NULL) {
        return BAD_FUNC_ARG;
    }
    mon = ctx->downgradeMonitor;
    if (mon == NULL || mon->records == NULL || mon->capacity == 0u) {
        return BAD_FUNC_ARG;
    }

    Downgrade_Lock(mon);
    retained = (mon->count < mon->capacity) ? mon->count : mon->capacity;
    if (index >= retained) {
        ret = BAD_FUNC_ARG;
    }
    else if (mon->count <= mon->capacity) {
        slot = index;
    }
    else {
        slot = (mon->count % mon->capacity + index) % mon->capacity;
    }
    if (ret == WOLFSSL_SUCCESS) {
        *out = mon->records[slot];
    }
    Downgrade_Unlock(mon);
    return ret;
}

int wolfSSL_CTX_GetLatestDowngradeRecord(const WOLFSSL_CTX* ctx,
                                         WOLFSSL_DowngradeRecord* out)
{
    unsigned int count;

    if (ctx == NULL || out == NULL) {
        return BAD_FUNC_ARG;
    }
    count = wolfSSL_CTX_GetDowngradeEventCount(ctx);
    if (count == 0u) {
        return BAD_FUNC_ARG;
    }
    return wolfSSL_CTX_GetDowngradeRecord(ctx, count - 1u, out);
}

int wolfSSL_CTX_ClearDowngradeRecords(WOLFSSL_CTX* ctx)
{
    struct WOLFSSL_DowngradeMonitor* mon;

    if (ctx == NULL) {
        return BAD_FUNC_ARG;
    }
    mon = ctx->downgradeMonitor;
    if (mon == NULL) {
        return WOLFSSL_SUCCESS;
    }
    Downgrade_Lock(mon);
    mon->count = 0;
    Downgrade_Unlock(mon);
    return WOLFSSL_SUCCESS;
}

int wolfSSL_GetDowngradeRecord(const WOLFSSL* ssl,
                               WOLFSSL_DowngradeRecord* out)
{
    if (ssl == NULL || out == NULL) {
        return BAD_FUNC_ARG;
    }
    if (!ssl->dgLastValid) {
        return BAD_FUNC_ARG;
    }
    *out = ssl->dgLast;
    return WOLFSSL_SUCCESS;
}

/* Append one judged attempt to the CTX ring, mirror it on the connection and
 * raise the alert callback/log warning. The record returned to the caller
 * and handed to the callback is a stack copy, so the callback may safely
 * query the log without taking the monitor lock. */
int wolfSSL_DowngradeRecordEvent(WOLFSSL_CTX* ctx, WOLFSSL* ssl,
                                  int declaredMin, int negotiated,
                                  int peerVersion, int alpnMatched,
                                  int alpnStatus, int eventKind,
                                  unsigned int flags,
                                  WOLFSSL_DowngradeRecord* out)
{
    struct WOLFSSL_DowngradeMonitor* mon;
    WOLFSSL_DowngradeRecord record;
    WOLFSSL_DowngradeCb cb = NULL;
    void* cbArg = NULL;
    unsigned int slot;
    WOLFSSL_DowngradeVerdict verdict;

    WOLFSSL_ENTER("wolfSSL_DowngradeRecordEvent");
    if (ctx == NULL) {
        WOLFSSL_MSG("Bad function argument");
        return BAD_FUNC_ARG;
    }
    if (eventKind < WOLFSSL_DOWNGRADE_EVENT_DECISION ||
        eventKind > WOLFSSL_DOWNGRADE_EVENT_ALPN) {
        WOLFSSL_MSG("Bad downgrade event kind");
        return BAD_FUNC_ARG;
    }
    if (wolfSSL_DowngradeVersionRank(declaredMin) < 0) {
        WOLFSSL_MSG("Bad declared floor version");
        return BAD_FUNC_ARG;
    }

    mon = Downgrade_GetMonitor(ctx, 1);
    if (mon == NULL || mon->records == NULL) {
        WOLFSSL_MSG("Downgrade monitor unavailable");
        return MEMORY_E;
    }

    XMEMSET(&record, 0, sizeof(record));
    record.connection = (void*)ssl;
    if (ssl != NULL) {
        if (ssl->dgConnId == 0u) {
            ssl->dgConnId = ++Downgrade_ConnSerial;
        }
        record.connId = ssl->dgConnId;
        ssl->dgAttempt = (unsigned char)(ssl->dgAttempt + 1);
        record.attempt = ssl->dgAttempt;
    }
    else {
        record.connId = ++Downgrade_ConnSerial;
        record.attempt = 1;
    }

    record.declaredMin = declaredMin;
    record.negotiatedVersion = negotiated;
    record.peerVersion = peerVersion;
    record.alpnMatched = alpnMatched ? 1 : 0;
    record.alpnStatus = alpnStatus;
    record.eventKind = (unsigned char)eventKind;
    record.flags = flags;
    if (eventKind == WOLFSSL_DOWNGRADE_EVENT_RETRY) {
        record.flags |= WOLFSSL_DOWNGRADE_REC_FLAG_RETRY;
    }
    verdict = wolfSSL_DowngradeDecide(declaredMin, negotiated);
    record.verdict = (unsigned char)verdict;
    record.downgraded =
        (verdict == WOLFSSL_DOWNGRADE_VERDICT_BELOW_FLOOR) ? 1 : 0;
    record.atFloor =
        (verdict == WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR) ? 1 : 0;

    Downgrade_Lock(mon);
    slot = mon->count % mon->capacity;
    mon->seq++;
    record.seq = mon->seq;
    mon->records[slot] = record;
    mon->count++;
    cb = mon->cb;
    cbArg = mon->cbArg;
    Downgrade_Unlock(mon);

    if (ssl != NULL) {
        ssl->dgLast = record;
        ssl->dgLastValid = 1;
    }
    if (out != NULL) {
        *out = record;
    }

    /* Alerting: log the event through wolfSSL's logging path and hand the
     * record to the application callback. A below-floor result is the
     * downgrade warning the feature exists to surface. */
    if (record.downgraded) {
        WOLFSSL_MSG("Downgrade detected: negotiated version is below the "
                    "declared floor");
        WOLFSSL_MSG_EX("downgrade event seq=%u conn=%p floor=%s(%d) "
                       "negotiated=%s(%d) attempt=%u alpnMatched=%u",
                       record.seq, (void*)ssl,
                       wolfSSL_DowngradeVersionString(record.declaredMin),
                       record.declaredMin,
                       wolfSSL_DowngradeVersionString(record.negotiatedVersion),
                       (unsigned int)record.attempt,
                       (unsigned int)record.alpnMatched);
    }
    else if (eventKind == WOLFSSL_DOWNGRADE_EVENT_REJECTED) {
        WOLFSSL_MSG("Protocol version negotiation rejected");
        WOLFSSL_MSG_EX("downgrade rejection seq=%u conn=%p floor=%s(%d) "
                       "peer=%s(%d) err=%d attempt=%u",
                       record.seq, (void*)ssl,
                       wolfSSL_DowngradeVersionString(record.declaredMin),
                       record.declaredMin,
                       wolfSSL_DowngradeVersionString(record.peerVersion),
                       record.peerVersion, alpnStatus,
                       (unsigned int)record.attempt);
    }
    else {
        WOLFSSL_MSG_EX("downgrade decision seq=%u verdict=%s floor=%s(%d) "
                       "negotiated=%s(%d)",
                       record.seq,
                       wolfSSL_DowngradeVerdictString(
                           (WOLFSSL_DowngradeVerdict)record.verdict),
                       wolfSSL_DowngradeVersionString(record.declaredMin),
                       record.declaredMin,
                       wolfSSL_DowngradeVersionString(record.negotiatedVersion),
                       record.negotiatedVersion);
    }

    if (cb != NULL) {
        cb(ssl, &record, cbArg);
    }

    return WOLFSSL_SUCCESS;
}

/* Handshake-completion hook for the client side. Resolves the effective
 * floor (per-connection override wins), reads the final negotiated version
 * and ALPN outcome, and records one DECISION event. */
void Downgrade_OnHandshakeDone(WOLFSSL* ssl)
{
    WOLFSSL_CTX* ctx;
    struct WOLFSSL_DowngradeMonitor* mon;
    int floor;
    int negotiated;
    int alpnMatched = 0;
    int alpnStatus = 0;
    unsigned int flags = 0;
    WOLFSSL_DowngradeRecord record;

    if (ssl == NULL || ssl->ctx == NULL) {
        return;
    }
    if (ssl->options.side != WOLFSSL_CLIENT_END) {
        return;
    }
    ctx = ssl->ctx;
    mon = ctx->downgradeMonitor;
    if (mon == NULL) {
        return;
    }
    floor = (ssl->dgFloor != WOLFSSL_DOWNGRADE_VERSION_NONE) ?
        ssl->dgFloor : mon->floor;
    if (floor == WOLFSSL_DOWNGRADE_VERSION_NONE) {
        /* No floor declared for this connection: the feature stays inert. */
        return;
    }

    negotiated = wolfSSL_GetVersion(ssl);
    if (negotiated < 0) {
        negotiated = WOLFSSL_DOWNGRADE_VERSION_NONE;
    }

#ifdef HAVE_ALPN
    {
        char* alpnName = NULL;
        word16 alpnLen = 0;

        alpnStatus = wolfSSL_ALPN_GetProtocol(ssl, &alpnName, &alpnLen);
        if (alpnStatus == WOLFSSL_SUCCESS && alpnName != NULL &&
            alpnLen > 0) {
            alpnMatched = 1;
        }
        if (TLSX_Find(ssl->extensions, TLSX_APPLICATION_LAYER_PROTOCOL) !=
                NULL ||
            TLSX_Find(ctx->extensions, TLSX_APPLICATION_LAYER_PROTOCOL) !=
                NULL) {
            flags |= WOLFSSL_DOWNGRADE_REC_FLAG_ALPN_OFFERED;
        }
    }
#endif /* HAVE_ALPN */

    (void)wolfSSL_DowngradeRecordEvent(ctx, ssl, floor, negotiated,
                                       negotiated, alpnMatched, alpnStatus,
                                       WOLFSSL_DOWNGRADE_EVENT_DECISION,
                                       flags, &record);
}

/* Version-check rejection hook (client ServerHello version rejected by
 * CheckVersion()). Records a REJECTED attempt with no negotiated result. */
void Downgrade_OnVersionRejected(WOLFSSL* ssl, int peerVersion, int err)
{
    WOLFSSL_CTX* ctx;
    struct WOLFSSL_DowngradeMonitor* mon;
    int floor;

    if (ssl == NULL || ssl->ctx == NULL) {
        return;
    }
    if (ssl->options.side != WOLFSSL_CLIENT_END) {
        return;
    }
    ctx = ssl->ctx;
    mon = ctx->downgradeMonitor;
    if (mon == NULL) {
        return;
    }
    floor = (ssl->dgFloor != WOLFSSL_DOWNGRADE_VERSION_NONE) ?
        ssl->dgFloor : mon->floor;
    if (floor == WOLFSSL_DOWNGRADE_VERSION_NONE) {
        return;
    }

    (void)wolfSSL_DowngradeRecordEvent(ctx, ssl, floor,
                                       WOLFSSL_DOWNGRADE_VERSION_NONE,
                                       peerVersion, 0, err,
                                       WOLFSSL_DOWNGRADE_EVENT_REJECTED, 0,
                                       NULL);
}

#endif /* !WOLFCRYPT_ONLY */
