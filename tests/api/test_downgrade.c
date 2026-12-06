/* test_downgrade.c
 *
 * Tests for protocol version negotiation downgrade detection, alerting and
 * event recording (src/downgrade.c):
 *   - boundary decisions: exactly at the declared floor, below the floor,
 *     above the floor, rejected/no-result and invalid versions;
 *   - the "connection - declared floor - negotiated result - downgrade
 *     marker" record, ring storage, caller-owned storage and alert callback;
 *   - ALPN mismatch classification;
 *   - retry sequencing after a rejected negotiation;
 *   - 10,000 decision performance gate (<= 300 ms);
 *   - end-to-end memio handshakes that exercise the library hooks.
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 */

#include <tests/unit.h>
#include <tests/utils.h>
#include <tests/api/api.h>
#include <tests/api/test_downgrade.h>

#include <wolfssl/ssl.h>
#include <wolfssl/internal.h>

#include <time.h>

/* The recorder APIs live in the TLS library build. Pure decision tests still
 * compile (and run) wherever the symbols are available; in WOLFCRYPT_ONLY
 * builds the bodies compile to skipped tests so unit.test keeps linking. */
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT)
    #define TEST_DOWNGRADE_TLS 1
#endif

#define TEST_DG_DECISION_ITERS 10000
#define TEST_DG_PERF_LIMIT_MS  300.0

#if defined(__GNUC__) || defined(__clang__)
    #define TEST_DG_UNUSED __attribute__((unused))
#else
    #define TEST_DG_UNUSED
#endif

typedef struct DgCbCapture {
    int                            calls;
    WOLFSSL*                       lastSsl;
    WOLFSSL_DowngradeRecord        last;
} DgCbCapture;

static void TEST_DG_UNUSED test_dg_callback(WOLFSSL* ssl,
                             const WOLFSSL_DowngradeRecord* record,
                             void* userCtx)
{
    DgCbCapture* cap = (DgCbCapture*)userCtx;
    if (cap != NULL && record != NULL) {
        cap->calls++;
        cap->lastSsl = ssl;
        cap->last = *record;
    }
}

/* Boundary table for the pure comparator. The marker/at-floor columns state
 * what the recorder derives from the verdict. */
int test_downgrade_decision_boundaries(void)
{
    EXPECT_DECLS;
#if defined(TEST_DOWNGRADE_TLS)
    struct DgCase {
        int floor;
        int negotiated;
        int verdict;
        int downgraded;
        int atFloor;
    };
    static const struct DgCase cases[] = {
        /* --- exactly equal to the declared floor: NOT a downgrade --- */
        { WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_2,
          WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR, 0, 1 },
        { WOLFSSL_TLSV1_3, WOLFSSL_TLSV1_3,
          WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR, 0, 1 },
        { WOLFSSL_SSLV3, WOLFSSL_SSLV3,
          WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR, 0, 1 },
        { WOLFSSL_TLSV1, WOLFSSL_TLSV1,
          WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR, 0, 1 },
        { WOLFSSL_DTLSV1_2, WOLFSSL_DTLSV1_2,
          WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR, 0, 1 },
        { 0x0303, 0x0303,
          WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR, 0, 1 },
        /* enum floor and raw wire result describe the same version */
        { WOLFSSL_TLSV1_2, 0x0303,
          WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR, 0, 1 },
        { 0x0304, WOLFSSL_TLSV1_3,
          WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR, 0, 1 },

        /* --- strictly below the floor: downgrade marker --- */
        { WOLFSSL_TLSV1_3, WOLFSSL_TLSV1_2,
          WOLFSSL_DOWNGRADE_VERDICT_BELOW_FLOOR, 1, 0 },
        { WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_1,
          WOLFSSL_DOWNGRADE_VERDICT_BELOW_FLOOR, 1, 0 },
        { WOLFSSL_TLSV1_2, WOLFSSL_TLSV1,
          WOLFSSL_DOWNGRADE_VERDICT_BELOW_FLOOR, 1, 0 },
        { WOLFSSL_TLSV1_2, WOLFSSL_SSLV3,
          WOLFSSL_DOWNGRADE_VERDICT_BELOW_FLOOR, 1, 0 },
        { WOLFSSL_TLSV1_3, 0x0303,
          WOLFSSL_DOWNGRADE_VERDICT_BELOW_FLOOR, 1, 0 },
        { 0x0304, 0x0302,
          WOLFSSL_DOWNGRADE_VERDICT_BELOW_FLOOR, 1, 0 },
        { WOLFSSL_TLSV1_1, WOLFSSL_SSLV3,
          WOLFSSL_DOWNGRADE_VERDICT_BELOW_FLOOR, 1, 0 },
        { WOLFSSL_DTLSV1_2, WOLFSSL_DTLSV1,
          WOLFSSL_DOWNGRADE_VERDICT_BELOW_FLOOR, 1, 0 },

        /* --- above the floor: no marker --- */
        { WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_3,
          WOLFSSL_DOWNGRADE_VERDICT_ABOVE_FLOOR, 0, 0 },
        { WOLFSSL_TLSV1, WOLFSSL_TLSV1_2,
          WOLFSSL_DOWNGRADE_VERDICT_ABOVE_FLOOR, 0, 0 },
        { WOLFSSL_SSLV3, WOLFSSL_TLSV1_2,
          WOLFSSL_DOWNGRADE_VERDICT_ABOVE_FLOOR, 0, 0 },
        { WOLFSSL_TLSV1_1, WOLFSSL_TLSV1_2,
          WOLFSSL_DOWNGRADE_VERDICT_ABOVE_FLOOR, 0, 0 },

        /* --- rejected / missing result and unknown versions --- */
        { WOLFSSL_TLSV1_2, WOLFSSL_DOWNGRADE_VERSION_NONE,
          WOLFSSL_DOWNGRADE_VERDICT_NONE, 0, 0 },
        { WOLFSSL_TLSV1_2, 0x1234,
          WOLFSSL_DOWNGRADE_VERDICT_NONE, 0, 0 },
        { 999, WOLFSSL_TLSV1_2,
          WOLFSSL_DOWNGRADE_VERDICT_NONE, 0, 0 },
        { WOLFSSL_DOWNGRADE_VERSION_NONE, WOLFSSL_TLSV1_2,
          WOLFSSL_DOWNGRADE_VERDICT_NONE, 0, 0 }
    };
    unsigned int i;

    ExpectNotNull(wolfSSL_DowngradeVerdictString(
        WOLFSSL_DOWNGRADE_VERDICT_BELOW_FLOOR));
    ExpectNotNull(wolfSSL_DowngradeVersionString(WOLFSSL_TLSV1_2));
    ExpectNotNull(wolfSSL_DowngradeVerdictString(
        (WOLFSSL_DowngradeVerdict)99));
    ExpectNotNull(wolfSSL_DowngradeVersionString(0x9999));
    ExpectIntEQ(wolfSSL_DowngradeVersionRank(WOLFSSL_DOWNGRADE_VERSION_NONE),
                -1);

    /* Rank is strictly ordered across the TLS family and maps enum and wire
     * encodings to the same rank. */
    ExpectIntGT(wolfSSL_DowngradeVersionRank(WOLFSSL_TLSV1_3),
                wolfSSL_DowngradeVersionRank(WOLFSSL_TLSV1_2));
    ExpectIntGT(wolfSSL_DowngradeVersionRank(WOLFSSL_TLSV1_2),
                wolfSSL_DowngradeVersionRank(WOLFSSL_TLSV1_1));
    ExpectIntEQ(wolfSSL_DowngradeVersionRank(WOLFSSL_TLSV1_2),
                wolfSSL_DowngradeVersionRank(0x0303));
    ExpectIntEQ(wolfSSL_DowngradeVersionRank(WOLFSSL_TLSV1_3),
                wolfSSL_DowngradeVersionRank(0x0304));
    ExpectIntEQ(wolfSSL_DowngradeVersionRank(0x1234), -1);

    for (i = 0; i < (unsigned int)(sizeof(cases) / sizeof(cases[0])); i++) {
        WOLFSSL_DowngradeVerdict verdict =
            wolfSSL_DowngradeDecide(cases[i].floor, cases[i].negotiated);
        ExpectIntEQ((int)verdict, cases[i].verdict);
        /* The marker derivation used by the recorder must agree with the
         * verdict: only BELOW_FLOOR sets downgraded, only AT_FLOOR sets
         * atFloor. */
        ExpectIntEQ(verdict == WOLFSSL_DOWNGRADE_VERDICT_BELOW_FLOOR,
                    cases[i].downgraded);
        ExpectIntEQ(verdict == WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR,
                    cases[i].atFloor);
    }
#endif
    return EXPECT_RESULT();
}

/* Performance gate: 10,000 negotiation decisions must complete within
 * 300 ms. The measured function is the exported pure comparator used by the
 * recording path, so this also bounds the per-decision overhead. */
int test_downgrade_perf_10k_decisions(void)
{
    EXPECT_DECLS;
#if defined(TEST_DOWNGRADE_TLS)
    static const int floors[] = {
        WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_3, WOLFSSL_TLSV1_1, 0x0303
    };
    static const int results[] = {
        WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_3, WOLFSSL_TLSV1_1, WOLFSSL_SSLV3,
        WOLFSSL_DOWNGRADE_VERSION_NONE
    };
    clock_t start;
    clock_t finish;
    double elapsedMs;
    int checksum = 0;
    int i;
    WOLFSSL_DowngradeVerdict verdict;

    start = clock();
    for (i = 0; i < TEST_DG_DECISION_ITERS; i++) {
        verdict = wolfSSL_DowngradeDecide(
            floors[i % (int)(sizeof(floors) / sizeof(floors[0]))],
            results[i % (int)(sizeof(results) / sizeof(results[0]))]);
        checksum += (int)verdict;
    }
    finish = clock();
    elapsedMs = ((double)(finish - start) * 1000.0) / (double)CLOCKS_PER_SEC;

    printf("downgrade perf: %d decisions in %.3f ms (limit %.0f ms, "
           "checksum=%d)\n", TEST_DG_DECISION_ITERS, elapsedMs,
           TEST_DG_PERF_LIMIT_MS, checksum);
    fflush(stdout);

    ExpectIntGT(checksum, 0);
    ExpectTrue(elapsedMs <= TEST_DG_PERF_LIMIT_MS);
#endif
    return EXPECT_RESULT();
}

/* Record structure, ring log, callback alert and caller-owned storage. */
int test_downgrade_record_log_cb(void)
{
    EXPECT_DECLS;
#if defined(TEST_DOWNGRADE_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL_CTX* ctx2 = NULL;
    WOLFSSL_CTX* ctx3 = NULL;
    WOLFSSL* ssl = NULL;
    DgCbCapture cap;
    WOLFSSL_DowngradeRecord rec;
    WOLFSSL_DowngradeRecord external[4];
    int i;

    XMEMSET(&cap, 0, sizeof(cap));
    XMEMSET(&rec, 0, sizeof(rec));
    XMEMSET(external, 0, sizeof(external));

    ctx = wolfSSL_CTX_new(wolfTLS_client_method());
    ExpectNotNull(ctx);
    ssl = wolfSSL_new(ctx);
    ExpectNotNull(ssl);

    ExpectIntEQ(wolfSSL_CTX_SetDowngradeFloor(ctx, WOLFSSL_TLSV1_2),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_SetDowngradeCb(ctx, test_dg_callback, &cap),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_GetDowngradeFloor(ssl), WOLFSSL_TLSV1_2);
    /* Per-connection floor overrides the CTX floor. */
    ExpectIntEQ(wolfSSL_SetDowngradeFloor(ssl, WOLFSSL_TLSV1_3),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_GetDowngradeFloor(ssl), WOLFSSL_TLSV1_3);
    ExpectIntEQ(wolfSSL_SetDowngradeFloor(ssl, WOLFSSL_TLSV1_2),
                WOLFSSL_SUCCESS);
    /* Invalid floors are rejected. */
    ExpectIntEQ(wolfSSL_CTX_SetDowngradeFloor(ctx, 999), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_SetDowngradeFloor(ssl, -2), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_GetDowngradeFloor(NULL),
                WOLFSSL_DOWNGRADE_VERSION_NONE);

    /* Event 1: negotiated exactly at the declared floor. */
    ExpectIntEQ(wolfSSL_DowngradeRecordEvent(
        ctx, ssl, WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_2,
        1, WOLFSSL_SUCCESS, WOLFSSL_DOWNGRADE_EVENT_DECISION,
        WOLFSSL_DOWNGRADE_REC_FLAG_ALPN_OFFERED, &rec), WOLFSSL_SUCCESS);
    ExpectIntEQ(rec.declaredMin, WOLFSSL_TLSV1_2);
    ExpectIntEQ(rec.negotiatedVersion, WOLFSSL_TLSV1_2);
    ExpectIntEQ(rec.peerVersion, WOLFSSL_TLSV1_2);
    ExpectIntEQ(rec.downgraded, 0);
    ExpectIntEQ(rec.atFloor, 1);
    ExpectIntEQ(rec.verdict, WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR);
    ExpectTrue(rec.connection == (void*)ssl);
    ExpectTrue(rec.connId != 0);
    ExpectIntEQ(rec.attempt, 1);
    ExpectIntEQ(rec.alpnMatched, 1);
    ExpectIntEQ(rec.alpnStatus, WOLFSSL_SUCCESS);
    ExpectTrue((rec.flags & WOLFSSL_DOWNGRADE_REC_FLAG_ALPN_OFFERED) != 0);
    ExpectIntEQ(rec.seq, 1);

    /* Event 2: same connection negotiates below a stricter floor. */
    ExpectIntEQ(wolfSSL_DowngradeRecordEvent(
        ctx, ssl, WOLFSSL_TLSV1_3, WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_2,
        0, WOLFSSL_ALPN_NOT_FOUND, WOLFSSL_DOWNGRADE_EVENT_DECISION,
        WOLFSSL_DOWNGRADE_REC_FLAG_ALPN_OFFERED, &rec), WOLFSSL_SUCCESS);
    ExpectIntEQ(rec.downgraded, 1);
    ExpectIntEQ(rec.atFloor, 0);
    ExpectIntEQ(rec.verdict, WOLFSSL_DOWNGRADE_VERDICT_BELOW_FLOOR);
    ExpectIntEQ(rec.attempt, 2);
    ExpectIntEQ(rec.connId, cap.last.connId);
    ExpectIntEQ(cap.calls, 2);
    ExpectIntEQ(cap.last.downgraded, 1);
    ExpectTrue(cap.lastSsl == ssl);
    /* The callback receives the four required fields. */
    ExpectTrue(cap.last.connection == (void*)ssl);
    ExpectIntEQ(cap.last.declaredMin, WOLFSSL_TLSV1_3);
    ExpectIntEQ(cap.last.negotiatedVersion, WOLFSSL_TLSV1_2);

    ExpectIntEQ(wolfSSL_CTX_GetDowngradeEventCount(ctx), 2u);
    ExpectIntEQ(wolfSSL_CTX_GetDowngradeRecord(ctx, 0, &rec),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(rec.verdict, WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR);
    ExpectIntEQ(wolfSSL_CTX_GetDowngradeRecord(ctx, 1, &rec),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(rec.verdict, WOLFSSL_DOWNGRADE_VERDICT_BELOW_FLOOR);
    ExpectIntEQ(wolfSSL_CTX_GetLatestDowngradeRecord(ctx, &rec),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(rec.downgraded, 1);
    ExpectIntEQ(wolfSSL_GetDowngradeRecord(ssl, &rec), WOLFSSL_SUCCESS);
    ExpectIntEQ(rec.downgraded, 1);

    /* Bounds and NULL handling. */
    ExpectIntEQ(wolfSSL_CTX_GetDowngradeRecord(ctx, 2, &rec), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_CTX_GetDowngradeRecord(NULL, 0, &rec), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_CTX_GetDowngradeRecord(ctx, 0, NULL), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_CTX_GetDowngradeEventCount(NULL), 0u);
    ExpectIntEQ(wolfSSL_GetDowngradeRecord(NULL, &rec), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_GetDowngradeRecord(ssl, NULL), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_DowngradeRecordEvent(NULL, ssl, WOLFSSL_TLSV1_2,
                WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_2, 1, WOLFSSL_SUCCESS,
                WOLFSSL_DOWNGRADE_EVENT_DECISION, 0, &rec), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_DowngradeRecordEvent(ctx, ssl, 999,
                WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_2, 1, WOLFSSL_SUCCESS,
                WOLFSSL_DOWNGRADE_EVENT_DECISION, 0, &rec), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_DowngradeRecordEvent(ctx, ssl, WOLFSSL_TLSV1_2,
                WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_2, 1, WOLFSSL_SUCCESS,
                99, 0, &rec), BAD_FUNC_ARG);

    /* Clear empties the log. */
    ExpectIntEQ(wolfSSL_CTX_ClearDowngradeRecords(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GetDowngradeEventCount(ctx), 0u);
    ExpectIntEQ(wolfSSL_CTX_GetLatestDowngradeRecord(ctx, &rec),
                BAD_FUNC_ARG);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);

    /* Caller-owned ring of capacity 4 with 6 events: the retained window is
     * the newest 4 in chronological order and the caller's array is used. */
    ctx2 = wolfSSL_CTX_new(wolfTLS_client_method());
    ExpectNotNull(ctx2);
    ExpectIntEQ(wolfSSL_CTX_SetDowngradeLog(ctx2, external, 4),
                WOLFSSL_SUCCESS);
    for (i = 0; i < 6; i++) {
        ExpectIntEQ(wolfSSL_DowngradeRecordEvent(
            ctx2, NULL, WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_2,
            0, 0, WOLFSSL_DOWNGRADE_EVENT_DECISION, 0, &rec),
            WOLFSSL_SUCCESS);
        ExpectIntEQ((int)rec.seq, i + 1);
    }
    ExpectIntEQ(wolfSSL_CTX_GetDowngradeEventCount(ctx2), 6u);
    ExpectIntEQ(wolfSSL_CTX_GetDowngradeRecord(ctx2, 0, &rec),
                WOLFSSL_SUCCESS);
    ExpectIntEQ((int)rec.seq, 3); /* oldest retained */
    ExpectIntEQ(wolfSSL_CTX_GetDowngradeRecord(ctx2, 3, &rec),
                WOLFSSL_SUCCESS);
    ExpectIntEQ((int)rec.seq, 6); /* newest */
    /* Ring slots: seq5 landed in slot 0 and seq6 in slot 1. */
    ExpectIntEQ((int)external[0].seq, 5);
    ExpectIntEQ((int)external[1].seq, 6);

    /* Storage/capacity must be supplied together. */
    ExpectIntEQ(wolfSSL_CTX_SetDowngradeLog(ctx2, external, 0),
                BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_CTX_SetDowngradeLog(ctx2, NULL, 4), BAD_FUNC_ARG);
    /* Restoring the built-in ring resets the window. */
    ExpectIntEQ(wolfSSL_CTX_SetDowngradeLog(ctx2, NULL, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GetDowngradeEventCount(ctx2), 0u);
    wolfSSL_CTX_free(ctx2); /* must not free the stack `external' array */

    /* A CTX that never configured the monitor reports an empty log. */
    ctx3 = wolfSSL_CTX_new(wolfTLS_client_method());
    ExpectNotNull(ctx3);
    ExpectIntEQ(wolfSSL_CTX_GetDowngradeEventCount(ctx3), 0u);
    ExpectIntEQ(wolfSSL_CTX_GetLatestDowngradeRecord(ctx3, &rec),
                BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_CTX_ClearDowngradeRecords(ctx3), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_SetDowngradeFloor(NULL, WOLFSSL_TLSV1_2),
                BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_CTX_SetDowngradeCb(NULL, test_dg_callback, NULL),
                BAD_FUNC_ARG);
    /* WOLFSSL_SSLV3 is enumerator value 0: it is a valid floor and must not
     * be mistaken for the "floor unset" sentinel (-1). */
    {
        WOLFSSL* ssl3 = wolfSSL_new(ctx3);
        ExpectNotNull(ssl3);
        ExpectIntEQ(wolfSSL_CTX_SetDowngradeFloor(ctx3, WOLFSSL_SSLV3),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_GetDowngradeFloor(ssl3), WOLFSSL_SSLV3);
        ExpectIntEQ(wolfSSL_DowngradeRecordEvent(
            ctx3, ssl3, WOLFSSL_SSLV3, WOLFSSL_SSLV3, WOLFSSL_SSLV3,
            0, WOLFSSL_SUCCESS, WOLFSSL_DOWNGRADE_EVENT_DECISION, 0,
            &rec), WOLFSSL_SUCCESS);
        ExpectIntEQ(rec.verdict, WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR);
        ExpectIntEQ(rec.atFloor, 1);
        ExpectIntEQ(rec.downgraded, 0);
        wolfSSL_free(ssl3);
    }
    wolfSSL_CTX_free(ctx3);
#endif
    return EXPECT_RESULT();
}

/* ALPN mismatch is an independent negotiation outcome: the version can be
 * at the floor while ALPN was offered and not agreed. The record carries
 * alpnMatched=0 plus the ALPN-offered flag so callers can warn separately. */
int test_downgrade_alpn_mismatch_record(void)
{
    EXPECT_DECLS;
#if defined(TEST_DOWNGRADE_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    DgCbCapture cap;
    WOLFSSL_DowngradeRecord rec;

    XMEMSET(&cap, 0, sizeof(cap));
    XMEMSET(&rec, 0, sizeof(rec));

    ctx = wolfSSL_CTX_new(wolfTLS_client_method());
    ExpectNotNull(ctx);
    ssl = wolfSSL_new(ctx);
    ExpectNotNull(ssl);
    ExpectIntEQ(wolfSSL_CTX_SetDowngradeFloor(ctx, WOLFSSL_TLSV1_2),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_SetDowngradeCb(ctx, test_dg_callback, &cap),
                WOLFSSL_SUCCESS);

    /* Client offered ALPN ("h2"), server answered with nothing usable. */
    ExpectIntEQ(wolfSSL_DowngradeRecordEvent(
        ctx, ssl, WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_2,
        0, WOLFSSL_ALPN_NOT_FOUND, WOLFSSL_DOWNGRADE_EVENT_ALPN,
        WOLFSSL_DOWNGRADE_REC_FLAG_ALPN_OFFERED, &rec), WOLFSSL_SUCCESS);
    ExpectIntEQ(rec.eventKind, WOLFSSL_DOWNGRADE_EVENT_ALPN);
    ExpectIntEQ(rec.alpnMatched, 0);
    ExpectIntEQ(rec.alpnStatus, WOLFSSL_ALPN_NOT_FOUND);
    ExpectTrue((rec.flags & WOLFSSL_DOWNGRADE_REC_FLAG_ALPN_OFFERED) != 0);
    /* Version result is exactly at the floor, so no version downgrade. */
    ExpectIntEQ(rec.verdict, WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR);
    ExpectIntEQ(rec.downgraded, 0);
    ExpectIntEQ(rec.atFloor, 1);

    /* A matching ALPN attempt records alpnMatched=1. */
    ExpectIntEQ(wolfSSL_DowngradeRecordEvent(
        ctx, ssl, WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_2,
        1, WOLFSSL_SUCCESS, WOLFSSL_DOWNGRADE_EVENT_DECISION,
        WOLFSSL_DOWNGRADE_REC_FLAG_ALPN_OFFERED, &rec), WOLFSSL_SUCCESS);
    ExpectIntEQ(rec.alpnMatched, 1);
    ExpectIntEQ(cap.calls, 2);
    ExpectIntEQ(cap.last.alpnMatched, 1);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* A rejected negotiation produces a REJECTED record with no result; the
 * retry on the same connection is a later attempt with a monotonic attempt
 * number and the retry flag. A retry that lands below the floor is flagged. */
int test_downgrade_retry_after_rejection(void)
{
    EXPECT_DECLS;
#if defined(TEST_DOWNGRADE_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    DgCbCapture cap;
    WOLFSSL_DowngradeRecord r1;
    WOLFSSL_DowngradeRecord r2;
    WOLFSSL_DowngradeRecord r3;

    XMEMSET(&cap, 0, sizeof(cap));
    XMEMSET(&r1, 0, sizeof(r1));
    XMEMSET(&r2, 0, sizeof(r2));
    XMEMSET(&r3, 0, sizeof(r3));

    ctx = wolfSSL_CTX_new(wolfTLS_client_method());
    ExpectNotNull(ctx);
    ssl = wolfSSL_new(ctx);
    ExpectNotNull(ssl);
    ExpectIntEQ(wolfSSL_CTX_SetDowngradeFloor(ctx, WOLFSSL_TLSV1_2),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_SetDowngradeCb(ctx, test_dg_callback, &cap),
                WOLFSSL_SUCCESS);

    /* Attempt 1: peer rejects the negotiation (version/ALPN alert). */
    ExpectIntEQ(wolfSSL_DowngradeRecordEvent(
        ctx, ssl, WOLFSSL_TLSV1_2, WOLFSSL_DOWNGRADE_VERSION_NONE,
        WOLFSSL_TLSV1_1, 0, VERSION_ERROR,
        WOLFSSL_DOWNGRADE_EVENT_REJECTED, 0, &r1), WOLFSSL_SUCCESS);
    ExpectIntEQ(r1.eventKind, WOLFSSL_DOWNGRADE_EVENT_REJECTED);
    ExpectIntEQ(r1.verdict, WOLFSSL_DOWNGRADE_VERDICT_NONE);
    ExpectIntEQ(r1.negotiatedVersion, WOLFSSL_DOWNGRADE_VERSION_NONE);
    ExpectIntEQ(r1.peerVersion, WOLFSSL_TLSV1_1);
    ExpectIntEQ(r1.downgraded, 0); /* no result: not a downgrade verdict */
    ExpectIntEQ(r1.atFloor, 0);
    ExpectIntEQ(r1.attempt, 1);
    ExpectIntEQ((int)r1.flags, 0);

    /* Attempt 2: retry succeeds exactly at the declared floor. */
    ExpectIntEQ(wolfSSL_DowngradeRecordEvent(
        ctx, ssl, WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_2,
        1, WOLFSSL_SUCCESS, WOLFSSL_DOWNGRADE_EVENT_RETRY, 0, &r2),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(r2.eventKind, WOLFSSL_DOWNGRADE_EVENT_RETRY);
    ExpectIntEQ(r2.verdict, WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR);
    ExpectIntEQ(r2.downgraded, 0);
    ExpectIntEQ(r2.attempt, 2);
    ExpectTrue((r2.flags & WOLFSSL_DOWNGRADE_REC_FLAG_RETRY) != 0);
    /* Same connection identity across the retry. */
    ExpectIntEQ(r1.connId, r2.connId);
    ExpectTrue(r1.connection == r2.connection);
    ExpectTrue(r2.connection == (void*)ssl);

    /* Attempt 3: a retry against a stricter floor ends below it. */
    ExpectIntEQ(wolfSSL_DowngradeRecordEvent(
        ctx, ssl, WOLFSSL_TLSV1_3, WOLFSSL_TLSV1_2, WOLFSSL_TLSV1_2,
        1, WOLFSSL_SUCCESS, WOLFSSL_DOWNGRADE_EVENT_RETRY, 0, &r3),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(r3.verdict, WOLFSSL_DOWNGRADE_VERDICT_BELOW_FLOOR);
    ExpectIntEQ(r3.downgraded, 1);
    ExpectIntEQ(r3.attempt, 3);
    ExpectIntEQ(r1.connId, r3.connId);

    /* The log preserves attempt order and kinds. */
    ExpectIntEQ(wolfSSL_CTX_GetDowngradeEventCount(ctx), 3u);
    ExpectIntEQ(wolfSSL_CTX_GetDowngradeRecord(ctx, 0, &r1),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(r1.eventKind, WOLFSSL_DOWNGRADE_EVENT_REJECTED);
    ExpectIntEQ((int)r1.seq, 1);
    ExpectIntEQ(wolfSSL_CTX_GetDowngradeRecord(ctx, 1, &r2),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(r2.eventKind, WOLFSSL_DOWNGRADE_EVENT_RETRY);
    ExpectIntEQ((int)r2.seq, 2);
    ExpectIntEQ(wolfSSL_CTX_GetDowngradeRecord(ctx, 2, &r3),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(r3.downgraded, 1);
    ExpectIntEQ((int)r3.seq, 3);
    ExpectIntEQ(cap.calls, 3);
    ExpectIntEQ(cap.last.downgraded, 1);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* One real memio handshake with a declared floor; checks the library hook
 * produces the record and alert callback with the right verdict. */
static int TEST_DG_UNUSED test_downgrade_e2e_version_case(method_provider clientMethod,
                                          method_provider serverMethod,
                                          int floor, int expectVerdict,
                                          int expectDowngrade)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(TEST_DOWNGRADE_TLS)
    struct test_memio_ctx memio;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    DgCbCapture cap;
    WOLFSSL_DowngradeRecord rec;

    XMEMSET(&memio, 0, sizeof(memio));
    XMEMSET(&cap, 0, sizeof(cap));
    XMEMSET(&rec, 0, sizeof(rec));

    ExpectIntEQ(test_memio_setup(&memio, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                                  clientMethod, serverMethod), 0);
    ExpectNotNull(ctx_c);
    ExpectNotNull(ctx_s);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(wolfSSL_CTX_SetDowngradeFloor(ctx_c, floor),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_SetDowngradeCb(ctx_c, test_dg_callback,
                                               &cap), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
        ExpectIntGT(cap.calls, 0);
        ExpectIntEQ(cap.last.verdict, expectVerdict);
        ExpectIntEQ(cap.last.downgraded, expectDowngrade);
        ExpectIntEQ(cap.last.declaredMin, floor);
        ExpectTrue(cap.last.connection == (void*)ssl_c);

        ExpectIntEQ(wolfSSL_CTX_GetLatestDowngradeRecord(ctx_c, &rec),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(rec.verdict, expectVerdict);
        ExpectIntEQ(rec.downgraded, expectDowngrade);
        ExpectIntEQ(wolfSSL_GetDowngradeRecord(ssl_c, &rec),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(rec.downgraded, expectDowngrade);

        if (floor == WOLFSSL_TLSV1_2 &&
            expectVerdict == WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR) {
            ExpectIntEQ(wolfSSL_GetVersion(ssl_c), WOLFSSL_TLSV1_2);
        }
        if (floor == WOLFSSL_TLSV1_3 &&
            expectVerdict == WOLFSSL_DOWNGRADE_VERDICT_BELOW_FLOOR) {
            ExpectIntEQ(wolfSSL_GetVersion(ssl_c), WOLFSSL_TLSV1_2);
        }
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_downgrade_e2e_version_floor(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(TEST_DOWNGRADE_TLS) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_TLS12)
    /* Same version as the floor: exactly at the boundary. */
    ExpectIntEQ(test_downgrade_e2e_version_case(
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method,
                    WOLFSSL_TLSV1_2, WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR, 0),
                TEST_SUCCESS);
    /* Peer only supports TLS 1.2 while the declared floor is TLS 1.3: the
     * client completes on the old protocol and the monitor flags the
     * silent downgrade and raises the callback alert. */
    ExpectIntEQ(test_downgrade_e2e_version_case(
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method,
                    WOLFSSL_TLSV1_3, WOLFSSL_DOWNGRADE_VERDICT_BELOW_FLOOR, 1),
                TEST_SUCCESS);
#if defined(WOLFSSL_TLS13)
    /* Negotiated above the floor (TLS 1.3 vs TLS 1.2 floor) through the
     * TLS 1.3 state-machine hook. */
    ExpectIntEQ(test_downgrade_e2e_version_case(
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method,
                    WOLFSSL_TLSV1_2, WOLFSSL_DOWNGRADE_VERDICT_ABOVE_FLOOR, 0),
                TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

/* End-to-end ALPN mismatch that still completes (continue-on-mismatch): the
 * hook records alpnMatched=0 with the ALPN-offered flag while the version
 * stays at the floor. */
int test_downgrade_e2e_alpn_mismatch_continue(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(TEST_DOWNGRADE_TLS) && \
    defined(HAVE_ALPN) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_NO_TLS12)
    struct test_memio_ctx memio;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    DgCbCapture cap;
    WOLFSSL_DowngradeRecord rec;
    const char alpnClient[] = "h2";
    const char alpnServer[] = "http/1.1";

    XMEMSET(&memio, 0, sizeof(memio));
    XMEMSET(&cap, 0, sizeof(cap));
    XMEMSET(&rec, 0, sizeof(rec));

    ExpectIntEQ(test_memio_setup(&memio, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(wolfSSL_CTX_SetDowngradeFloor(ctx_c, WOLFSSL_TLSV1_2),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_SetDowngradeCb(ctx_c, test_dg_callback,
                                               &cap), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseALPN(ssl_c, (char*)alpnClient,
                    (unsigned int)XSTRLEN(alpnClient),
                    WOLFSSL_ALPN_CONTINUE_ON_MISMATCH), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseALPN(ssl_s, (char*)alpnServer,
                    (unsigned int)XSTRLEN(alpnServer),
                    WOLFSSL_ALPN_CONTINUE_ON_MISMATCH), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
        ExpectIntGT(cap.calls, 0);
        ExpectIntEQ(cap.last.verdict, WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR);
        ExpectIntEQ(cap.last.downgraded, 0);
        ExpectIntEQ((int)cap.last.alpnMatched, 0);
        ExpectTrue((cap.last.flags &
                    WOLFSSL_DOWNGRADE_REC_FLAG_ALPN_OFFERED) != 0);
        ExpectIntEQ(wolfSSL_GetDowngradeRecord(ssl_c, &rec), WOLFSSL_SUCCESS);
        ExpectIntEQ((int)rec.alpnMatched, 0);
        ExpectTrue((rec.flags & WOLFSSL_DOWNGRADE_REC_FLAG_ALPN_OFFERED) != 0);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Rejected negotiation (fatal ALPN mismatch) followed by a retry with
 * matching ALPN on the same CTX event log. The rejected attempt is recorded
 * explicitly; the successful retry is recorded by the handshake hook. */
int test_downgrade_e2e_alpn_and_retry(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(TEST_DOWNGRADE_TLS) && \
    defined(HAVE_ALPN) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_NO_TLS12)
    struct test_memio_ctx memio;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    WOLFSSL_CTX* ctx_s2 = NULL;
    WOLFSSL* ssl_c2 = NULL;
    WOLFSSL* ssl_s2 = NULL;
    DgCbCapture cap;
    WOLFSSL_DowngradeRecord rec;
    const char alpnH2[] = "h2";
    const char alpnHttp[] = "http/1.1";

    XMEMSET(&memio, 0, sizeof(memio));
    XMEMSET(&cap, 0, sizeof(cap));
    XMEMSET(&rec, 0, sizeof(rec));

    /* Attempt 1: client offers h2, server only accepts http/1.1 and treats
     * mismatch as fatal, so the negotiation is rejected. */
    ExpectIntEQ(test_memio_setup(&memio, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(wolfSSL_CTX_SetDowngradeFloor(ctx_c, WOLFSSL_TLSV1_2),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_SetDowngradeCb(ctx_c, test_dg_callback,
                                               &cap), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseALPN(ssl_c, (char*)alpnH2,
                    (unsigned int)XSTRLEN(alpnH2),
                    WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseALPN(ssl_s, (char*)alpnHttp,
                    (unsigned int)XSTRLEN(alpnHttp),
                    WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), -1);

        /* Ledger entry for the rejected attempt. */
        ExpectIntEQ(wolfSSL_DowngradeRecordEvent(
            ctx_c, ssl_c, WOLFSSL_TLSV1_2,
            WOLFSSL_DOWNGRADE_VERSION_NONE, WOLFSSL_TLSV1_2,
            0, WOLFSSL_ALPN_NOT_FOUND,
            WOLFSSL_DOWNGRADE_EVENT_REJECTED,
            WOLFSSL_DOWNGRADE_REC_FLAG_ALPN_OFFERED, &rec), WOLFSSL_SUCCESS);
        ExpectIntEQ(rec.eventKind, WOLFSSL_DOWNGRADE_EVENT_REJECTED);
        ExpectIntEQ(rec.verdict, WOLFSSL_DOWNGRADE_VERDICT_NONE);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    ssl_c = NULL;
    ssl_s = NULL;
    wolfSSL_CTX_free(ctx_s);
    ctx_s = NULL;

    /* Attempt 2: retry on fresh SSL objects sharing the client CTX (and its
     * event log/floor/callback) with matching ALPN. The reused ctx_c keeps
     * its CA and I/O callbacks; test_memio_setup creates a fresh server CTX
     * and wires the new memio transport. */
    XMEMSET(&memio, 0, sizeof(memio));
    ExpectIntEQ(test_memio_setup(&memio, &ctx_c, &ctx_s2, &ssl_c2, &ssl_s2,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(wolfSSL_UseALPN(ssl_c2, (char*)alpnH2,
                    (unsigned int)XSTRLEN(alpnH2),
                    WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseALPN(ssl_s2, (char*)alpnH2,
                    (unsigned int)XSTRLEN(alpnH2),
                    WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 20, NULL), 0);

        /* Log: rejected attempt first, successful retry decision second. */
        ExpectIntEQ(wolfSSL_CTX_GetDowngradeEventCount(ctx_c), 2u);
        ExpectIntEQ(wolfSSL_CTX_GetDowngradeRecord(ctx_c, 0, &rec),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(rec.eventKind, WOLFSSL_DOWNGRADE_EVENT_REJECTED);
        ExpectIntEQ(wolfSSL_CTX_GetDowngradeRecord(ctx_c, 1, &rec),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(rec.eventKind, WOLFSSL_DOWNGRADE_EVENT_DECISION);
        ExpectIntEQ(rec.verdict, WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR);
        ExpectIntEQ(rec.downgraded, 0);
        ExpectIntEQ((int)rec.alpnMatched, 1);
        ExpectTrue(rec.connection == (void*)ssl_c2);
        ExpectIntGT(cap.calls, 1);
        ExpectIntEQ(cap.last.verdict, WOLFSSL_DOWNGRADE_VERDICT_AT_FLOOR);
    }

    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_s2);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}
