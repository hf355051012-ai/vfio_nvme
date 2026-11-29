/* NVMe/TCP ターゲットの TLS 1.3(PLAN_auth_tls.md 段階 D / E)。仕様は nvmet_tls.h。 */
#include "nvmet_tls.h"
#include "nvmet.h"
#include "uart.h"
#include "dif.h"
#include "smp.h"
/* RAM ディスクの平文を集める作業域(コア x 断片。pq_drain())*/
static uint8_t s_tls_gather[SMP_MAX_CORES][2][TLS13_PLAIN_MAX];

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* PSK は身元の版 1 / 版 0 の 2 本(tls13_nvme_psk())を、subnqn と Discovery の NQN の
 * 2 つぶん持つ。**TLS を必須にすると Discovery も TLS でしか繋げず**(TREQ も
 * required を広告する)、ホストは身元に Discovery の NQN を入れた PSK を探す
 * (Linux は `failed to add controller, error pre-shared TLS key is missing` で断る)。
 * 同じ設定鍵から導出するので、ホストは `nvme gen-tls-key --subsysnqn=<Discovery NQN>`
 * を同じ秘密で 1 本足せばよい。 */
static tls13_psk_t s_psk[4];
static unsigned    s_npsk;
static char        s_hostnqn[256];
static char        s_keylog_path[256];
static FILE       *s_keylog;
/* 鍵共有の方針(PLAN_cnsa2.md 段階 2)。0 = 既定(x25519 と ML-KEM-1024 の両方を受ける)、
 * cnsa = SHA-384 の PSK + ML-KEM-1024 だけ。 */
static unsigned    s_groups;
static int         s_cnsa;

volatile uint32_t g_nvmet_tls_corrupt;

/* 引数の中の方針の語(cnsa / mlkem / x25519)を読んで取り除く。残りの語の数を返す。
 * keylog <path> は呼び出し側が見る。 */
static unsigned take_policy(char **tok, unsigned nt, unsigned *groups, int *cnsa) {
    unsigned w = 0;
    *groups = 0;
    *cnsa = 0;
    for (unsigned i = 0; i < nt; i++) {
        if (!strcmp(tok[i], "cnsa")) *cnsa = 1;
        else if (!strcmp(tok[i], "mlkem")) *groups |= TLS13_GROUP_MLKEM1024;
        else if (!strcmp(tok[i], "x25519")) *groups |= TLS13_GROUP_X25519;
        else tok[w++] = tok[i];
    }
    return w;
}

static const char *policy_name(unsigned groups, int cnsa, int client) {
    if (cnsa) return "CNSA 2.0 専用(TLS_AES_256_GCM_SHA384 + MLKEM1024)";
    if (groups == (TLS13_GROUP_X25519 | TLS13_GROUP_MLKEM1024)) return "MLKEM1024 / x25519";
    if (groups == TLS13_GROUP_MLKEM1024) return "MLKEM1024 だけ";
    if (groups == TLS13_GROUP_X25519) return "x25519 だけ";
    return client ? "x25519(既定)" : "MLKEM1024 / x25519(既定)";
}

/* concatenation で生成した PSK(段階 H)。握手の候補は「設定した 4 本 + 生成した 1 本」。 */
static tls13_psk_t s_gen;
static int         s_gen_valid;
static tls13_psk_t s_list[5];

int nvmet_tls_enabled(void) { return s_npsk != 0; }
int nvmet_tls_possible(void) { return s_npsk != 0 || s_gen_valid; }

void nvmet_tls_set_generated(const tls13_psk_t *p) {
    /* 再認証(REPLACETLSPSK)では古い PSK を捨てて置き換える(Linux のターゲットも
     * ctrl->tls_key を差し替える)。張ってある TLS の接続は鍵を握ったまま続く。 */
    const int replaced = s_gen_valid;
    s_gen = *p;
    s_gen_valid = 1;
    uart_printf("[nvmet-tls] secure channel concatenation: 生成した PSK を%s(身元 %.70s... 要約 %.12s)\n",
                replaced ? "置き換え" : "登録", s_gen.identity,
                s_gen.identity + (s_gen.identity_len > 44u ? s_gen.identity_len - 44u : 0u));
}

/* SSLKEYLOGFILE 形式で追記する。Precision の tshark に `-o tls.keylog_file:<path>` で
 * 渡すと、こちらが出した暗号文を相手側の道具で復号して読める。
 * **IO キューごとに握手するので、複数のコアから呼ばれうる**(書き出しは
 * 冷たい経路なので 1 行ずつ fprintf するだけ。行が混ざらないよう 1 回で書く)。 */
static void keylog_write(void *arg, const char *line) {
    (void)arg;
    if (!s_keylog && s_keylog_path[0]) s_keylog = fopen(s_keylog_path, "a");
    if (!s_keylog) return;
    fprintf(s_keylog, "%s\n", line);
    fflush(s_keylog);
}

void nvmet_tls_shell(const char *args) {
    char buf[512];
    strncpy(buf, args, sizeof(buf) - 1u);
    buf[sizeof(buf) - 1u] = 0;
    char *tok[8];
    unsigned nt = 0;
    char *save = 0;
    for (char *p = strtok_r(buf, " \t\r\n", &save); p && nt < 8u; p = strtok_r(0, " \t\r\n", &save)) tok[nt++] = p;

    if (nt == 2 && !strcmp(tok[0], "corrupt")) {
        g_nvmet_tls_corrupt = (uint32_t)strtoul(tok[1], NULL, 0);
        uart_printf("nvmettls: 次に送る %u 個のレコードの暗号文を 1 ビット壊す\n", g_nvmet_tls_corrupt);
        return;
    }
    if (nt == 1 && !strcmp(tok[0], "off")) {
        crypto_wipe(s_psk, sizeof(s_psk));
        s_npsk = 0;
    } else if (nt >= 2) {
        const char *why = "";
        unsigned groups;
        int cnsa;
        nt = take_policy(tok, nt, &groups, &cnsa);
        tls13_psk_t p[4];
        if (tls13_nvme_psk(&p[0], tok[1], tok[0], NVMET_SUBNQN, &why) < 0 ||
            tls13_nvme_psk(&p[2], tok[1], tok[0], NVMET_DISCOVERY_NQN, &why) < 0) {
            crypto_wipe(p, sizeof(p));
            uart_printf("nvmettls: 鍵が使えない(%s)\n"
                        "使い方: nvmettls <hostnqn> <NVMeTLSkey-1:01|02:..:> [cnsa|mlkem|x25519] [keylog <path>] / "
                        "nvmettls off / nvmettls corrupt <N>\n", why);
            return;
        }
        if (cnsa && p[0].hash != CRYPTO_SHA384) {
            crypto_wipe(p, sizeof(p));
            uart_printf("nvmettls: cnsa には SHA-384 の鍵(NVMeTLSkey-1:02:、nvme gen-tls-key --hmac=2)が要る\n");
            return;
        }
        s_groups = groups;
        s_cnsa = cnsa;
        memcpy(s_psk, p, sizeof(p));
        crypto_wipe(p, sizeof(p));
        s_npsk = 4;
        strncpy(s_hostnqn, tok[0], sizeof(s_hostnqn) - 1u);
        s_keylog_path[0] = 0;
        if (s_keylog) {
            fclose(s_keylog);
            s_keylog = NULL;
        }
        if (nt >= 4 && !strcmp(tok[2], "keylog")) strncpy(s_keylog_path, tok[3], sizeof(s_keylog_path) - 1u);
    }
    if (!s_npsk) {
        uart_printf("nvmettls: TLS を使わない(次の接続から)\n");
    } else {
        uart_printf("nvmettls: 次の接続から TLS 1.3 を求める(ホスト %s、%s、PSK + 鍵共有 %s)\n"
                    "  身元(版 1): %s\n  鍵の書き出し: %s\n",
                    s_hostnqn, s_psk[0].hash == CRYPTO_SHA384 ? "TLS_AES_256_GCM_SHA384" : "TLS_AES_128_GCM_SHA256",
                    policy_name(s_groups, s_cnsa, 0), s_psk[0].identity, s_keylog_path[0] ? s_keylog_path : "しない");
    }
}

void nvmet_tls_start(nvmet_tls_conn_t *s) {
    unsigned n = 0;
    for (unsigned i = 0; i < s_npsk; i++) s_list[n++] = s_psk[i];
    if (s_gen_valid) s_list[n++] = s_gen;
    tls13_server_init(&s->t, s_list, n);
    s->t.groups = s_groups;
    s->t.cnsa = s_cnsa;
    s->t.keylog = keylog_write;
    s->pendlen = 0;
    s->applen = s->apphead = 0;
    s->failed = 0;
    s->rx_records = s->tx_records = s->rx_bytes = s->tx_bytes = 0;
    s->pq_head = s->pq_n = 0;
    s->pq_buf_used = 0;
    s->ptx_allow = 0;
    s->ptx_parts = 0;
}

/* 1 TCP セグメントに収まるレコードの大きさ(TLS のヘッダ・内側の種別・タグで 22 バイト)。
 *
 * **TLS のレコードは全部、短経路(tcp_send_async2)だけで送る。** 長経路(LSO)と
 * 混ぜると、ホストの kTLS がこちらのレコードを復号できなくなった(EBADMSG、
 * ホスト側に "failed to send request -74")。レコード番号が nonce になるので、
 * **封をした順にワイヤへ出ないと 1 個で全部壊れる**。平文の応答 PDU が使っている
 * 実績のある経路にそろえ、1 レコード = 1 セグメントにする。 */
static uint32_t seg_cap(const tcp_conn_t *tcp) {
    uint32_t cap = tcp->snd_mss ? (uint32_t)tcp->snd_mss : 1400u;
    if (cap > TCP_ASYNC_SHORT_SLOT_BYTES) cap = TCP_ASYNC_SHORT_SLOT_BYTES;
    /* **相手がこれまでに広告した最大の受信窓の半分でも頭打ちにする**(Linux の tcp_bound_to_half_wnd() と
     * 同じ考え方)。1 レコード = 1 セグメントは分けて送れないので、窓より大きいレコードを作ると
     * 「窓に収まるまで待つ」が永久に終わらない。SPDK の ssl ソケットは Window Scale 無しの 4KB しか
     * 広告せず、Identify の応答(4,142 バイトのレコード)で止まった(PLAN_cnsa2.md 段階 2)。 */
    const uint32_t half = tcp_peer_win_max(tcp) / 2u;
    if (half && half < cap) cap = half < 512u ? 512u : half;
    return cap;
}

static int send_raw(tcp_conn_t *tcp, const uint8_t *p, size_t n) {
    const uint32_t cap = seg_cap(tcp);
    while (n) {
        const uint32_t take = n < cap ? (uint32_t)n : cap;
        if (tcp_send_async2(tcp, p, (uint16_t)take, NULL, 0) < 0) return -1;
        p += take;
        n -= take;
    }
    return 0;
}

/* 溜めた送信(握手の応答 / KeyUpdate / alert)を吐く。 */
static int flush_pend(nvmet_tls_conn_t *s, tcp_conn_t *tcp, int handshake) {
    if (!s->pendlen) return 0;
    /* **握手中は同期送信(ACK まで待ち、自分で再送する)。** 非同期送信は
     * 「誰かがポーリングして再送を回す」前提で、握手中のイニシエータの
     * 接続ジョブはそれを回さない。実機で ClientHello が最初の 1 回でワイヤに
     * 出ず、相手が 10 秒で諦めて FIN を送ってくるまで再送されなかった
     * (ICReq が同期送信なのと同じ理由。冷たい経路なので費用は問題にならない)。 */
    if (handshake) {
        const int r = tcp_send(tcp, s->pend, (uint32_t)s->pendlen);
        const int ok = (r == (int)s->pendlen);
        s->pendlen = 0;
        return ok ? 0 : -1;
    }
    const int r = send_raw(tcp, s->pend, s->pendlen);
    s->pendlen = 0;
    return r;
}

/* 暗号文を食わせる。平文は app[applen..] へ、送るものは pend へ溜まる。 */
static int feed_raw(nvmet_tls_conn_t *s, const uint8_t *raw, size_t n) {
    size_t ol = s->pendlen;
    const uint64_t rx0 = s->t.rx.seq;
    const int rc = tls13_input(&s->t, raw, n, s->pend, sizeof(s->pend), &ol,
                               s->app, sizeof(s->app), &s->applen);
    s->pendlen = ol;
    s->rx_records += s->t.rx.seq - rx0;
    if (rc != 0) s->failed = 1;
    return rc;
}

static void log_failure(const nvmet_tls_conn_t *s) {
    if (s->t.alert_sent != 0xFF)
        uart_printf("[!] nvmet-tls: %s(alert %s を送った)\n", s->t.why ? s->t.why : "?",
                    tls13_alert_name(s->t.alert_sent));
    else if (s->t.alert_recv != 0xFF)
        uart_printf("[!] nvmet-tls: 相手が alert %s を送ってきた\n", tls13_alert_name(s->t.alert_recv));
}

int nvmet_tls_poll(nvmet_tls_conn_t *s, tcp_conn_t *tcp) {
    const tls13_state_t before = s->t.state;
    const int n = tcp_recv_no_ack(tcp, s->in, sizeof(s->in), 0u);
    if (n == 0) {
        uart_printf("[!] nvmet-tls: 握手の途中で相手が閉じた(%s)\n",
                    s->t.alert_recv != 0xFF ? tls13_alert_name(s->t.alert_recv) : "alert なし");
        return -1;
    }
    if (n < 0) return s->t.state == TLS13_ST_OPEN ? 1 : 0;
    const int rc = feed_raw(s, s->in, (size_t)n);
    if (flush_pend(s, tcp, 1) != 0) return -1;
    if (rc != 0) {
        log_failure(s);
        return -1;
    }
    if (before == TLS13_ST_WAIT_CH && s->t.state != TLS13_ST_WAIT_CH) {
        uart_printf("[nvmet-tls] ClientHello を受理(身元 %.60s...)\n", s->t.psks[s->t.psk_index].identity);
    }
    if (before != TLS13_ST_OPEN && s->t.state == TLS13_ST_OPEN) {
        uart_printf("[%s] 握手が済んだ(TLS 1.3、%s、%s%s、身元 %.8s)\n",
                    s->t.is_client ? "nvme-tls" : "nvmet-tls", tls13_suite_name(s->t.suite),
                    tls13_group_name(s->t.group), s->t.hrr ? "、HelloRetryRequest あり" : "",
                    s->t.psks[s->t.psk_index].identity);
    }
    return s->t.state == TLS13_ST_OPEN ? 1 : 0;
}

int nvmet_tls_preload(nvmet_tls_conn_t *s, tcp_conn_t *tcp, const uint8_t *buf, size_t n) {
    const int rc = feed_raw(s, buf, n);
    if (flush_pend(s, tcp, 1) != 0) return -1;
    if (rc != 0) {
        log_failure(s);
        return -1;
    }
    return s->t.state == TLS13_ST_OPEN ? 1 : 0;
}

int nvmet_tls_recv(nvmet_tls_conn_t *s, tcp_conn_t *tcp, uint8_t *dst, uint32_t max) {
    if (s->apphead == s->applen) {
        if (s->failed || s->t.state != TLS13_ST_OPEN) return -1;
        s->apphead = s->applen = 0;
        const int n = tcp_recv_no_ack(tcp, s->in, sizeof(s->in), 0u);
        if (n == 0) return -1;
        if (n < 0) return 0;
        const int rc = feed_raw(s, s->in, (size_t)n);
        flush_pend(s, tcp, 0);
        if (rc != 0) {
            log_failure(s);
            return -1;
        }
        if (s->applen == 0) return s->t.state == TLS13_ST_CLOSED ? -1 : 0;
    }
    uint32_t take = (uint32_t)(s->applen - s->apphead);
    if (take > max) take = max;
    dif_lcopy_in(dst, s->app + s->apphead, take);   /* 行き先が RAM ディスクなら PI を飛ばして(dif.h)*/
    s->apphead += take;
    s->rx_bytes += take;
    return (int)take;
}

int nvmet_tls_feed(nvmet_tls_conn_t *s, const volatile uint8_t *data, uint16_t len,
                   nvmet_tls_deliver_fn deliver, void *arg) {
    const uint8_t *p = (const uint8_t *)(uintptr_t)data;
    size_t left = len;
    while (left && !s->failed) {
        const size_t take = left < NVMET_TLS_FEED ? left : NVMET_TLS_FEED;
        s->applen = s->apphead = 0;
        if (feed_raw(s, p, take) != 0) {
            log_failure(s);
            return -1;
        }
        p += take;
        left -= take;
        /* **タグの検証が通った平文だけ**がここに来る(tls13_input はレコード単位で
         * 検証してから平文を出す)。名前空間へ書くのはこの先のパーサ。 */
        for (size_t off = 0; off < s->applen;) {
            const size_t n = (s->applen - off) < 65535u ? (s->applen - off) : 65535u;
            deliver(arg, (const volatile uint8_t *)(s->app + off), (uint16_t)n);
            off += n;
        }
        s->rx_bytes += s->applen;
        s->applen = 0;
    }
    return s->failed ? -1 : 0;
}

void nvmet_tls_drain(nvmet_tls_conn_t *s, nvmet_tls_deliver_fn deliver, void *arg) {
    while (s->apphead < s->applen) {
        const size_t n = (s->applen - s->apphead) < 65535u ? (s->applen - s->apphead) : 65535u;
        deliver(arg, (const volatile uint8_t *)(s->app + s->apphead), (uint16_t)n);
        s->apphead += n;
        s->rx_bytes += n;
    }
    s->apphead = s->applen = 0;
}

int nvmet_tls_send_room_ok(const nvmet_tls_conn_t *s, const tcp_conn_t *tcp, uint32_t plain) {
    (void)s;
    if (tcp_unacked_bytes(tcp) == 0u) return 1;
    uint32_t chunk = seg_cap(tcp) - (5u + 1u + 16u);
    if (chunk > TLS13_PLAIN_MAX) chunk = TLS13_PLAIN_MAX;
    const uint32_t recs  = (plain + chunk - 1u) / chunk;
    const uint32_t bytes = plain + recs * (5u + 1u + 16u);
    unsigned cap;
    const unsigned freeslots = tcp_send_short_free(tcp, &cap);
    const uint32_t want_slots = recs < cap / 2u ? recs : cap / 2u;
    if (freeslots < want_slots) return 0;
    uint32_t usable;
    const uint32_t room = tcp_send_room(tcp, &usable);
    const uint32_t want = bytes < usable / 2u ? bytes : usable / 2u;
    return room >= want;
}

/* ---- 送り残しの待ち行列(nvmet_tls_conn_t.pq)---- */
/* 断片を待ち行列の後ろへ積む。copy=1 なら pq_buf へ写す(呼び出し側の領域がすぐ書き換わる場合)。 */
static int pq_push(nvmet_tls_conn_t *s, const uint8_t *p, uint32_t len, int copy) {
    if (len == 0u) return 0;
    if (s->pq_n >= NVMET_TLS_PQ_N) return -1;
    if (copy) {
        if ((uint32_t)s->pq_buf_used + len > NVMET_TLS_PQ_BUF) return -1;
        dif_lcopy_out(&s->pq_buf[s->pq_buf_used], p, len);
        p = &s->pq_buf[s->pq_buf_used];
        s->pq_buf_used = (uint16_t)(s->pq_buf_used + len);
    }
    const unsigned i = (s->pq_head + s->pq_n) % NVMET_TLS_PQ_N;
    s->pq[i].p = p;
    s->pq[i].len = len;
    s->pq_n++;
    return 0;
}

/* rl バイトのレコード(= 1 セグメント)を、いま待たずに送れるか。未確認が無ければ常に送る
 * (送らないと誰も ACK を待たずに止まる。nvmet_tls_send_room_ok() と同じ)。 */
static int can_send_now(const tcp_conn_t *tcp, uint32_t rl) {
    if (tcp_unacked_bytes(tcp) == 0u) return 1;
    if (tcp_send_short_free(tcp, NULL) == 0u) return 0;
    return tcp_send_room(tcp, NULL) >= rl;
}

/* 待ち行列の頭から、1 レコード(最大 2 断片)ずつ封をして送る。allow=1 なら、次のレコードが窓に
 * 収まらないところで止める。戻り値: 0=送り切った、1=まだ残る、-1=失敗。 */
static int pq_drain(nvmet_tls_conn_t *s, tcp_conn_t *tcp, int allow) {
    uint32_t chunk = seg_cap(tcp) - (5u + 1u + 16u);
    if (chunk > TLS13_PLAIN_MAX) chunk = TLS13_PLAIN_MAX;
    while (s->pq_n) {
        const unsigned i0 = s->pq_head, i1 = (s->pq_head + 1u) % NVMET_TLS_PQ_N;
        const uint8_t *q[2] = { NULL, NULL };
        uint32_t ql[2] = { 0, 0 };
        unsigned nq = 1;
        ql[0] = s->pq[i0].len < chunk ? s->pq[i0].len : chunk;
        q[0] = s->pq[i0].p;
        uint32_t take = ql[0];
        if (ql[0] == s->pq[i0].len && s->pq_n > 1u && take < chunk) {
            ql[1] = s->pq[i1].len < chunk - take ? s->pq[i1].len : chunk - take;
            q[1] = s->pq[i1].p;
            take += ql[1];
            nq = 2;
        }
        const uint16_t rl_want = (uint16_t)(5u + take + 1u + 16u);
        if (allow && !can_send_now(tcp, rl_want)) {
            s->ptx_parts++;
            return 1;
        }
        /* RAM ディスク(1 ブロック 520 バイト、データだけを数えた位置。dif.h)の断片は、PI を飛ばして
         * 平文を集めてから封をする(暗号化はポインタを直に読むため)。 */
        for (unsigned k = 0; k < nq; k++) {
            if (q[k] && dif_region_of(q[k])) {
                uint8_t *g = s_tls_gather[smp_core_index() % SMP_MAX_CORES][k];
                dif_lcopy_out(g, q[k], ql[k]);
                q[k] = g;
            }
        }
        /* **暗号化の出力を TCP の再送スロットへ直接書く**(段階 G)。平文をレコード用
         * バッファへ写す 1 回と、レコードをスロットへ写す 1 回が無くなる。 */
        uint8_t *slot = g_nvmet_tls_corrupt ? NULL : tcp_send_async_reserve(tcp, rl_want);
        if (slot) {
            const size_t rl = tls13_seal2(&s->t, q[0], ql[0], q[1], ql[1], slot);
            if (rl != rl_want || tcp_send_async_commit(tcp, (uint16_t)rl) < 0) {
                s->failed = 1;
                return -1;
            }
        } else {
            /* 予約できない(検証用に壊す / 大きすぎる)ときは従来どおりレコード用バッファで */
            const size_t rl = tls13_seal2(&s->t, q[0], ql[0], q[1], ql[1], s->rec);
            if (g_nvmet_tls_corrupt) {   /* 検証用: 暗号文を 1 ビット壊す(相手が bad_record_mac で切るか)*/
                g_nvmet_tls_corrupt--;
                s->rec[rl - 1] ^= 0x01;
                uart_printf("[nvmet-tls] 検証用にレコード 1 個の暗号文を壊して送る\n");
            }
            if (tcp_send_async2(tcp, s->rec, (uint16_t)rl, NULL, 0) < 0) {
                s->failed = 1;
                return -1;
            }
        }
        s->tx_records++;
        s->tx_bytes += take;
        for (unsigned k = 0; k < nq; k++) {
            const unsigned ik = (s->pq_head) % NVMET_TLS_PQ_N;
            s->pq[ik].p += ql[k];
            s->pq[ik].len -= ql[k];
            if (s->pq[ik].len == 0u) {
                s->pq_head = (uint8_t)((s->pq_head + 1u) % NVMET_TLS_PQ_N);
                s->pq_n--;
            }
        }
    }
    s->pq_head = 0;
    s->pq_buf_used = 0;
    return 0;
}

static int tls_send(nvmet_tls_conn_t *s, tcp_conn_t *tcp, const void *p1, uint32_t l1,
                    const void *p2, uint32_t l2, int stable) {
    if (s->failed || s->t.state != TLS13_ST_OPEN) return -1;
    if (flush_pend(s, tcp, 0) != 0) return -1;   /* **受信中に生まれた送信を先に**(順序を崩さない)*/
    const uint8_t *b1 = (const uint8_t *)p1, *b2 = (const uint8_t *)p2;
    if (s->pq_n) {
        /* **送り残しがあれば後ろへ積む**(先に封をしたものから順にワイヤへ出す)。積めなければ
         * 送り残しをその場で送り切ってから、下の普通の経路で送る。 */
        const uint8_t n0 = s->pq_n;
        const uint16_t u0 = s->pq_buf_used;
        if (pq_push(s, b1, l1, 1) == 0 && pq_push(s, b2, l2, !stable) == 0)
            return pq_drain(s, tcp, s->ptx_allow) < 0 ? -1 : 0;
        s->pq_n = n0;                    /* 積みかけを戻す */
        s->pq_buf_used = u0;
        if (pq_drain(s, tcp, 0) != 0) return -1;
    }
    /* 待ち行列は空。断片は写さずに指したまま積み、送る。 */
    (void)pq_push(s, b1, l1, 0);
    (void)pq_push(s, b2, l2, 0);
    const int r = pq_drain(s, tcp, stable && s->ptx_allow);
    if (r != 1) return r;
    /* 途中で止めた。**p1 は呼び出し側の作業域なので、残っていれば写す**(p2 は stable なので指したままでよい)。 */
    for (unsigned k = 0; k < s->pq_n; k++) {
        const unsigned ik = (s->pq_head + k) % NVMET_TLS_PQ_N;
        if (s->pq[ik].p >= b1 && s->pq[ik].p < b1 + l1) {
            const uint32_t len = s->pq[ik].len;
            if ((uint32_t)s->pq_buf_used + len > NVMET_TLS_PQ_BUF) return pq_drain(s, tcp, 0);
            dif_lcopy_out(&s->pq_buf[s->pq_buf_used], s->pq[ik].p, len);
            s->pq[ik].p = &s->pq_buf[s->pq_buf_used];
            s->pq_buf_used = (uint16_t)(s->pq_buf_used + len);
        }
    }
    return 0;
}

int nvmet_tls_send(nvmet_tls_conn_t *s, tcp_conn_t *tcp, const void *p1, uint32_t l1,
                   const void *p2, uint32_t l2) {
    return tls_send(s, tcp, p1, l1, p2, l2, 0);
}

int nvmet_tls_send_stable(nvmet_tls_conn_t *s, tcp_conn_t *tcp, const void *p1, uint32_t l1,
                          const void *p2, uint32_t l2) {
    return tls_send(s, tcp, p1, l1, p2, l2, 1);
}

int nvmet_tls_tx_continue(nvmet_tls_conn_t *s, tcp_conn_t *tcp, int allow) {
    if (!s->pq_n) return 0;
    if (s->failed || s->t.state != TLS13_ST_OPEN) return -1;
    if (flush_pend(s, tcp, 0) != 0) return -1;
    return pq_drain(s, tcp, allow);
}

/* ---- 段階 F: イニシエータ側 ---- */
static char  s_cli_key[256];
static char  s_cli_keylog_path[256];
static FILE *s_cli_keylog;
static unsigned s_cli_groups;
static int   s_cli_cnsa;
static int   s_cli_id0;   /* 身元の版 0(NVMe0Rhh host sub)で名乗る。SPDK のターゲットは版 0 しか引かない */

static void cli_keylog_write(void *arg, const char *line) {
    (void)arg;
    if (!s_cli_keylog && s_cli_keylog_path[0]) s_cli_keylog = fopen(s_cli_keylog_path, "a");
    if (!s_cli_keylog) return;
    fprintf(s_cli_keylog, "%s\n", line);
    fflush(s_cli_keylog);
}

int nvme_tls_client_enabled(void) { return s_cli_key[0] != 0; }

void nvme_tls_client_shell(const char *args) {
    char buf[512];
    strncpy(buf, args, sizeof(buf) - 1u);
    buf[sizeof(buf) - 1u] = 0;
    char *tok[8];
    unsigned nt = 0;
    char *save = 0;
    for (char *p = strtok_r(buf, " \t\r\n", &save); p && nt < 8u; p = strtok_r(0, " \t\r\n", &save)) tok[nt++] = p;
    unsigned groups;
    int cnsa;
    nt = take_policy(tok, nt, &groups, &cnsa);
    int id0 = 0;
    {
        unsigned w = 0;
        for (unsigned i = 0; i < nt; i++) {
            if (!strcmp(tok[i], "id0")) id0 = 1;
            else tok[w++] = tok[i];
        }
        nt = w;
    }
    if (nt == 1 && !strcmp(tok[0], "off")) {
        crypto_wipe(s_cli_key, sizeof(s_cli_key));
    } else if (nt >= 1) {
        /* 形式だけ先に確かめる(身元は接続先の subnqn で決まるので、ここでは仮の NQN)*/
        tls13_psk_t p[2];
        const char *why = "";
        if (tls13_nvme_psk(p, tok[0], "nqn.check", "nqn.check", &why) < 0) {
            uart_printf("nvmetls: 鍵が使えない(%s)\n"
                        "使い方: nvmetls <NVMeTLSkey-1:01|02:..:> [cnsa|mlkem|x25519] [id0] [keylog <path>] / nvmetls off\n", why);
            return;
        }
        if (cnsa && p[0].hash != CRYPTO_SHA384) {
            crypto_wipe(p, sizeof(p));
            uart_printf("nvmetls: cnsa には SHA-384 の鍵(NVMeTLSkey-1:02:)が要る\n");
            return;
        }
        crypto_wipe(p, sizeof(p));
        s_cli_groups = groups;
        s_cli_cnsa = cnsa;
        s_cli_id0 = id0;
        strncpy(s_cli_key, tok[0], sizeof(s_cli_key) - 1u);
        s_cli_keylog_path[0] = 0;
        if (s_cli_keylog) {
            fclose(s_cli_keylog);
            s_cli_keylog = NULL;
        }
        if (nt >= 3 && !strcmp(tok[1], "keylog")) strncpy(s_cli_keylog_path, tok[2], sizeof(s_cli_keylog_path) - 1u);
    }
    if (s_cli_key[0])
        uart_printf("nvmetls: 内蔵イニシエータは `tcpbench ... tls` で TLS 1.3 を使う(鍵共有 %s、身元の版 %d、鍵の書き出し: %s)\n",
                    policy_name(s_cli_groups, s_cli_cnsa, 1), s_cli_id0 ? 0 : 1,
                    s_cli_keylog_path[0] ? s_cli_keylog_path : "しない");
    else
        uart_printf("nvmetls: イニシエータの TLS の鍵なし\n");
}

int nvme_tls_client_start(nvmet_tls_conn_t *s, tcp_conn_t *tcp, const char *hostnqn, const char *subnqn) {
    tls13_psk_t p[2];
    const char *why = "";
    if (!s_cli_key[0] || tls13_nvme_psk(p, s_cli_key, hostnqn, subnqn, &why) < 0) {
        uart_printf("[!] nvme-tls: 鍵が無い / 使えない(%s)\n", why);
        return -1;
    }
    s->cpsk = p[s_cli_id0 ? 1 : 0];   /* 身元の版 1(nvme gen-tls-key --identity=1 と同じ)。id0 なら版 0 */
    crypto_wipe(p, sizeof(p));
    tls13_client_init(&s->t, &s->cpsk);
    s->t.groups = s_cli_groups;
    s->t.cnsa = s_cli_cnsa;
    s->t.keylog = cli_keylog_write;
    s->pendlen = 0;
    s->applen = s->apphead = 0;
    s->failed = 0;
    s->rx_records = s->tx_records = s->rx_bytes = s->tx_bytes = 0;
    s->pq_head = s->pq_n = 0;
    s->pq_buf_used = 0;
    s->ptx_allow = 0;
    s->ptx_parts = 0;
    const size_t n = tls13_client_hello(&s->t, s->pend, sizeof(s->pend));
    if (!n) {
        uart_printf("[!] nvme-tls: ClientHello を組めない(%s)\n", s->t.why ? s->t.why : "?");
        return -1;
    }
    s->pendlen = n;
    uart_printf("[nvme-tls] ClientHello を送る(身元 %.60s...)\n", s->cpsk.identity);
    return flush_pend(s, tcp, 1);
}

void nvmet_tls_close(nvmet_tls_conn_t *s, tcp_conn_t *tcp) {
    if (tcp->state == TCP_ESTABLISHED || tcp->state == TCP_CLOSE_WAIT) {
        flush_pend(s, tcp, 0);
        if (!s->failed && s->t.state == TLS13_ST_OPEN && s->pq_n) (void)pq_drain(s, tcp, 0);
        if (!s->failed && s->t.state == TLS13_ST_OPEN) {
            const size_t n = tls13_close(&s->t, s->rec);
            if (n) send_raw(tcp, s->rec, n);
        }
    }
    crypto_wipe(&s->t, sizeof(s->t));
    s->applen = s->apphead = s->pendlen = 0;
    s->pq_head = s->pq_n = 0;      /* 送り残しは捨てる(閉じた接続へは送れない)*/
    s->pq_buf_used = 0;
}
