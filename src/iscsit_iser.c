/* iSER ターゲット(RFC 7145)。PLAN_iscsi.md 段階 I。
 *
 * 形式と手順は Linux の drivers/infiniband/ulp/isert/ib_isert.c(ターゲット)と
 * drivers/infiniband/ulp/iser/(イニシエータ)、include/scsi/iser.h から写した。
 *
 *   - RDMA CM: SERVICE_ID は TCP と同じ (RDMA_PS_TCP << 16) + 3260。REQ / REP の private data は
 *     iser_cm_hdr(4 バイト。flags の 0x80 = ZBVA を使わない、0x40 = SEND_WITH_INVALIDATE を使わない)。
 *   - SEND の中身: iSER ヘッダ 28 バイト(flags、write_stag / write_va、read_stag / read_va)+ BHS 48 +
 *     データ。flags の上位 4 ビット 0x10 = iSCSI の制御 PDU、0x08 = write_stag が有効、0x04 = read_stag が有効。
 *   - 読み出し: SCSI のデータをこちらから RDMA_WRITE で (read_stag, read_va) へ書き、続けて SCSI Response を
 *     SEND する(SQ は投稿順なので、相手にはデータの後に応答が届く)。
 *   - 書き込み: 即時データ(ImmediateData)は SEND に載って来る。残りはこちらから RDMA_READ で
 *     (write_stag, write_va) から引く。**write_va は即時データのぶん既に進めてある**(Linux の
 *     iser_prepare_write_cmd())。読み終えてから SCSI Response を SEND する。
 *   - **イニシエータの受信バッファは Full Feature Phase では 28 + 48 + 128 バイトしかない**
 *     (ISER_RX_PAYLOAD_SIZE)。応答のデータ(センス、NOP-In)は 128 バイト以内にする。
 *     ログインの応答だけは 8192 バイトまで受けられる(ISER_RX_LOGIN_SIZE)。
 *   - ダイジェストは使わない(RDMA の CRC が守る)。HeaderDigest / DataDigest は None だけ受ける。 */
#include "iscsit_iser.h"
#include "iscsit.h"
#include "iscsi.h"
#include "iscsi_text.h"
#include "scsi.h"
#include "dif.h"
#include "rdma_cm.h"
#include "mlx5_qp.h"
#include "ib_mad.h"
#include "net.h"
#include "netif.h"
#include "job.h"
#include "timer.h"
#include "uart.h"
#include "cache.h"
#include "smp.h"
#include <string.h>

#define ISER_HDR_LEN      28u
#define ISER_F_CTRL       0x10u
#define ISER_F_WSV        0x08u
#define ISER_F_RSV        0x04u
#define ISER_ZBVA_NOT_USED      0x80u
#define ISER_SEND_W_INV_NOT_USED 0x40u

#define ISERT_TRDSL       8192u                 /* TargetRecvDataSegmentLength(LIO の既定と同じ)*/
#define ISERT_RX_SLOTS    160u                  /* 窓 128 + NOP / TMF / Logout の余裕 */
#define ISERT_RX_BYTES    8576u                 /* 28 + 48 + 8192 を 64 バイト単位へ */
#define ISERT_TASKS       192u
#define ISERT_TX_BYTES    256u                  /* 28 + 48 + センス(2 + 18)に余裕 */
#define ISERT_SQ_RING     512u
#define ISERT_QP_INDEX    6u                    /* rcqp[]: 0〜4 = NVMe-oF RDMA、7 = rshort */
#define ISERT_WINDOW      128u                  /* MaxCmdSN = ExpCmdSN + 127 */
#define ISERT_INI_RX_DATA 128u                  /* イニシエータの受信バッファのデータ部 */
#define ISERT_LINGER_MS   2000u

#define CM_DREP_ATTR_ID   0x0016u
#define IB_CM_CLASS_VERSION 2u

enum { SQ_SEND_FREE = 1, SQ_SEND_LOGIN, SQ_WRITE, SQ_READ };
enum { ST_IDLE = 0, ST_CM_WAIT, ST_RUN, ST_HCA_WAIT };   /* ST_HCA_WAIT: HCA の作り直しの後、古い CM ジョブの終わりを待つ(R5)*/

#define ISERT_HOLD_MAX    16u                   /* CmdSN の先回りを保留する数(受信スロットごと持つ)*/

typedef struct {
    uint8_t  in_use;
    uint8_t  aborted;         /* TMF で捨てた(応答を出さない)*/
    uint8_t  verify;
    uint8_t  issued;          /* RDMA_READ を出した(未発行なら rra_pend に居る)*/
    uint8_t  tmf_waited;      /* 待っている TMF の応答の数に入れた */
    uint32_t itt, edtl, total;
    uint8_t *wdata;          /* 書き込みの先頭(終わったら保護情報を付ける)*/
    uint8_t  sig1;           /* 署名 mkey を借りている(SIG_IDX / SIG_MAP / SIG_SENT。0 = 無し)*/
    uint8_t  rcheck;         /* 読み出しを HCA に照合させる(完了を待って応答する)*/
    uint8_t *rdata;          /* 読み出しの元(データだけを数えた位置)と長さ・相手の場所(rw_pend で待つ間)*/
    uint32_t rn, rstag;
    uint64_t rva;
    uint8_t  lun8[8];
    uint8_t  tx[ISERT_TX_BYTES] __attribute__((aligned(64)));
    uint8_t  buf[4096] __attribute__((aligned(64)));   /* INQUIRY などの応答 */
} isert_task_t;

typedef struct {
    int           started;
    int           st;
    mlx5_dev_t   *dev;
    const char   *self_label;
    uint8_t       peer_mac[6];
    rdma_cm_ctx_t cm;
    job_t        *job;
    iscsi_tgt_pref_t pref;
    /* ---- 受信 ---- */
    uint32_t      rq_head, rq_tail;
    uint16_t      rq_order[ISERT_RX_SLOTS];
    /* ---- 送信(SQ の完了は投稿順に返る)---- */
    uint32_t      sq_head, sq_tail;
    struct { uint8_t op; uint16_t task; } sq[ISERT_SQ_RING];
    uint32_t      rra_inflight, rra_max;
    uint16_t      rra_pend[ISERT_TASKS];
    uint32_t      rra_pend_head, rra_pend_tail;
    uint16_t      rw_pend[ISERT_TASKS];   /* 署名 mkey の空きを待つ読み出し(RDMA_WRITE)*/
    uint32_t      rw_pend_head, rw_pend_tail;
    struct { uint64_t va; uint32_t stag, len; uint8_t *dst; } rd[ISERT_TASKS];
    /* ---- セッション ---- */
    uint8_t       ffp, login_started, logged_out, login_failed;
    volatile uint8_t hca_reset;   /* HCA を作り直した(R5)。次の周回で接続を捨てて待ち受けに戻る */
    uint8_t       isid[6];
    uint16_t      tsih, tsih_next, cid;
    uint32_t      stat_sn, exp_cmd_sn;
    iscsi_neg_t   neg;
    iscsi_login_state_t lst;
    uint32_t      text_len;
    uint8_t       text[16384];
    uint8_t       login_busy;
    uint64_t      t_logout;
    /* ---- CmdSN の先回りの保留(受信スロットを投稿し直さずに持つ。iscsit.c と同じ規則)---- */
    uint8_t       hold_n;
    struct { uint8_t used, phantom; uint16_t slot; uint32_t sn, len; } hold[ISERT_HOLD_MAX];
    uint16_t      cur_slot;        /* 処理中の受信スロット */
    uint8_t       cur_held;        /* 処理中のメッセージを保留した(投稿し直さない)*/
    /* ---- TMF の応答待ち(捨てた書き込みの RDMA_READ が終わってから応答する)---- */
    uint8_t       tmf_pend, tmf_cold;
    uint32_t      tmf_wait, tmf_itt;
    /* ---- 他のセッションからの頼み(iscsit_iser_xreset())と Unit Attention ---- */
    volatile uint32_t xreq;
    volatile uint16_t xreq_ua;
    volatile uint8_t  xcold;
    scsi_ua_t     ua;
    /* ---- 統計 ---- */
    uint32_t      logins, logouts, rejects, check_cond, tmf, nop, cqe_err, disconnects;
    uint64_t      cmds, reads, writes, bytes_read, bytes_written;
    isert_task_t  task[ISERT_TASKS];
    uint8_t       login_tx[ISER_HDR_LEN + ISCSI_BHS_LEN + ISCSI_LOGIN_MAX_DSL] __attribute__((aligned(64)));
    uint8_t       rx[ISERT_RX_SLOTS][ISERT_RX_BYTES] __attribute__((aligned(64)));
} isert_t;

/* PF ごとに 1 つ(2 ポートで受けるとき両方を使う)。関数はどれも「いま扱っている実体」
 * s_cur を通して触る(`s_i` はその参照)。**s_cur はスレッド(= コア)ごと**なので、
 * 2 つの PF を別々のコアで同時に回しても混ざらない。ジョブの入口と公開関数で差し替える。 */
#define ISERT_INSTANCES 2u
static isert_t s_iser[ISERT_INSTANCES];
static __thread isert_t *s_cur = &s_iser[0];
#define s_i (*s_cur)

/* ---------------------------------------------------------------- 送信 */

/* 署名つきの RDMA は 1 回で 8 WQEBB を余分に使う(mlx5_qp_post_rdma_sig())ので、その分も数える。 */
static uint32_t s_sig_wqebb;
/* task.sig1 の中身: 署名 mkey の添字 + 1(下位 5 ビット)| SIG_MAP = 読み替えだけ(PI は CPU)|
 * SIG_SENT = 応答を先に積んだ。RAM ディスクは 1 ブロック 520 バイトなので、RDMA は必ず署名 mkey を通す。 */
#define SIG_IDX(v) ((int)((v) & 0x1Fu) - 1)
#define SIG_MAP  0x40u
#define SIG_SENT 0x80u
static int sq_room(void) { return (s_i.sq_tail - s_i.sq_head) + s_sig_wqebb + 4u < ISERT_SQ_RING; }
static int post_rx(unsigned slot);

static void sq_push(uint8_t op, unsigned task)
{
    s_i.sq[s_i.sq_tail % ISERT_SQ_RING].op = op;
    s_i.sq[s_i.sq_tail % ISERT_SQ_RING].task = (uint16_t)task;
    s_i.sq_tail++;
}

static int task_alloc(void)
{
    for (unsigned i = 0; i < ISERT_TASKS; i++) {
        if (!s_i.task[i].in_use) {
            s_i.task[i].in_use = 1;
            s_i.task[i].aborted = 0;
            s_i.task[i].verify = 0;
            s_i.task[i].issued = 0;
            s_i.task[i].tmf_waited = 0;
            return (int)i;
        }
    }
    return -1;
}

static void fill_sn(uint8_t *bhs, int advance)
{
    iscsi_put32(&bhs[ISCSI_OFF_CMDSN], advance ? s_i.stat_sn++ : s_i.stat_sn);
    iscsi_put32(&bhs[ISCSI_OFF_EXPSTATSN], s_i.exp_cmd_sn);
    iscsi_put32(&bhs[ISCSI_OFF_MAXCMDSN], s_i.exp_cmd_sn + ISERT_WINDOW - 1u);
}

/* タスクの tx に組み立てた PDU(iSER ヘッダ + BHS + data)を SEND する。完了でタスクを返す。 */
static int send_task_pdu(unsigned ti, const uint8_t *bhs, const uint8_t *data, uint32_t dlen)
{
    isert_task_t *t = &s_i.task[ti];
    if (dlen > ISERT_INI_RX_DATA) dlen = ISERT_INI_RX_DATA;   /* 相手の受信バッファに収める */
    memset(t->tx, 0, ISER_HDR_LEN);
    t->tx[0] = ISER_F_CTRL;
    memcpy(&t->tx[ISER_HDR_LEN], bhs, ISCSI_BHS_LEN);
    iscsi_put24(&t->tx[ISER_HDR_LEN + ISCSI_OFF_DSL], dlen);
    const uint32_t pad = (4u - (dlen & 3u)) & 3u;
    if (dlen) memcpy(&t->tx[ISER_HDR_LEN + ISCSI_BHS_LEN], data, dlen);
    if (pad) memset(&t->tx[ISER_HDR_LEN + ISCSI_BHS_LEN + dlen], 0, pad);
    if (mlx5_qp_post_send(s_i.dev, &s_i.cm.rc_qp, t->tx, ISER_HDR_LEN + ISCSI_BHS_LEN + dlen + pad) != 0) {
        t->in_use = 0;
        return -1;
    }
    sq_push(SQ_SEND_FREE, ti);
    return 0;
}

/* タスクを持たない応答(NOP-In / Logout / TMF / Reject)。送信のためにタスクを 1 つ借りる。 */
static int send_pdu(const uint8_t *bhs, const uint8_t *data, uint32_t dlen)
{
    const int ti = task_alloc();
    if (ti < 0) return -1;
    return send_task_pdu((unsigned)ti, bhs, data, dlen);
}

/* Reject(11.17)。データは断った PDU のヘッダ全体 = BHS + AHS(11.17.4)。受信バッファでは BHS の直後に
 * AHS が続いているので、その長さまで渡す(相手の受信バッファに合わせて 128 バイトで切られる)。 */
static int send_reject(uint8_t reason, const uint8_t *bad_bhs)
{
    uint8_t bhs[ISCSI_BHS_LEN] = {0};
    bhs[0] = ISCSI_OP_REJECT;
    bhs[1] = 0x80;
    bhs[2] = reason;
    iscsi_put32(&bhs[ISCSI_OFF_ITT], ISCSI_RSVD_TAG);
    fill_sn(bhs, 1);
    s_i.rejects++;
    return send_pdu(bhs, bad_bhs, ISCSI_BHS_LEN + (uint32_t)bad_bhs[ISCSI_OFF_AHSLEN] * 4u);
}

/* 断ったコマンドの CmdSN は受け取ったことにしない(RFC 7143 7.2。iscsit.c の send_reject_cmd() と同じ)。 */
static int send_reject_cmd(uint8_t reason, const uint8_t *b)
{
    if (!(b[0] & ISCSI_OP_IMMEDIATE)) {
        const uint32_t sn = iscsi_be32(&b[ISCSI_OFF_CMDSN]);
        if (sn + 1u == s_i.exp_cmd_sn) s_i.exp_cmd_sn = sn;
    }
    return send_reject(reason, b);
}

static void residual(uint32_t edtl, uint32_t actual, uint8_t *flags, uint32_t *resid)
{
    *flags = 0;
    *resid = 0;
    if (edtl > actual) { *flags = ISCSI_RSP_FLAG_U; *resid = edtl - actual; }
    else if (edtl < actual) { *flags = ISCSI_RSP_FLAG_O; *resid = actual - edtl; }
}

/* SCSI Response(GOOD、residual 付き)をタスクの tx から送る。 */
static int send_good(unsigned ti, uint32_t edtl, uint32_t actual)
{
    isert_task_t *t = &s_i.task[ti];
    uint8_t bhs[ISCSI_BHS_LEN] = {0};
    uint8_t rf;
    uint32_t resid;
    residual(edtl, actual, &rf, &resid);
    bhs[0] = ISCSI_OP_SCSI_RSP;
    bhs[1] = (uint8_t)(0x80 | rf);
    bhs[ISCSI_RSP_OFF_STATUS] = SCSI_STATUS_GOOD;
    iscsi_put32(&bhs[ISCSI_OFF_ITT], t->itt);
    fill_sn(bhs, 1);
    iscsi_put32(&bhs[ISCSI_RSP_OFF_RESID], resid);
    return send_task_pdu(ti, bhs, NULL, 0);
}

static int send_check(unsigned ti, uint8_t key, uint8_t asc, uint8_t ascq, uint8_t rflags, uint32_t resid)
{
    isert_task_t *t = &s_i.task[ti];
    uint8_t bhs[ISCSI_BHS_LEN] = {0};
    bhs[0] = ISCSI_OP_SCSI_RSP;
    bhs[1] = (uint8_t)(0x80 | rflags);
    bhs[ISCSI_RSP_OFF_STATUS] = SCSI_STATUS_CHECK_CONDITION;
    iscsi_put32(&bhs[ISCSI_OFF_ITT], t->itt);
    fill_sn(bhs, 1);
    iscsi_put32(&bhs[ISCSI_RSP_OFF_RESID], resid);
    uint8_t d[2 + 18] = {0};
    iscsi_put16(d, 18);
    d[2 + 0] = 0x70;
    d[2 + 2] = key;
    d[2 + 7] = 10;
    d[2 + 12] = asc;
    d[2 + 13] = ascq;
    s_i.check_cond++;
    return send_task_pdu(ti, bhs, d, sizeof(d));
}

/* ---------------------------------------------------------------- Login */

static int send_login_rsp(uint8_t flags, uint16_t status, uint32_t itt, const uint8_t *data, uint32_t dlen)
{
    uint8_t *b = &s_i.login_tx[ISER_HDR_LEN];
    memset(s_i.login_tx, 0, ISER_HDR_LEN + ISCSI_BHS_LEN);
    s_i.login_tx[0] = ISER_F_CTRL;
    b[0] = ISCSI_OP_LOGIN_RSP;
    b[1] = flags;
    memcpy(&b[ISCSI_LOGIN_OFF_ISID], s_i.isid, 6);
    iscsi_put16(&b[ISCSI_LOGIN_OFF_TSIH], s_i.tsih);
    iscsi_put32(&b[ISCSI_OFF_ITT], itt);
    fill_sn(b, 1);
    b[ISCSI_LOGIN_OFF_STATUS] = (uint8_t)(status >> 8);
    b[ISCSI_LOGIN_OFF_STATUS + 1] = (uint8_t)status;
    iscsi_put24(&b[ISCSI_OFF_DSL], dlen);
    const uint32_t pad = (4u - (dlen & 3u)) & 3u;
    if (dlen) memcpy(&b[ISCSI_BHS_LEN], data, dlen);
    if (pad) memset(&b[ISCSI_BHS_LEN + dlen], 0, pad);
    if (mlx5_qp_post_send(s_i.dev, &s_i.cm.rc_qp, s_i.login_tx, ISER_HDR_LEN + ISCSI_BHS_LEN + dlen + pad) != 0)
        return -1;
    s_i.login_busy = 1;
    sq_push(SQ_SEND_LOGIN, 0);
    return 0;
}

/* ログインを断る。**Login reject の後に接続を閉じ、ログインの状態を戻す**(RFC 7143 11.13.5:
 * 状態クラス 0 以外の応答の後、ターゲットは接続を閉じる)。応答の SEND の完了(SQ_SEND_LOGIN)で
 * 切断して conn_down() が状態を戻す。完了が来ないときは logged_out の時間切れで閉じる。
 * それまでに届いた PDU は捨てる(login_failed)。 */
static int login_fail(uint16_t status, uint32_t itt, uint8_t csg, const char *why)
{
    uart_printf("[iser] Login を断る(0x%04x): %s\n", status, why);
    s_i.login_failed = 1;
    s_i.logged_out = 1;
    s_i.t_logout = timer_now();
    return send_login_rsp((uint8_t)(csg << 2), status, itt, NULL, 0);
}

static int login_rx(const uint8_t *b, const uint8_t *data, uint32_t dlen)
{
    const uint8_t fl = b[1];
    const int T = (fl & ISCSI_LOGIN_T) != 0, C = (fl & ISCSI_LOGIN_C) != 0;
    const uint8_t csg = (uint8_t)((fl >> 2) & 3u), nsg = (uint8_t)(fl & 3u);
    const uint32_t itt = iscsi_be32(&b[ISCSI_OFF_ITT]);
    if (!s_i.login_started) {
        s_i.login_started = 1;
        memcpy(s_i.isid, &b[ISCSI_LOGIN_OFF_ISID], 6);
        s_i.tsih = 0;
        s_i.cid = iscsi_be16(&b[ISCSI_LOGIN_OFF_CID]);
        s_i.exp_cmd_sn = iscsi_be32(&b[ISCSI_OFF_CMDSN]);
        s_i.stat_sn = (uint32_t)timer_now() * 2654435761u;
        iscsi_neg_init(&s_i.neg);
        if (b[3] > 0) return login_fail(ISCSI_LS_NO_VERSION, itt, csg, "VersionMin > 0");
        if (iscsi_be16(&b[ISCSI_LOGIN_OFF_TSIH]) != 0)
            return login_fail(ISCSI_LS_NO_SESSION, itt, csg, "接続の追加(TSIH != 0)は扱わない");
    }
    /* C と T / 段の後戻り / ISID・TSIH・CID・ITT の変化(iscsit.c と同じ検査)。 */
    const char *why;
    const uint16_t ls = iscsi_login_check(&s_i.lst, b, &why);
    if (ls) return login_fail(ls, itt, csg, why);
    if (s_i.text_len + dlen > sizeof(s_i.text)) return login_fail(ISCSI_LS_INIT_ERR, itt, csg, "鍵が長すぎる");
    memcpy(&s_i.text[s_i.text_len], data, dlen);
    s_i.text_len += dlen;
    if (C) return send_login_rsp((uint8_t)(csg << 2), ISCSI_LS_SUCCESS, itt, NULL, 0);

    uint8_t rsp[ISCSI_LOGIN_MAX_DSL];
    const int rl = iscsi_neg_target(&s_i.neg, &s_i.pref, csg, s_i.text, s_i.text_len, rsp, sizeof(rsp));
    /* 受け取った鍵を表示する(Linux の iSER イニシエータが何を送るかを見るため)。 */
    {
        const char *k, *v;
        uint32_t kl, vl, p = 0;
        uart_printf("[iser] Login 要求 CSG=%u NSG=%u T=%d:", csg, nsg, T);
        while (iscsi_kv_next(s_i.text, s_i.text_len, &p, &k, &kl, &v, &vl))
            uart_printf(" %.*s=%.*s", (int)kl, k, (int)vl, v);
        uart_printf("\n");
    }
    s_i.text_len = 0;
    iscsi_neg_t *n = &s_i.neg;
    if (rl < 0) return login_fail(n->fail_status ? n->fail_status : ISCSI_LS_INIT_ERR, itt, csg,
                                  n->err ? n->err : "鍵の形式が不正");
    if (!n->got_initiator_name) return login_fail(ISCSI_LS_MISSING_PARAM, itt, csg, "InitiatorName が無い");
    if (n->p.discovery) return login_fail(ISCSI_LS_NO_SESSION_TYPE, itt, csg, "iSER では Discovery を扱わない");
    if (!n->got_target_name) return login_fail(ISCSI_LS_MISSING_PARAM, itt, csg, "TargetName が無い");
    if (strcmp(n->target_name, ISCSIT_DEFAULT_IQN) != 0) return login_fail(ISCSI_LS_NOT_FOUND, itt, csg, "TargetName が違う");
    if (n->got_chap_a || n->got_chap_i || n->got_chap_c || n->got_chap_n || n->got_chap_r)
        return login_fail(ISCSI_LS_INIT_ERR, itt, csg, "CHAP を使わないのに CHAP の鍵が来た");
    if (csg == ISCSI_STAGE_SEC && T && !n->auth_none)
        return login_fail(ISCSI_LS_AUTH_FAILED, itt, csg, "AuthMethod で None を選べない");
    int agree = T;
    if (agree && nsg == ISCSI_STAGE_FFP && !n->p.rdma_ext) {
        /* こちらが RDMAExtensions=Yes を申し出たばかりなら、相手の答えを待つ(移行を引き留める)。 */
        if (n->rdma_offered && !n->rdma_answered) agree = 0;
        else return login_fail(ISCSI_LS_INIT_ERR, itt, csg, "RDMAExtensions=Yes になっていない");
    }
    const int to_ffp = agree && nsg == ISCSI_STAGE_FFP;
    if (to_ffp) {
        if (++s_i.tsih_next == 0) s_i.tsih_next = 1;
        s_i.tsih = s_i.tsih_next;
    }
    const uint8_t rfl = (uint8_t)((agree ? ISCSI_LOGIN_T : 0) | (csg << 2) | (agree ? nsg : 0));
    if (agree) iscsi_login_transit(&s_i.lst, nsg);
    if (send_login_rsp(rfl, ISCSI_LS_SUCCESS, itt, rsp, (uint32_t)rl) < 0) return -1;
    if (!to_ffp) return 0;
    s_i.ffp = 1;
    s_i.logins++;
    uart_printf("[iser] ログイン完了: %s tsih=%u burst=%u/%u R2T=%s Imm=%s 受信長 I=%u T=%u TBSDO=%s\n",
                n->initiator_name, s_i.tsih, n->p.first_burst, n->p.max_burst,
                n->p.initial_r2t ? "Yes" : "No", n->p.immediate_data ? "Yes" : "No",
                n->p.ini_recv_dsl, n->p.tgt_recv_dsl,
                n->p.tbsdo_set ? (n->p.tbsdo ? "Yes" : "No") : "(無し = Linux の意味)");
    return 0;
}

/* ---------------------------------------------------------------- Full Feature Phase */

/* CmdSN の確認(iscsit.c の cmdsn_accept() と同じ規則)。先回りは**受信スロットを投稿し直さずに保留**する
 * (データを写さずに済む。RQ は 160 本あり、保留は 16 本まで)。戻り値 1 = 処理する / 0 = しない。 */
static int cmdsn_accept(const uint8_t *b)
{
    if (b[0] & ISCSI_OP_IMMEDIATE) return 1;
    const uint32_t sn = iscsi_be32(&b[ISCSI_OFF_CMDSN]);
    if (__builtin_expect(sn == s_i.exp_cmd_sn, 1)) { s_i.exp_cmd_sn = sn + 1u; return 1; }
    const uint32_t max = s_i.exp_cmd_sn + ISERT_WINDOW - 1u;
    if (iscsi_sn_lt(sn, s_i.exp_cmd_sn) || iscsi_sn_lt(max, sn)) return 0;
    int freei = -1;
    for (unsigned i = 0; i < ISERT_HOLD_MAX; i++) {
        if (s_i.hold[i].used && s_i.hold[i].sn == sn) return 0;   /* 保留中と同じ CmdSN の重複 */
        if (!s_i.hold[i].used && freei < 0) freei = (int)i;
    }
    if (freei < 0) {
        uart_printf("[iser] CmdSN %u(ExpCmdSN %u)を保留できず捨てた\n", sn, s_i.exp_cmd_sn);
        return 0;
    }
    s_i.hold[freei].used = 1;
    s_i.hold[freei].phantom = 0;
    s_i.hold[freei].sn = sn;
    s_i.hold[freei].slot = s_i.cur_slot;
    s_i.hold[freei].len = 0;   /* 長さは呼び出し側(isert_step)が控える */
    s_i.hold_n++;
    s_i.cur_held = 1;
    return 0;
}

/* CmdSN を受け取ったことにする(ABORT TASK の RefCmdSN、11.5.1 の b))。 */
static void cmdsn_plug(uint32_t sn)
{
    if (sn == s_i.exp_cmd_sn) { s_i.exp_cmd_sn++; return; }
    for (unsigned i = 0; i < ISERT_HOLD_MAX; i++)
        if (s_i.hold[i].used && s_i.hold[i].sn == sn) { s_i.hold[i].phantom = 1; return; }
    for (unsigned i = 0; i < ISERT_HOLD_MAX; i++) {
        if (s_i.hold[i].used) continue;
        s_i.hold[i].used = 1;
        s_i.hold[i].phantom = 1;
        s_i.hold[i].sn = sn;
        s_i.hold[i].slot = 0xFFFFu;   /* スロットを持たない印 */
        s_i.hold_n++;
        return;
    }
}

/* 書き込みの完了の保護情報: HCA が RDMA_READ の分を付けたなら、CPU は即時データの分だけ付ける。 */
static void isert_write_dif(unsigned ti)
{
    isert_task_t *t = &s_i.task[ti];
    if (!t->sig1) {
        scsi_dif_written(t->wdata, t->total);
        return;
    }
    const int map = (t->sig1 & SIG_MAP) != 0;
    mlx5_sig_put(&s_i.cm.rc_qp, SIG_IDX(t->sig1));
    t->sig1 = 0;
    s_sig_wqebb -= 8u;
    if (map) {   /* 読み替えだけで引いた: PI は CPU で全部 */
        scsi_dif_written(t->wdata, t->total);
        return;
    }
    const uint32_t imm = (uint32_t)(s_i.rd[ti].dst - t->wdata);
    if (imm) scsi_dif_written(t->wdata, imm);
    dif_stat_here()->hw_gen_blocks += (t->total - imm) / 512u;
}

/* 書き込みの残りを RDMA_READ で引く。RAM ディスク(1 ブロック 520 バイト)へ署名 mkey を通して置く
 * (ブロックの境目に揃っていて ramdif on なら HCA が PI も付ける。そうでなければ読み替えだけで、PI は完了で CPU)。
 * 戻り値: 0 = 出した / 1 = 署名 mkey が空いていない(呼び出し側が待つ)/ -1 = 失敗 */
static int issue_read(unsigned ti)
{
    isert_task_t *t = &s_i.task[ti];
    uint8_t *disk;
    uint64_t lba0;
    t->sig1 = 0;
    if (scsi_dif_locate(t->wdata, &disk, &lba0) != 0) {
        /* RAM ディスクではない(タスクの作業域など): ふつうの RDMA_READ */
        if (mlx5_qp_post_rdma_read(s_i.dev, &s_i.cm.rc_qp, s_i.rd[ti].dst, s_i.rd[ti].len,
                                   s_i.rd[ti].va, s_i.rd[ti].stag) != 0)
            return -1;
        sq_push(SQ_READ, ti);
        s_i.rra_inflight++;
        t->issued = 1;
        return 0;
    }
    const uint32_t loff = (uint32_t)(s_i.rd[ti].dst - t->wdata);   /* wdata はブロックの先頭 */
    const uint32_t b0 = loff / 512u, in = loff % 512u;
    const uint32_t nblk = (in + s_i.rd[ti].len + 511u) / 512u;
    const int gen = (g_dif_mode == DIF_MODE_ON && in == 0 && !(s_i.rd[ti].len & 511u));
    const int si = mlx5_sig_get(s_i.dev, &s_i.cm.rc_qp);
    if (si == -1) return 1;
    if (si < 0) { uart_printf("[!] iser: この HCA は署名 mkey を使えない(RAM ディスクへ RDMA できない)\n"); return -1; }
    if (mlx5_qp_post_rdma_sig(s_i.dev, &s_i.cm.rc_qp, si, gen ? MLX5_SIG_GEN : MLX5_SIG_MAP_READ,
                              dif_blk(disk, lba0 + b0), nblk, (uint32_t)(lba0 + b0), gen ? 0u : in,
                              s_i.rd[ti].len, s_i.rd[ti].va, s_i.rd[ti].stag) != 0) {
        mlx5_sig_put(&s_i.cm.rc_qp, si);
        return -1;
    }
    t->sig1 = (uint8_t)((si + 1) | (gen ? 0u : SIG_MAP));
    s_sig_wqebb += 8u;
    sq_push(SQ_READ, ti);
    s_i.rra_inflight++;
    s_i.task[ti].issued = 1;
    return 0;
}

/* 読み出しのデータを RDMA_WRITE で送る(署名 mkey で RAM ディスクの 520 バイトを 512 バイトに読み替える。
 * rcheck なら HCA が照合し、応答は完了で結果を見てから。そうでなければ応答を続けて積む)。
 * 戻り値: 0 = 出した / 1 = 署名 mkey が空いていない / -1 = 失敗 */
static int send_good(unsigned ti, uint32_t edtl, uint32_t scsi_len);
static int issue_write(unsigned ti)
{
    isert_task_t *t = &s_i.task[ti];
    uint8_t *disk;
    uint64_t lba;
    if (scsi_dif_locate(t->rdata, &disk, &lba) != 0) return -1;
    const int si = mlx5_sig_get(s_i.dev, &s_i.cm.rc_qp);
    if (si == -1) return 1;
    if (si < 0) { uart_printf("[!] iser: この HCA は署名 mkey を使えない(RAM ディスクへ RDMA できない)\n"); return -1; }
    const uint32_t nblk = (t->rn + 511u) / 512u;
    if (mlx5_qp_post_rdma_sig(s_i.dev, &s_i.cm.rc_qp, si, t->rcheck ? MLX5_SIG_CHECK : MLX5_SIG_MAP_WRITE,
                              dif_blk(disk, lba), nblk, (uint32_t)lba, 0u, t->rn, t->rva, t->rstag) != 0) {
        mlx5_sig_put(&s_i.cm.rc_qp, si);
        return -1;
    }
    s_sig_wqebb += 8u;
    t->sig1 = (uint8_t)((si + 1) | (t->rcheck ? 0u : SIG_MAP));
    sq_push(SQ_WRITE, ti);
    s_i.reads++;
    s_i.bytes_read += t->rn;
    if (!t->rcheck || __builtin_expect(g_mlx5_sig_test & MLX5_SIGT_NOWAIT, 0)) {
        /* 照合は済んでいる(CPU)か、試験(NOWAIT): 完了を待たずに応答を積む(SQ は投稿順)。 */
        t->sig1 |= SIG_SENT;
        return send_good(ti, t->edtl, t->total) < 0 ? -1 : 0;
    }
    return 0;
}

/* 署名 mkey が空いたら、待っている書き込み(RDMA_READ)と読み出し(RDMA_WRITE)を出す。戻り値 <0 = 畳む。 */
static int isert_kick(void)
{
    while (s_i.rra_inflight < s_i.rra_max && s_i.rra_pend_head != s_i.rra_pend_tail) {
        const unsigned nt = s_i.rra_pend[s_i.rra_pend_head % ISERT_TASKS];
        if (s_i.task[nt].aborted) {   /* 出す前に捨てられた(TMF)。応答しない */
            s_i.rra_pend_head++;
            s_i.task[nt].in_use = 0;
            s_i.rd[nt].len = 0;
            continue;
        }
        const int rc = issue_read(nt);
        if (rc == 1) break;
        s_i.rra_pend_head++;
        if (rc < 0) return -1;
    }
    while (s_i.rw_pend_head != s_i.rw_pend_tail) {
        const unsigned nt = s_i.rw_pend[s_i.rw_pend_head % ISERT_TASKS];
        if (s_i.task[nt].aborted) {
            s_i.rw_pend_head++;
            s_i.task[nt].in_use = 0;
            continue;
        }
        const int rc = issue_write(nt);
        if (rc == 1) break;
        s_i.rw_pend_head++;
        if (rc < 0) return -1;
    }
    return 0;
}

/* 普段と違う形の SCSI Command(iscsit.c の scsi_cmd_irregular() と同じ規則)。
 * 戻り値 1 = 断った / 0 = 続ける / <0 = 失敗。 */
static int scsi_cmd_irregular(unsigned ti, const uint8_t *b)
{
    if (!(b[1] & ISCSI_CMD_F)) {
        /* InitialR2T=Yes にしか決めないので未要請の Data-Out は来てはならない(Reject、protocol error)。 */
        s_i.task[ti].in_use = 0;
        const int r = send_reject_cmd(ISCSI_REJECT_PROTOCOL_ERR, b);
        return r < 0 ? r : 1;
    }
    int bad_field = (b[1] & ISCSI_CMD_ATTR_MASK) >= 4u ||
                    ((b[1] & (ISCSI_CMD_R | ISCSI_CMD_W)) == (ISCSI_CMD_R | ISCSI_CMD_W));
    const uint32_t ahs = (uint32_t)b[ISCSI_OFF_AHSLEN] * 4u;
    const uint8_t *a = b + ISCSI_BHS_LEN;
    for (uint32_t o = 0; o + 4u <= ahs; ) {
        const uint32_t al = iscsi_be16(&a[o]);
        const uint8_t type = a[o + 2];
        if (type == ISCSI_AHS_EXT_CDB || type == ISCSI_AHS_BIDI_RLEN) bad_field = 1;
        else {
            s_i.task[ti].in_use = 0;
            const int r = send_reject_cmd(ISCSI_REJECT_PROTOCOL_ERR, b);
            return r < 0 ? r : 1;
        }
        o += (4u + al + 3u) & ~3u;
    }
    if (!bad_field) return 0;
    const int r = send_check(ti, SCSI_SK_ILLEGAL_REQUEST, SCSI_ASC_INVALID_FIELD_CDB, 0x00, 0, 0);
    return r < 0 ? r : 1;
}

static int handle_scsi_cmd(const uint8_t *iser, const uint8_t *b, const uint8_t *data, uint32_t dlen)
{
    if (!cmdsn_accept(b)) return 0;
    const int ti = task_alloc();
    if (ti < 0) return -1;
    isert_task_t *t = &s_i.task[ti];
    t->itt = iscsi_be32(&b[ISCSI_OFF_ITT]);
    t->edtl = iscsi_be32(&b[ISCSI_CMD_OFF_EDTL]);
    memcpy(t->lun8, &b[ISCSI_OFF_LUN], 8);
    s_i.cmds++;
    /* 普段の形(F=1、タスク属性 0〜3、AHS 無し、R と W の両方は立たない)かを 1 回の分岐で見る。 */
    if (__builtin_expect(((b[1] & (ISCSI_CMD_F | 0x04u)) != ISCSI_CMD_F) |
                         (b[ISCSI_OFF_AHSLEN] != 0) |
                         ((b[1] & (ISCSI_CMD_R | ISCSI_CMD_W)) == (ISCSI_CMD_R | ISCSI_CMD_W)), 0)) {
        const int r = scsi_cmd_irregular((unsigned)ti, b);
        if (r) return r < 0 ? r : 0;
    }
    const unsigned lun = scsi_decode_lun(&b[ISCSI_OFF_LUN]);
    scsi_result_t r;
    const int hw_dif = (g_dif_mode == DIF_MODE_ON);   /* 読み出しの照合を HCA に任せる(署名 mkey)*/
    scsi_dif_defer_read(hw_dif);
    scsi_exec(lun, &b[ISCSI_CMD_OFF_CDB], t->buf, sizeof(t->buf), &r);
    scsi_dif_defer_read(0);
    if (__builtin_expect(s_i.ua.any | s_i.neg.p.proto_level, 0)) {
        if (s_i.ua.any) (void)scsi_ua_apply(&s_i.ua, lun, &b[ISCSI_CMD_OFF_CDB], &r);
        if (s_i.neg.p.proto_level) scsi_inquiry_set_iscsi_level(&b[ISCSI_CMD_OFF_CDB], &r, s_i.neg.p.proto_level);
    }
    if (r.status != SCSI_STATUS_GOOD) return send_check((unsigned)ti, r.sk, r.asc, r.ascq, 0, 0);
    if (r.dir == SCSI_DIR_READ) {
        const uint32_t n = r.len < t->edtl ? r.len : t->edtl;
        if (n) {
            if (!(iser[0] & ISER_F_RSV)) {   /* 読み出し先を教えてもらっていない */
                t->in_use = 0;
                return send_reject_cmd(ISCSI_REJECT_PROTOCOL_ERR, b);
            }
            const uint32_t stag = iscsi_be32(&iser[16]);
            const uint64_t va = ((uint64_t)iscsi_be32(&iser[20]) << 32) | iscsi_be32(&iser[24]);
            uint8_t *disk;
            uint64_t lba;
            if (scsi_dif_locate(r.data, &disk, &lba) != 0) {
                /* RAM ディスクではない(INQUIRY などの応答はタスクの作業域): ふつうの RDMA_WRITE で送り、
                 * 完了を待たずに応答を積む(SQ は投稿順。nvmet_rdma.c と同じ)。 */
                t->sig1 = 0;
                if (mlx5_qp_post_rdma_write(s_i.dev, &s_i.cm.rc_qp, r.data, n, va, stag) != 0) return -1;
                sq_push(SQ_WRITE, (unsigned)ti);
                return send_good((unsigned)ti, t->edtl, r.len);
            }
            t->rdata = r.data;
            t->rn = n;
            t->rva = va;
            t->rstag = stag;
            t->total = r.len;
            /* HCA に照合させるのはブロックの境目で終わるときだけ。そうでなければ CPU で照合してから送る
             * (SCSI 層の照合は hw_dif のとき止めてある)。 */
            t->rcheck = (uint8_t)(hw_dif && !(n & 511u));
            if (hw_dif && !t->rcheck) {
                const int dr = dif_load(disk, lba, (n + 511u) / 512u, NULL);
                if (dr != DIF_OK) return send_check((unsigned)ti, SCSI_SK_ABORTED_COMMAND, 0x10u, dr == DIF_ERR_REF ? 0x03u : 0x01u, 0, 0);
            }
            const int rc = (s_i.rw_pend_head != s_i.rw_pend_tail) ? 1 : issue_write((unsigned)ti);
            if (rc == 1) {   /* 署名 mkey が空くまで待つ(isert_kick())*/
                s_i.rw_pend[s_i.rw_pend_tail++ % ISERT_TASKS] = (uint16_t)ti;
                dif_stat_here()->sig_wait++;
                return 0;
            }
            return rc;
        }
        return send_good((unsigned)ti, t->edtl, r.len);
    }
    if (r.dir == SCSI_DIR_WRITE) {
        if (!(b[1] & ISCSI_CMD_W)) return send_check((unsigned)ti, 0x05, 0x24, 0x00, 0, 0);
        if (t->edtl != r.len) {   /* LIO と同じ規則(iscsit.c の start_write)*/
            uint8_t rf;
            uint32_t resid;
            residual(t->edtl, r.len, &rf, &resid);
            if (t->edtl == 0) return send_good((unsigned)ti, 0, r.len);
            return send_check((unsigned)ti, 0x05, 0x0E, 0x03, rf, resid);
        }
        const uint32_t imm = dlen;
        if (imm > r.len || imm > s_i.neg.p.first_burst || (imm && !s_i.neg.p.immediate_data)) {
            t->in_use = 0;
            return send_reject_cmd(ISCSI_REJECT_PROTOCOL_ERR, b);
        }
        scsi_dif_busy(r.data, r.len);
        if (imm) dif_lcopy_in(r.data, data, imm);   /* RAM ディスク(データだけを数えた位置、dif.h)*/
        t->total = r.len;
        t->wdata = r.data;
        s_i.writes++;
        s_i.bytes_written += r.len;
        if (imm == r.len) {
            scsi_dif_written(r.data, r.len);
            return send_good((unsigned)ti, t->edtl, r.len);
        }
        if (!(iser[0] & ISER_F_WSV)) {   /* 残りを引く先を教えてもらっていない */
            t->in_use = 0;
            return send_reject_cmd(ISCSI_REJECT_PROTOCOL_ERR, b);
        }
        s_i.rd[ti].stag = iscsi_be32(&iser[4]);
        s_i.rd[ti].va = ((uint64_t)iscsi_be32(&iser[8]) << 32) | iscsi_be32(&iser[12]);
        /* **TaggedBufferForSolicitedDataOnly**(RFC 7145 6.9): No なら write_va は I/O バッファ全体の先頭を
         * 指すので、要請するデータ(即時データの後ろ)は va + imm から。Yes なら要請するデータだけを指す。
         * **鍵が出ないときは今の Linux の意味(要請するデータだけ = Yes と同じ)にする** -- RFC の既定は No
         * だが、Linux の iSER イニシエータは鍵を出さずに write_va を即時データのぶん進めて送ってくる
         * (iser_prepare_write_cmd())。既定どおり va + imm にすると即時データのぶんずれて読む。 */
        if (s_i.neg.p.tbsdo_set && !s_i.neg.p.tbsdo) s_i.rd[ti].va += imm;
        s_i.rd[ti].len = r.len - imm;
        s_i.rd[ti].dst = r.data + imm;
        int rc = 1;
        if (s_i.rra_inflight < s_i.rra_max && s_i.rra_pend_head == s_i.rra_pend_tail)
            rc = issue_read((unsigned)ti);
        if (rc == 1) {   /* RDMA_READ の同時数か署名 mkey の空きを待つ(isert_kick())*/
            s_i.rra_pend[s_i.rra_pend_tail++ % ISERT_TASKS] = (uint16_t)ti;
            return 0;
        }
        return rc;
    }
    if (r.dir == SCSI_DIR_VERIFY) {
        /* データを比べる VERIFY は iSER では受けない(sd は投げない)。 */
        return send_check((unsigned)ti, 0x05, 0x20, 0x00, 0, 0);
    }
    return send_good((unsigned)ti, t->edtl, 0);
}

static int handle_nop(const uint8_t *b, const uint8_t *data, uint32_t dlen)
{
    const uint32_t itt = iscsi_be32(&b[ISCSI_OFF_ITT]);
    if (!cmdsn_accept(b)) return 0;
    if (itt == ISCSI_RSVD_TAG) return 0;
    uint8_t bhs[ISCSI_BHS_LEN] = {0};
    bhs[0] = ISCSI_OP_NOOP_IN;
    bhs[1] = 0x80;
    memcpy(&bhs[ISCSI_OFF_LUN], &b[ISCSI_OFF_LUN], 8);
    iscsi_put32(&bhs[ISCSI_OFF_ITT], itt);
    iscsi_put32(&bhs[ISCSI_OFF_TTT], ISCSI_RSVD_TAG);
    fill_sn(bhs, 1);
    s_i.nop++;
    return send_pdu(bhs, data, dlen);
}

/* Logout(iscsit.c の handle_logout() と同じ。reason 1 / 2 の知らない CID には 1 で答えて閉じない)。 */
static int handle_logout(const uint8_t *b)
{
    if (!cmdsn_accept(b)) return 0;
    uint8_t bhs[ISCSI_BHS_LEN] = {0};
    bhs[0] = ISCSI_OP_LOGOUT_RSP;
    bhs[1] = 0x80;
    const uint8_t reason = b[1] & ISCSI_LOGOUT_REASON_MASK;
    const uint16_t cid = iscsi_be16(&b[ISCSI_LOGOUT_OFF_CID]);
    uint8_t rsp = ISCSI_LOGOUT_RSP_OK;
    if (reason != 0u && cid != s_i.cid) rsp = ISCSI_LOGOUT_RSP_NO_CID;
    else if (reason == 2u) rsp = ISCSI_LOGOUT_RSP_NO_RECOVERY;
    bhs[2] = rsp;
    memcpy(&bhs[ISCSI_OFF_ITT], &b[ISCSI_OFF_ITT], 4);
    fill_sn(bhs, 1);
    s_i.logouts++;
    if (rsp == ISCSI_LOGOUT_RSP_OK) {
        s_i.logged_out = 1;
        s_i.t_logout = timer_now();
    }
    uart_printf("[iser] ログアウト(reason=%u CID=%u -> 応答 %u)\n", reason, cid, rsp);
    return send_pdu(bhs, NULL, 0);
}

static int send_tmf_rsp(uint32_t itt, uint8_t rsp)
{
    uint8_t bhs[ISCSI_BHS_LEN] = {0};
    bhs[0] = ISCSI_OP_TMF_RSP;
    bhs[1] = 0x80;
    bhs[2] = rsp;
    iscsi_put32(&bhs[ISCSI_OFF_ITT], itt);
    fill_sn(bhs, 1);
    return send_pdu(bhs, NULL, 0);
}

/*=================================================================
 * 仕事を捨てる(iSER で「実行中」になりうるのは RDMA_READ で書き込みのデータを引いている / 引く順番を
 * 待っているタスクと、CmdSN の穴の先で保留しているコマンド)。lun < 0 なら全部、by_itt なら ITT。
 * count_wait = 1 なら、出した RDMA_READ の完了を TMF の応答の前に待つ数(tmf_wait)へ入れる
 * -- **TMF の応答を返した後に、捨てたタスクの RDMA_READ がイニシエータのメモリを読むことの無いように**
 * (応答を受けたイニシエータはバッファを返してしまう。RC の SQ では後の SEND は前の RDMA_READ の
 * 完了を待たない)。まだ出していない RDMA_READ は rra_pend から出すときに捨てる。
 * 戻り値 = 捨てた数(保留のぶんを含む)。
 * ===============================================================*/
static unsigned abort_tasks(int lun, uint32_t only_itt, int by_itt, int count_wait)
{
    unsigned n = 0;
    for (unsigned i = 0; i < ISERT_TASKS; i++) {
        isert_task_t *t = &s_i.task[i];
        if (!t->in_use || t->aborted || !s_i.rd[i].len) continue;
        if (by_itt && t->itt != only_itt) continue;
        if (lun >= 0 && scsi_decode_lun(t->lun8) != (unsigned)lun) continue;
        t->aborted = 1;
        if (count_wait && t->issued) { t->tmf_waited = 1; s_i.tmf_wait++; }
        n++;
    }
    for (unsigned i = 0; s_i.hold_n && i < ISERT_HOLD_MAX; i++) {
        if (!s_i.hold[i].used || s_i.hold[i].phantom || s_i.hold[i].slot == 0xFFFFu) continue;
        const uint8_t *hb = s_i.rx[s_i.hold[i].slot] + ISER_HDR_LEN;
        if (by_itt && iscsi_be32(&hb[ISCSI_OFF_ITT]) != only_itt) continue;
        if (lun >= 0 && scsi_decode_lun(&hb[ISCSI_OFF_LUN]) != (unsigned)lun) continue;
        s_i.hold[i].phantom = 1;   /* 応答せずに CmdSN を数える。スロットは取り出すときに投稿し直す */
        n++;
    }
    return n;
}

/*=================================================================
 * タスク管理(RFC 7143 11.5 / 11.6。iscsit.c の handle_tmf() と同じ規則)。番号は 11.5.1(TASK REASSIGN = 8)
 * と RFC 7144 4.1(9〜12)。以前は ABORT TASK だけ本当に捨て、ABORT / CLEAR TASK SET・LU RESET・
 * TARGET RESET は何もせずに「完了」を返していた(RDMA_READ 待ちの書き込みの応答が TMF の応答の後に出た)。
 * ===============================================================*/
static int handle_tmf(const uint8_t *b)
{
    const uint32_t tmf_sn = iscsi_be32(&b[ISCSI_OFF_CMDSN]);
    const uint32_t exp_before = s_i.exp_cmd_sn;
    if (!cmdsn_accept(b)) return 0;
    const uint8_t fn = b[1] & 0x7Fu;
    const uint32_t itt = iscsi_be32(&b[ISCSI_OFF_ITT]);
    const uint32_t ref = iscsi_be32(&b[20]);
    const unsigned lun = scsi_decode_lun(&b[ISCSI_OFF_LUN]);
    const int lun_ok = scsi_get_lun(lun) != NULL;
    const unsigned lmask = lun_ok ? 1u << lun : 0u;
    const unsigned all = (1u << SCSI_MAX_LUNS) - 1u;
    uint8_t rsp = iscsi_tmf_static_rsp(fn);
    int cold = 0;
    s_i.tmf++;
    if (rsp == 0 && s_i.tmf_pend) rsp = ISCSI_TMF_RSP_REJECTED;   /* 前の TMF の応答待ちの間は受けない */
    if (rsp == 0) {
        switch (fn) {
        case ISCSI_TMF_ABORT_TASK:
            if (abort_tasks(-1, ref, 1, 1)) {
                rsp = ISCSI_TMF_RSP_COMPLETE;
            } else {
                const uint32_t ref_sn = iscsi_be32(&b[ISCSI_TMF_OFF_REFCMDSN]);
                const uint32_t max = exp_before + ISERT_WINDOW - 1u;
                if (iscsi_sn_le(s_i.exp_cmd_sn, ref_sn) && iscsi_sn_le(ref_sn, max) && iscsi_sn_lt(ref_sn, tmf_sn)) {
                    cmdsn_plug(ref_sn);   /* 11.5.1 の b): その CmdSN を受け取ったことにする */
                    rsp = ISCSI_TMF_RSP_COMPLETE;
                } else {
                    rsp = ISCSI_TMF_RSP_NO_TASK;
                }
            }
            break;
        case ISCSI_TMF_ABORT_TASK_SET:
        case ISCSI_TMF_CLEAR_TASK_SET:
            if (!lun_ok) { rsp = ISCSI_TMF_RSP_NO_LUN; break; }
            (void)abort_tasks((int)lun, 0, 0, 1);
            if (fn == ISCSI_TMF_CLEAR_TASK_SET) {
                iscsit_iser_xreset(lmask, SCSI_ASC_CMDS_CLEARED, 0x00, 1u << 16, 0, s_cur);
                iscsit_xreset(lmask, SCSI_ASC_CMDS_CLEARED, 0x00, 1u << 16, 0, NULL);
            }
            rsp = ISCSI_TMF_RSP_COMPLETE;
            break;
        case ISCSI_TMF_LU_RESET:
            if (!lun_ok) { rsp = ISCSI_TMF_RSP_NO_LUN; break; }
            (void)abort_tasks((int)lun, 0, 0, 1);
            scsi_ua_set(&s_i.ua, lmask, SCSI_ASC_RESET_OCCURRED, SCSI_ASCQ_BUS_DEVICE_RESET);
            iscsit_iser_xreset(lmask, SCSI_ASC_RESET_OCCURRED, SCSI_ASCQ_BUS_DEVICE_RESET, 0, 0, s_cur);
            iscsit_xreset(lmask, SCSI_ASC_RESET_OCCURRED, SCSI_ASCQ_BUS_DEVICE_RESET, 0, 0, NULL);
            rsp = ISCSI_TMF_RSP_COMPLETE;
            break;
        default:   /* TARGET WARM / COLD RESET */
            (void)abort_tasks(-1, 0, 0, 1);
            cold = (fn == ISCSI_TMF_TARGET_COLD_RESET);
            scsi_ua_set(&s_i.ua, all, SCSI_ASC_RESET_OCCURRED, 0x00);
            iscsit_iser_xreset(all, SCSI_ASC_RESET_OCCURRED, 0x00, 0, cold, s_cur);
            iscsit_xreset(all, SCSI_ASC_RESET_OCCURRED, 0x00, 0, cold, NULL);
            rsp = ISCSI_TMF_RSP_COMPLETE;
            break;
        }
    }
    if (rsp == ISCSI_TMF_RSP_COMPLETE && s_i.tmf_wait) {
        /* 捨てた書き込みの RDMA_READ がまだ飛んでいる。終わってから応答する(isert_step の SQ_READ)。 */
        s_i.tmf_pend = 1;
        s_i.tmf_itt = itt;
        s_i.tmf_cold = (uint8_t)cold;
        return 0;
    }
    if (send_tmf_rsp(itt, rsp) < 0) return -1;
    if (cold) {
        /* TARGET COLD RESET: 応答の後に接続を閉じる(11.5.1)。logged_out の時間切れの経路で畳む。 */
        s_i.logged_out = 1;
        s_i.t_logout = timer_now();
    }
    return 0;
}

/* 受信した 1 メッセージ(iSER ヘッダ + BHS + データ)。 */
static int dispatch(const uint8_t *m, uint32_t len)
{
    if (len < ISER_HDR_LEN + ISCSI_BHS_LEN) return -1;
    const uint8_t *iser = m, *b = m + ISER_HDR_LEN;
    if ((iser[0] & 0xF0u) != ISER_F_CTRL) {
        uart_printf("[iser] 知らない iSER ヘッダ(flags=0x%02x)\n", iser[0]);
        return 0;
    }
    if (s_i.login_failed) return 0;   /* Login reject を送った後に届いたものは捨てる */
    uint32_t ahs = (uint32_t)b[ISCSI_OFF_AHSLEN] * 4u;
    uint32_t dlen = iscsi_be24(&b[ISCSI_OFF_DSL]);
    if (ISER_HDR_LEN + ISCSI_BHS_LEN + ahs + dlen > len) {
        uart_printf("[iser] 長さが合わない(dlen=%u、受信 %u)\n", dlen, len);
        return -1;
    }
    const uint8_t *data = b + ISCSI_BHS_LEN + ahs;
    const uint8_t op = b[0] & ISCSI_OP_MASK;
    if (!s_i.ffp) {
        /* ログイン中は Login 以外を受けない。Login reject(0x020B)を送ってから閉じる(RFC 7143 6.3)。 */
        if (op != ISCSI_OP_LOGIN)
            return login_fail(ISCSI_LS_INVALID_REQUEST, iscsi_be32(&b[ISCSI_OFF_ITT]),
                              s_i.lst.started ? s_i.lst.stage : 0u, "ログイン中にログイン要求以外の PDU");
        return login_rx(b, data, dlen);
    }
    switch (op) {
    case ISCSI_OP_SCSI_CMD: return handle_scsi_cmd(iser, b, data, dlen);
    case ISCSI_OP_NOOP_OUT: return handle_nop(b, data, dlen);
    case ISCSI_OP_LOGOUT:   return handle_logout(b);
    case ISCSI_OP_TMF_REQ:  return handle_tmf(b);
    /* Full Feature Phase の Login / SNACK は「protocol error」(RFC 7145 7.3.9 / 7.3.11。SNACK は iSER では
     * 使えない、Login は FFP では来ない)。Data-Out も InitialR2T=Yes なので来てはならない。 */
    case ISCSI_OP_LOGIN:
    case ISCSI_OP_SNACK:
    case ISCSI_OP_DATA_OUT: return send_reject(ISCSI_REJECT_PROTOCOL_ERR, b);
    default:                return send_reject(ISCSI_REJECT_CMD_NOT_SUPP, b);
    }
}

/* 保留していたメッセージのうち、穴が埋まったものを順番どおりに処理する。戻り値 <0 = 畳む。 */
static int isert_drain(void)
{
    while (s_i.hold_n && s_i.ffp) {
        int hi = -1;
        for (unsigned i = 0; i < ISERT_HOLD_MAX; i++)
            if (s_i.hold[i].used && s_i.hold[i].sn == s_i.exp_cmd_sn) { hi = (int)i; break; }
        if (hi < 0) return 0;
        const uint16_t slot = s_i.hold[hi].slot;
        const uint32_t len = s_i.hold[hi].len;
        const int phantom = s_i.hold[hi].phantom;
        if (!phantom && !sq_room()) return 0;   /* 送信の枠が空いてから(次の周回)*/
        s_i.hold[hi].used = 0;
        s_i.hold_n--;
        if (phantom) {
            s_i.exp_cmd_sn++;
        } else {
            s_i.cur_slot = slot;
            s_i.cur_held = 0;
            if (dispatch(s_i.rx[slot], len) < 0) return -1;
            if (s_i.cur_held) continue;   /* 起きないはず(CmdSN = ExpCmdSN)*/
        }
        if (slot != 0xFFFFu && post_rx(slot) != 0) return -1;
    }
    return 0;
}

/* 他のセッションからの頼みを処理する(isert_step から、この実体のコアで)。 */
static void apply_xreq(void)
{
    if (s_i.xcold) return;   /* 呼び出し側が先に畳む */
    const uint32_t x = __atomic_exchange_n(&s_i.xreq, 0u, __ATOMIC_ACQ_REL);
    const uint16_t ua = s_i.xreq_ua;
    unsigned aborted = 0;
    for (unsigned l = 0; l < SCSI_MAX_LUNS; l++)
        if (x & (1u << l)) aborted += abort_tasks((int)l, 0, 0, 0);
    if (!(x & (1u << 16)) || aborted) scsi_ua_set(&s_i.ua, x & 0xFFFFu, (uint8_t)(ua >> 8), (uint8_t)ua);
}

void iscsit_iser_xreset(unsigned lun_mask, uint8_t asc, uint8_t ascq, unsigned flags, int cold, const void *except)
{
    for (unsigned k = 0; k < ISERT_INSTANCES; k++) {
        isert_t *o = &s_iser[k];
        if ((const void *)o == except || !o->started || o->st != ST_RUN || !o->ffp) continue;
        if (cold) { o->xcold = 1; continue; }
        o->xreq_ua = (uint16_t)((asc << 8) | ascq);
        __atomic_or_fetch(&o->xreq, (lun_mask & 0xFFFFu) | flags, __ATOMIC_ACQ_REL);
    }
}
/* ---------------------------------------------------------------- 接続 */

static int post_rx(unsigned slot)
{
    if (mlx5_qp_post_recv(s_i.dev, &s_i.cm.rc_qp, s_i.rx[slot], ISERT_RX_BYTES) != 0) return -1;
    s_i.rq_order[s_i.rq_tail++ % ISERT_RX_SLOTS] = (uint16_t)slot;
    return 0;
}

static void session_reset(void)
{
    s_i.ffp = s_i.login_started = s_i.logged_out = s_i.login_busy = s_i.login_failed = 0;
    s_i.text_len = 0;
    s_i.rq_head = s_i.rq_tail = 0;
    s_i.sq_head = s_i.sq_tail = 0;
    s_i.rra_inflight = 0;
    s_i.rra_pend_head = s_i.rra_pend_tail = 0;
    s_i.rw_pend_head = s_i.rw_pend_tail = 0;
    memset(&s_i.lst, 0, sizeof(s_i.lst));
    s_i.hold_n = 0;
    for (unsigned i = 0; i < ISERT_HOLD_MAX; i++) s_i.hold[i].used = 0;
    s_i.tmf_pend = s_i.tmf_cold = 0;
    s_i.tmf_wait = 0;
    s_i.xreq = 0;
    s_i.xcold = 0;
    memset(&s_i.ua, 0, sizeof(s_i.ua));
    for (unsigned i = 0; i < ISERT_TASKS; i++) { s_i.task[i].in_use = 0; s_i.task[i].sig1 = 0; s_i.rd[i].len = 0; }
    s_sig_wqebb = 0;
}

static int arm_cm(void)
{
    static const uint8_t zero_mac[6] = {0};
    rdma_cm_fill_addr(&s_i.cm, s_i.dev, s_i.self_label, "__no_such_net_ctx__", 0u, 0u, zero_mac, s_i.peer_mac);
    s_i.cm.is_active = 0;
    s_i.cm.skip_ping = 1;
    s_i.cm.rc_qp_index = ISERT_QP_INDEX;
    s_i.cm.listen_port = ISCSIT_ISER_PORT;
    s_i.cm.rep_priv_out[0] = ISER_ZBVA_NOT_USED | ISER_SEND_W_INV_NOT_USED;
    s_i.cm.rep_priv_out_len = 4;
    job_t *cj = job_spawn(rdma_cm_job_step, &s_i.cm, "iser-cm");
    if (!cj) return -1;
    cj->state = RDMA_CM_ST_PASSIVE_SETUP;
    s_i.st = ST_CM_WAIT;
    return 0;
}

static void conn_down(const char *why)
{
    uart_printf("[iser] 接続を畳む: %s\n", why);
    s_i.disconnects++;
    if (s_i.cm.rc_qp.qpn) mlx5_qp_destroy(s_i.dev, &s_i.cm.rc_qp);
    if (s_i.cm.gsi_qp && s_i.cm.gsi_qp->qpn) mlx5_qp_destroy(s_i.dev, s_i.cm.gsi_qp);
    session_reset();
    if (arm_cm() != 0) {
        uart_printf("[!] iser: CM ジョブを作れない\n");
        s_i.st = ST_IDLE;
    }
}

/* DREQ が来ていれば DREP を返して 1。 */
static int check_dreq(void)
{
    if (!s_i.cm.rtu_phase_done || rdma_cm_take_dreq(&s_i.cm, NULL) != 1) return 0;
    const volatile uint8_t *p = &s_i.cm.recv_buf[MLX5_GRH_BYTES + IB_MAD_HDR_LEN];
    const uint64_t tid = rd64be(&s_i.cm.recv_buf[MLX5_GRH_BYTES + 8]);
    const uint32_t their = rd32be_ib(&p[0]), mine = rd32be_ib(&p[4]);
    volatile uint8_t *buf = s_i.cm.send_buf;
    for (unsigned i = 0; i < RDMA_CM_MAD_SIZE; i++) buf[i] = 0;
    ib_mad_hdr_build(buf, IB_MGMT_CLASS_CM, IB_CM_CLASS_VERSION, IB_MGMT_METHOD_SEND, tid, CM_DREP_ATTR_ID, 0);
    volatile uint8_t *q = &buf[IB_MAD_HDR_LEN];
    wr32be_ib(&q[0], mine);
    wr32be_ib(&q[4], their);
    dcache_clean_range((const void *)(uintptr_t)s_i.cm.send_buf, sizeof(s_i.cm.send_buf));
    mlx5_qp_post_send_ud(s_i.dev, s_i.cm.gsi_qp, (const void *)(uintptr_t)s_i.cm.send_buf, RDMA_CM_MAD_SIZE,
                         1u, IB_QP1_QKEY, s_i.cm.peer_gid, s_i.cm.peer_mac);
    return mine == s_i.cm.local_comm_id;
}

static job_result_t isert_step(job_t *self)
{
    s_cur = (isert_t *)self->ctx;
    if (s_i.hca_reset) {
        /* QP の記録は iscsit_iser_hca_lost() が消してある(作り直した後の FW には無い)。 */
        s_i.hca_reset = 0;
        session_reset();
        s_i.st = ST_HCA_WAIT;
    }
    switch (s_i.st) {
    case ST_HCA_WAIT:
        if (job_count_by_ctx(&s_i.cm) != 0) return JOB_WAITING;   /* 取り消した CM ジョブが終わるまで */
        uart_printf("[iser] %s: HCA を作り直したので待ち受けに戻る\n", s_i.self_label);
        if (arm_cm() != 0) { uart_printf("[!] iser: CM ジョブを作れない\n"); s_i.st = ST_IDLE; }
        return JOB_WAITING;
    case ST_CM_WAIT:
        if (s_i.cm.failed) { conn_down("CM の確立に失敗"); return JOB_WAITING; }
        if (!s_i.cm.established) return JOB_WAITING;
        session_reset();
        s_i.rra_max = mlx5_qp_max_concurrent_rdma_read(s_i.dev);
        if (s_i.cm.negotiated_initiator_depth && s_i.rra_max > s_i.cm.negotiated_initiator_depth)
            s_i.rra_max = s_i.cm.negotiated_initiator_depth;
        if (s_i.rra_max == 0) s_i.rra_max = 1;
        for (unsigned i = 0; i < ISERT_RX_SLOTS; i++) {
            if (post_rx(i) != 0) { conn_down("RECV を投稿できない"); return JOB_WAITING; }
        }
        uart_printf("[iser] RC QP 確立(qpn=%u、相手の RDMA_READ 受け付け %u 本 -> こちらの同時 READ %u 本)\n",
                    s_i.cm.rc_qp.qpn, s_i.cm.peer_responder_resources, s_i.rra_max);
        s_i.st = ST_RUN;
        return JOB_WAITING;

    case ST_RUN: {
        if (check_dreq()) { conn_down("相手が切断した(DREQ)"); return JOB_WAITING; }
        if (__builtin_expect(s_i.xcold, 0)) {
            /* 他のセッションの TARGET COLD RESET(11.5.1: 全部の接続を閉じる)。 */
            (void)rdma_cm_disconnect(&s_i.cm, 200u);
            conn_down("TARGET COLD RESET");
            return JOB_WAITING;
        }
        if (__builtin_expect(s_i.xreq != 0, 0)) apply_xreq();
        if (s_i.logged_out && timeout_ms(s_i.t_logout, ISERT_LINGER_MS)) {
            /* ログアウトの後、相手の DREQ が来ないまま。こちらから畳む。 */
            (void)rdma_cm_disconnect(&s_i.cm, 200u);
            conn_down("ログアウトの後");
            return JOB_WAITING;
        }
        for (unsigned it = 0; it < 64u; it++) {
            int is_send = 0;
            uint32_t rlen = 0;
            uint8_t synd = 0;
            const int rc = mlx5_qp_poll_cqe(s_i.dev, &s_i.cm.rc_qp, &is_send, &rlen, &synd);
            if (rc == 0) break;
            if (rc < 0) {
                s_i.cqe_err++;
                uart_printf("[iser] CQE エラー(syndrome=0x%02x)\n", synd);
                conn_down("CQE エラー");
                return JOB_WAITING;
            }
            if (is_send) {
                if (s_i.sq_head == s_i.sq_tail) continue;
                const uint8_t op = s_i.sq[s_i.sq_head % ISERT_SQ_RING].op;
                const unsigned ti = s_i.sq[s_i.sq_head % ISERT_SQ_RING].task;
                s_i.sq_head++;
                if (op == SQ_SEND_FREE) {
                    s_i.task[ti].in_use = 0;
                } else if (op == SQ_WRITE) {
                    isert_task_t *wt = &s_i.task[ti];
                    if (wt->sig1) {
                        /* HCA に照合させた読み出し: 結果を見てから応答する。 */
                        const int si = SIG_IDX(wt->sig1);
                        const int sent = (wt->sig1 & SIG_SENT) != 0;   /* 応答は積んである */
                        const int map = (wt->sig1 & SIG_MAP) != 0;
                        wt->sig1 = 0;
                        s_sig_wqebb -= 8u;
                        dif_stat_t *ds = dif_stat_here();
                        if (!map) ds->hw_chk_blocks += wt->total / 512u;
                        const int bad = mlx5_sig_take_err(&s_i.cm.rc_qp, si);
                        mlx5_sig_put(&s_i.cm.rc_qp, si);
                        if (isert_kick() < 0) { conn_down("待っていた RDMA を出せない"); return JOB_WAITING; }
                        if (sent) { if (bad && !map) ds->hw_err++; continue; }
                        int rc;
                        if (wt->aborted) { wt->in_use = 0; rc = 0; }
                        else if (bad) { ds->hw_err++; rc = send_check(ti, SCSI_SK_ABORTED_COMMAND, 0x10u, 0x01u, 0, 0); }
                        else rc = send_good(ti, wt->edtl, wt->total);
                        if (rc < 0) { conn_down("応答を送れない"); return JOB_WAITING; }
                    }
                } else if (op == SQ_SEND_LOGIN) {
                    s_i.login_busy = 0;
                    if (s_i.login_failed) {
                        /* Login reject が届いた。接続を閉じてログインの状態を戻す(RFC 7143 11.13.5)。 */
                        (void)rdma_cm_disconnect(&s_i.cm, 200u);
                        conn_down("Login を断った後");
                        return JOB_WAITING;
                    }
                } else if (op == SQ_READ) {
                    s_i.rra_inflight--;
                    s_i.rd[ti].len = 0;
                    if (s_i.task[ti].aborted) {
                        if (s_i.task[ti].sig1) {
                            mlx5_sig_put(&s_i.cm.rc_qp, SIG_IDX(s_i.task[ti].sig1));
                            s_i.task[ti].sig1 = 0;
                            s_sig_wqebb -= 8u;
                        }
                        /* 捨てたタスクには応答しない。TMF の応答がこの RDMA_READ の終わりを待っていれば、
                         * 最後の 1 つで応答する(handle_tmf())。 */
                        s_i.task[ti].in_use = 0;
                        if (s_i.task[ti].tmf_waited) {
                            s_i.task[ti].tmf_waited = 0;
                            if (s_i.tmf_wait) s_i.tmf_wait--;
                            if (s_i.tmf_pend && s_i.tmf_wait == 0) {
                                s_i.tmf_pend = 0;
                                if (send_tmf_rsp(s_i.tmf_itt, ISCSI_TMF_RSP_COMPLETE) < 0) {
                                    conn_down("TMF の応答を送れない");
                                    return JOB_WAITING;
                                }
                                if (s_i.tmf_cold) { s_i.logged_out = 1; s_i.t_logout = timer_now(); }
                            }
                        }
                    } else if ((isert_write_dif(ti), send_good(ti, s_i.task[ti].edtl, s_i.task[ti].total)) < 0) {
                        conn_down("応答を送れない");
                        return JOB_WAITING;
                    }
                    if (isert_kick() < 0) { conn_down("RDMA_READ を出せない"); return JOB_WAITING; }
                }
                continue;
            }
            /* 受信。投稿した順に完了する。 */
            const unsigned slot = s_i.rq_order[s_i.rq_head++ % ISERT_RX_SLOTS];
            dcache_invalidate_range(s_i.rx[slot], rlen);
            if (!sq_room()) {
                /* 送信の枠が無い(相手が窓を守っていれば起きない)。 */
                conn_down("SQ があふれた");
                return JOB_WAITING;
            }
            s_i.cur_slot = (uint16_t)slot;
            s_i.cur_held = 0;
            if (dispatch(s_i.rx[slot], rlen) < 0) {
                conn_down("PDU を処理できない");
                return JOB_WAITING;
            }
            if (__builtin_expect(s_i.cur_held, 0)) {
                /* CmdSN の先回り: スロットは投稿し直さずに保留する(長さをここで控える)。 */
                for (unsigned i = 0; i < ISERT_HOLD_MAX; i++)
                    if (s_i.hold[i].used && !s_i.hold[i].phantom && s_i.hold[i].slot == slot) s_i.hold[i].len = rlen;
                continue;
            }
            if (post_rx(slot) != 0) { conn_down("RECV を再投稿できない"); return JOB_WAITING; }
            /* CmdSN の穴が埋まったら保留していたものを処理する(普段は hold_n = 0)。 */
            if (__builtin_expect(s_i.hold_n != 0, 0) && isert_drain() < 0) {
                conn_down("保留した PDU を処理できない");
                return JOB_WAITING;
            }
        }
        return JOB_WAITING;
    }
    default:
        return JOB_WAITING;
    }
}

/* ---------------------------------------------------------------- 公開 */

int iscsit_iser_started(void) { return s_iser[0].started || s_iser[1].started; }

/*=================================================================
 * HCA を作り直す前に(R5)、その装置の iSER ターゲットの接続を**装置に触らずに**捨てる。
 * QP の記録を消し、CM ジョブを取り消し、本体のジョブには次の周回で待ち受けに戻らせる。
 * 全コアを止めている間に呼ぶ。相手(イニシエータ)は RC の再送が尽きて自分で繋ぎ直す。
 *
 * 戻り値:
 *   畳んだ実体の数
 * コール元:
 *   main.c の app_hca_recover()
 * ===============================================================*/
unsigned iscsit_iser_hca_lost(mlx5_dev_t *dev)
{
    unsigned n = 0;
    for (unsigned k = 0; k < ISERT_INSTANCES; k++) {
        isert_t *o = &s_iser[k];
        if (!o->started || o->dev != dev) continue;
        memset(&o->cm.rc_qp, 0, sizeof(o->cm.rc_qp));
        memset(&o->cm.gsi_qp_storage, 0, sizeof(o->cm.gsi_qp_storage));
        o->cm.established = 0;
        job_cancel_by_ctx(&o->cm);
        o->hca_reset = 1;
        n++;
    }
    return n;
}

int iscsit_iser_start(mlx5_dev_t *dev, const char *self_label, const uint8_t peer_mac[6], unsigned inst,
                      unsigned core)
{
    if (inst >= ISERT_INSTANCES) return -1;
    if (!dev->sho) {
        /* RAM ディスクは 1 ブロック 520 バイト(dif.h)で、RDMA は署名 mkey で 512 バイトに読み替える。 */
        uart_printf("[!] iser: %s の HCA は署名のオフロード(sho)を持たないので、RAM ディスクへ RDMA できない\n", self_label);
        return -1;
    }
    s_cur = &s_iser[inst];
    if (s_i.started) {
        uart_printf("iser: %s では既に起動済み\n", self_label);
        return -1;
    }
    s_i.dev = dev;
    s_i.self_label = self_label;
    memcpy(s_i.peer_mac, peer_mac, 6);
    memset(&s_i.pref, 0, sizeof(s_i.pref));
    s_i.pref.max_recv_dsl = ISERT_TRDSL;
    s_i.pref.first_burst = 65536u;
    s_i.pref.max_burst = 262144u;
    s_i.pref.max_outstanding_r2t = 1u;
    s_i.pref.initial_r2t = 1;
    s_i.pref.immediate_data = 1;
    s_i.pref.allow_crc32c = 0;    /* iSER ではダイジェストを使わない */
    s_i.pref.tpgt = 1;
    s_i.pref.target_alias = "vfio_nvme";
    s_i.pref.iser = 1;
    s_i.pref.target_recv_dsl = ISERT_TRDSL;
    session_reset();
    if (arm_cm() != 0) {
        uart_printf("iser: CM ジョブを作れない\n");
        return -1;
    }
    s_i.job = job_spawn(isert_step, &s_i, "iser-target");
    if (!s_i.job) {
        uart_printf("iser: ジョブを作れない\n");
        return -1;
    }
    /* 受け持つコアに固定する(pf1 は core1、2 ポートのときの pf0 は core2)。 */
    if (core == 1u ? smp_boot_core1() == 0 : core == 2u ? smp_boot_core2() == 0 : 0) job_pin_to_core(s_i.job, core);
    s_i.started = 1;
    uart_printf("[iser] %s で iSER ターゲットを開始(%s、ポート %u)\n", self_label, ISCSIT_DEFAULT_IQN,
                ISCSIT_ISER_PORT);
    return 0;
}

void iscsit_iser_stats_clear(void)
{
    for (unsigned k = 0; k < ISERT_INSTANCES; k++) {
    s_cur = &s_iser[k];
    s_i.logins = s_i.logouts = s_i.rejects = s_i.check_cond = s_i.tmf = s_i.nop = s_i.cqe_err = s_i.disconnects = 0;
    s_i.cmds = s_i.reads = s_i.writes = s_i.bytes_read = s_i.bytes_written = 0;
    }
}

void iscsit_iser_status(void)
{
    if (!iscsit_iser_started()) {
        uart_printf("iser: 未起動(`iscsitiser <相手の MAC>`)\n");
        return;
    }
    for (unsigned k = 0; k < ISERT_INSTANCES; k++) {
    s_cur = &s_iser[k];
    if (!s_i.started) continue;
    uart_printf("iser: %s(%s)  状態 %s  qpn=%u  RDMA_READ 同時 %u 本\n", ISCSIT_DEFAULT_IQN, s_i.self_label,
                s_i.st == ST_RUN ? (s_i.ffp ? "Full Feature" : "login") : "接続待ち",
                s_i.cm.rc_qp.qpn, s_i.rra_max);
    uart_printf("  ログイン %u、ログアウト %u、切断 %u、Reject %u、CHECK CONDITION %u、TMF %u、NOP %u、CQE エラー %u\n",
                s_i.logins, s_i.logouts, s_i.disconnects, s_i.rejects, s_i.check_cond, s_i.tmf, s_i.nop, s_i.cqe_err);
    uart_printf("  SCSI %llu(読み %llu / 書き %llu)、読 %llu / 書 %llu バイト\n",
                (unsigned long long)s_i.cmds, (unsigned long long)s_i.reads, (unsigned long long)s_i.writes,
                (unsigned long long)s_i.bytes_read, (unsigned long long)s_i.bytes_written);
    }
}
