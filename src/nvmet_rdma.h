#ifndef NVMET_RDMA_H
#define NVMET_RDMA_H

#include <stdint.h>
#include "mlx5_qp.h"
#include "rdma_cm.h"
#include "job.h"
#include "nvme_types.h"
#include "nvmet_auth.h"
#include "nvmet_pr.h"

#define NVMET_RDMA_LBA_SIZE      512u
#define NVMET_RDMA_NS_LBA_COUNT (NVMET_RDMA_RAMDISK_SLOT_SIZE / NVMET_RDMA_LBA_SIZE)
#define NVMET_RDMA_INLINE_MAX  4096u  /* in-capsule データの上限(Linux nvmet の既定と同じ)*/
#define NVMET_RDMA_MSG_MAX     (64u + NVMET_RDMA_INLINE_MAX)
#define NVMET_RDMA_ID_BUF_LEN  4096u
#define NVMET_RDMA_SUBNQN "nqn.2014-08.org.nvmexpress:uuid:deadbeef-rdma-babe-dead-beefcafebabe"

#define NVMET_RDMA_SC_ERROR 0x0002u

/* パイプラインのスロット数 = **投稿しておく RECV の本数**。
 * ホストへ広告する MAXCMD(下)より必ず大きくすること。**同じ値にすると
 * ホストが上限まで出した瞬間に RQ が空になり、以後の CapsuleCmd が
 * RNR NAK でリトライに落ちる**(エラーは 1 つも出ず、ただ極端に遅くなる)。
 * 実機では qd=12 の 64k write が 830 -> 2 MiB/s に落ちた。 */
#define NVMET_RDMA_MAX_PENDING 256u

/* **IO キュー(= RC QP、= コネクション)の本数の上限。**
 * 0 番の RC QP は admin が使うので、上限は MLX5_NUM_RCQP - 1 まで上げられる。
 * **以前は 1 本固定**で、Set Features(Number of Queues)も常に 0(=1 本)を
 * 返していたため、ホストから見ても 1 本しか張れなかった。 */
#define NVMET_RDMA_IO_QUEUES 4u

/* 非一時ストアへ切り替えるコピー長の下限(`ntcopy`)。0 で常に非一時。 */
extern volatile uint32_t g_nvmetr_nt_copy_min;

/* [計装] キューごとのポーリング周回数 / 空回り / コマンド数(`rdmastat`)。
 * 添字は queue_id(0=admin、1..=IO)。第 2 添字は 1 キュー 1 キャッシュライン
 * に離すためのパディングで、使うのは [0] だけ。 */
extern volatile uint64_t g_nvmetr_polls[NVMET_RDMA_IO_QUEUES + 1u][8];
extern volatile uint64_t g_nvmetr_empty[NVMET_RDMA_IO_QUEUES + 1u][8];
extern volatile uint64_t g_nvmetr_cmds[NVMET_RDMA_IO_QUEUES + 1u][8];

/* **IO キューのジョブを何コアへ散らすか**(シェルの `rdmacores`)。1=従来。
 * SPDK は起動時の CPU マスクぶん reactor(poll group)を持ち、新しい qpair を
 * **round-robin で poll group へ割り当てる**。kernel nvmet-rdma はキューごとに
 * comp_vector を変えて別 CPU の workqueue で完了処理を回す。**どちらも
 * 複数コアを使う**ので、それに合わせる。
 *
 * **RDMA は RSS を通らない**(RC QP の CQ をジョブが直接ポーリングする)ので、
 * NIC 側の設定は要らず、**ジョブの pin 先を散らすだけでよい**。
 * `netmt`(Ethernet の RSS)とは独立。 */
extern volatile uint32_t g_nvmet_rdma_cores;

/* Identify Controller の MAXCMD として広告する値(ホストの同時発行数の上限)。
 * SQ は 64 WQEBB なので、1 コマンドあたり最大 2 WQE として 32 まで。 */
#define NVMET_RDMA_MAXCMD 128u

typedef enum {
    NVMETR_ST_CM_SPAWN = 0,
    NVMETR_ST_CM_WAIT,
    NVMETR_ST_POST_RECV,
    NVMETR_ST_WAIT_CAPSULE,
    NVMETR_ST_DATA_MOVE,
    NVMETR_ST_WAIT_DATA_MOVE,
    NVMETR_ST_SEND_RESP,
    NVMETR_ST_WAIT_RESP_SENT,
    NVMETR_ST_PIPELINE_SETUP,
    NVMETR_ST_PIPELINE_LOOP,
    NVMETR_ST_WAIT_IO_GONE,   /* admin の切断の後、IO キューのジョブが全部終わるのを待つ */
} nvmet_rdma_state_t;

typedef struct {
    uint16_t ctrlr_id;   /* cntlid(既定 1。nvme_rdma.c の cntlid と一致させる) */
    uint16_t cntlid_cfg; /* この組が名乗る cntlid(0 なら 1)。2 ポートで受けるとき組ごとに変える */
    /* Set Features(Number of Queues)でホストと合意した IO キュー本数。
     * **ホストの要求とこちらの上限の小さいほう。** 0 = まだ合意していない。 */
    volatile uint32_t io_queues_granted;
    /* Get Features で返す値(TCP の nvmet.c と同じ 4 つ)。KATO は admin の Connect の cdw12、
     * Async Event の設定は Set Features で受けた値。 */
    uint32_t kato_ms;
    uint32_t aen_config;
    uint32_t cc;
    int      cc_en;

    volatile uint8_t id_ctrl[NVMET_RDMA_ID_BUF_LEN] __attribute__((aligned(64)));
    volatile uint8_t id_ns[NVMET_RDMA_ID_BUF_LEN] __attribute__((aligned(64)));
    /* Identify の CNS=0x02(Active Namespace ID List)/ 0x03(記述子リスト)/ 0x06(NVM の
     * Identify Controller、DSM の上限)/ 0x05 と未使用の名前空間(ゼロ埋め)。起動時に組み立てる。 */
    volatile uint8_t id_list[NVMET_RDMA_ID_BUF_LEN] __attribute__((aligned(64)));
    volatile uint8_t id_desc[NVMET_RDMA_ID_BUF_LEN] __attribute__((aligned(64)));
    volatile uint8_t id_nvm[NVMET_RDMA_ID_BUF_LEN] __attribute__((aligned(64)));
    volatile uint8_t id_zero[NVMET_RDMA_ID_BUF_LEN] __attribute__((aligned(64)));

    /* 予約(nvmet_pr.c、ドメインは NVMET_PR_DOM_RDMA)。ホスト識別子は admin の Connect のデータの
     * 先頭 16 バイト。 */
    nvmet_pr_ctrl_t pr;
    /* 保留中の Asynchronous Event Request(AERL=0 = 同時 1 個)。**応答を送らずに admin の
     * パイプラインのスロットを 1 つ握ったままにする**(そのスロットの受信は応答を送るまで投稿し直さない)。 */
    volatile int aer_pending;
    unsigned     aer_slot;
    uint16_t     aer_cid;
    uint64_t     start_tick;   /* SMART の power_on_hours の起点 */

    volatile uint8_t *ram_disk;   /* 1 ブロック 520 バイト(データ 512 + 保護情報 8、dif.h)。ポインタはデータだけを数えた位置で扱う */

    /* in-band 認証(DH-HMAC-CHAP、nvmet_auth.c)。admin と IO の全キューで共有
     * (認証するのは admin キューだけ。IO キューの Connect は、admin の認証が
     * 済むまで拒否する)。 */
    nvmet_auth_sess_t auth;
    /* admin キューの Fabrics コマンドのデータ置き場(Connect 1024 バイト、
     * Authentication Send / Receive)。**Linux のホストは admin キューで
     * in-capsule を使わない**ので、keyed SGL で RDMA_READ / RDMA_WRITE する。 */
    volatile uint8_t fab_buf[NVME_AUTH_RECV_BYTES] __attribute__((aligned(64)));
} nvmet_rdma_ctrl_t;

/* 1インスタンス分の RAM ディスク容量(dma_alloc で確保する、nvmet_rdma.c)。 */
#define NVMET_RDMA_RAMDISK_SLOT_SIZE 0x10000000ULL  /* 256MB */

typedef struct {
    uint16_t cid;
    uint8_t  opcode;
    uint8_t  fctype;
    uint32_t nsid;
    uint32_t cdw10, cdw11, cdw12;
    uint64_t ksgl_addr;
    uint32_t ksgl_len;
    uint32_t ksgl_key;
    uint64_t io_slba;
    int      need_data_move;
    int      data_inline;        /* 1=データが受信 capsule に載っている(RDMA_READ 不要)*/
    uint32_t inline_off;        /* capsule 先頭の SQE(64B)からの相対オフセット */
    uint32_t inval_rkey;        /* 非0なら応答を SEND_WITH_INVALIDATE で返す */
    int      data_move_is_write;
    int      fab_data;          /* 1=データの相手は ctrl->fab_buf(admin の Fabrics コマンド)*/
    uint32_t resp_dw0;
    uint32_t resp_dw1;
    uint16_t resp_status;
    /* 1 = データの相手はこのスロットの受信バッファの SQE の後ろ(NVMET_RDMA_STAGE_OFF から
     * NVMET_RDMA_INLINE_MAX バイト)。範囲の一覧・予約の鍵・Compare の比較データを受け取り、
     * Report / Get Log Page / Get Features の応答を組み立てる置き場。**受信バッファは応答の SEND が
     * 終わるまで投稿し直さない**ので、RDMA_READ / RDMA_WRITE が終わるまでほかに使われない。 */
    uint8_t  stage;
    uint8_t  sig1;      /* 署名 mkey を借りている(NR_SIG_IDX / NR_SIG_MAP / NR_SIG_SENT。0 = 借りていない)*/
    uint8_t  defer;     /* 1 = 応答を今は送らない(Asynchronous Event Request)*/
    uint8_t  id_sel;    /* Identify の応答の出どころ(nvmet_rdma.c の NVMETR_ID_*)*/
    uint32_t cmp_off;   /* Compare: 比べ終えたバイト数(置き場 4096 バイトずつ RDMA_READ で引く)*/
} nvmet_rdma_pl_pending_t;

#define NVMET_RDMA_STAGE_OFF 64u

/* SQ(RDMA_WRITE/READ+応答SEND)の完了を先入れ先出しで追跡する。 */
typedef struct {
    int      is_resp_send;
    unsigned slot;
} nvmet_rdma_pl_sqop_t;

typedef struct {
    nvmet_rdma_pl_pending_t pending[NVMET_RDMA_MAX_PENDING];
    volatile uint8_t recv_bufs[NVMET_RDMA_MAX_PENDING][NVMET_RDMA_MSG_MAX] __attribute__((aligned(64)));
    volatile uint8_t resp_bufs[NVMET_RDMA_MAX_PENDING][NVME_CQE_LEN] __attribute__((aligned(64)));

    unsigned rq_order[NVMET_RDMA_MAX_PENDING];
    unsigned rq_head, rq_tail;

    nvmet_rdma_pl_sqop_t sq_ops[NVMET_RDMA_MAX_PENDING * 2u];
    unsigned sq_head, sq_tail;

    uint32_t rra_inflight;
    uint32_t rra_max;
    unsigned rra_pending[NVMET_RDMA_MAX_PENDING];
    unsigned rra_pending_head, rra_pending_tail;
    /* 署名 mkey の空きを待つスロット(RAM ディスクとの RDMA は必ず署名 mkey を通す。dif.h)*/
    unsigned sigw[NVMET_RDMA_MAX_PENDING];
    unsigned sigw_head, sigw_tail;
} nvmet_rdma_pl_state_t;

typedef struct nvmet_rdma_ctx nvmet_rdma_ctx_t;

struct nvmet_rdma_ctx {
    rdma_cm_ctx_t cm;

    nvmet_rdma_ctrl_t *ctrl;

    uint8_t  queue_id;

    int      enable_io_queue;

    volatile uint8_t recv_buf[NVMET_RDMA_MSG_MAX] __attribute__((aligned(64)));
    volatile uint8_t send_buf[NVMET_RDMA_MSG_MAX] __attribute__((aligned(64)));

    /* 現在処理中のコマンドの解析結果(DATA_MOVE/SEND_RESPステートで参照)。 */
    uint32_t recv_len;
    uint8_t  opcode;
    uint8_t  fctype;
    uint32_t nsid;
    uint16_t cid;
    uint32_t cdw10, cdw11, cdw12;
    uint64_t ksgl_addr;
    uint32_t ksgl_len;
    uint32_t ksgl_key;
    uint32_t resp_dw0;
    uint32_t resp_dw1;
    uint16_t resp_status;
    int      need_data_move;      /* 1ならDATA_MOVEステートを経由する */
    int      data_inline;         /* 1ならデータが受信capsuleに載っている */
    int      data_move_is_write;
    int      fab_data;            /* 1ならデータの相手は ctrl->fab_buf */
    uint64_t io_slba;             /* Write時、RDMA_READ完了後にram_diskへコミットする位置 */
    uint8_t  stage;               /* 1 なら置き場を使うコマンド(非パイプライン経路では扱わない)*/
    uint8_t  np_sig1;             /* 非パイプライン経路で借りた署名 mkey(添字 + 1、0 = 無し)*/
    uint8_t  id_sel;

    /* SMART のカウンタ(このキューが処理した数。ログを作るときに足し合わせる)。 */
    uint64_t st_rd_cmds, st_wr_cmds, st_rd_bytes, st_wr_bytes;

    uint64_t deadline;
    int      failed;
    int      established;

    volatile int stop_requested;
    /* IO キューだけが DREQ で切られたとき admin のジョブが立てる。IO キューのジョブが自分の QP を捨てて
     * 同じ枠の受け皿(CM_SPAWN)へ戻る(admin を残したまま qpair を作り直すホスト = SPDK の bdev_nvme のため)。 */
    volatile int requeue;
    /* IO キューの RC QP がエラーになった(PLAN_recovery.md の R3)。1 = IO キューのジョブが立てる(以後 QP に
     * 触らない)、2 = admin のジョブが相手へ DREQ を送って requeue を立てた。requeue で 0 に戻る。
     * DREQ を IO キューのジョブから送らないのは、GSI への送信を admin のコアに限るため。 */
    volatile int qp_fatal;

    int pipeline_enabled;

    nvmet_rdma_pl_state_t pl;

    /* [関数ポインタ登録先] nvmetr_on_admin_established(nvmet_rdma.c、s_standalone_ctxに登録)。 */
    void (*on_established)(nvmet_rdma_ctx_t *self);

    const char *self_label;
    uint8_t peer_mac_fallback[6];
    /* [関数ポインタ登録先] nvmetr_on_admin_disconnected(nvmet_rdma.c、s_standalone_ctxに登録)。 */
    void (*on_disconnected)(nvmet_rdma_ctx_t *self);
};

/* 外部ホスト向けの常駐 NVMe-oF RDMA ターゲットを起動する。
 * peer_mac は REP を返すときの宛先 L2 アドレス(CM には含まれないため)。 */
/* inst = 組の番号(0 = pf1、1 = pf0。2 ポートで受けるとき両方起動する)。 */
void nvmet_rdma_run_standalone(mlx5_dev_t *dev, const char *self_label, const uint8_t peer_mac[6],
                               unsigned inst, unsigned acore);

job_result_t nvmet_rdma_job_step(job_t *self);

/* 終了の手順用: 確立している全キューへ CM の DREQ を送る(IO キュー -> admin の順)。
 * **ワーカを止めた後に呼ぶ**(GSI をこのスレッドが直接回す)。送った本数を返す。 */
unsigned nvmet_rdma_shutdown(void);
/* HCA の作り直し(R5): 装置に触らずに常駐ターゲットを畳む / 作り直した後に立て直す。 */
unsigned nvmet_rdma_hca_lost(mlx5_dev_t *dev);
unsigned nvmet_rdma_hca_restart(mlx5_dev_t *dev);

/* IO キューの RC QP のエラーで枠を作り直した回数(PLAN_recovery.md の R3、`qerr`)。 */
extern volatile uint32_t g_nvmetr_qp_fatal_count;

#endif /* NVMET_RDMA_H */
