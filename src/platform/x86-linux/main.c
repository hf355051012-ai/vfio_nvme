#include "uart.h"
#include "timer.h"
#include "smp.h"
#include "crc32c.h"
#include "crypto.h"
#include "nvme_auth.h"
#include "nvmet_tls.h"
#include "vfio.h"
#include "mlx5.h"
#include "nvme_rdma.h"
#include "rdma_short.h"
#include "net.h"
#include "arp.h"
#include "ip.h"
#include "icmp.h"
#include "ipv6.h"
#include "udp.h"
#include "netif.h"
#include "pmtu.h"
#include "ipfrag.h"
#include "job.h"
#include "nvme.h"
#include "nvmet.h"
#include "nvmet_rdma.h"
#include "nvmet_pr.h"
#include "iscsi.h"
#include "iscsit.h"
#include "iscsit_iser.h"
#include "iscsi_iser_init.h"
#include "iscsi_init.h"
#include "iscsi_pdu.h"
#include "scsi.h"

#include <stdint.h>
#include <string.h>
#include <unistd.h>   /* read/usleep(常駐シェルの非ブロッキング入力・アイドル待ち) */
#include <fcntl.h>
#include <stdlib.h>   /* atoi/strtoul/exit */
#include <termios.h>  /* raw モード(履歴/矢印キーのため canonical/echo を無効化) */
#include <stdio.h>    /* setvbuf(raw モードで1文字ずつ即時エコーするため無バッファ化) */
#include <signal.h>   /* 終了の手順(SIGINT/SIGTERM/SIGHUP と致命的なシグナル) */
#include <poll.h>
#include <pthread.h>
#include <sys/signalfd.h>
#include "timestamp.h" /* ts コマンド(ts_log ダンプ) */
#include "tcp.h"       /* ackthresh コマンド(g_tcp_ack_threshold) */
#include "ipsec.h"     /* ipsec コマンド */
#include "ike.h"
#include "rfctest.h"   /* rfctest コマンド */
#include "dif.h"       /* ramdif コマンド(RAM ディスクの保護情報) */

/*=================================================================
 * CRC32C を 2 段階で確認する。
 *  (1) 既知テストベクタ CRC32C("123456789")=0xE3069283
 *  (2) ポインタのアライメント 0〜7 の全パターンで、1 バイト単位の基準計算と
 *      一致すること(crc32c() は先頭端数を食って 8 整列させてから 8 バイト
 *      単位で回すため、オフセットごとに通る経路が変わる。ダイジェストを
 *      有効にすると実際にデータ開始位置が 4 整列になるので、この検証が
 *      無いと片方の経路だけ壊れていても気づけない)
 * crc32c() は生の実行中 CRC を返す規約なので、ここで ~ を取る。
 *
 * 戻り値:
 *   0=全て一致、-1=不一致
 * コール元:
 *   main()
 * ===============================================================*/
static int crc32c_selftest(void)
{
    const char *v = "123456789";
    uint32_t digest = ~crc32c(0xFFFFFFFFu, v, 9);
    int ok = (digest == 0xE3069283u);
    uart_printf("[selftest] crc32c(\"123456789\") = 0x%08X (期待 0xE3069283) -> %s\n",
                digest, ok ? "OK" : "NG");

    static uint8_t buf[4096 + 8];
    for (unsigned i = 0; i < sizeof(buf); i++) buf[i] = (uint8_t)(i * 31u + 7u);
    int align_ok = 1;
    for (unsigned off = 0; off < 8u; off++) {
        /* 基準: 長さ1で呼べば必ず1バイト単位の経路を通る */
        uint32_t ref = 0xFFFFFFFFu;
        for (unsigned i = 0; i < 4096u; i++) ref = crc32c(ref, &buf[off + i], 1);
        uint32_t got = crc32c(0xFFFFFFFFu, &buf[off], 4096u);
        if (got != ref) {
            uart_printf("[selftest] crc32c align off=%u: 0x%08X != 基準 0x%08X -> NG\n",
                        off, got, ref);
            align_ok = 0;
        }
    }
    uart_printf("[selftest] crc32c 全アライメント(offset 0-7, 4096B) -> %s\n",
                align_ok ? "OK" : "NG");

    return (ok && align_ok) ? 0 : -1;
}

/*=================================================================
 * T10-DIF の CRC16 の自己検査。既知の値("123456789" = 0xD0DB)と、速い経路(4 本の畳み込み /
 * 1 本の畳み込み)が 1 ビットずつの基準計算と、長さ 16〜8192 バイト・開始位置 0〜15 で一致すること。
 * PI の付与と照合(dif_gen / dif_check)が、データ・ref を 1 ビット壊すと必ず落ちることも見る。
 *
 * 戻り値:
 *   0=全て一致、-1=不一致
 * コール元:
 *   main()
 * ===============================================================*/
static int crc16t10_selftest(void)
{
    crc16_t10dif_init();
    uint16_t v = crc16_t10dif("123456789", 9);
    int ok = (v == 0xD0DBu);
    static uint8_t buf[8192 + 16];
    uint32_t x = 0x12345678u;
    for (unsigned i = 0; i < sizeof(buf); i++) { x = x * 1103515245u + 12345u; buf[i] = (uint8_t)(x >> 16); }
    int fast_ok = 1;
    for (unsigned len = 16; len <= 8192u && fast_ok; len += (len < 1024u ? 16u : 528u)) {
        for (unsigned off = 0; off < 16u; off++) {
            if (crc16_t10dif(&buf[off], len) != crc16_t10dif_ref(&buf[off], len)) {
                uart_printf("[selftest] crc16 t10 len=%u off=%u -> NG\n", len, off);
                fast_ok = 0;
                break;
            }
        }
    }
    int pi_ok = 1;
    {
        /* 1 ブロック 520 バイト(データ 512 + PI 8)の形で付けて照合する */
        static uint8_t blk[16 * DIF_STRIDE];
        for (unsigned i = 0; i < 16u; i++) memcpy(&blk[i * DIF_STRIDE], &buf[i * 512u], 512u);
        dif_gen(blk, 16, 1000u);
        uint32_t bad = 99;
        if (dif_check(blk, 16, 1000u, &bad) != DIF_OK) pi_ok = 0;
        blk[5 * DIF_STRIDE + 100] ^= 0x01u;
        if (dif_check(blk, 16, 1000u, &bad) != DIF_ERR_GUARD || bad != 5) pi_ok = 0;
        blk[5 * DIF_STRIDE + 100] ^= 0x01u;
        if (dif_check(blk, 16, 1001u, &bad) != DIF_ERR_REF || bad != 0) pi_ok = 0;
        /* 0 の 512 バイトの guard は 0(dif_set_zero() の前提) */
        static uint8_t z[512];
        if (crc16_t10dif(z, 512) != 0) pi_ok = 0;
        /* 論理位置(データだけを数えた位置)の写し・比較・CRC が PI を飛ばすこと(dif_selftest_lmap())*/
        if (dif_selftest_lmap() != 0) pi_ok = 0;
    }
    uart_printf("[selftest] crc16 t10-dif(\"123456789\") = 0x%04X (期待 0xD0DB)、速い経路 %s、PI の照合 %s"
                "(RAM ディスクの 1 ブロック %u バイト)\n",
                v, fast_ok ? "一致" : "不一致", pi_ok ? "OK" : "NG", (unsigned)DIF_STRIDE);
    return (ok && fast_ok && pi_ok) ? 0 : -1;
}

/*=================================================================
 * タイマ周波数を表示し、timer_delay_ms(10) の実測経過を出す。
 *
 * コール元:
 *   main()
 * ===============================================================*/
static void timer_selftest(void)
{
    uart_printf("[selftest] timer_freq = %u Hz\n", (uint32_t)timer_freq());
    uint64_t t0 = timer_now();
    timer_delay_ms(10u);
    uint64_t us = get_us_from(t0);
    uart_printf("[selftest] timer_delay_ms(10) 実測経過 = %u us (>=10000 なら OK)\n",
                (uint32_t)us);
}

/*=================================================================
 * スピンロックの lock/unlock が期待通り状態を変えるかを確認する。
 *
 * コール元:
 *   main()
 * ===============================================================*/
static void spinlock_selftest(void)
{
    smp_spinlock_t lock = 0;
    smp_spin_lock(&lock);
    int held = (lock != 0);
    smp_spin_unlock(&lock);
    int freed = (lock == 0);
    uart_printf("[selftest] spinlock lock/unlock -> %s\n",
                (held && freed) ? "OK" : "NG");
}

/*=================================================================
 * core1 を起動し、ハートビートが増加すること(pthread が実際に回っている
 * こと)を確認する。
 *
 * コール元:
 *   main()
 * ===============================================================*/
static void smp_selftest(void)
{
    uart_printf("[selftest] smp_core_index()(メインスレッド) = %u (期待 0)\n",
                smp_core_index());
    if (smp_boot_core1() != 0) {
        uart_printf("[selftest] smp_boot_core1 失敗\n");
        return;
    }
    uint64_t hb0 = g_core1_heartbeat;
    timer_delay_ms(50u);
    uint64_t hb1 = g_core1_heartbeat;
    uart_printf("[selftest] core1 alive=%d heartbeat %u -> %u (増加していれば pthread 稼働) -> %s\n",
                g_core1_alive, (uint32_t)hb0, (uint32_t)hb1,
                (hb1 > hb0) ? "OK" : "NG");
}

static mlx5_dev_t s_dev0, s_dev1; /* 大きい構造体なので static */
static void app_link_stat(const char *a);   /* `linkstat`(R4)*/
static void app_hca_stat(const char *a);    /* `hcastat`(R5)*/
static void app_hca_fault(const char *a);   /* `hcafault`(R5)*/
static void app_wdog_cmd(const char *a);    /* `wdog`(R6)*/
static void app_hca_detect(void);            /* HCA の診断(R5、監視スレッドから)*/
static int s_mcpromisc_on = 1;               /* `mcpromisc` の最後の設定(HCA を作り直した後に流し直す)*/

/*=================================================================
 * VFIO スロットの PF を掴んで ConnectX を bring-up する。Bus Master を
 * 有効化し BAR0 を mmap して dev->bar0_base に入れ、mlx5_hca_bringup() を
 * 通す。
 *
 * 引数:
 *   slot     - vfio_init() が返したスロット番号
 *   dev      - 初期化する HCA ハンドル
 *   pf_index - 0=PF0 / 1=PF1(DMA 領域の前半後半の割り当てに使う)
 *   label    - ログ用の名前("PF0" 等)
 * 戻り値:
 *   0=成功、-1=失敗
 * コール元:
 *   run_dual_pf()
 * ===============================================================*/
static int bringup_pf(int slot, mlx5_dev_t *dev, uint8_t pf_index, const char *label)
{
    if (slot < 0) {
        uart_printf("[main] %s: vfio_init 失敗 -- vfio-pci バインド / IOMMU を確認\n", label);
        return -1;
    }
    /* **前のプロセスが残した状態を前提にして始める。** vfio-pci も open のときに FLR を
     * 試みるが、失敗しても何も言わないので、ここで明示的に行い結果を残す。
     * VFIO_NVME_NOFLR=1 で飛ばす(陰性対照)。 */
    /* VFIO_NVME_EQMASK=<16 進>: EQ で購読するイベントを絞る(0 = 何も購読しない。R2 の陰性対照)。 */
    const char *eqmask = getenv("VFIO_NVME_EQMASK");
    if (eqmask != NULL && *eqmask) g_mlx5_eq_mask_and = strtoull(eqmask, NULL, 16);
    /* VFIO_NVME_EQPAGES=0: ページ要求に答えない(試験用。FW が出し直し続けるので EQ の一周を確かめられる)。 */
    const char *eqpages = getenv("VFIO_NVME_EQPAGES");
    if (eqpages != NULL && strcmp(eqpages, "0") == 0) g_mlx5_eq_answer_pages = 0;
    const char *noflr = getenv("VFIO_NVME_NOFLR");
    if (!(noflr != NULL && strcmp(noflr, "1") == 0)) (void)vfio_device_reset(slot);
    vfio_enable_bus_master(slot);
    uint32_t id = vfio_cfg_read32(slot, 0x00);
    uart_printf("[main] %s Vendor=0x%04X Device=0x%04X\n", label, id & 0xffffu, (id >> 16) & 0xffffu);

    uint64_t bar_size = 0;
    void *bar0 = vfio_map_bar(slot, 0, &bar_size);
    if (!bar0) {
        uart_printf("[main] %s BAR0 mmap 失敗\n", label);
        return -1;
    }
    memset(dev, 0, sizeof(*dev));
    dev->bar0_base = (uint64_t)(uintptr_t)bar0;
    dev->pf_index  = pf_index;

    int rc = mlx5_hca_bringup(dev, label, 0);
    uart_printf("[main] %s mlx5_hca_bringup -> %d (%s)\n", label, rc, rc == 0 ? "OK" : "FAILED");
    return rc;
}

nvme_ctx_t s_nvme_ctx;
/* 2 ポートのイニシエータの PF1 側(`tcptarget pf1 ..` + `tcpbench .. 2port`)。PF1 の受信はコア 1 が見るので、
 * 接続も読み書きもコア 1 で行う。 */
nvme_ctx_t s_nvme_ctx2;

static nvmet_ctx_t s_x86_nvmet; /* .bss(内蔵 RAM ディスク含む、TCP 経路は CPU 側) */
/* 2 ポートで受けるときの PF0 の実体(`nvmet <port> pf0`)。RAM ディスクは s_x86_nvmet のものを
 * 共有するので、この構造体の中の RAM ディスクは使わない(触らないので実メモリも食わない)。 */
static nvmet_ctx_t s_x86_nvmet2;
static int         s_shell_nvmet2_started;

static uint8_t s_nvmetcp_buf[262144] __attribute__((aligned(4096)));
static uint8_t s_nvmetcp_buf2[262144] __attribute__((aligned(4096)));  /* 2 ポートの PF1 側 */

/*=================================================================
 * mlx5_monitor_summary3() へ渡す PCI コンフィグ空間リード関数。
 *
 * 引数:
 *   ctx - VFIO スロット番号を intptr_t で包んだもの
 *   off - コンフィグ空間オフセット
 * 戻り値:
 *   読んだ 32bit 値
 * コール元:
 *   shell_dispatch() から関数ポインタとして
 * ===============================================================*/
static uint32_t x86_cfg_rd(void *ctx, uint32_t off)
{
    return vfio_cfg_read32((int)(intptr_t)ctx, off);
}

/* ====================================================================== */
/* 常駐シェル(rpi5 の command_shell_run() 相当)                          */
/*                                                                        */
/* rpi5 は main() が対話ループ(command_shell_run)に入り job_scheduler_tick */
/* を回し続けるため、一度ブリングアップしたカードも nvmet ターゲットジョブも */
/* プロセスが終わらない限り常駐する。x86 はこれまで「1モード実行して return */
/* →プロセス終了」だったので毎回コールドスタートになっていた。ここで同じ    */
/* 常駐ループを持たせる: 起動時に1回だけフルブリングアップし、以後は          */
/* コマンドを対話的に受け付け、アイドル時に job_scheduler_tick() を回す。     */
/* これで monitor は再初期化なしで即実行でき、nvmet ターゲットも常駐する。    */
/* ====================================================================== */

/* 終了の手順(PLAN_recovery.md の R1)。定義は run_dual_pf() の近く。 */
static void app_shutdown(const char *reason, int code);
/* 監視スレッド(シグナル / REQ / ERR 割り込み)が立てる旗。0 以外なら終了を求められている。 */
static volatile int s_app_stop_req;
static volatile int s_app_stop_code;   /* 0 以外 = 外の監視に起動し直させる(R6 の L3)*/
static const char *volatile s_app_stop_reason;
/* シェルがコマンドを実行中か(SIGINT を「コマンドの中断」と「終了」に分けるため)。 */
static volatile int s_shell_busy;

static int     s_shell_nvmet_started = 0;
static int     s_shell_tcp_connected = 0;
static uint8_t s_shell_tcp_ipv6      = 0;  /* 現在のセッションが IPv6 か */

/* 定義は下方(ping6/udptest6 群と一緒に置いてある)。 */
static netif_t *shell_peer_ll6(uint8_t out[16]);

/*=================================================================
 * NVMe/TCP の常駐セッション(target@core1 + initiator@core0)を 1 回だけ
 * 確立し、以後の tcpbench で再利用する。`nvmet` コマンドで既にターゲットが
 * 常駐していればそれを使う。
 *
 * 戻り値:
 *   0=確立済み、-1=インターフェース未登録/接続タイムアウト
 * コール元:
 *   shell_tcpbench()
 * ===============================================================*/
/* `tcptarget` で指定する外部 NVMe/TCP ターゲット。RDMA 側の `rdmatarget`
 * (nvme_rdma.c の s_remote)と同じ役割で、**指定すると同一プロセス内の
 * ターゲットを立てず、イニシエータだけを動かす**。
 *
 * これが無いと `tcpbench` は 192.168.101.11:4421(対向 PF)決め打ちで、
 * 外部ホストのターゲットに対する NVMe/TCP の性能が測れない。 */
typedef struct {
    int      enabled;
    uint32_t ip;
    uint16_t port;
    char     subnqn[224];
} shell_tcp_remote_t;
static shell_tcp_remote_t s_tcp_remote;
/* 2 ポートのイニシエータの PF1 側の接続先(`tcptarget pf1 <ip> [port] [subnqn]`)。 */
static shell_tcp_remote_t s_tcp_remote2;
static int s_shell_tcp2_connected;

/*=================================================================
 * 関数を指定のコアで 1 回だけ実行する(そのコアのジョブとして動かす)。
 * 2 ポートのイニシエータで、PF1 側の接続の後始末や測定をコア 1 で行うために使う。
 * 実行中は、そのコアで他のジョブは回らない(測定の間はそれでよい)。
 * ===============================================================*/
typedef struct {
    void (*fn)(void *);
    void *arg;
    volatile int done;
} shell_oncore_t;

static job_result_t shell_oncore_step(job_t *self)
{
    shell_oncore_t *o = (shell_oncore_t *)self->ctx;
    /* fn の中で同じコアの別のジョブ(iSER の接続管理など)を回せるようにする。 */
    job_tick_reenter_begin();
    o->fn(o->arg);
    job_tick_reenter_end();
    __atomic_store_n(&o->done, 1, __ATOMIC_RELEASE);
    return JOB_DONE;
}

static int shell_oncore_start(shell_oncore_t *o, unsigned core, void (*fn)(void *), void *arg)
{
    o->fn = fn; o->arg = arg; o->done = 0;
    job_t *j = job_spawn(shell_oncore_step, o, "oncore");
    if (!j) return -1;
    job_pin_to_core(j, core);
    return 0;
}

static void shell_oncore_wait(shell_oncore_t *o)
{
    while (!__atomic_load_n(&o->done, __ATOMIC_ACQUIRE)) {
        job_scheduler_tick();
        net_poll_all_and_dispatch();
    }
}

static void shell_tcp2_close_fn(void *arg)
{
    (void)arg;
    nvme_tcp_close(&s_nvme_ctx2.io);
    nvme_tcp_close(&s_nvme_ctx2.admin);
    uint64_t t0 = timer_now();
    while (!timeout_ms(t0, 300u)) net_poll_all_and_dispatch();
}

/* PF1 側のセッションを(コア 1 で)閉じる。 */
static void shell_tcp2_session_close(const char *reason)
{
    if (!s_shell_tcp2_connected) return;
    if (reason) uart_printf("tcpdisconnect: PF1 側: %s\n", reason);
    shell_oncore_t o;
    if (shell_oncore_start(&o, 1u, shell_tcp2_close_fn, NULL) == 0) shell_oncore_wait(&o);
    s_nvme_ctx2.io_connected = 0;
    s_shell_tcp2_connected = 0;
}
/* `incapsule off` で in-capsule write を止める(A/B 用)。 */
static int s_incapsule_disable;
/* 現在張っているセッションがどの相手のものか(設定が変わったら張り直す)。 */
static int      s_shell_tcp_was_remote;
static uint32_t s_shell_tcp_sess_ip;
static uint16_t s_shell_tcp_sess_port;

/*=================================================================
 * 内蔵イニシエータの NVMe/TCP セッションを閉じ、常駐ターゲットが次の
 * クライアントを待つ状態へ戻るまで回す。
 *
 * **これを呼ばないと、以後そのプロセスでは外部ホストからの `nvme connect`
 * が必ずタイムアウトする。** 内蔵イニシエータのセッションがターゲットの
 * accept を占有したままになるため。C1 で「リスナが居るポートには RST を
 * 返さない」ようにしてあるので、**相手からは SYN が黙って捨てられるように
 * しか見えない**(原因が分かりにくい)。
 *
 * 引数:
 *   reason - ログに出す理由(NULL 可)
 * 戻り値:
 *   1=閉じた、0=元から繋がっていない
 * コール元:
 *   shell_ensure_tcp_session(), shell_tcpdisconnect()
 * ===============================================================*/
static void shell_tcp2_session_close(const char *reason);
static int shell_tcp_session_close(const char *reason)
{
    shell_tcp2_session_close(reason);
    if (!s_shell_tcp_connected) return 0;
    if (reason) uart_printf("tcpdisconnect: %s\n", reason);
    nvme_tcp_close(&s_nvme_ctx.io);
    nvme_tcp_close(&s_nvme_ctx.admin);
    s_nvme_ctx.io_connected = 0;
    s_shell_tcp_connected   = 0;
    /* 常駐 target が FIN を検出して次のクライアント待ちへ戻るまで回す。 */
    uint64_t t0 = timer_now();
    while (!timeout_ms(t0, 1500u)) {
        job_scheduler_tick();
        net_poll_all_and_dispatch();
    }
    return 1;
}

/*=================================================================
 * シェルの `tcpdisconnect`。内蔵イニシエータのセッションを明示的に閉じ、
 * 外部ホストから `nvme connect` できる状態へ戻す。
 *
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_tcpdisconnect(void)
{
    if (shell_tcp_session_close("内蔵イニシエータのセッションを閉じます")) {
        uart_printf("tcpdisconnect: 完了 -- 外部ホストから接続できます\n");
    } else {
        uart_printf("tcpdisconnect: 内蔵イニシエータは接続していません\n");
    }
}

static int shell_ensure_tcp_session(uint8_t want_hdgst, uint8_t want_ddgst, uint8_t want_ipv6,
                                    uint8_t want_tls)
{
    /* ダイジェストは ICReq/ICResp でコネクション確立時に一度だけ合意する。
     * IPv4/IPv6 もコネクション単位で決まる。いずれも要求が変わったら既存
     * セッションは使い回せないので張り直す。 */
    if (s_shell_tcp_connected &&
        (s_nvme_ctx.req_hdgst != want_hdgst || s_nvme_ctx.req_ddgst != want_ddgst ||
         s_shell_tcp_ipv6 != want_ipv6 || s_nvme_ctx.req_tls != want_tls)) {
        shell_tcp_session_close("digest/IP版/TLS の設定が変わったのでセッションを張り直します");
    }
    /* 接続先が変わったときも張り直す(digest/IP 版と同じ理由)。 */
    if (s_shell_tcp_connected &&
        (s_shell_tcp_was_remote != (s_tcp_remote.enabled ? 1 : 0) ||
         (s_tcp_remote.enabled &&
          (s_shell_tcp_sess_ip != s_tcp_remote.ip ||
           s_shell_tcp_sess_port != s_tcp_remote.port)))) {
        shell_tcp_session_close("接続先が変わったのでセッションを張り直します");
    }
    if (s_shell_tcp_connected) return 0;
    s_nvme_ctx.req_hdgst = want_hdgst;
    s_nvme_ctx.req_ddgst = want_ddgst;
    if (want_tls && !nvme_tls_client_enabled()) {
        uart_printf("tcpbench: tls には先に `nvmetls <NVMeTLSkey-1:..>` で鍵を入れること\n");
        return -1;
    }
    s_nvme_ctx.req_tls = want_tls;
    netif_t *ctx0 = netif_find("mlx5-pf0");
    netif_t *ctx1 = netif_find("mlx5-pf1");
    if (!ctx0) { uart_printf("netif 未登録\n"); return -1; }
    /* 外部ターゲットのときは PF1 を使わない(相手ではなく遊んでいるポート)。 */
    if (!s_tcp_remote.enabled && !ctx1) { uart_printf("netif 未登録\n"); return -1; }

    if (!s_tcp_remote.enabled && !s_shell_nvmet_started) {
        if (smp_boot_core1() == 0) netif_set_owner_core(ctx1, 1u);
        netif_activate(ctx1);
        if (nvmet_job_start(&s_x86_nvmet, 4421u, ctx1, "manual") != 0) {
            uart_printf("tcpbench: ターゲット起動失敗\n"); return -1;
        }
        s_shell_nvmet_started = 1;
        uart_printf("tcpbench: ターゲット常駐起動 (pf1, core1)\n");
    }

    netif_activate(ctx0);
    static char subnqn[128] = "nqn.2014-08.org.nvmexpress:uuid:deadbeef-cafe-babe-dead-beefcafebabe";
    netaddr_t target;
    if (s_tcp_remote.enabled) {
        /* **外部ターゲット。** IPv6 指定は対向 PF のリンクローカルを前提に
         * しているので併用できない(相手の v6 アドレスを持つ手段が無い)。 */
        if (want_ipv6) {
            uart_printf("tcpbench: tcptarget 指定中は ipv6 を使えません\n");
            return -1;
        }
        target = netaddr_v4(s_tcp_remote.ip);
        nvme_connect_job_start_addr(&s_nvme_ctx, &target, s_tcp_remote.port,
                                    s_tcp_remote.subnqn[0] ? s_tcp_remote.subnqn : subnqn);
        goto wait_connect;
    }
    if (want_ipv6) {
        /* nvmet 側の listener はポートだけで待つ family 非依存の実装なので、
         * ターゲットには手を入れず、イニシエータが v6 で繋ぎに行くだけでよい。 */
        uint8_t peer_ll[16];
        if (!shell_peer_ll6(peer_ll)) {
            uart_printf("tcpbench: 対向インターフェースが見つかりません\n");
            return -1;
        }
        target = netaddr_v6(peer_ll);
    } else {
        target = netaddr_v4(ip_from_octets(192, 168, 101, 11));
    }
    nvme_connect_job_start_addr(&s_nvme_ctx, &target, 4421u, subnqn);
wait_connect:;
    uint64_t t = timer_now();
    while (s_nvme_ctx.busy) {
        job_scheduler_tick();
        net_poll_all_and_dispatch();
        if (timeout_ms(t, 15000u)) { uart_printf("tcpbench: connect タイムアウト\n"); return -1; }
    }
    if (s_nvme_ctx.lba_size == 0u) { uart_printf("tcpbench: lba_size=0\n"); return -1; }
    /* **lba_size だけでは成否が分からない**(前のセッションの値が残る)。接続ジョブが
     * 失敗すると io_connected が 0 のまま返る(TLS の握手失敗で「接続完了」と
     * 表示していた)。 */
    if (!s_nvme_ctx.io_connected) { uart_printf("tcpbench: 接続に失敗した\n"); return -1; }
    s_shell_tcp_connected  = 1;
    s_shell_tcp_ipv6       = want_ipv6;
    s_shell_tcp_was_remote = s_tcp_remote.enabled ? 1 : 0;
    s_shell_tcp_sess_ip    = s_tcp_remote.ip;
    s_shell_tcp_sess_port  = s_tcp_remote.port;
    uart_printf("tcpbench: initiator 接続完了 (lba_size=%u, %s%s%s)\n",
                s_nvme_ctx.lba_size, want_ipv6 ? "IPv6" : "IPv4",
                want_tls ? ", TLS 1.3" : "",
                s_tcp_remote.enabled ? ", 外部ターゲット" : "");
    return 0;
}

/*=================================================================
 * 2 ポートのイニシエータの PF1 側のセッションを張る(`tcptarget pf1 ..` の相手へ)。
 * **PF1 の受信はコア 1 に見させ、接続ジョブもコア 1 で動かす。** TCP の接続は張ったコアの
 * 表に載るので、受信を見るコアと同じコアで張る必要がある。
 *
 * 戻り値:
 *   0=確立済み、-1=失敗
 * コール元:
 *   shell_tcpbench()(2port)
 * ===============================================================*/
static int shell_ensure_tcp_session2(uint8_t want_hdgst, uint8_t want_ddgst, uint8_t want_tls)
{
    if (!s_tcp_remote2.enabled) {
        uart_printf("tcpbench: 2port には先に `tcptarget pf1 <ip> [port] [subnqn]` で PF1 側の相手を指定すること\n");
        return -1;
    }
    if (s_shell_tcp2_connected &&
        (s_nvme_ctx2.req_hdgst != want_hdgst || s_nvme_ctx2.req_ddgst != want_ddgst ||
         s_nvme_ctx2.req_tls != want_tls)) {
        shell_tcp2_session_close("digest/TLS の設定が変わったので張り直します");
    }
    if (s_shell_tcp2_connected) return 0;
    netif_t *ctx1 = netif_find("mlx5-pf1");
    if (!ctx1) { uart_printf("netif 未登録\n"); return -1; }
    if (smp_boot_core1() != 0) { uart_printf("tcpbench: コア 1 を起こせない\n"); return -1; }
    netif_set_owner_core(ctx1, 1u);
    s_nvme_ctx2.req_hdgst = want_hdgst;
    s_nvme_ctx2.req_ddgst = want_ddgst;
    s_nvme_ctx2.req_tls   = want_tls;
    netaddr_t target = netaddr_v4(s_tcp_remote2.ip);
    if (nvme_connect_job_start_on(&s_nvme_ctx2, &target, s_tcp_remote2.port,
                                  s_tcp_remote2.subnqn, ctx1, 1) != 0) return -1;
    uint64_t t = timer_now();
    while (s_nvme_ctx2.busy) {
        job_scheduler_tick();
        net_poll_all_and_dispatch();
        if (timeout_ms(t, 15000u)) { uart_printf("tcpbench: PF1 側の connect タイムアウト\n"); return -1; }
    }
    if (!s_nvme_ctx2.io_connected) { uart_printf("tcpbench: PF1 側の接続に失敗した\n"); return -1; }
    s_shell_tcp2_connected = 1;
    uart_printf("tcpbench: PF1 側の initiator 接続完了 (lba_size=%u%s、コア 1)\n",
                s_nvme_ctx2.lba_size, want_tls ? ", TLS 1.3" : "");
    return 0;
}

/*=================================================================
 * シェルの `ping6`。アクティブなインターフェースから ICMPv6 Echo Request を
 * 全ノードマルチキャスト(ff02::1)へ送り、対向 PF からの Echo Reply を待つ。
 * 2 ポートとも自作ドライバが握っているため Linux から ping6 できず、疎通は
 * この内部往復で確認する。リンクローカルアドレスも表示する。
 *
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_ping6(void)
{
    unsigned core = smp_core_index();
    if (core >= SMP_MAX_CORES) core = 0;

    uint8_t ll[IPV6_ADDR_LEN];
    ipv6_link_local_addr(ll);
    uart_printf("ping6: 自分のリンクローカル = fe80::%02x%02x:%02x%02x:%02x%02x:%02x%02x\n",
                ll[8], ll[9], ll[10], ll[11], ll[12], ll[13], ll[14], ll[15]);

    uint32_t before = g_ipv6_echo_reply_count[core];
    if (ipv6_send_echo_request(0x1234u, 1u, 32u) != 0) {
        uart_printf("ping6: Echo Request 送信失敗\n");
        return;
    }
    uart_printf("ping6: Echo Request 送信 (ff02::1 宛, データ32B)\n");

    uint64_t t0 = timer_now();
    while (!timeout_ms(t0, 2000u)) {
        net_poll_all_and_dispatch();
        job_scheduler_tick();
        if (g_ipv6_echo_reply_count[core] != before) {
            uart_printf("ping6: OK -- Echo Reply を受信 (%u us)\n",
                        (unsigned)get_us_from(t0));
            return;
        }
    }
    uart_printf("ping6: タイムアウト(Echo Reply が返りませんでした)\n");
}

static volatile uint32_t s_udptest_rx;
static volatile uint16_t s_udptest_len;
/* 受け取ったバイトの総和。**断片を組み立てた結果が正しいか**を長さだけで
 * なく中身でも見るために要る(長さが合っていても、順番を取り違えたり
 * 穴を埋め損ねたりすれば総和がずれる)。 */
static volatile uint32_t s_udptest_sum;

/*=================================================================
 * `udptest` が待ち受けるポートの受信ハンドラ。受信を記録するだけ。
 *
 * 引数:
 *   data/len  - UDP ペイロード
 *   src_ip    - 送信元 IPv4
 *   src_port  - 送信元ポート
 *   src_mac   - 送信元 MAC(未使用)
 * コール元:
 *   udp_input()
 * ===============================================================*/
static void shell_udptest_handler(const uint8_t *data, size_t len,
                                   const netaddr_t *src, uint16_t src_port,
                                   const netaddr_t *dst, const uint8_t *src_mac)
{
    (void)src_mac;
    (void)dst;
    s_udptest_len = (uint16_t)len;
    uint32_t sum = 0;
    for (size_t i = 0; i < len; i++) sum += data[i];
    s_udptest_sum = sum;
    s_udptest_rx++;
    if (src->family == NETADDR_V6) {
        uart_printf("[udptest] 受信 %u バイト (from IPv6 ...:%02x%02x:%u)\n",
                    (unsigned)len, src->a[14], src->a[15], src_port);
    } else {
        uart_printf("[udptest] 受信 %u バイト (from %u.%u.%u.%u:%u)\n",
                    (unsigned)len, src->a[0], src->a[1], src->a[2], src->a[3], src_port);
    }
}

/*=================================================================
 * シェルの `udptest`。対向 PF へ UDP を 1 発送り、受信ハンドラが呼ばれるかを
 * 確認する。続けて待ち受けの無いポートへも送り、ICMP Port Unreachable が
 * 返ることも確認する(RoCEv2 の 4791 は除外されるが、それ以外は返る)。
 *
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_udptest(void)
{
    const uint16_t port_ok = 7777u;
    const uint16_t port_ng = 7778u;

    if (udp_bind(port_ok, shell_udptest_handler) != 0) {
        uart_printf("udptest: udp_bind 失敗\n");
        return;
    }

    uint32_t peer_ip = (net_active_ip() == 0xC0A8650Au) ? 0xC0A8650Bu : 0xC0A8650Au;
    uint8_t peer_mac[6];
    netaddr_t peer_addr = netaddr_v4(peer_ip);
    if (net_resolve_mac(&peer_addr, peer_mac) != 0) {
        uart_printf("udptest: ARP 解決失敗 (%u.%u.%u.%u)\n",
                    (peer_ip >> 24) & 0xFFu, (peer_ip >> 16) & 0xFFu,
                    (peer_ip >> 8) & 0xFFu, peer_ip & 0xFFu);
        udp_unbind(port_ok);
        return;
    }

    uint8_t dst_ip[4] = { (uint8_t)(peer_ip >> 24), (uint8_t)(peer_ip >> 16),
                          (uint8_t)(peer_ip >> 8), (uint8_t)peer_ip };
    static uint8_t body[64];
    for (unsigned i = 0; i < sizeof(body); i++) body[i] = (uint8_t)(0xA0u + i);

    uint32_t before = s_udptest_rx;
    if (udp_send(dst_ip, peer_mac, port_ok, port_ok, body, (uint16_t)sizeof(body)) != 0) {
        uart_printf("udptest: udp_send 失敗\n");
        udp_unbind(port_ok);
        return;
    }
    uart_printf("udptest: %u バイトを %u.%u.%u.%u:%u へ送信\n",
                (unsigned)sizeof(body), dst_ip[0], dst_ip[1], dst_ip[2], dst_ip[3], port_ok);

    uint64_t t0 = timer_now();
    while (!timeout_ms(t0, 1000u)) {
        net_poll_all_and_dispatch();
        job_scheduler_tick();
        if (s_udptest_rx != before) break;
    }
    if (s_udptest_rx != before) {
        uart_printf("udptest: OK -- 受信ハンドラが %u バイトで呼ばれました\n",
                    (unsigned)s_udptest_len);
    } else {
        uart_printf("udptest: NG -- 受信ハンドラが呼ばれませんでした\n");
    }

    /* 待ち受けの無いポート -- 相手が Port Unreachable を返すはず。 */
    uart_printf("udptest: 待ち受け無しポート %u へ送信(Port Unreachable 期待)\n", port_ng);
    udp_send(dst_ip, peer_mac, port_ok, port_ng, body, 16u);
    t0 = timer_now();
    while (!timeout_ms(t0, 500u)) {
        net_poll_all_and_dispatch();
        job_scheduler_tick();
    }

    udp_unbind(port_ok);
}

/*=================================================================
 * 対向 PF のリンクローカルアドレスを求める。2 ポートは同一プロセスから
 * 駆動しているので、相手側インターフェースの MAC から EUI-64 を組み立てる
 * (NDP で探すまでもなく確定できる)。
 *
 * 引数:
 *   out - 16 バイトの格納先
 * 戻り値:
 *   対向の netif_t。見つからなければ NULL
 * コール元:
 *   shell_udptest6(), shell_tcp6test()
 * ===============================================================*/
static netif_t *shell_peer_ll6(uint8_t out[16])
{
    netif_t *a = netif_find("mlx5-pf0");
    netif_t *b = netif_find("mlx5-pf1");
    netif_t *peer = (g_active_ctx == a) ? b : a;
    if (!peer) return NULL;

    const uint8_t *mac = peer->mac;
    for (unsigned i = 0; i < 16; i++) out[i] = 0;
    out[0] = 0xFE; out[1] = 0x80;
    out[8]  = (uint8_t)(mac[0] ^ 0x02u);
    out[9]  = mac[1];
    out[10] = mac[2];
    out[11] = 0xFF;
    out[12] = 0xFE;
    out[13] = mac[3];
    out[14] = mac[4];
    out[15] = mac[5];
    return peer;
}

netif_t *rfctest_peer(uint8_t peer_ll[16])
{
    return shell_peer_ll6(peer_ll);
}

/*=================================================================
 * シェルの `rfctest <層> [引数]`。RFC に合わせて直した動きを層ごとに確かめる
 * (tcp / ipv6 / ipv4 / sec / iscsi)。各層の試験は rfctest_<層>.c にある。
 * ===============================================================*/
static void shell_rfctest(const char *args)
{
    while (*args == ' ') args++;
    if (strncmp(args, "tcp", 3) == 0)        rfctest_tcp(args + 3);
    else if (strncmp(args, "ipv6", 4) == 0)  rfctest_ipv6(args + 4);
    else if (strncmp(args, "ipv4", 4) == 0)  rfctest_ipv4(args + 4);
    else if (strncmp(args, "sec", 3) == 0)   rfctest_sec(args + 3);
    else if (strncmp(args, "iscsi", 5) == 0) rfctest_iscsi(args + 5);
    else uart_printf("rfctest: tcp | ipv6 | ipv4 | sec | iscsi のどれかを指定してください\n");
}

/*=================================================================
 * シェルの `udptest6`。対向 PF のリンクローカル宛に UDP over IPv6 を 1 発
 * 送り、受信ハンドラが呼ばれることを確認する。宛先 MAC は NDP(Neighbor
 * Solicitation/Advertisement)で解決する。
 *
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_udptest6(void)
{
    const uint16_t port = 7777u;

    uint8_t peer_ll[16];
    if (!shell_peer_ll6(peer_ll)) {
        uart_printf("udptest6: 対向インターフェースが見つかりません(net init mlx5 が必要)\n");
        return;
    }

    if (udp_bind(port, shell_udptest_handler) != 0) {
        uart_printf("udptest6: udp_bind 失敗\n");
        return;
    }

    uint8_t peer_mac[6];
    netaddr_t peer_addr6 = netaddr_v6(peer_ll);
    if (net_resolve_mac(&peer_addr6, peer_mac) != 0) {
        uart_printf("udptest6: NDP 解決失敗\n");
        udp_unbind(port);
        return;
    }
    uart_printf("udptest6: NDP 解決 OK (%02x:%02x:%02x:%02x:%02x:%02x)\n",
                peer_mac[0], peer_mac[1], peer_mac[2],
                peer_mac[3], peer_mac[4], peer_mac[5]);

    static uint8_t body[64];
    for (unsigned i = 0; i < sizeof(body); i++) body[i] = (uint8_t)(0x50u + i);

    uint32_t before = s_udptest_rx;
    if (udp_send6(peer_ll, peer_mac, port, port, body, (uint16_t)sizeof(body)) != 0) {
        uart_printf("udptest6: udp_send6 失敗\n");
        udp_unbind(port);
        return;
    }
    uart_printf("udptest6: %u バイトを対向のリンクローカル:%u へ送信\n",
                (unsigned)sizeof(body), port);

    uint64_t t0 = timer_now();
    while (!timeout_ms(t0, 1000u)) {
        net_poll_all_and_dispatch();
        job_scheduler_tick();
        if (s_udptest_rx != before) break;
    }
    if (s_udptest_rx != before) {
        uart_printf("udptest6: OK -- 受信ハンドラが %u バイトで呼ばれました\n",
                    (unsigned)s_udptest_len);
    } else {
        uart_printf("udptest6: NG -- 受信ハンドラが呼ばれませんでした\n");
    }
    udp_unbind(port);
}

/*=================================================================
 * 同一プロセス内の 2 つのインターフェースをサーバ役/クライアント役にして
 * TCP を確立し、64KB を 1 往復させてバイト一致を確認する。ポーリング専用・
 * 単一スレッドなので、接続待ちは tcp_accept_begin()(ブロックしない受け皿
 * 準備)で用意しておき、tcp_connect_poll() が内部で回すポーリングに
 * サーバ側の処理も乗せる。
 *
 * dst の family は問わない(tcp_connect_begin_to() が吸収する)。宛先が
 * サーバ側インターフェースの IP と違っていてもよいので、ゲートウェイ経由の
 * 経路(routetest)もこの関数で検証できる。
 *
 * 引数:
 *   label   - ログの先頭に出す呼び出し元名("tcp6test" 等)
 *   self    - クライアント役インターフェース
 *   srv_if  - サーバ役インターフェース(listen をここに束縛する)
 *   dst     - クライアントが接続する宛先アドレス
 *   port    - 使用ポート
 *   out_mss - NULL 可。確立したコネクションの snd_mss を返す(PMTU の検証用)
 * 戻り値:
 *   1=64KB が一致して往復した、0=失敗
 * コール元:
 *   shell_tcp6test(), shell_routetest(), shell_pmtutest()
 * ===============================================================*/
static int shell_tcp_echo_once(const char *label, netif_t *self, netif_t *srv_if,
                                const netaddr_t *dst, uint16_t port, uint16_t *out_mss)
{
    static tcp_conn_t s_srv, s_cli;

    uart_printf("%s: client=%s server=%s port=%u\n", label, self->name, srv_if->name, port);

    /* サーバ役の受け皿を先に用意する(サーバ側インターフェース宛に束縛)。 */
    int listener = tcp_listen(port, srv_if);
    if (listener < 0) {
        uart_printf("%s: tcp_listen 失敗\n", label);
        return 0;
    }
    s_srv.state = TCP_CLOSED;
    tcp_accept_begin(listener, &s_srv);

    netif_activate(self);
    tcp_connect_begin_to(&s_cli, dst, port);

    uint64_t t0 = timer_now();
    int established = 0;
    while (!timeout_ms(t0, 3000u)) {
        netif_activate(self);
        int r = tcp_connect_poll(&s_cli);
        net_poll_all_and_dispatch();
        if (r == 1) { established = 1; break; }
        if (r < 0) break;
    }
    if (!established) {
        uart_printf("%s: NG -- 接続確立できず (client state=%d server state=%d)\n",
                    label, (int)s_cli.state, (int)s_srv.state);
        tcp_unlisten(listener);
        netif_activate(self);
        return 0;
    }
    uart_printf("%s: 接続確立 (MSS=%u)\n", label, (unsigned)s_cli.snd_mss);
    if (out_mss) *out_mss = s_cli.snd_mss;

    /* フルサイズ(MSS)セグメントを何本も流す大きさにしておく。小さいままだと
     * 1 セグメントに収まってしまい、L3 ヘッダ 20 バイト増による MTU 超過
     * (NIC が無言で捨てる)を踏まずに PASS してしまう。 */
    static uint8_t tx[65536];
    static uint8_t rx[65536];
    for (unsigned i = 0; i < sizeof(tx); i++) tx[i] = (uint8_t)(i * 7u + 3u);

    netif_activate(self);
    /* tcp_send() は送信できたバイト数を返す(失敗/中断で -1)。 */
    if (tcp_send(&s_cli, tx, sizeof(tx)) != (int)sizeof(tx)) {
        uart_printf("%s: NG -- 送信失敗\n", label);
        tcp_close(&s_cli);
        tcp_unlisten(listener);
        netif_activate(self);
        return 0;
    }

    uint32_t got = 0;
    t0 = timer_now();
    while (got < sizeof(tx) && !timeout_ms(t0, 3000u)) {
        netif_activate(srv_if);
        int n = tcp_recv(&s_srv, rx + got, (uint32_t)sizeof(rx) - got, 20u);
        if (n > 0) got += (uint32_t)n;
        else if (n < 0) break;
        net_poll_all_and_dispatch();
    }

    int match = (got == sizeof(tx));
    for (uint32_t i = 0; match && i < got; i++) {
        if (rx[i] != tx[i]) match = 0;
    }
    uart_printf("%s: 受信 %u/%u バイト -- %s\n",
                label, (unsigned)got, (unsigned)sizeof(tx),
                match ? "PASS(内容一致)" : "NG(内容不一致または不足)");

    netif_activate(self);
    tcp_close(&s_cli);
    netif_activate(srv_if);
    tcp_close(&s_srv);
    tcp_unlisten(listener);
    netif_activate(self);
    return match;
}

/*=================================================================
 * シェルの `tcp6test`。対向 PF のリンクローカル宛に IPv6 で TCP を確立し、
 * 64KB を往復させてバイト一致を確認する。
 *
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_tcp6test(void)
{
    uint8_t peer_ll[16];
    netif_t *peer = shell_peer_ll6(peer_ll);
    netif_t *self = g_active_ctx;
    if (!peer || !self) {
        uart_printf("tcp6test: 対向インターフェースが見つかりません(net init mlx5 が必要)\n");
        return;
    }
    netaddr_t dst = netaddr_v6(peer_ll);
    shell_tcp_echo_once("tcp6test", self, peer, &dst, 6000u, NULL);
}

/*=================================================================
 * 待ち受けの無いポートへ接続を試み、RST で即座に失敗することを確認する
 * (rsttest の v4/v6 共通部)。
 *
 * RST が返らない実装では SYN が 500ms から倍々で 5 回再送されるまで
 * (合計 15 秒以上)失敗が確定しないので、経過時間そのものが判定になる。
 *
 * 引数:
 *   label  - 表示用のラベル("IPv4" / "IPv6")
 *   dst    - 接続先(対向 PF)
 *   port   - 待ち受けの無いポート
 * 戻り値:
 *   1=期待どおり即座に失敗、0=失敗しなかった/遅すぎた
 * コール元:
 *   shell_rsttest()
 * ===============================================================*/
static int shell_rsttest_one(const char *label, const netaddr_t *dst, uint16_t port)
{
    /* SYN 1 回ぶんの RTO(TCP_INITIAL_RTO_MS=500ms)より十分短ければ RST 由来と
     * 言える。ARP/NDP の解決が初回に入るので、その往復(実測 150〜200us)ぶんの
     * 余裕は見ておく。 */
    const uint64_t rst_deadline_us = 200000u;
    static tcp_conn_t s_conn;

    s_conn.state = TCP_CLOSED;
    tcp_connect_begin_to(&s_conn, dst, port);

    uint64_t t0 = timer_now();
    int r = 0;
    while (!timeout_ms(t0, 3000u)) {
        r = tcp_connect_poll(&s_conn);
        net_poll_all_and_dispatch();
        if (r != 0) break;
    }
    uint64_t elapsed_us = get_us_from(t0);

    if (r > 0) {
        uart_printf("rsttest: NG(%s) -- 待ち受けが無いはずのポート %u へ接続できてしまいました\n",
                    label, (unsigned)port);
        tcp_close(&s_conn);
        return 0;
    }
    if (r == 0) {
        uart_printf("rsttest: NG(%s) -- 3 秒たっても接続失敗が確定しませんでした\n", label);
        return 0;
    }
    if (elapsed_us > rst_deadline_us) {
        uart_printf("rsttest: NG(%s) -- 失敗まで %uus かかりました(RST ではなく SYN 再送の"
                    "タイムアウト待ちの疑い、期待 <%uus)\n",
                    label, (unsigned)elapsed_us, (unsigned)rst_deadline_us);
        return 0;
    }
    uart_printf("rsttest: PASS(%s) -- %uus で接続失敗が確定(RST 受信)\n",
                label, (unsigned)elapsed_us);
    return 1;
}

/*=================================================================
 * シェルの `rsttest`。対向 PF の「誰も待ち受けていないポート」へ v4/v6 の
 * 両方で接続し、RST が返って即座に失敗することを確認する。
 *
 * 2 ポートとも同一プロセスの自作ドライバが握っているので、RST を返すのも
 * 自分自身(対向インターフェースの受信経路)になる。
 *
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_rsttest(void)
{
    /* nvmet(4421)や tcp6test(6000)と衝突しない、誰も listen しない番号。 */
    const uint16_t dead_port = 6001u;

    uint8_t peer_ll[16];
    netif_t *peer = shell_peer_ll6(peer_ll);
    netif_t *self = g_active_ctx;
    if (!peer || !self) {
        uart_printf("rsttest: 対向インターフェースが見つかりません(net init mlx5 が必要)\n");
        return;
    }

    uint32_t peer_ip = (net_active_ip() == 0xC0A8650Au) ? 0xC0A8650Bu : 0xC0A8650Au;
    netaddr_t dst4 = netaddr_v4(peer_ip);
    netaddr_t dst6 = netaddr_v6(peer_ll);

    uart_printf("rsttest: client=%s server=%s port=%u(待ち受け無し)\n",
                self->name, peer->name, (unsigned)dead_port);

    netif_activate(self);
    int ok4 = shell_rsttest_one("IPv4", &dst4, dead_port);
    netif_activate(self);
    int ok6 = shell_rsttest_one("IPv6", &dst6, dead_port);
    netif_activate(self);

    /* ---- RST の検証(RFC 5961 3)----
     * [3] 窓外の RST では切れない(陰性対照)。**正しい相手は窓外の RST を
     *     送ってこないので、自分で撃ち込むしかない。**
     * [4] 正しい seq の RST では切れる(陽性対照)。これが無いと
     *     「そもそも RST を無視しているだけ」と区別がつかない。 */
    int ok_rfc5961 = 0;
    {
        static tcp_conn_t s_srv2, s_cli2;
        const uint16_t port = 6009u;
        int listener = tcp_listen(port, peer);
        if (listener < 0) {
            uart_printf("rsttest: NG -- tcp_listen 失敗(RFC 5961 の検査)\n");
        } else {
            s_srv2.state = TCP_CLOSED;
            s_cli2.state = TCP_CLOSED;
            tcp_accept_begin(listener, &s_srv2);
            netif_activate(self);
            tcp_connect_begin_to(&s_cli2, &dst4, port);
            int est = 0;
            for (uint64_t t0 = timer_now(); !timeout_ms(t0, 3000u); ) {
                netif_activate(self);
                int r = tcp_connect_poll(&s_cli2);
                net_poll_all_and_dispatch();
                netif_activate(peer);
                tcp_accept_ready_poll(listener);
                if (r == 1) { est = 1; break; }
                if (r < 0) break;
            }
            netif_activate(self);
            if (!est) {
                uart_printf("rsttest: NG -- RFC 5961 の検査用コネクションを張れず\n");
            } else {
                uint32_t dropped0 = g_tcp_rst_dropped_count;
                /* [3] 受信ウィンドウのはるか先を指す RST(窓は最大でも tcprcvbuf の半分 = 32MB なので 256MB 先)*/
                tcp_debug_inject_rst(&s_cli2, s_cli2.rcv_seq + 0x10000000u);
                for (uint64_t t0 = timer_now(); !timeout_ms(t0, 200u); ) {
                    net_poll_all_and_dispatch();
                    tcp_poll();
                }
                int survived = (s_cli2.state == TCP_ESTABLISHED);
                int counted  = (g_tcp_rst_dropped_count > dropped0);
                uart_printf("rsttest: %s [3] 窓外の RST(seq=RCV.NXT+256MB)-- "
                            "接続は %s、破棄カウンタ %s\n",
                            (survived && counted) ? "OK" : "NG",
                            survived ? "生存" : "切断された",
                            counted ? "増えた" : "増えていない");
                /* [4] 正しい seq の RST */
                tcp_debug_inject_rst(&s_cli2, s_cli2.rcv_seq);
                for (uint64_t t0 = timer_now(); !timeout_ms(t0, 200u); ) {
                    net_poll_all_and_dispatch();
                    tcp_poll();
                    if (s_cli2.state != TCP_ESTABLISHED) break;
                }
                int closed = (s_cli2.state != TCP_ESTABLISHED);
                uart_printf("rsttest: %s [4] 陽性対照 -- seq=RCV.NXT の RST では %s\n",
                            closed ? "OK" : "NG", closed ? "切断された" : "切れなかった");
                ok_rfc5961 = (survived && counted && closed);
            }
            netif_activate(self);  tcp_close(&s_cli2);
            netif_activate(peer);  tcp_close(&s_srv2);
            tcp_unlisten(listener);
            netif_activate(self);
        }
    }

    uart_printf("rsttest: %s\n", (ok4 && ok6 && ok_rfc5961) ? "PASS" : "NG");
}

/*=================================================================
 * 「受け皿を用意する前に届いた SYN」がどう扱われるかを 1 回測る
 * (backlogtest の陽性/陰性で共有する本体)。
 *
 * listen だけして tcp_accept_begin() を呼ばずに接続を試み、確立するまでの
 * 時間を測る。待ち行列があれば即座に確立し、無ければ SYN は捨てられて
 * 相手の SYN 再送(TCP_INITIAL_RTO_MS=500ms)を待つことになる。
 * arm_after_ms を過ぎたら受け皿を用意するので、どちらの場合も最後は
 * accept まで進む(そこまでの経過時間が判定材料)。
 *
 * 引数:
 *   label        - 表示用のラベル
 *   self         - クライアント役インターフェース
 *   srv_if       - サーバ役インターフェース
 *   dst          - 接続先
 *   port         - 使用ポート
 *   arm_after_ms - 何 ms 後に tcp_accept_begin() を呼ぶか
 *   out_estab_us - NULL 可。クライアント側で確立するまでの時間(us)
 *   out_accept_us- NULL 可。サーバ側で accept が返るまでの時間(us)
 * 戻り値:
 *   1=accept まで進んで 64KB が一致した、0=失敗
 * コール元:
 *   shell_backlogtest()
 * ===============================================================*/
static int shell_backlog_once(const char *label, netif_t *self, netif_t *srv_if,
                               const netaddr_t *dst, uint16_t port,
                               uint32_t arm_after_ms,
                               uint32_t *out_estab_us, uint32_t *out_accept_us)
{
    static tcp_conn_t s_srv, s_cli;
    static uint8_t tx[65536];
    static uint8_t rx[65536];

    int listener = tcp_listen(port, srv_if);
    if (listener < 0) {
        uart_printf("backlogtest: NG(%s) -- tcp_listen 失敗\n", label);
        return 0;
    }
    s_srv.state = TCP_CLOSED;
    s_cli.state = TCP_CLOSED;

    /* **ここでは tcp_accept_begin() を呼ばない**(受け皿の無い隙間の再現)。 */
    netif_activate(self);
    tcp_connect_begin_to(&s_cli, dst, port);

    for (unsigned i = 0; i < sizeof(tx); i++) tx[i] = (uint8_t)(i * 11u + 5u);

    uint64_t t0 = timer_now();
    int established = 0, armed = 0, accepted = 0, sent = -1;
    uint32_t estab_us = 0, accept_us = 0;
    while (!timeout_ms(t0, 5000u)) {
        if (!armed && timeout_ms(t0, arm_after_ms)) {
            netif_activate(srv_if);
            tcp_accept_begin(listener, &s_srv);
            armed = 1;
            netif_activate(self);
        }
        if (!established) {
            netif_activate(self);
            int r = tcp_connect_poll(&s_cli);
            if (r == 1) { established = 1; estab_us = (uint32_t)get_us_from(t0); }
            else if (r < 0) break;
        }
        if (established && sent < 0 && !armed) {
            /* **accept される前に**データを流す。待ち行列の中のコネクション
             * でも受信は動いている(s_conns[] に居るので rx_buf へ積まれる)。
             * 引き渡しでプライベート状態が失われるとここが不一致になる。 */
            netif_activate(self);
            sent = tcp_send(&s_cli, tx, sizeof(tx));
        }
        if (armed && !accepted) {
            netif_activate(srv_if);
            if (tcp_accept_ready_poll(listener) == 1) {
                accepted = 1; accept_us = (uint32_t)get_us_from(t0);
            }
        }
        net_poll_all_and_dispatch();
        if (established && accepted) break;
    }
    netif_activate(self);

    if (out_estab_us)  *out_estab_us  = estab_us;
    if (out_accept_us) *out_accept_us = accept_us;

    if (!established || !accepted) {
        uart_printf("backlogtest: NG(%s) -- 確立=%d accept=%d (client state=%d server state=%d)\n",
                    label, established, accepted, (int)s_cli.state, (int)s_srv.state);
        netif_activate(self); tcp_close(&s_cli);
        netif_activate(srv_if); tcp_close(&s_srv);
        tcp_unlisten(listener);
        netif_activate(self);
        return 0;
    }

    /* まだ送っていなければここで送る(陰性対照は accept の後に確立するので
     * この経路を通る)。フルサイズのセグメントが何本も出る大きさにする。 */
    if (sent < 0) {
        netif_activate(self);
        sent = tcp_send(&s_cli, tx, sizeof(tx));
    }

    uint32_t got = 0;
    uint64_t t1 = timer_now();
    while (sent == (int)sizeof(tx) && got < sizeof(tx) && !timeout_ms(t1, 3000u)) {
        netif_activate(srv_if);
        int n = tcp_recv(&s_srv, rx + got, (uint32_t)sizeof(rx) - got, 20u);
        if (n > 0) got += (uint32_t)n;
        else if (n < 0) break;
        net_poll_all_and_dispatch();
    }
    int match = (got == sizeof(tx));
    for (uint32_t i = 0; match && i < got; i++) {
        if (rx[i] != tx[i]) match = 0;
    }

    netif_activate(self);  tcp_close(&s_cli);
    netif_activate(srv_if); tcp_close(&s_srv);
    tcp_unlisten(listener);
    netif_activate(self);

    uart_printf("backlogtest: %s -- 確立まで %uus / accept まで %uus / 64KB %s(%u バイト受信)\n",
                label, (unsigned)estab_us, (unsigned)accept_us,
                match ? "一致" : "不一致", (unsigned)got);
    return match;
}

/*=================================================================
 * シェルの `backlogtest`。listen backlog(段階 23 = C5)の検証。
 *
 * 「受け皿(tcp_accept_begin)を用意する前に SYN が届く」状況を作り、
 *   [1] 待ち行列が有効なら SYN 再送を待たずに確立する(陽性)
 *   [2] 待ち行列を 0 にすると SYN が捨てられ、相手の SYN 再送
 *       (500ms)まで確立しない(陰性対照)
 * を**経過時間で**判定する。単に「最後は接続できた」を見るだけでは、
 * backlog が無くても SYN 再送で最終的に成功するので退行を検出できない
 * (rsttest と同じ考え方)。
 *
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_backlogtest(void)
{
    const uint16_t port = 6002u;          /* nvmet(4421)/tcp6test(6000)/rsttest(6001)と別 */
    const uint32_t arm_after_ms  = 1200u; /* SYN 再送(500ms)より後に受け皿を用意する */
    const uint32_t fast_limit_us = 200000u; /* SYN 1 回ぶんの RTO より十分短いこと */

    uint8_t peer_ll[16];
    netif_t *peer = shell_peer_ll6(peer_ll);
    netif_t *self = g_active_ctx;
    if (!peer || !self) {
        uart_printf("backlogtest: 対向インターフェースが見つかりません(net init mlx5 が必要)\n");
        return;
    }
    uint32_t peer_ip = (net_active_ip() == 0xC0A8650Au) ? 0xC0A8650Bu : 0xC0A8650Au;
    netaddr_t dst4 = netaddr_v4(peer_ip);

    uint32_t saved_depth = g_tcp_backlog_max;
    uint32_t before_accept = g_tcp_backlog_accept_count;

    uart_printf("backlogtest: client=%s server=%s port=%u(受け皿は %ums 後に用意)\n",
                self->name, peer->name, (unsigned)port, (unsigned)arm_after_ms);

    /* [1] 陽性: 待ち行列が有効。受け皿が無くても SYN を積んで確立まで進む。 */
    tcp_backlog_set_max(tcp_backlog_capacity());
    uint32_t estab1 = 0, accept1 = 0;
    int ok1 = shell_backlog_once("[1] backlog 有効", self, peer, &dst4, port,
                                  arm_after_ms, &estab1, &accept1);
    if (ok1 && estab1 > fast_limit_us) {
        uart_printf("backlogtest: NG -- backlog 有効なのに確立まで %uus かかりました"
                    "(SYN 再送待ちの疑い、期待 <%uus)\n",
                    (unsigned)estab1, (unsigned)fast_limit_us);
        ok1 = 0;
    }
    if (ok1 && g_tcp_backlog_accept_count == before_accept) {
        uart_printf("backlogtest: NG -- 待ち行列からの引き渡しが 1 度も起きていません"
                    "(隙間に当たっていない)\n");
        ok1 = 0;
    }

    /* [2] 陰性対照: 待ち行列を 0 にすると SYN は捨てられ、SYN 再送を待つ。 */
    tcp_backlog_set_max(0);
    uint32_t estab2 = 0, accept2 = 0;
    int ok2 = shell_backlog_once("[2] backlog 0(陰性対照)", self, peer, &dst4, port,
                                  arm_after_ms, &estab2, &accept2);
    if (ok2 && estab2 < fast_limit_us) {
        uart_printf("backlogtest: NG -- backlog 0 なのに %uus で確立しました"
                    "(SYN を取りこぼしていない = 陰性対照になっていない)\n",
                    (unsigned)estab2);
        ok2 = 0;
    }

    /* [3] SYN|ACK を 1 個だけ落として、相手の SYN 再送に SYN|ACK を送り直す
     *     経路を通す。送り直さない実装ではこの接続は永久に確立しない
     *     (相手は SYN を再送し続け、こちらは SYN_RCVD のまま黙る)。
     *     受け皿は最初から用意する(この検査は backlog とは独立)。 */
    tcp_backlog_set_max(tcp_backlog_capacity());
    uint32_t before_retx = g_tcp_synack_retx_count;
    g_tcp_synack_drop_next = 1;
    uint32_t estab3 = 0, accept3 = 0;
    int ok3 = shell_backlog_once("[3] SYN|ACK を 1 個落とす", self, peer, &dst4, port,
                                  0u /* すぐ arm する */, &estab3, &accept3);
    if (g_tcp_synack_retx_count == before_retx) {
        uart_printf("backlogtest: NG -- SYN|ACK の送り直しが起きていません"
                    "(落とせていない = 陽性対照になっていない)\n");
        ok3 = 0;
    }
    g_tcp_synack_drop_next = 0;  /* **必ず戻す** */

    tcp_backlog_set_max(saved_depth);  /* **必ず元に戻す**(txdrop と同じ注意) */

    uart_printf("backlogtest: 確立まで 有効=%uus / 無効=%uus (差 %uus) / SYN|ACK 落とし=%uus\n",
                (unsigned)estab1, (unsigned)estab2,
                (unsigned)((estab2 > estab1) ? (estab2 - estab1) : 0u),
                (unsigned)estab3);
    uart_printf("backlogtest: %s (backlog 深さを %u へ復元)\n",
                (ok1 && ok2 && ok3) ? "PASS" : "NG", (unsigned)g_tcp_backlog_max);
}

/*=================================================================
 * シェルの `backlog`。listen backlog の深さの表示/変更(0=無効)。
 *
 * 0 にすると「受け皿が用意されているときだけ SYN を受理する」従来の
 * 挙動へ戻る。**戻し忘れると以後の接続確立が SYN 再送待ちになる**ので
 * 注意(txdrop と同じ性質の恒久デバッグ機能)。
 *
 * 引数:
 *   args - 深さ。省略時は現在値と統計を表示
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_backlog(char *args)
{
    while (*args == ' ') args++;
    if (*args >= '0' && *args <= '9') {
        tcp_backlog_set_max((unsigned)atoi(args));
    }
    unsigned waiting = 0, estab = 0;
    tcp_backlog_stats(&waiting, &estab);
    if (g_tcp_backlog_max == 0u) {
        uart_printf("backlog: 無効(受け皿が用意されているときだけ SYN を受理)\n");
    } else {
        uart_printf("backlog: 深さ %u (上限 %u)\n",
                    (unsigned)g_tcp_backlog_max, tcp_backlog_capacity());
    }
    uart_printf("backlog: 待機中=%u(うち確立済み=%u) 引き渡し=%u 満杯で破棄=%u\n",
                waiting, estab,
                (unsigned)g_tcp_backlog_accept_count,
                (unsigned)g_tcp_backlog_overflow_count);
}

/*=================================================================
 * シェルの `synackdrop`。次に送る SYN|ACK を N 個だけ捨てる。
 *
 * `txdrop` はデータを持つセグメントしか捨てないので、握手そのものを
 * 落として「相手の SYN 再送に SYN|ACK を送り直す」経路を通すにはこれが要る。
 * **戻し忘れると以後の受動 open が全部 1 回ぶん遅れる**(N は使うたびに
 * 減るので自然に 0 へ戻るが、大きな値を入れたときは注意)。
 *
 * 引数:
 *   args - N。省略時は残りと送り直した回数を表示
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_synackdrop(char *args)
{
    while (*args == ' ') args++;
    if (*args >= '0' && *args <= '9') {
        g_tcp_synack_drop_next = (uint32_t)atoi(args);
    }
    uart_printf("synackdrop: 残り %u 個を破棄 / SYN 再送に応じた SYN|ACK 送り直し %u 回\n",
                (unsigned)g_tcp_synack_drop_next, (unsigned)g_tcp_synack_retx_count);
}

/*=================================================================
 * ロスを注入しながら 64KB を rounds 回送り、その間に RTT 推定が何回
 * 更新されたかを数える(tcptstest の本体)。
 *
 * **Karn のアルゴリズムでは「再送が起きたウィンドウ」の RTT を測れない**
 * ので、ロスがある状態でこの回数を Timestamps の有無で比べると、
 * 効果がそのまま数字に出る。
 *
 * 引数:
 *   label      - 表示用ラベル
 *   self       - クライアント役インターフェース
 *   srv_if     - サーバ役インターフェース
 *   dst        - 接続先
 *   port       - 使用ポート
 *   rounds     - 64KB を何往復ぶん送るか
 *   drop_every - ロス注入(データセグメント N 個に 1 個)。0=注入しない
 *   out_mss    - NULL 可。確立したコネクションの snd_mss
 *   out_rtt    - NULL 可。RTT 推定の更新回数
 *   out_ts     - NULL 可。TSecr 由来のサンプル数
 *   out_retx   - NULL 可。再送回数
 *   out_srtt   - NULL 可。最後の平滑化 RTT(us)
 * 戻り値:
 *   1=全ラウンドでバイト一致、0=失敗
 * コール元:
 *   shell_tcptstest()
 * ===============================================================*/
static int shell_loss_run(const char *label, netif_t *self, netif_t *srv_if,
                            const netaddr_t *dst, uint16_t port, unsigned rounds,
                            uint32_t drop_every, uint16_t *out_mss,
                            uint32_t *out_rtt, uint32_t *out_ts, uint32_t *out_retx,
                            uint64_t *out_srtt, uint32_t *out_ms, uint8_t *out_sack)
{
    static tcp_conn_t s_srv, s_cli;
    /* **1 回の tcp_send() を大きくしないと、ロスを注入しても穴の後ろが
     * 存在しない。** cwnd が小さいうちは「飛んだぶん = ウィンドウ全体」に
     * なり、受信側に順序不正が 1 つも生じないので SACK も高速再送も出番が
     * 無い(64KB で試したときは実際にそうなり、SACK ブロックが 1 個も
     * 出なかった)。 */
    static uint8_t tx[512u * 1024u];
    static uint8_t rx[512u * 1024u];

    int listener = tcp_listen(port, srv_if);
    if (listener < 0) {
        uart_printf("tcptstest: NG(%s) -- tcp_listen 失敗\n", label);
        return 0;
    }
    s_srv.state = TCP_CLOSED;
    s_cli.state = TCP_CLOSED;
    tcp_accept_begin(listener, &s_srv);

    netif_activate(self);
    tcp_connect_begin_to(&s_cli, dst, port);

    uint64_t t0 = timer_now();
    int established = 0;
    while (!timeout_ms(t0, 3000u)) {
        netif_activate(self);
        int r = tcp_connect_poll(&s_cli);
        net_poll_all_and_dispatch();
        netif_activate(srv_if);
        tcp_accept_ready_poll(listener);
        if (r == 1) { established = 1; break; }
        if (r < 0) break;
    }
    netif_activate(self);
    if (!established) {
        uart_printf("tcptstest: NG(%s) -- 接続確立できず\n", label);
        tcp_unlisten(listener);
        return 0;
    }
    if (out_mss)  *out_mss  = s_cli.snd_mss;
    if (out_sack) *out_sack = (uint8_t)tcp_conn_sack_enabled(&s_cli);

    for (unsigned i = 0; i < sizeof(tx); i++) tx[i] = (uint8_t)(i * 13u + 7u);

    /* 統計はここで 0 に戻す(確立までのぶんを混ぜない)。 */
    uint32_t rtt_before = g_tcp_rtt_update_count;
    uint32_t ts_before  = g_tcp_ts_rtt_samples;
    uint32_t retx_before = 0;
    for (unsigned c = 0; c < SMP_MAX_CORES; c++) retx_before += g_tcp_retransmit_count[c];
    uint64_t run_start = timer_now();

    g_tcp_tx_drop_every = drop_every;

    int ok = 1;
    for (unsigned r = 0; r < rounds && ok; r++) {
        netif_activate(self);
        if (tcp_send(&s_cli, tx, sizeof(tx)) != (int)sizeof(tx)) {
            uart_printf("tcptstest: NG(%s) -- %u 回目の送信に失敗\n", label, r + 1u);
            ok = 0;
            break;
        }
        uint32_t got = 0;
        uint64_t t1 = timer_now();
        while (got < sizeof(tx) && !timeout_ms(t1, 5000u)) {
            netif_activate(srv_if);
            int n = tcp_recv(&s_srv, rx + got, (uint32_t)sizeof(rx) - got, 20u);
            if (n > 0) got += (uint32_t)n;
            else if (n < 0) break;
            net_poll_all_and_dispatch();
        }
        if (got != sizeof(tx)) {
            uart_printf("tcptstest: NG(%s) -- %u 回目の受信が %u バイトで止まった\n",
                        label, r + 1u, (unsigned)got);
            ok = 0;
            break;
        }
        for (uint32_t i = 0; ok && i < got; i++) {
            if (rx[i] != tx[i]) {
                uart_printf("tcptstest: NG(%s) -- %u 回目の内容が不一致(offset %u)\n",
                            label, r + 1u, (unsigned)i);
                ok = 0;
            }
        }
    }

    g_tcp_tx_drop_every = 0;  /* **必ず戻す** */

    if (out_rtt) *out_rtt = g_tcp_rtt_update_count - rtt_before;
    if (out_ts)  *out_ts  = g_tcp_ts_rtt_samples - ts_before;
    if (out_retx) {
        uint32_t retx_after = 0;
        for (unsigned c = 0; c < SMP_MAX_CORES; c++) retx_after += g_tcp_retransmit_count[c];
        *out_retx = retx_after - retx_before;
    }
    if (out_srtt) tcp_conn_ts_info(&s_cli, out_srtt, NULL);
    if (out_ms)   *out_ms = (uint32_t)get_ms_from(run_start);

    netif_activate(self);  tcp_close(&s_cli);
    netif_activate(srv_if); tcp_close(&s_srv);
    tcp_unlisten(listener);
    netif_activate(self);
    return ok;
}

/*=================================================================
 * シェルの `tcptstest`。TCP Timestamps(段階 24 = C3a)の検証。
 *
 *   [1] 合意すると MSS が 12 バイト減る(オプションのぶん)
 *   [2] **ロス注入下でも RTT 推定が更新され続ける**(陽性対照)
 *   [3] `tcpts off` では Karn の制約で更新が止まる(陰性対照)
 *
 * [2] と [3] を組で取るのが要点。無ロスでは Timestamps が無くても RTT は
 * 測れるので、**ロスを注入しないと効果は 1 つも見えない**。
 *
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_tcptstest(void)
{
    const uint16_t port  = 6005u;
    const unsigned rounds = 4u;    /* 512KB x 4 = 2MB */
    const uint32_t drop  = 12u;    /* データセグメント 12 個に 1 個を捨てる */

    netif_t *peer = NULL;
    netif_t *self = g_active_ctx;
    uint8_t peer_ll[16];
    peer = shell_peer_ll6(peer_ll);
    if (!peer || !self) {
        uart_printf("tcptstest: 対向インターフェースが見つかりません(net init mlx5 が必要)\n");
        return;
    }
    uint32_t peer_ip = (net_active_ip() == 0xC0A8650Au) ? 0xC0A8650Bu : 0xC0A8650Au;
    netaddr_t dst4 = netaddr_v4(peer_ip);

    uint32_t saved_ts   = g_tcp_ts_enable;
    uint32_t saved_drop = g_tcp_tx_drop_every;
    uint32_t paws_before = g_tcp_paws_drop_count;

    uart_printf("tcptstest: client=%s server=%s port=%u (512KB x %u、txdrop %u)\n",
                self->name, peer->name, (unsigned)port, rounds, (unsigned)drop);

    /* [1][2] Timestamps 有効 */
    g_tcp_ts_enable = 1;
    uint16_t mss_on = 0; uint32_t rtt_on = 0, ts_on = 0, retx_on = 0; uint64_t srtt_on = 0;
    int ok_on = shell_loss_run("[有効]", self, peer, &dst4, port, rounds, drop,
                                 &mss_on, &rtt_on, &ts_on, &retx_on, &srtt_on, NULL, NULL);

    /* [3] 陰性対照: Timestamps 無効 */
    g_tcp_ts_enable = 0;
    uint16_t mss_off = 0; uint32_t rtt_off = 0, ts_off = 0, retx_off = 0; uint64_t srtt_off = 0;
    int ok_off = shell_loss_run("[無効]", self, peer, &dst4, port, rounds, drop,
                                 &mss_off, &rtt_off, &ts_off, &retx_off, &srtt_off, NULL, NULL);

    g_tcp_ts_enable     = saved_ts;    /* **必ず元に戻す** */
    g_tcp_tx_drop_every = saved_drop;

    uart_printf("tcptstest: 有効 -- MSS=%u RTT更新=%u(うちTSecr由来=%u) 再送=%u srtt=%uus\n",
                (unsigned)mss_on, (unsigned)rtt_on, (unsigned)ts_on,
                (unsigned)retx_on, (unsigned)srtt_on);
    uart_printf("tcptstest: 無効 -- MSS=%u RTT更新=%u(うちTSecr由来=%u) 再送=%u srtt=%uus\n",
                (unsigned)mss_off, (unsigned)rtt_off, (unsigned)ts_off,
                (unsigned)retx_off, (unsigned)srtt_off);

    int ok = ok_on && ok_off;
    if (ok && mss_off != (uint16_t)(mss_on + 12u)) {
        uart_printf("tcptstest: NG -- MSS の差が 12 ではありません(有効=%u 無効=%u)\n",
                    (unsigned)mss_on, (unsigned)mss_off);
        ok = 0;
    }
    if (ok && ts_on == 0u) {
        uart_printf("tcptstest: NG -- TSecr から RTT を 1 度も測れていません\n");
        ok = 0;
    }
    if (ok && retx_on == 0u) {
        uart_printf("tcptstest: NG -- 再送が 1 度も起きていません"
                    "(ロスを注入できていない = 陽性対照になっていない)\n");
        ok = 0;
    }
    if (ok && rtt_on <= rtt_off) {
        uart_printf("tcptstest: NG -- ロス注入下で RTT の更新回数が増えていません"
                    "(有効=%u 無効=%u)\n", (unsigned)rtt_on, (unsigned)rtt_off);
        ok = 0;
    }
    if (g_tcp_paws_drop_count != paws_before) {
        uart_printf("tcptstest: NG -- PAWS が %u 個のセグメントを捨てました"
                    "(正常な往復で発火してはいけない)\n",
                    (unsigned)(g_tcp_paws_drop_count - paws_before));
        ok = 0;
    }
    uart_printf("tcptstest: %s (tcpts を %s、txdrop を %u へ復元)\n",
                ok ? "PASS" : "NG", g_tcp_ts_enable ? "有効" : "無効",
                (unsigned)g_tcp_tx_drop_every);
}

/*=================================================================
 * シェルの `fragrecv`。UDP ポートを開いて待ち、届いたデータグラムの長さと
 * バイトの総和を報告する。
 *
 * **外部ホストに断片化させて送らせるための受け皿。** 自作 ↔ 自作の
 * `fragtest` では送信側も自作なので、両側が同じ間違い方をしていると
 * 検出できない(CRC32C で踏んだ穴と同じ形)。Linux に分割させて、
 * こちらが組み立てられることを確かめるのがいちばん強い。
 *
 * 引数:
 *   args - "<ポート> <秒>"(既定 7777 / 15 秒)
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_fragrecv(char *args)
{
    uint16_t port = 7777u;
    uint32_t secs = 15u;
    while (*args == ' ') args++;
    if (*args >= '0' && *args <= '9') {
        port = (uint16_t)atoi(args);
        while (*args && *args != ' ') args++;
        while (*args == ' ') args++;
        if (*args >= '0' && *args <= '9') secs = (uint32_t)atoi(args);
    }
    if (udp_bind(port, shell_udptest_handler) != 0) {
        uart_printf("fragrecv: udp_bind 失敗 (port=%u)\n", port);
        return;
    }
    uint32_t before = s_udptest_rx;
    uint32_t c0 = 0, d0 = 0, t0c = 0, a0 = 0;
    ipfrag_stats(&c0, &d0, &t0c, &a0);
    uart_printf("fragrecv: ポート %u で %u 秒待ちます(断片化して送ってください)\n",
                port, secs);
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, secs * 1000u); ) {
        net_poll_all_and_dispatch();
        job_scheduler_tick();
        if (uart_check_ctrl_c()) { uart_printf("fragrecv: 中断\n"); break; }
    }
    uint32_t c1 = 0, d1 = 0, t1c = 0, a1 = 0;
    ipfrag_stats(&c1, &d1, &t1c, &a1);
    uart_printf("fragrecv: 受信 %u 個(最後の長さ=%u 総和=%u)/ 組み立て完了=%u "
                "破棄=%u 時間切れ=%u\n",
                (unsigned)(s_udptest_rx - before), (unsigned)s_udptest_len,
                (unsigned)s_udptest_sum, (unsigned)(c1 - c0), (unsigned)(d1 - d0),
                (unsigned)(t1c - t0c));
    udp_unbind(port);
}

/*=================================================================
 * シェルの `fragstat`。受信側の IP 断片組み立ての統計。
 *
 * 引数:
 *   args - "clear" で組み立て途中を捨てる
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_fragstat(char *args)
{
    while (*args == ' ') args++;
    if (strncmp(args, "clear", 5) == 0) {
        ipfrag_reset();
        uart_printf("fragstat: 組み立て途中を破棄しました\n");
    }
    uint32_t completed = 0, dropped = 0, timeouts = 0, active = 0;
    uint32_t used = 0, peak = 0, refused = 0;
    ipfrag_stats(&completed, &dropped, &timeouts, &active);
    ipfrag_mem_stats(&used, &peak, &refused);
    uart_printf("fragstat: 組み立て完了=%u / 破棄=%u / 時間切れ=%u / 進行中=%u\n",
                (unsigned)completed, (unsigned)dropped, (unsigned)timeouts, (unsigned)active);
    uart_printf("fragstat: 領域 使用 %u / 最大 %u / 上限 %u バイト、上限で断った断片 %u\n",
                (unsigned)used, (unsigned)peak, (unsigned)g_ipfrag_mem_limit, (unsigned)refused);
}

/*=================================================================
 * シェルの `fraglimit`。断片の組み立てに使ってよい領域の上限
 * (Linux の net.ipv4.ipfrag_high_thresh に相当)。
 *
 * 引数:
 *   args - バイト数(省略で表示のみ)。IPFRAG_POOL_BYTES まで
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_fraglimit(char *args)
{
    while (*args == ' ') args++;
    if (*args) {
        unsigned long v = strtoul(args, NULL, 0);
        if (v < IPFRAG_PAGE_BYTES || v > IPFRAG_POOL_BYTES) {
            uart_printf("fraglimit: %u 〜 %u バイトで指定してください\n",
                        (unsigned)IPFRAG_PAGE_BYTES, (unsigned)IPFRAG_POOL_BYTES);
            return;
        }
        g_ipfrag_mem_limit = (uint32_t)v;
    }
    uart_printf("fraglimit: %u バイト(既定 %u)\n",
                (unsigned)g_ipfrag_mem_limit, (unsigned)IPFRAG_POOL_BYTES);
}

/*=================================================================
 * シェルの `hdgstcorrupt`。次に送るヘッダダイジェストを N 個わざと壊す。
 *
 * **相手が誤りを検出して TermReq を返してくるかを確かめる唯一の手段。**
 * 自作 ↔ 自作でも、Linux 相手でも同じように効く(`txdrop` はセグメントを
 * 落とすだけで、中身は壊さない)。
 *
 * 引数:
 *   args - "[t|i] <N>"。t=ターゲット側、i=イニシエータ側(既定は両方)
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_hdgstcorrupt(char *args)
{
    while (*args == ' ') args++;
    int to_target = 1, to_init = 1, to_verify = 0;
    if (*args == 't') { to_init = 0; args++; }
    else if (*args == 'i') { to_target = 0; args++; }
    else if (*args == 'v') { to_init = 0; to_target = 0; to_verify = 1; args++; }
    while (*args == ' ') args++;
    if (*args >= '0' && *args <= '9') {
        uint32_t n = (uint32_t)atoi(args);
        if (to_target) g_nvmet_tcp_hdgst_corrupt = n;
        if (to_init)   g_nvme_tcp_hdgst_corrupt  = n;
        if (to_verify) g_nvmet_tcp_hdgst_verify_fail = n;
    }
    uart_printf("hdgstcorrupt: 残り target=%u initiator=%u verify=%u\n",
                (unsigned)g_nvmet_tcp_hdgst_corrupt, (unsigned)g_nvme_tcp_hdgst_corrupt,
                (unsigned)g_nvmet_tcp_hdgst_verify_fail);
    uart_printf("hdgstcorrupt: TermReq target(送=%u 受=%u) initiator(送=%u 受=%u)\n",
                (unsigned)g_nvmet_tcp_term_sent, (unsigned)g_nvmet_tcp_term_recv,
                (unsigned)g_nvme_tcp_term_sent, (unsigned)g_nvme_tcp_term_recv);
}

/*=================================================================
 * シェルの `termtest`。NVMe/TCP の Terminate Connection Request の検証。
 *
 *   [1] ヘッダダイジェストを壊すと**ターゲットが C2H TermReq を送る**
 *   [2] イニシエータがそれを受け取る(受け取らずに黙って切れてはいけない)
 *   [3] 陰性対照 -- 壊さなければ TermReq は 1 通も出ない
 *
 * **陰性対照が無いと「セッションを張り直すたびに TermReq が出ている」だけ
 * かもしれない。**
 *
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_termtest(void)
{
    uart_printf("termtest: ヘッダダイジェスト有効のセッションで検査します\n");

    /* ---- [3] 陰性対照を先に取る(壊さずに 1 往復)---- */
    uint32_t t_sent0 = g_nvmet_tcp_term_sent, i_recv0 = g_nvme_tcp_term_recv;
    if (shell_ensure_tcp_session(1u, 0u, 0u, 0u) != 0) {
        uart_printf("termtest: NG -- hdgst 有効のセッションを張れませんでした\n");
        return;
    }
    {   /* 小さな write を 1 回流して PDU を往復させる。 */
        uint32_t cnt = 0, el = 0; uint64_t by = 0;
        nvme_write_pipelined_run(&s_nvme_ctx, 1u, 0u, s_nvmetcp_buf,
                                  4096u / s_nvme_ctx.lba_size, 300u, &cnt, &by, &el);
    }
    int quiet = (g_nvmet_tcp_term_sent == t_sent0 && g_nvme_tcp_term_recv == i_recv0);
    uart_printf("termtest: %s [3] 陰性対照 -- 壊さなければ TermReq は出ない(送=%u 受=%u)\n",
                quiet ? "OK" : "NG",
                (unsigned)(g_nvmet_tcp_term_sent - t_sent0),
                (unsigned)(g_nvme_tcp_term_recv - i_recv0));

    /* ---- [1][2] イニシエータのヘッダダイジェストを 1 個壊す ---- */
    uint32_t t_sent1 = g_nvmet_tcp_term_sent, i_recv1 = g_nvme_tcp_term_recv;
    g_nvme_tcp_hdgst_corrupt = 1;
    {   /* 小さな write を 1 回流して PDU を往復させる。 */
        uint32_t cnt = 0, el = 0; uint64_t by = 0;
        nvme_write_pipelined_run(&s_nvme_ctx, 1u, 0u, s_nvmetcp_buf,
                                  4096u / s_nvme_ctx.lba_size, 300u, &cnt, &by, &el);
    }
    /* 相手が畳むまで少し回す。 */
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, 1000u); ) {
        job_scheduler_tick();
        net_poll_all_and_dispatch();
    }
    g_nvme_tcp_hdgst_corrupt = 0;   /* **必ず戻す** */

    uint32_t sent = g_nvmet_tcp_term_sent - t_sent1;
    uint32_t recv = g_nvme_tcp_term_recv - i_recv1;
    uart_printf("termtest: %s [1] ターゲットが C2H TermReq を送った(%u 通)\n",
                sent > 0 ? "OK" : "NG", (unsigned)sent);
    uart_printf("termtest: %s [2] イニシエータが受け取った(%u 通)\n",
                recv > 0 ? "OK" : "NG", (unsigned)recv);

    /* セッションは壊れているので閉じておく(次の tcpbench は張り直す)。 */
    shell_tcp_session_close("TermReq でセッションが終わったので閉じます");

    uart_printf("termtest: %s\n",
                (quiet && sent > 0 && recv > 0) ? "PASS" : "NG");
}

/*=================================================================
 * シェルの `tcpkeepalive`。TCP Keepalive(RFC 1122 4.2.3.6)の設定と統計。
 *
 * **既定値(2 時間 + 75 秒 x 9 回)を縮めたままにしないこと。**
 * 縮めると「無通信だが生きている」正常な接続を切ってしまう。
 *
 * 引数:
 *   args - on / off / "<idle秒> <間隔秒> <回数>"。省略時は現在値と統計
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_tcpkeepalive(char *args)
{
    while (*args == ' ') args++;
    if (strncmp(args, "on", 2) == 0) {
        g_tcp_keepalive_enable = 1;
    } else if (strncmp(args, "off", 3) == 0) {
        g_tcp_keepalive_enable = 0;
    } else if (*args >= '0' && *args <= '9') {
        /* "<idle秒> <間隔秒> <回数>" を空白区切りで順に読む。 */
        const char *p = args;
        for (unsigned f = 0; f < 3u && *p; f++) {
            uint32_t v = (uint32_t)atoi(p);
            if (f == 0) g_tcp_keepalive_idle_ms  = v * 1000u;
            if (f == 1) g_tcp_keepalive_intvl_ms = v * 1000u;
            if (f == 2) g_tcp_keepalive_probes   = v;
            while (*p && *p != ' ') p++;
            while (*p == ' ') p++;
        }
    }
    uart_printf("tcpkeepalive: %s -- 無通信 %us で probe、%us 間隔で %u 回まで\n",
                g_tcp_keepalive_enable ? "有効" : "無効",
                (unsigned)(g_tcp_keepalive_idle_ms / 1000u),
                (unsigned)(g_tcp_keepalive_intvl_ms / 1000u),
                (unsigned)g_tcp_keepalive_probes);
    uart_printf("tcpkeepalive: probe 送出=%u / 相手の probe に応答=%u / 応答無しで切断=%u\n",
                (unsigned)g_tcp_keepalive_probe_count,
                (unsigned)g_tcp_keepalive_reply_count,
                (unsigned)g_tcp_keepalive_drop_count);
}

/*=================================================================
 * シェルの `ackdrop`。次に送る「データを持たないセグメント」を N 個捨てる。
 *
 * `txdrop` はデータを持つセグメントしか捨てないので、Keepalive の probe や
 * その応答を落として**「相手が無反応」を作る**にはこちらが要る。
 * **戻し忘れると純 ACK が消えて通信が壊れる**(N は使うたびに減る)。
 *
 * 引数:
 *   args - N。省略時は残りと累計を表示
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_ackdrop(char *args)
{
    while (*args == ' ') args++;
    if (*args >= '0' && *args <= '9') {
        g_tcp_ack_drop_next = (uint32_t)atoi(args);
    }
    uart_printf("ackdrop: 残り %u 個を破棄(累計 %u)\n",
                (unsigned)g_tcp_ack_drop_next, (unsigned)g_tcp_ack_dropped_count);
}

/*=================================================================
 * シェルの `keepalivetest`。TCP Keepalive(段階 26 = C4)の検証。
 *
 *   [1] 陰性対照 -- 無通信でも相手が応えるなら切れない(probe は飛ぶ)
 *   [2] 陽性対照 -- 応答を `ackdrop` で落とすと probes 回で畳まれる
 *   [3] 相手の probe に ACK を返している(返さないと Linux に切られる)
 *
 * **陰性対照が無いと「ただのタイムアウト」と区別がつかない**(D7 と同じ)。
 * 設定は必ず元へ戻す。
 *
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_keepalivetest(void)
{
    const uint16_t port = 6008u;
    static tcp_conn_t s_srv, s_cli;

    netif_t *peer = NULL;
    netif_t *self = g_active_ctx;
    uint8_t peer_ll[16];
    peer = shell_peer_ll6(peer_ll);
    if (!peer || !self) {
        uart_printf("keepalivetest: 対向インターフェースが見つかりません(net init mlx5 が必要)\n");
        return;
    }
    uint32_t peer_ip = (net_active_ip() == 0xC0A8650Au) ? 0xC0A8650Bu : 0xC0A8650Au;
    netaddr_t dst4 = netaddr_v4(peer_ip);

    uint32_t saved_enable = g_tcp_keepalive_enable;
    uint32_t saved_idle   = g_tcp_keepalive_idle_ms;
    uint32_t saved_intvl  = g_tcp_keepalive_intvl_ms;
    uint32_t saved_probes = g_tcp_keepalive_probes;

    /* 検証用に思い切り縮める。**終了時に必ず戻す。** */
    g_tcp_keepalive_enable   = 1;
    g_tcp_keepalive_idle_ms  = 300u;
    g_tcp_keepalive_intvl_ms = 200u;
    g_tcp_keepalive_probes   = 3u;

    uart_printf("keepalivetest: client=%s server=%s port=%u "
                "(無通信 %ums で probe、%ums 間隔で %u 回)\n",
                self->name, peer->name, (unsigned)port,
                (unsigned)g_tcp_keepalive_idle_ms,
                (unsigned)g_tcp_keepalive_intvl_ms,
                (unsigned)g_tcp_keepalive_probes);

    int ok = 1;
    int listener = tcp_listen(port, peer);
    if (listener < 0) {
        uart_printf("keepalivetest: NG -- tcp_listen 失敗\n");
        goto restore;
    }
    s_srv.state = TCP_CLOSED;
    s_cli.state = TCP_CLOSED;
    tcp_accept_begin(listener, &s_srv);

    netif_activate(self);
    tcp_connect_begin_to(&s_cli, &dst4, port);
    int established = 0;
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, 3000u); ) {
        netif_activate(self);
        int r = tcp_connect_poll(&s_cli);
        net_poll_all_and_dispatch();
        netif_activate(peer);
        tcp_accept_ready_poll(listener);
        if (r == 1) { established = 1; break; }
        if (r < 0) break;
    }
    netif_activate(self);
    if (!established) {
        uart_printf("keepalivetest: NG -- 接続確立できず\n");
        ok = 0;
        goto cleanup;
    }

    /* ---- [1] 陰性対照: 相手が応えるなら切れない ---- */
    uint32_t probe0 = g_tcp_keepalive_probe_count;
    uint32_t reply0 = g_tcp_keepalive_reply_count;
    uint32_t drop0  = g_tcp_keepalive_drop_count;
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, 2000u); ) {
        netif_activate(self);
        tcp_poll();
        netif_activate(peer);
        tcp_poll();
    }
    netif_activate(self);
    uint32_t probes1 = g_tcp_keepalive_probe_count - probe0;
    uint32_t replies1 = g_tcp_keepalive_reply_count - reply0;
    int alive = (s_cli.state == TCP_ESTABLISHED && s_srv.state == TCP_ESTABLISHED);
    uart_printf("keepalivetest: %s [1] 陰性対照 -- 2 秒放置して probe %u 個 / 応答 %u 個、"
                "接続は %s\n",
                (alive && probes1 > 0 && replies1 > 0) ? "OK" : "NG",
                (unsigned)probes1, (unsigned)replies1,
                alive ? "生存" : "切断された");
    if (!alive || probes1 == 0 || replies1 == 0) ok = 0;
    if (g_tcp_keepalive_drop_count != drop0) {
        uart_printf("keepalivetest: NG [1] 応答があるのに切断されました\n");
        ok = 0;
    }

    /* ---- [2] 陽性対照: 応答を落とすと畳まれる ---- */
    uint32_t probe2 = g_tcp_keepalive_probe_count;
    g_tcp_ack_drop_next = 200u;   /* probe とその応答をまとめて落とす */
    uint64_t t2 = timer_now();
    int closed = 0;
    while (!timeout_ms(t2, 5000u)) {
        netif_activate(self);
        tcp_poll();
        netif_activate(peer);
        tcp_poll();
        if (s_cli.state != TCP_ESTABLISHED) { closed = 1; break; }
    }
    uint32_t elapsed_ms = (uint32_t)get_ms_from(t2);
    g_tcp_ack_drop_next = 0;   /* **必ず戻す** */
    netif_activate(self);
    uart_printf("keepalivetest: %s [2] 陽性対照 -- 応答を落とすと %ums で畳まれた"
                "(probe %u 個、期待 <=%ums)\n",
                closed ? "OK" : "NG", (unsigned)elapsed_ms,
                (unsigned)(g_tcp_keepalive_probe_count - probe2),
                (unsigned)(g_tcp_keepalive_idle_ms +
                           g_tcp_keepalive_intvl_ms * (g_tcp_keepalive_probes + 1u) + 1000u));
    if (!closed) ok = 0;

    /* ---- [3] 相手の probe に応えていたか ---- */
    uart_printf("keepalivetest: %s [3] 相手の probe への ACK 応答 %u 回"
                "(返さないと Linux 側から切られる)\n",
                (replies1 > 0) ? "OK" : "NG", (unsigned)replies1);
    if (replies1 == 0) ok = 0;

cleanup:
    netif_activate(self);  tcp_close(&s_cli);
    netif_activate(peer);  tcp_close(&s_srv);
    tcp_unlisten(listener);
    netif_activate(self);

restore:
    g_tcp_keepalive_enable   = saved_enable;
    g_tcp_keepalive_idle_ms  = saved_idle;
    g_tcp_keepalive_intvl_ms = saved_intvl;
    g_tcp_keepalive_probes   = saved_probes;
    g_tcp_ack_drop_next      = 0;
    uart_printf("keepalivetest: %s(設定は %us/%us/%u 回へ復元しました)\n",
                ok ? "PASS" : "NG",
                (unsigned)(g_tcp_keepalive_idle_ms / 1000u),
                (unsigned)(g_tcp_keepalive_intvl_ms / 1000u),
                (unsigned)g_tcp_keepalive_probes);
}

/*=================================================================
 * シェルの `sacktest`。SACK(段階 25 = C3b)の検証。
 *
 * **ロス率を振って曲線として比べる。** 単一の点で比べても意味が無い
 * (段階 2 で「代表的でない条件で測って結論を出した」失敗をしている)。
 * 各ロス率で 64KB x 8 を流し、SACK 有効/無効(= Go-Back-N)で
 *   - 所要時間(= スループット)
 *   - 再送回数(**ロス 1 個あたり何個送り直したか**)
 * を並べる。
 *
 * 引数:
 *   args - ロス率のリスト(省略時は 1000,200,50,12)
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_sacktest(char *args)
{
    const uint16_t port   = 6006u;
    const unsigned rounds = 4u;    /* 512KB x 4 = 2MB */
    uint32_t drops[6] = { 1000u, 200u, 50u, 12u, 0u, 0u };
    unsigned ndrops = 4u;

    while (*args == ' ') args++;
    if (*args >= '0' && *args <= '9') {
        /* カンマ区切りのロス率リスト(atoi は ',' で止まる)。 */
        const char *p = args;
        ndrops = 0;
        while (*p && ndrops < 6u) {
            int v = atoi(p);
            if (v > 0) drops[ndrops++] = (uint32_t)v;
            while (*p && *p != ',') p++;
            if (*p == ',') p++;
        }
        if (ndrops == 0) { ndrops = 1; drops[0] = 12u; }
    }

    uint8_t peer_ll[16];
    netif_t *peer = shell_peer_ll6(peer_ll);
    netif_t *self = g_active_ctx;
    if (!peer || !self) {
        uart_printf("sacktest: 対向インターフェースが見つかりません(net init mlx5 が必要)\n");
        return;
    }
    uint32_t peer_ip = (net_active_ip() == 0xC0A8650Au) ? 0xC0A8650Bu : 0xC0A8650Au;
    netaddr_t dst4 = netaddr_v4(peer_ip);

    uint32_t saved_sack = g_tcp_sack_enable;
    uint32_t saved_drop = g_tcp_tx_drop_every;

    uart_printf("sacktest: client=%s server=%s port=%u (512KB x %u を各ロス率で)\n",
                self->name, peer->name, (unsigned)port, rounds);
    uart_printf("sacktest: %-8s %-6s %10s %8s %8s %10s\n",
                "txdrop", "SACK", "所要ms", "破棄", "再送", "再送/破棄");

    int ok = 1;
    uint32_t retx_sack_total = 0, retx_gbn_total = 0;
    uint32_t ms_sack_total = 0, ms_gbn_total = 0;
    for (unsigned d = 0; d < ndrops; d++) {
        for (int mode = 1; mode >= 0; mode--) {   /* 1=SACK 有効、0=Go-Back-N */
            g_tcp_sack_enable = (uint32_t)mode;
            for (unsigned c = 0; c < SMP_MAX_CORES; c++) g_tcp_tx_dropped_count[c] = 0;
            uint32_t segs_before = g_tcp_retransmit_segs;
            uint32_t retx = 0, ms = 0;
            uint8_t  sack_on = 0;
            if (!shell_loss_run("sacktest", self, peer, &dst4, port, rounds, drops[d],
                                 NULL, NULL, NULL, &retx, NULL, &ms, &sack_on)) {
                ok = 0;
            }
            uint32_t dropped = 0;
            for (unsigned c = 0; c < SMP_MAX_CORES; c++) dropped += g_tcp_tx_dropped_count[c];
            /* **見るのは「再送を始めた回数」ではなく「送り直したセグメント数」**。
             * Go-Back-N は穴の後ろも全部送り直すので、そこに差が出る。 */
            uint32_t segs = g_tcp_retransmit_segs - segs_before;
            uart_printf("sacktest: %-8u %-6s %10u %8u %8u %10u/100\n",
                        (unsigned)drops[d], sack_on ? "あり" : "なし",
                        (unsigned)ms, (unsigned)dropped, (unsigned)segs,
                        dropped ? (unsigned)((uint64_t)segs * 100u / dropped) : 0u);
            (void)retx;
            if (mode == 1) {
                ms_sack_total += ms;
                retx_sack_total += segs;
                if (!sack_on) {
                    uart_printf("sacktest: NG -- SACK を有効にしたのに合意できていません\n");
                    ok = 0;
                }
            } else {
                ms_gbn_total += ms;
                retx_gbn_total += segs;
                if (sack_on) {
                    uart_printf("sacktest: NG -- SACK を無効にしたのに合意しています\n");
                    ok = 0;
                }
            }
        }
    }

    g_tcp_sack_enable   = saved_sack;   /* **必ず元に戻す** */
    g_tcp_tx_drop_every = saved_drop;

    uart_printf("sacktest: 合計 -- 所要 SACK あり=%ums / なし=%ums、"
                "再送セグメント あり=%u / なし=%u\n",
                (unsigned)ms_sack_total, (unsigned)ms_gbn_total,
                (unsigned)retx_sack_total, (unsigned)retx_gbn_total);
    /* **判定は所要時間で行う。** 再送セグメント数は「注入されたロスの数」が
     * 走行ごとに違う(ロス注入は送ったセグメント数に比例する)ので、
     * 有無の比較にそのまま使えない。回復が速くなったかどうかが見たいこと。 */
    if (ok && ms_sack_total >= ms_gbn_total) {
        uart_printf("sacktest: NG -- SACK を入れてもロス下の所要時間が縮んでいません\n");
        ok = 0;
    }
    if (ok && g_tcp_sack_skipped_count == 0u) {
        uart_printf("sacktest: NG -- 「SACK 済みなので送らない」が 1 度も起きていません\n");
        ok = 0;
    }
    uart_printf("sacktest: %s (tcpsack を %s、txdrop を %u へ復元。送信省略=%u ブロック送出=%u)\n",
                ok ? "PASS" : "NG", g_tcp_sack_enable ? "有効" : "無効",
                (unsigned)g_tcp_tx_drop_every,
                (unsigned)g_tcp_sack_skipped_count, (unsigned)g_tcp_sack_sent_count);
}

/*=================================================================
 * シェルの `tcpsack`。SACK(RFC 2018)の有効/無効と統計。
 *
 * **コネクション単位で SYN のときに決まる**ので、切り替えても既存の
 * コネクションには効かない。
 *
 * 引数:
 *   args - on / off。省略時は現在値と統計を表示
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_tcpsack(char *args)
{
    while (*args == ' ') args++;
    if (strncmp(args, "dsack", 5) == 0) {
        /* DSACK(受け取り済みのデータが届いたことを知らせる)の on / off。off は陰性対照。 */
        const char *a = args + 5;
        while (*a == ' ') a++;
        if (strncmp(a, "off", 3) == 0) g_tcp_dsack_enable = 0;
        else if (strncmp(a, "on", 2) == 0) g_tcp_dsack_enable = 1;
    } else if (strncmp(args, "on", 2) == 0) {
        g_tcp_sack_enable = 1;
    } else if (strncmp(args, "off", 3) == 0) {
        g_tcp_sack_enable = 0;
    } else if (strncmp(args, "debug", 5) == 0) {
        g_tcp_sack_debug = 8;   /* 次の 8 回だけ scoreboard をダンプする */
    } else if (strncmp(args, "report", 6) == 0) {
        /* 合意もブロック送出もしたまま、再送だけ Go-Back-N に戻す
         * (「SACK の何が効いて何が損なのか」を分けて測るため)。 */
        g_tcp_sack_use_tx = 0;
    } else if (strncmp(args, "use", 3) == 0) {
        g_tcp_sack_use_tx = 1;
    }
    uart_printf("tcpsack: %s(次に張るコネクションから。既存のものは変わらない)、DSACK %s(送った %u)\n",
                g_tcp_sack_enable ? "有効" : "無効", g_tcp_dsack_enable ? "on" : "off",
                (unsigned)g_tcp_dsack_sent_count);
    uart_printf("tcpsack: 送信省略=%u / ブロック送出=%u / ブロック受領=%u / 再送セグメント=%u\n",
                (unsigned)g_tcp_sack_skipped_count, (unsigned)g_tcp_sack_sent_count,
                (unsigned)g_tcp_sack_rx_count, (unsigned)g_tcp_retransmit_segs);
    uart_printf("tcpsack: 判定を試みた=%u / scoreboard が空=%u\n",
                (unsigned)g_tcp_sack_probe_count, (unsigned)g_tcp_sack_noinfo_count);
    uart_printf("tcpsack: 空振りした高速再送=%u / partial ACK での再送=%u\n",
                (unsigned)g_tcp_fr_empty, (unsigned)g_tcp_sack_partial_retx);
    uart_printf("tcpsack: 重複ACKの行き先 -- 補正で消費=%u 回復中=%u recoverガード=%u "
                "1RTT制限=%u 閾値到達=%u\n",
                (unsigned)g_tcp_dup_suppressed, (unsigned)g_tcp_dup_in_recovery,
                (unsigned)g_tcp_dup_recover_guard, (unsigned)g_tcp_dup_rate_limited,
                (unsigned)g_tcp_dup_threshold_hit);
}

/*=================================================================
 * シェルの `tcprack`。RACK-TLP(RFC 8985)と undo(RFC 3708 / 3522)の切り替えと統計。
 *
 * `tcprack [on|off]` で RACK、`tcprack tlp on|off` で TLP、`tcprack undo on|off` で undo、
 * `tcprack prr on|off` で PRR、`tcprack minrtt <ms>` で最小の往復時間の窓、`tcprack show` で接続ごとの状態、
 * `tcprack clear` で統計を 0 にする。**どれも既存の接続にもすぐ効く**(接続ごとの合意が無い)。
 * RACK を off にすると重複 ACK 3 個の高速再送と partial ACK の送り直しへ戻る(陰性対照)。
 *
 * 引数:
 *   args - 上の通り。省略時は現在値と統計を表示
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_tcprack(char *args)
{
    while (*args == ' ') args++;
    volatile uint32_t *knob = &g_tcp_rack_enable;
    if (strncmp(args, "tlp", 3) == 0) { knob = &g_tcp_tlp_enable; args += 3; }
    else if (strncmp(args, "undo", 4) == 0) { knob = &g_tcp_undo_enable; args += 4; }
    else if (strncmp(args, "prr", 3) == 0) { knob = &g_tcp_prr_enable; args += 3; }
    else if (strncmp(args, "minrtt", 6) == 0) {
        int v = atoi(args + 6);
        if (v > 0) g_tcp_rack_minrtt_win_ms = (uint32_t)v;
        uart_printf("tcprack: 最小の往復時間の窓 = %u ms\n", (unsigned)g_tcp_rack_minrtt_win_ms);
        return;
    } else if (strncmp(args, "show", 4) == 0) {
        tcp_rack_show();
        return;
    }
    while (*args == ' ') args++;
    if (strncmp(args, "on", 2) == 0) {
        *knob = 1;
    } else if (strncmp(args, "off", 3) == 0) {
        *knob = 0;
    } else if (strncmp(args, "clear", 5) == 0) {
        g_tcp_rack_lost = g_tcp_rack_lost_timer = g_tcp_rack_recovery = 0;
        g_tcp_rack_dup_skip = g_tcp_rack_reord = 0;
        g_tcp_tlp_probes = g_tcp_tlp_recovered = g_tcp_tlp_redundant = 0;
        g_tcp_dsack_rx = g_tcp_undo_armed = g_tcp_undo_dsack = g_tcp_undo_ts = 0;
        g_tcp_prr_deferred = g_tcp_undo_log_over = g_tcp_undo_dsack_foreign = 0;
        g_tcp_prr_unstall = 0;
        g_tcp_retransmit_segs = 0;
    }
    uart_printf("tcprack: RACK %s / TLP %s / undo %s / PRR %s(SACK を合意した接続の非同期送信で働く)\n",
                g_tcp_rack_enable ? "on" : "off", g_tcp_tlp_enable ? "on" : "off",
                g_tcp_undo_enable ? "on" : "off", g_tcp_prr_enable ? "on" : "off");
    uart_printf("tcprack: RACK 失われたと見て送り直し=%u(窓が過ぎるのを待ったもの %u)/ 回復に入った=%u / "
                "重複ACK 3 個を任された=%u / 入れ替わりを見た接続=%u\n",
                (unsigned)g_tcp_rack_lost, (unsigned)g_tcp_rack_lost_timer,
                (unsigned)g_tcp_rack_recovery, (unsigned)g_tcp_rack_dup_skip,
                (unsigned)g_tcp_rack_reord);
    uart_printf("tcprack: TLP probe=%u / 損失を直した=%u / 無駄だった(DSACK)=%u\n",
                (unsigned)g_tcp_tlp_probes, (unsigned)g_tcp_tlp_recovered,
                (unsigned)g_tcp_tlp_redundant);
    uart_printf("tcprack: 受けた DSACK=%u / undo 準備=%u / 戻した DSACK=%u Timestamps=%u / 再送セグメント=%u\n",
                (unsigned)g_tcp_dsack_rx, (unsigned)g_tcp_undo_armed,
                (unsigned)g_tcp_undo_dsack, (unsigned)g_tcp_undo_ts,
                (unsigned)g_tcp_retransmit_segs);
    uart_printf("tcprack: PRR で送り直しを後回し=%u / 手詰まりで枠を開けた=%u / 控えが溢れた回復=%u / 控えに無い範囲への DSACK=%u\n",
                (unsigned)g_tcp_prr_deferred, (unsigned)g_tcp_prr_unstall, (unsigned)g_tcp_undo_log_over,
                (unsigned)g_tcp_undo_dsack_foreign);
}

/*=================================================================
 * シェルの `tcpts`。TCP Timestamps(RFC 7323)の有効/無効と統計。
 *
 * **コネクション単位で SYN の交換のときに決まる**ので、切り替えても既存の
 * コネクションには効かない(`tcpbench` のセッションは張り直しが要る)。
 *
 * 引数:
 *   args - on / off。省略時は現在値と統計を表示
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_tcpts(char *args)
{
    while (*args == ' ') args++;
    if (strncmp(args, "on", 2) == 0) {
        g_tcp_ts_enable = 1;
    } else if (strncmp(args, "off", 3) == 0) {
        g_tcp_ts_enable = 0;
    }
    uart_printf("tcpts: %s(次に張るコネクションから。既存のものは変わらない)\n",
                g_tcp_ts_enable ? "有効" : "無効");
    uart_printf("tcpts: TSecr から測った RTT サンプル=%u / PAWS で破棄=%u\n",
                (unsigned)g_tcp_ts_rtt_samples, (unsigned)g_tcp_paws_drop_count);
}

/*=================================================================
 * 文字列を空白区切りで最大 n トークンに分割する(s を破壊する)。
 *
 * 引数:
 *   s   - 分割対象(書き換えられる)
 *   tok - 各トークン先頭の格納先
 *   n   - tok の要素数
 * 戻り値:
 *   実際に得られたトークン数
 * コール元:
 *   shell_route(), bench_plan_parse(), shell_simdelay(), shell_ts()
 * ===============================================================*/
static unsigned shell_tokenize(char *s, char *tok[], unsigned n)
{
    unsigned c = 0;
    while (*s && c < n) {
        while (*s == ' ' || *s == '\t') s++;
        if (!*s) break;
        tok[c++] = s;
        while (*s && *s != ' ' && *s != '\t') s++;
        if (*s) *s++ = 0;
    }
    return c;
}

/*=================================================================
 * "a.b.c.d" をホストバイトオーダーの IPv4 へ変換する。
 *
 * 引数:
 *   s   - 変換元。オクテット 4 個が '.' 区切りである必要がある
 *   out - 変換結果の格納先
 * 戻り値:
 *   0=変換できた、-1=書式が不正
 * コール元:
 *   shell_route()
 * ===============================================================*/
static int shell_parse_ipv4(const char *s, uint32_t *out)
{
    uint32_t v = 0;
    for (unsigned oct = 0; oct < 4u; oct++) {
        if (*s < '0' || *s > '9') return -1;
        uint32_t b = 0;
        while (*s >= '0' && *s <= '9') {
            b = b * 10u + (uint32_t)(*s - '0');
            if (b > 255u) return -1;
            s++;
        }
        v = (v << 8) | b;
        if (oct < 3u) {
            if (*s != '.') return -1;
            s++;
        }
    }
    if (*s != '\0') return -1;
    *out = v;
    return 0;
}

/* 2 ポートで受けるとき: core2 を起こし、pf0 の受信を core2 に受け持たせる(pf1 は core1)。
 * **pf0 は普段、内蔵イニシエータが core0 から使う**ので、ターゲットに `both` / `pf0` を
 * 指定したときだけ切り替える。 */
static unsigned s_pf0_core = 2u;   /* `twoport on` = 2、`twoport on 1core` = 1(pf1 と同じ core1)*/
static int shell_pf0_on_core2(void)
{
    netif_t *ctx0 = netif_find("mlx5-pf0");
    if (!ctx0) { uart_printf("mlx5-pf0 未登録\n"); return -1; }
    if ((s_pf0_core == 1u ? smp_boot_core1() : smp_boot_core2()) != 0) {
        uart_printf("core%u を起こせない\n", s_pf0_core);
        return -1;
    }
    netif_set_owner_core(ctx0, s_pf0_core);
    return 0;
}

/* ---- nicstat: NIC とデータ経路の統計(性能の分析用) -----------------------------
 * 「線が止められていた(PAUSE)」「NIC が捨てた」「送信キューの空きを待った」を、
 * 前回の `nicstat clear` からの差分で出す。カウンタは NIC(PPCNT / Q カウンタ)と
 * mlx5_net の累計で、ここでは基準を覚えて引くだけ。 */
static mlx5_port_stats_t   s_nic_base[2];
static mlx5_net_sw_stats_t s_nic_sw_base[2][MLX5_NUM_TXQ];
#define NICSTAT_TCP_N 9u
static uint64_t            s_nic_tcp_base[NICSTAT_TCP_N];   /* 再送 / 高速再送 / 重複 ACK / 受信側の 6 つ */
static uint64_t            s_nic_base_t;
static int                 s_nic_base_set;

static void nicstat_tcp_now(uint64_t v[NICSTAT_TCP_N])
{
    for (unsigned i = 0; i < NICSTAT_TCP_N; i++) v[i] = 0;
    for (unsigned c = 0; c < SMP_MAX_CORES; c++) {
        v[0] += g_tcp_retransmit_count[c];
        v[1] += g_tcp_fast_retransmit_count[c];
        v[2] += g_tcp_dup_ack_count[c];
        v[3] += g_tcp_rx_ooo[c];
        v[4] += g_tcp_rx_ooo_drop[c];
        v[5] += g_tcp_rx_dup[c];
        v[6] += g_tcp_rx_nospace[c];
        v[7] += g_tcp_rx_csum_drop[c];
        v[8] += g_tcp_rx_paws_drop[c];
    }
}

static void nicstat_take_base(void)
{
    mlx5_dev_t *devs[2] = { &s_dev0, &s_dev1 };
    for (int pf = 0; pf < 2; pf++) {
        (void)mlx5_port_stats_read(devs[pf], &s_nic_base[pf]);
        for (unsigned q = 0; q < MLX5_NUM_TXQ; q++) mlx5_net_sw_stats_get(pf, q, &s_nic_sw_base[pf][q]);
    }
    nicstat_tcp_now(s_nic_tcp_base);
    s_nic_base_t   = timer_now();
    s_nic_base_set = 1;
}

/*=================================================================
 * nicstat [clear]
 *   clear: 今の値を基準にする。引数なし: 基準からの差分を表示する(基準が無ければ取るだけ)。
 *
 * 読み方:
 *   - **PAUSE 受信**が増えて**送信キューの空き待ち**も増えていれば、相手が受け切れずに
 *     こちらの送信を止めている(相手の受信が律速)。時間の割合は「止められていた時間 / 経過」。
 *   - **PAUSE 送信 / 物理層の捨て / 受信バッファ満杯**は、こちらのポートのバッファが
 *     あふれかけた(またはあふれた)こと。
 *   - **out_of_buffer** は受信キューの WQE が尽きて捨てた数(キュー N = core N+1 が受け持つ)。
 *     受信を処理するコアが追いつかないと増える。相手には再送として見える。
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_nicstat(const char *args)
{
    while (*args == ' ') args++;
    if (strncmp(args, "clear", 5) == 0 || !s_nic_base_set) {
        nicstat_take_base();
        uart_printf("nicstat: 基準を取った(以後 `nicstat` で差分を出す)\n");
        return;
    }
    mlx5_dev_t *devs[2] = { &s_dev0, &s_dev1 };
    const uint64_t dt_ns = timer_now() - s_nic_base_t;
    const uint64_t dt_us = dt_ns / 1000u ? dt_ns / 1000u : 1u;
    uart_printf("nicstat: 基準から %llu.%03llu 秒\n", (unsigned long long)(dt_us / 1000000u),
                (unsigned long long)(dt_us / 1000u % 1000u));
    for (int pf = 0; pf < 2; pf++) {
        mlx5_port_stats_t now;
        if (mlx5_port_stats_read(devs[pf], &now) != 0 && !now.ok) {
            uart_printf("  pf%d: 読めない(bring-up していない?)\n", pf);
            continue;
        }
        const mlx5_port_stats_t *b = &s_nic_base[pf];
        const uint64_t rxo = now.rx_octets - b->rx_octets, txo = now.tx_octets - b->tx_octets;
        uart_printf("  pf%d: 受信 %llu フレーム %llu MB/s / 送信 %llu フレーム %llu MB/s\n", pf,
                    (unsigned long long)(now.rx_frames - b->rx_frames), (unsigned long long)(rxo / dt_us),
                    (unsigned long long)(now.tx_frames - b->tx_frames), (unsigned long long)(txo / dt_us));
        const uint64_t rpu = now.rx_pause_us - b->rx_pause_us, tpu = now.tx_pause_us - b->tx_pause_us;
        uart_printf("       PAUSE 受信 %llu 回 %llu.%03llu ms(経過の %llu.%llu%%)/ 送信 %llu 回 %llu.%03llu ms(%llu.%llu%%)\n",
                    (unsigned long long)(now.rx_pause - b->rx_pause),
                    (unsigned long long)(rpu / 1000u), (unsigned long long)(rpu % 1000u),
                    (unsigned long long)(rpu * 100u / dt_us), (unsigned long long)(rpu * 1000u / dt_us % 10u),
                    (unsigned long long)(now.tx_pause - b->tx_pause),
                    (unsigned long long)(tpu / 1000u), (unsigned long long)(tpu % 1000u),
                    (unsigned long long)(tpu * 100u / dt_us), (unsigned long long)(tpu * 1000u / dt_us % 10u));
        uart_printf("       捨て: 物理層 受信 %llu / 送信 %llu、受信バッファ ほぼ満杯 %llu / 満杯 %llu\n",
                    (unsigned long long)(now.rx_discards_phy - b->rx_discards_phy),
                    (unsigned long long)(now.tx_discards_phy - b->tx_discards_phy),
                    (unsigned long long)(now.rx_buf_almost_full - b->rx_buf_almost_full),
                    (unsigned long long)(now.rx_buf_full - b->rx_buf_full));
        uart_printf("       受信キューの WQE 切れ(out_of_buffer):");
        uint64_t oob_sum = 0;
        int any = 0;
        for (unsigned q = 0; q < MLX5_NUM_RXQ; q++) {
            if (!now.oob_valid[q]) continue;
            const uint32_t d = now.out_of_buffer[q] - b->out_of_buffer[q];
            oob_sum += d;
            any = 1;
            if (d) uart_printf(" q%u=%u", q, d);
        }
        if (any) uart_printf(" 合計 %llu\n", (unsigned long long)oob_sum);
        else     uart_printf(" (Q カウンタが無い)\n");
        uart_printf("       送信キューの空き待ち:");
        int shown = 0;
        for (unsigned q = 0; q < MLX5_NUM_TXQ; q++) {
            mlx5_net_sw_stats_t s;
            mlx5_net_sw_stats_get(pf, q, &s);
            const mlx5_net_sw_stats_t *sb = &s_nic_sw_base[pf][q];
            const uint64_t w = s.sq_full_waits - sb->sq_full_waits;
            const uint64_t ns = s.sq_full_wait_ns - sb->sq_full_wait_ns;
            const uint64_t nb = s.rx_nobuf - sb->rx_nobuf, bc = s.rx_bad_cqe - sb->rx_bad_cqe;
            if (!w && !nb && !bc) continue;
            uart_printf(" core%u %llu 回 %llu ms(経過の %llu%%)", q, (unsigned long long)w,
                        (unsigned long long)(ns / 1000000u), (unsigned long long)(ns / 10u / dt_us));
            if (nb || bc) uart_printf(" [net_buf 切れ %llu、想定外の CQE %llu]", (unsigned long long)nb, (unsigned long long)bc);
            shown = 1;
        }
        uart_printf(shown ? "\n" : " なし\n");
    }
    uint64_t t[NICSTAT_TCP_N];
    nicstat_tcp_now(t);
    for (unsigned i = 0; i < NICSTAT_TCP_N; i++) t[i] -= s_nic_tcp_base[i];
    uart_printf("  TCP 送信側: 再送 %llu(うち高速再送 %llu)、受けた重複 ACK %llu\n",
                (unsigned long long)t[0], (unsigned long long)t[1], (unsigned long long)t[2]);
    uart_printf("  TCP 受信側: 順序の飛び %llu(置き場に置けず捨て %llu)、受け取り済みの再送 %llu、"
                "バッファ不足 %llu、チェックサム不正 %llu、PAWS %llu\n",
                (unsigned long long)t[3], (unsigned long long)t[4], (unsigned long long)t[5],
                (unsigned long long)t[6], (unsigned long long)t[7], (unsigned long long)t[8]);
}

/* ipsec psk <相手> <事前共有鍵> [pf0|pf1] / up <相手> / down <相手> / del <相手> / stat / clear */
static void shell_ipsec(const char *args)
{
    char tok[5][160];
    unsigned n = 0;
    while (*args && n < 5u) {
        while (*args == ' ') args++;
        if (!*args) break;
        unsigned k = 0;
        while (*args && *args != ' ' && k + 1u < sizeof(tok[0])) tok[n][k++] = *args++;
        tok[n][k] = 0;
        while (*args && *args != ' ') args++;
        n++;
    }
    uint32_t ip = 0;
    if (n == 0 || strcmp(tok[0], "stat") == 0) {
        ike_status();
        return;
    }
    if (strcmp(tok[0], "clear") == 0) {
        ipsec_stats_clear();
        return;
    }
    if (n < 2 || shell_parse_ipv4(tok[1], &ip) != 0) {
        uart_printf("使い方: ipsec psk <相手> <鍵> [pf0|pf1] [cnsa] | up <相手> | down <相手> | del <相手> | stat | clear\n"
                    "  cnsa = CNSA 2.0 の組(IKE aes256gcm16-prfsha384-mlkem1024、ESP aes256gcm16)\n");
        return;
    }
    if (strcmp(tok[0], "psk") == 0 && n >= 3) {
        int pf0 = 0, cnsa = 0;
        for (unsigned i = 3; i < n; i++) {
            if (strcmp(tok[i], "pf0") == 0) pf0 = 1;
            else if (strcmp(tok[i], "cnsa") == 0) cnsa = 1;
        }
        netif_t *nif = netif_find(pf0 ? "mlx5-pf0" : "mlx5-pf1");
        if (ike_peer_add(ip, tok[2], nif, NULL, cnsa) != 0) uart_printf("ipsec: 登録できない\n");
        else uart_printf("ipsec: %s を %s 経由の IPsec の相手にした(以後この相手とは ESP だけ、%s)\n", tok[1],
                         nif ? nif->name : "?",
                         cnsa ? "CNSA 2.0: IKE aes256gcm16-prfsha384-mlkem1024 / ESP aes256gcm16"
                              : "IKE aes128gcm16-prfsha256-x25519 / ESP aes128gcm16");
    } else if (strcmp(tok[0], "up") == 0) {
        uart_printf("ipsec: %s\n", ike_up(ip) == 0 ? "確立した" : "失敗");
    } else if (strcmp(tok[0], "down") == 0) {
        ike_down(ip);
    } else if (strcmp(tok[0], "del") == 0) {
        ike_down(ip);
        ike_peer_del(ip);
        uart_printf("ipsec: %s を外した(平文に戻る)\n", tok[1]);
    } else {
        uart_printf("ipsec: 知らない操作 %s\n", tok[0]);
    }
}

/*=================================================================
 * IPv4 をオクテット表記で 1 行に出す(uart_printf に %s 用の変換先が
 * 無いので、呼び出しごとに 4 引数で展開する用のマクロ代わり)。
 *
 * 引数:
 *   label - 行頭のラベル
 *   ip    - 表示する IPv4(ホストバイトオーダー)
 * コール元:
 *   shell_route()
 * ===============================================================*/
static void shell_print_ipv4(const char *label, uint32_t ip)
{
    uart_printf("%s%u.%u.%u.%u", label,
                (ip >> 24) & 0xFFu, (ip >> 16) & 0xFFu, (ip >> 8) & 0xFFu, ip & 0xFFu);
}

/*=================================================================
 * シェルの `route`。引数なしで全インターフェースの IP / netmask /
 * ゲートウェイを表示し、"<if> <netmask> <gateway>" で IPv4 の経路を設定する
 * (gateway に 0.0.0.0 を渡すと解除 = 全ての宛先を同一リンク上として扱う)。
 *
 * 引数:
 *   args - "" または "<ifname> <netmask> <gateway>"
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_route(char *args)
{
    char *tok[3];
    unsigned nt = shell_tokenize(args, tok, 3);

    if (nt >= 3u) {
        netif_t *ni = netif_find(tok[0]);
        uint32_t mask = 0, gw = 0;
        if (!ni) {
            uart_printf("route: インターフェース %s が見つかりません\n", tok[0]);
            return;
        }
        if (shell_parse_ipv4(tok[1], &mask) != 0 || shell_parse_ipv4(tok[2], &gw) != 0) {
            uart_printf("route: netmask/gateway の書式が不正です(a.b.c.d)\n");
            return;
        }
        if (strcmp(tok[1], "addgw") == 0) {
            /* デフォルトゲートウェイの候補を足す(RFC 1122 3.3.1.2)。いま使っている
             * ものが死んだら、この順に切り替える(3.3.1.4)。 */
            if (shell_parse_ipv4(tok[2], &gw) != 0 || gw == 0u) {
                uart_printf("route: gateway の書式が不正です(a.b.c.d)\n");
                return;
            }
            if (ni->gw4_cnt == 0u && ni->gateway != 0u) ni->gw4_list[ni->gw4_cnt++] = ni->gateway;
            if (ni->gw4_cnt < NETIF_GW4_MAX) ni->gw4_list[ni->gw4_cnt++] = gw;
            if (ni->gateway == 0u) ni->gateway = gw;
            uart_printf("route: %s の候補に足しました(%u 個)\n", ni->name, (unsigned)ni->gw4_cnt);
        } else {
            if (shell_parse_ipv4(tok[1], &mask) != 0 || shell_parse_ipv4(tok[2], &gw) != 0) {
                uart_printf("route: netmask/gateway の書式が不正です(a.b.c.d)\n");
                return;
            }
            ni->netmask = mask;
            ni->gateway = gw;
            /* 候補の一覧と Redirect の宛先はやり直す。 */
            ni->gw4_cnt = 0;
            if (gw != 0u) ni->gw4_list[ni->gw4_cnt++] = gw;
            ni->dest4_cnt = 0;
            uart_printf("route: %s を設定しました\n", ni->name);
        }
    } else if (nt != 0u) {
        uart_printf("route: 使い方 -- route | route <ifname> <netmask> <gateway> | "
                    "route <ifname> addgw <gateway>\n");
        return;
    }

    for (unsigned i = 0; i < NETIF_MAX_REGISTERED * SMP_MAX_CORES; i++) {
        /* netif_find は名前でしか引けないので、既知の 2 本を直接見る。 */
        static const char *names[] = { "mlx5-pf0", "mlx5-pf1" };
        if (i >= sizeof(names) / sizeof(names[0])) break;
        netif_t *ni = netif_find(names[i]);
        if (!ni) continue;
        shell_print_ipv4("  ", ni->ip);
        shell_print_ipv4(" mask ", ni->netmask);
        if (ni->gateway) {
            shell_print_ipv4(" gw ", ni->gateway);
        } else {
            uart_printf(" gw なし(全て同一リンク扱い)");
        }
        uart_printf("  %s%s\n", ni->name, ni->gateway6_set ? " [gw6 設定あり]" : "");
        for (unsigned g = 0; g < ni->gw4_cnt; g++) {
            shell_print_ipv4("    候補 ", ni->gw4_list[g]);
            uart_printf("%s\n", ni->gw4_list[g] == ni->gateway ? "(使用中)" : "");
        }
        for (unsigned d = 0; d < ni->dest4_cnt; d++) {
            shell_print_ipv4("    Redirect ", ni->dest4[d].dst);
            shell_print_ipv4(" -> ", ni->dest4[d].nexthop);
            uart_printf("\n");
        }
    }
}

/* ---- fragtest: 受信断片を観測して RFC 791 どおりかを確かめる ---- */
#define FRAGTEST_MAX_FRAGS 16u
#define FRAGTEST_BUF_SIZE  65536u

static struct {
    uint16_t id;
    uint16_t off;
    uint16_t len;
    int      more;
    uint8_t  protocol;
} s_frag_seen[FRAGTEST_MAX_FRAGS];
static unsigned s_frag_count;
static unsigned s_frag_overflow;
static uint8_t  s_frag_reasm[FRAGTEST_BUF_SIZE];
static uint8_t  s_frag_dump;   /* 1=IP ヘッダ相当を 16 進で出す(tools/ip_frag_check 用) */

/*=================================================================
 * ip.c から断片ごとに呼ばれる観測フック。**再構成はここでテスト側が独自に
 * 行う**(スタックは再構成しないので、これが送信側を確かめる唯一の手段)。
 *
 * 引数:
 *   id / frag_off / more / protocol - 断片のヘッダから取り出した値
 *   payload / len                   - その断片のペイロード
 * コール元:
 *   ip_handle_frame() から関数ポインタ経由
 * ===============================================================*/
static void shell_frag_observer(uint16_t id, uint16_t frag_off, int more,
                                 uint8_t protocol, const uint8_t *payload, uint16_t len)
{
    if (s_frag_count >= FRAGTEST_MAX_FRAGS) { s_frag_overflow++; return; }
    if ((uint32_t)frag_off + len > FRAGTEST_BUF_SIZE) { s_frag_overflow++; return; }

    s_frag_seen[s_frag_count].id       = id;
    s_frag_seen[s_frag_count].off      = frag_off;
    s_frag_seen[s_frag_count].len      = len;
    s_frag_seen[s_frag_count].more     = more;
    s_frag_seen[s_frag_count].protocol = protocol;
    s_frag_count++;

    for (uint16_t i = 0; i < len; i++) s_frag_reasm[frag_off + i] = payload[i];
}

/*=================================================================
 * 観測した断片列が RFC 791 どおりかを検査する。
 *
 * 引数:
 *   label      - 表示用のラベル
 *   want_total - 送信した IP ペイロードの総バイト数
 *   want_frags - 期待する断片数(0 なら個数は判定しない)
 * 戻り値:
 *   1=すべて期待どおり、0=そうでない
 * コール元:
 *   shell_fragtest()
 * ===============================================================*/
static int shell_frag_verify(const char *label, uint32_t want_total, unsigned want_frags)
{
    int ok = 1;

    if (s_frag_overflow) {
        uart_printf("fragtest: NG %s -- 観測が溢れた (%u 個)\n", label, s_frag_overflow);
        return 0;
    }
    if (s_frag_count == 0) {
        uart_printf("fragtest: NG %s -- 断片が 1 つも観測されなかった\n", label);
        return 0;
    }
    if (want_frags != 0u && s_frag_count != want_frags) {
        uart_printf("fragtest: NG %s -- 断片数が %u(期待 %u)\n",
                    label, s_frag_count, want_frags);
        ok = 0;
    }

    /* 全断片で ID が同じか。違うと受信側が束ねられない。 */
    for (unsigned i = 1; i < s_frag_count; i++) {
        if (s_frag_seen[i].id != s_frag_seen[0].id) {
            uart_printf("fragtest: NG %s -- 断片 %u の ID が %u(先頭は %u)\n",
                        label, i, s_frag_seen[i].id, s_frag_seen[0].id);
            ok = 0;
        }
    }

    /* オフセットと長さが [0, want_total) を隙間も重複も無く覆うか。
     * 送信順に届く前提は置かず、offset を足し合わせて確認する。 */
    uint32_t covered = 0;
    int last_seen = 0;
    for (unsigned i = 0; i < s_frag_count; i++) {
        covered += s_frag_seen[i].len;
        /* 最後以外の断片長は 8 の倍数でなければならない
         * (フラグメントオフセットが 8 バイト単位なので、端数が出ると
         *  次の断片のオフセットを表現できない)。 */
        if (s_frag_seen[i].more && (s_frag_seen[i].len % 8u) != 0u) {
            uart_printf("fragtest: NG %s -- MF=1 の断片 %u の長さ %u が 8 の倍数でない\n",
                        label, i, s_frag_seen[i].len);
            ok = 0;
        }
        if (!s_frag_seen[i].more) {
            last_seen++;
            if ((uint32_t)s_frag_seen[i].off + s_frag_seen[i].len != want_total) {
                uart_printf("fragtest: NG %s -- 最終断片の末尾が %u(期待 %u)\n", label,
                            (unsigned)s_frag_seen[i].off + s_frag_seen[i].len,
                            (unsigned)want_total);
                ok = 0;
            }
        }
        if ((s_frag_seen[i].off % 8u) != 0u) {
            uart_printf("fragtest: NG %s -- 断片 %u のオフセット %u が 8 の倍数でない\n",
                        label, i, s_frag_seen[i].off);
            ok = 0;
        }
    }
    if (last_seen != 1) {
        uart_printf("fragtest: NG %s -- MF=0 の断片が %u 個(1 個であるべき)\n",
                    label, (unsigned)last_seen);
        ok = 0;
    }
    if (covered != want_total) {
        uart_printf("fragtest: NG %s -- 断片長の合計が %u(期待 %u)\n",
                    label, (unsigned)covered, (unsigned)want_total);
        ok = 0;
    }

    uart_printf("fragtest: %s %s -- 断片 %u 個 / id=%u / 合計 %u バイト\n",
                ok ? "OK" : "NG", label, s_frag_count, s_frag_seen[0].id, (unsigned)covered);
    for (unsigned i = 0; i < s_frag_count; i++) {
        uart_printf("    断片%u: offset=%u len=%u MF=%d protocol=%u\n",
                    i, s_frag_seen[i].off, s_frag_seen[i].len,
                    s_frag_seen[i].more, s_frag_seen[i].protocol);
    }
    if (s_frag_dump) {
        /* tools/ip_frag_check が読む形式。Linux の struct iphdr で解釈させる
         * ため、ワイヤ上の 20 バイトをそのまま復元できる値だけを出す。 */
        uart_printf("FRAGDUMP total=%u count=%u\n", (unsigned)want_total, s_frag_count);
        for (unsigned i = 0; i < s_frag_count; i++) {
            uart_printf("FRAGDUMP frag id=%u off=%u len=%u mf=%d proto=%u\n",
                        s_frag_seen[i].id, s_frag_seen[i].off, s_frag_seen[i].len,
                        s_frag_seen[i].more, s_frag_seen[i].protocol);
        }
    }
    return ok;
}

/*=================================================================
 * シェルの `fragtest`。A4(送信側の IP フラグメント)の検証。
 *
 * **このスタックは受信側の再構成を実装していない**ので、素直な往復では
 * 確かめられない。ip.c に観測フックを入れ、断片を捨てる直前にテスト側へ
 * 渡してもらい、**テスト側が RFC 791 を見ながら独自に再構成する**。
 * 送信側(ip.c)と検査側(main.c)が別のコードなので、「両側が同じ間違いを
 * して検出できない」形にはならない。
 *
 * 3 パターン見る:
 *  [1] MTU 以下 -- 分割されない(断片が 1 つも観測されない)
 *  [2] MTU の 2 倍超 -- 中間断片(MF=1 かつ offset 非 0)が生じる
 *  [3] UDP 経由 -- 計画が「実害があるのは UDP のみ」と書いている経路
 *
 * 引数:
 *   args - "dump" を付けると tools/ip_frag_check 用の行も出す
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_fragtest(char *args)
{
    /* RFC 3692 の実験・試験用プロトコル番号。上位ハンドラが居ないので、
     * 断片でない [1] のケースは Protocol Unreachable が返るだけで済む。 */
    const uint8_t test_proto = 253u;

    while (*args == ' ') args++;
    s_frag_dump = (strncmp(args, "dump", 4) == 0);

    uint8_t peer_ll[16];  /* shell_peer_ll6() は必ず書き込むので NULL は渡せない */
    netif_t *peer = shell_peer_ll6(peer_ll);
    netif_t *self = g_active_ctx;
    if (!peer || !self) {
        uart_printf("fragtest: 対向インターフェースが見つかりません(net init mlx5 が必要)\n");
        return;
    }

    uint16_t ip_mtu = net_active_ip_mtu();
    uint16_t max_payload = (uint16_t)(ip_mtu - 20u);
    uint16_t chunk = (uint16_t)(max_payload & ~7u);
    uart_printf("fragtest: L3 MTU=%u -> 1 断片の IP ペイロード上限=%u(8 の倍数へ切り下げ %u)\n",
                ip_mtu, max_payload, chunk);

    uint32_t peer_ip = peer->ip;
    uint8_t dst_ip[4] = { (uint8_t)(peer_ip >> 24), (uint8_t)(peer_ip >> 16),
                          (uint8_t)(peer_ip >> 8), (uint8_t)peer_ip };
    uint8_t dst_mac[6];
    netaddr_t peer_addr = netaddr_v4(peer_ip);
    if (net_resolve_mac(&peer_addr, dst_mac) != 0) {
        uart_printf("fragtest: 対向 PF の MAC 解決に失敗\n");
        return;
    }

    static uint8_t tx[FRAGTEST_BUF_SIZE];
    for (unsigned i = 0; i < sizeof(tx); i++) tx[i] = (uint8_t)(i * 31u + 11u);

    int ok = 1;
    ip_set_frag_observer(shell_frag_observer);

    /* ---- [1] MTU 以下は分割されない ---- */
    s_frag_count = 0; s_frag_overflow = 0;
    ip_send(dst_ip, dst_mac, test_proto, tx, (uint16_t)(max_payload));
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, 100u); ) net_poll_all_and_dispatch();
    if (s_frag_count != 0) {
        uart_printf("fragtest: NG [1] MTU ちょうど(%u バイト)なのに断片が %u 個出た\n",
                    max_payload, s_frag_count);
        ok = 0;
    } else {
        uart_printf("fragtest: OK [1] IP ペイロード %u バイト -- 分割されない\n", max_payload);
    }

    /* ---- [2] MTU の 2 倍超 -> 中間断片が生じる ---- */
    const uint16_t big = (uint16_t)(chunk * 2u + 1000u);
    unsigned want = 3u;
    s_frag_count = 0; s_frag_overflow = 0;
    if (ip_send(dst_ip, dst_mac, test_proto, tx, big) != 0) {
        uart_printf("fragtest: NG [2] ip_send が失敗\n");
        ok = 0;
    } else {
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 200u); ) net_poll_all_and_dispatch();
        ok &= shell_frag_verify("[2] IP 直送(中間断片あり)", big, want);
        /* 再構成した内容が送ったものと一致するか。 */
        int match = 1;
        for (uint32_t i = 0; i < big; i++) {
            if (s_frag_reasm[i] != tx[i]) { match = 0; break; }
        }
        uart_printf("fragtest: %s [2] 再構成した %u バイトが送信内容と%s\n",
                    match ? "OK" : "NG", big, match ? "一致" : "不一致");
        if (!match) ok = 0;
        /* 中間断片(MF=1 かつ offset 非 0)が実際に生じたか。ここを通らないと
         * 「2 個に割れるだけ」のケースしか検証できていない。 */
        int middle = 0;
        for (unsigned i = 0; i < s_frag_count; i++) {
            if (s_frag_seen[i].more && s_frag_seen[i].off != 0u) middle = 1;
        }
        uart_printf("fragtest: %s [2] 中間断片(MF=1 かつ offset 非 0)が%s\n",
                    middle ? "OK" : "NG", middle ? "存在する" : "無い");
        if (!middle) ok = 0;
    }

    /* ---- [3][4] UDP 経由(計画が実害ありとしている経路)----
     * **[4] は受信側の組み立て。** 対向 PF でポートを待ち受けておけば、
     * 分割して送ったデータグラムが**組み立てられて上位へ届く**ところまで
     * 一気通貫で確かめられる(組み立てが無かった頃は [3] の観測フックで
     * 「分割されたこと」しか言えなかった)。 */
    const uint16_t udp_payload = 10000u;
    s_frag_count = 0; s_frag_overflow = 0;
    if (udp_bind(7777u, shell_udptest_handler) != 0) {
        uart_printf("fragtest: NG [4] udp_bind 失敗\n");
        ok = 0;
    }
    uint32_t rx_before = s_udptest_rx;
    if (udp_send(dst_ip, dst_mac, 7777u, 7777u, tx, udp_payload) != 0) {
        uart_printf("fragtest: NG [3] udp_send が失敗\n");
        ok = 0;
    } else {
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 200u); ) net_poll_all_and_dispatch();
        /* UDP ヘッダ 8 バイトぶん多い。断片数は 0 指定で個数判定を省く。 */
        ok &= shell_frag_verify("[3] UDP 経由", (uint32_t)udp_payload + 8u, 0u);
        if (s_frag_count > 0 && s_frag_seen[0].protocol != IP_PROTO_UDP) {
            uart_printf("fragtest: NG [3] protocol が %u(UDP=%u であるべき)\n",
                        s_frag_seen[0].protocol, IP_PROTO_UDP);
            ok = 0;
        }
        uint32_t want_sum = 0;
        for (unsigned i = 0; i < udp_payload; i++) want_sum += tx[i];
        int got     = (s_udptest_rx != rx_before);
        int len_ok  = got && (s_udptest_len == udp_payload);
        int sum_ok  = got && (s_udptest_sum == want_sum);
        uart_printf("fragtest: %s [4] 受信側が組み立てて上位へ渡す "
                    "(受信=%d 長さ=%u/%u 総和=%s)\n",
                    (got && len_ok && sum_ok) ? "OK" : "NG", got,
                    got ? (unsigned)s_udptest_len : 0u, (unsigned)udp_payload,
                    sum_ok ? "一致" : "不一致");
        if (!got || !len_ok || !sum_ok) ok = 0;
    }
    udp_unbind(7777u);

    ip_set_frag_observer(NULL);
    s_frag_dump = 0;
    uart_printf("fragtest: %s\n", ok ? "PASS" : "NG");
}

/* ---- pmtutest: ICMP エラーを注入して PMTU の学習と適用を確かめる ---- */

static uint8_t s_pmtu_dump;  /* 1=注入した ICMP を 16 進で出す(tools/icmp_mtu_check 用) */

/*=================================================================
 * ICMP Fragmentation Needed(type 3 / code 4)を 1 個組み立てて送る。
 * ルータの役を対向インターフェースが務める。
 *
 * **MTU の置き場所が要点。** RFC 1191 では未使用 4 バイトのうち
 * 「上位 16bit は 0、下位 16bit が次ホップ MTU」。byte 4-5 に書くと桁が狂う。
 *
 * 引数:
 *   to_ip / to_mac - 送り先(ICMP エラーを受け取る側)
 *   orig_src       - 引用する元データグラムの送信元(= 受け取る側)
 *   orig_dst       - 引用する元データグラムの宛先(= PMTU を学習させたい宛先)
 *   mtu            - 報告する次ホップ MTU
 * 戻り値:
 *   0=送信完了、-1=失敗
 * コール元:
 *   shell_pmtutest()
 * ===============================================================*/
/* 1 なら、引用する元のデータグラムを TCP にする(RFC 5927 の検査で無視されることを見る陰性対照)。
 * 既定は UDP(TCP を引用すると、生きたコネクションの送った範囲の seq でない限り偽物として無視される)。 */
static int s_inject_quote_tcp;

static int shell_inject_frag_needed(const uint8_t to_ip[4], const uint8_t to_mac[6],
                                     uint32_t orig_src, uint32_t orig_dst, uint16_t mtu)
{
    static uint8_t msg[8u + 20u + 8u];
    for (unsigned i = 0; i < sizeof(msg); i++) msg[i] = 0;

    msg[0] = ICMP_TYPE_DEST_UNREACH;
    msg[1] = ICMP_CODE_FRAG_NEEDED;
    /* msg[2..3] はチェックサム、msg[4..5] は 0 のまま(RFC 1191)。 */
    msg[6] = (uint8_t)(mtu >> 8);
    msg[7] = (uint8_t)mtu;

    /* 引用する元 IPv4 ヘッダ(20 バイト)+ 続く 8 バイト。 */
    uint8_t *q = msg + 8u;
    q[0] = 0x45;                       /* version=4, IHL=5 */
    q[2] = 0x25; q[3] = 0x00;          /* total_length: 何でもよい(9472) */
    q[6] = 0x40;                       /* DF を立てる(Frag Needed の前提) */
    q[8] = 64;                         /* TTL */
    q[9] = s_inject_quote_tcp ? IP_PROTO_TCP : IP_PROTO_UDP;
    q[12] = (uint8_t)(orig_src >> 24); q[13] = (uint8_t)(orig_src >> 16);
    q[14] = (uint8_t)(orig_src >> 8);  q[15] = (uint8_t)orig_src;
    q[16] = (uint8_t)(orig_dst >> 24); q[17] = (uint8_t)(orig_dst >> 16);
    q[18] = (uint8_t)(orig_dst >> 8);  q[19] = (uint8_t)orig_dst;

    wr16be(msg + 2, inet_checksum(msg, (uint16_t)sizeof(msg)));

    if (s_pmtu_dump) {
        uart_printf("ICMPDUMP v4 len=%u", (unsigned)sizeof(msg));
        for (unsigned i = 0; i < sizeof(msg); i++) uart_printf(" %02x", msg[i]);
        uart_printf("\n");
    }
    return ip_send(to_ip, to_mac, IP_PROTO_ICMP, msg, (uint16_t)sizeof(msg));
}

/*=================================================================
 * ICMPv6 Packet Too Big(type 2 / code 0)を 1 個組み立てて送る。
 *
 * **IPv4 と MTU の置き場所が違う。** ICMPv6 は byte 4-7 の 32bit 全体が MTU。
 * IPv4 と同じつもりで下位 16bit だけに書くと 0 と読まれる。
 *
 * 引数:
 *   to / to_mac - 送り先(ICMP エラーを受け取る側)
 *   orig_src    - 引用する元パケットの送信元(= 受け取る側)
 *   orig_dst    - 引用する元パケットの宛先(= PMTU を学習させたい宛先)
 *   mtu         - 報告する MTU
 * 戻り値:
 *   0=送信完了、-1=失敗
 * コール元:
 *   shell_pmtutest()
 * ===============================================================*/
static int shell_inject_packet_too_big(const uint8_t to[16], const uint8_t to_mac[6],
                                        const uint8_t orig_src[16], const uint8_t orig_dst[16],
                                        uint32_t mtu)
{
    static uint8_t msg[8u + 40u + 8u];
    for (unsigned i = 0; i < sizeof(msg); i++) msg[i] = 0;

    msg[0] = ICMPV6_TYPE_PACKET_TOO_BIG;
    msg[1] = 0;
    /* msg[2..3] はチェックサム。msg[4..7] の 32bit 全体が MTU。 */
    msg[4] = (uint8_t)(mtu >> 24); msg[5] = (uint8_t)(mtu >> 16);
    msg[6] = (uint8_t)(mtu >> 8);  msg[7] = (uint8_t)mtu;

    /* 引用する元 IPv6 ヘッダ(40 バイト)+ 続く 8 バイト。 */
    uint8_t *q = msg + 8u;
    q[0] = 0x60;                       /* version=6 */
    q[4] = 0x24; q[5] = 0x00;          /* payload_length: 何でもよい */
    q[6] = IPV6_NH_UDP;   /* TCP を引用すると、生きたコネクションの seq でない限り無視される(RFC 5927) */
    q[7] = 64;                         /* hop limit */
    for (unsigned i = 0; i < 16; i++) q[8 + i]  = orig_src[i];
    for (unsigned i = 0; i < 16; i++) q[24 + i] = orig_dst[i];

    /* ICMPv6 はチェックサムに疑似ヘッダが必須。送信元はアクティブな
     * インターフェースのリンクローカル(ipv6_send() が使うものと同じ)。 */
    uint8_t src[16];
    ipv6_link_local_addr(src);
    wr16be(msg + 2, ipv6_pseudo_checksum(src, to, IPV6_NH_ICMPV6, msg, (uint16_t)sizeof(msg)));

    if (s_pmtu_dump) {
        uart_printf("ICMPDUMP v6 len=%u", (unsigned)sizeof(msg));
        for (unsigned i = 0; i < sizeof(msg); i++) uart_printf(" %02x", msg[i]);
        uart_printf("\n");
    }
    return ipv6_send(to, to_mac, IPV6_NH_ICMPV6, msg, (uint16_t)sizeof(msg));
}

/*=================================================================
 * シェルの `pmtutest`。A5/A6(Path MTU Discovery)の検証。
 *
 * **MTU の揃った DAC 直結では ICMP Frag Needed / Packet Too Big が誰からも
 * 飛んでこない。** そこで対向インターフェースにルータの役をさせ、これらを
 * 人為的に注入する。A5/A6 の実装範囲は「受信して学習し、送信へ反映する」側
 * なので、注入側がテストコードでも検証の意味は失われない。
 *
 * ただし**注入する ICMP の形式そのものが自作**なので、そこを間違えると
 * 「自分の間違いを自分で受け入れて PASS する」ことになる。`dump` を付けると
 * 注入したメッセージを 16 進で出すので、`tools/icmp_mtu_check`(Linux の
 * struct icmphdr / icmp6_hdr のみ)に食わせて形式を確かめられる。
 *
 * 引数:
 *   args - "dump" で 16 進出力を有効化
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_pmtutest(char *args)
{
    /* IPv4 側は routetest と同じ別名インターフェース(10.9.9.9)を宛先にする。
     * **nvmet が使う 192.168.101.11 を宛先にすると、学習した PMTU が生きている
     * セッションの snd_mss まで下げてしまう**(pmtu_clear() では戻らない)。 */
    const uint32_t far_ip = ip_from_octets(10, 9, 9, 9);
    const uint16_t port   = 6003u;
    const uint16_t v4_mtu = 1500u;   /* 定番の Ethernet MTU */
    const uint32_t v6_mtu = 1400u;   /* IPv6 の下限 1280 より上 */
    static netif_t s_alias;

    while (*args == ' ') args++;
    s_pmtu_dump = (strncmp(args, "dump", 4) == 0);

    uint8_t peer_ll[16];
    netif_t *peer = shell_peer_ll6(peer_ll);
    netif_t *self = g_active_ctx;
    if (!peer || !self) {
        uart_printf("pmtutest: 対向インターフェースが見つかりません(net init mlx5 が必要)\n");
        return;
    }
    uint8_t self_ll[16];
    ipv6_link_local_addr(self_ll);

    const uint32_t self_ip = self->ip;
    uint8_t self_ip_oct[4] = { (uint8_t)(self_ip >> 24), (uint8_t)(self_ip >> 16),
                               (uint8_t)(self_ip >> 8), (uint8_t)self_ip };
    uint8_t self_mac[6];
    for (unsigned i = 0; i < 6u; i++) self_mac[i] = self->mac[i];

    int ok = 1;
    netaddr_t far_addr = netaddr_v4(far_ip);
    netaddr_t peer6    = netaddr_v6(peer_ll);

    /* 対向 PF を「別サブネットの相手」として実在させる(routetest と同じ手)。 */
    s_alias = *peer;
    s_alias.name    = "pmtu-far";
    s_alias.ip      = far_ip;
    s_alias.netmask = 0u;
    s_alias.gateway = 0u;
    s_alias.gateway6_set = 0u;
    for (unsigned i = 0; i < ARP_CACHE_SIZE; i++) s_alias.arp_cache[i].valid = 0;
    for (unsigned i = 0; i < NDP_CACHE_SIZE; i++) s_alias.ndp_cache[i].valid = 0;
    netif_register(&s_alias);
    s_alias.is_poll_owner = 0;
    netif_activate(self);

    /* ---- [1] 初期状態 ---- */
    pmtu_clear();
    if (pmtu_lookup(&far_addr) != 0u || pmtu_lookup(&peer6) != 0u) {
        uart_printf("pmtutest: NG [1] クリア直後なのに学習済みの値がある\n");
        ok = 0;
    } else {
        uart_printf("pmtutest: OK [1] 初期状態 -- 学習済みの PMTU なし\n");
    }

    /* ---- [2] IPv4: Frag Needed を注入して学習させる ----
     * ルータ役として対向 PF から送る。引用する元データグラムは
     * 「self -> 10.9.9.9」なので、self が 10.9.9.9 の PMTU を学習する。 */
    netif_activate(peer);
    int inj = shell_inject_frag_needed(self_ip_oct, self_mac, self_ip, far_ip, v4_mtu);
    netif_activate(self);
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, 200u); ) net_poll_all_and_dispatch();

    uint16_t got4 = pmtu_lookup(&far_addr);
    uart_printf("pmtutest: %s [2] IPv4 Frag Needed(MTU=%u)-> 学習値=%u\n",
                (inj == 0 && got4 == v4_mtu) ? "OK" : "NG", v4_mtu, got4);
    if (inj != 0 || got4 != v4_mtu) ok = 0;

    /* ---- [3] IPv4: 新規 TCP コネクションの MSS が下がる ---- */
    uint16_t mss4 = 0;
    if (shell_tcp_echo_once("pmtutest", self, &s_alias, &far_addr, port, &mss4)) {
        /* Timestamps を合意していると、載せるオプションのぶん(12 バイト)
         * ペイロードの上限がさらに下がる(Linux も 1500 の MTU で mss 1448)。 */
        uint16_t want = (uint16_t)(v4_mtu - 20u - 20u - (g_tcp_ts_enable ? 12u : 0u));
        uart_printf("pmtutest: %s [3] IPv4 コネクションの MSS=%u(期待 %u)\n",
                    (mss4 == want) ? "OK" : "NG", mss4, want);
        if (mss4 != want) ok = 0;
    } else {
        uart_printf("pmtutest: NG [3] IPv4 の往復に失敗\n");
        ok = 0;
    }
    netif_activate(self);

    /* ---- [4] IPv4: ip_send が学習した PMTU で分割する ---- */
    {
        static uint8_t tx[4096];
        for (unsigned i = 0; i < sizeof(tx); i++) tx[i] = (uint8_t)(i * 13u + 5u);
        uint8_t far_oct[4] = { 10, 9, 9, 9 };
        uint8_t far_mac[6];
        for (unsigned i = 0; i < 6u; i++) far_mac[i] = s_alias.mac[i];

        s_frag_count = 0; s_frag_overflow = 0;
        ip_set_frag_observer(shell_frag_observer);
        ip_send(far_oct, far_mac, 253u, tx, (uint16_t)sizeof(tx));
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 200u); ) net_poll_all_and_dispatch();
        ip_set_frag_observer(NULL);

        /* PMTU 1500 -> IP ペイロード上限 1480(8 の倍数なのでそのまま)。
         * 4096 バイトは 1480 + 1480 + 1136 の 3 断片になる。 */
        uint16_t want_chunk = (uint16_t)((v4_mtu - 20u) & ~7u);
        int good = (s_frag_count == 3u) && (s_frag_seen[0].len == want_chunk);
        uart_printf("pmtutest: %s [4] ip_send が PMTU で分割 -- 断片 %u 個 / 先頭 %u バイト"
                    "(期待 3 個 / %u バイト)\n",
                    good ? "OK" : "NG", s_frag_count,
                    s_frag_count ? s_frag_seen[0].len : 0u, want_chunk);
        if (!good) ok = 0;
    }

    /* ---- [5] IPv6: Packet Too Big を注入して学習させる ---- */
    netif_activate(peer);
    int inj6 = shell_inject_packet_too_big(self_ll, self_mac, self_ll, peer_ll, v6_mtu);
    netif_activate(self);
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, 200u); ) net_poll_all_and_dispatch();

    uint16_t got6 = pmtu_lookup(&peer6);
    uart_printf("pmtutest: %s [5] IPv6 Packet Too Big(MTU=%u)-> 学習値=%u\n",
                (inj6 == 0 && got6 == (uint16_t)v6_mtu) ? "OK" : "NG",
                (unsigned)v6_mtu, got6);
    if (inj6 != 0 || got6 != (uint16_t)v6_mtu) ok = 0;

    /* ---- [6] IPv6: 新規 TCP コネクションの MSS が下がる ---- */
    uint16_t mss6 = 0;
    if (shell_tcp_echo_once("pmtutest6", self, peer, &peer6, (uint16_t)(port + 1u), &mss6)) {
        uint16_t want = (uint16_t)(v6_mtu - 40u - 20u - (g_tcp_ts_enable ? 12u : 0u));
        uart_printf("pmtutest: %s [6] IPv6 コネクションの MSS=%u(期待 %u)\n",
                    (mss6 == want) ? "OK" : "NG", mss6, want);
        if (mss6 != want) ok = 0;
    } else {
        uart_printf("pmtutest: NG [6] IPv6 の往復に失敗\n");
        ok = 0;
    }
    netif_activate(self);

    /* ---- [7] 床: 68 未満(IPv4 として不正)と、IPv6 の 1280 未満の報告は採用しない ---- */
    netif_activate(peer);
    shell_inject_frag_needed(self_ip_oct, self_mac, self_ip, far_ip, 60u);    /* < 68 */
    netif_activate(self);
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, 100u); ) net_poll_all_and_dispatch();
    netif_activate(peer);
    shell_inject_packet_too_big(self_ll, self_mac, self_ll, peer_ll, 1000u);  /* < 1280 */
    netif_activate(self);
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, 100u); ) net_poll_all_and_dispatch();

    int floor_ok = (pmtu_lookup(&far_addr) == v4_mtu) &&
                   (pmtu_lookup(&peer6) == (uint16_t)v6_mtu);
    uart_printf("pmtutest: %s [7] 床 -- v4 に 60 / v6 に 1000 を報告しても学習値は"
                " %u / %u のまま\n", floor_ok ? "OK" : "NG",
                pmtu_lookup(&far_addr), pmtu_lookup(&peer6));
    if (!floor_ok) ok = 0;

    /* ---- [8] 大きい値の報告は無視する(PMTU は下げる方向のみ)---- */
    netif_activate(peer);
    shell_inject_frag_needed(self_ip_oct, self_mac, self_ip, far_ip, 9000u);
    netif_activate(self);
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, 100u); ) net_poll_all_and_dispatch();
    int nogrow = (pmtu_lookup(&far_addr) == v4_mtu);
    uart_printf("pmtutest: %s [8] MTU=9000 を報告しても学習値は %u のまま"
                "(上げ直しは TTL 満了に任せる)\n",
                nogrow ? "OK" : "NG", pmtu_lookup(&far_addr));
    if (!nogrow) ok = 0;

    /* ---- [8b] 陰性対照: 引用が TCP で、生きたコネクションの seq でないものは偽物として無視する
     * (RFC 5927)---- */
    s_inject_quote_tcp = 1;
    netif_activate(peer);
    shell_inject_frag_needed(self_ip_oct, self_mac, self_ip, far_ip, 700u);
    netif_activate(self);
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, 100u); ) net_poll_all_and_dispatch();
    s_inject_quote_tcp = 0;
    int tcp_ignored = (pmtu_lookup(&far_addr) == v4_mtu);
    uart_printf("pmtutest: %s [8b] 引用が TCP の偽の Frag Needed(MTU=700)は無視する(学習値 %u)\n",
                tcp_ignored ? "OK" : "NG", pmtu_lookup(&far_addr));
    if (!tcp_ignored) ok = 0;

    /* ---- [8c] IPv4 で 576 未満(68 以上)の報告は 576 に抑えて採用する(RFC 1191 3)---- */
    netif_activate(peer);
    shell_inject_frag_needed(self_ip_oct, self_mac, self_ip, far_ip, 100u);
    netif_activate(self);
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, 100u); ) net_poll_all_and_dispatch();
    int clamped = (pmtu_lookup(&far_addr) == PMTU_MIN_V4);
    uart_printf("pmtutest: %s [8c] MTU=100 の報告は %u に抑えて採用(学習値 %u)\n",
                clamped ? "OK" : "NG", (unsigned)PMTU_MIN_V4, pmtu_lookup(&far_addr));
    if (!clamped) ok = 0;

    uart_printf("pmtutest: 学習済みエントリ:\n");
    pmtu_dump();

    /* ---- [9] 後始末 ---- */
    netif_unregister(&s_alias);
    pmtu_clear();
    netif_activate(self);
    s_pmtu_dump = 0;

    if (pmtu_lookup(&far_addr) != 0u || pmtu_lookup(&peer6) != 0u) {
        uart_printf("pmtutest: NG [9] クリアしたのに学習値が残っている\n");
        ok = 0;
    }
    uart_printf("pmtutest: %s(PMTU キャッシュはクリアしました。**IPv6 の生きた\n"
                "  セッションがあれば snd_mss は下がったままなので張り直すこと**)\n",
                ok ? "PASS" : "NG");
}

/*=================================================================
 * 重複アドレス検出 1 件の結果を表示し、期待どおりかを判定する。
 *
 * 引数:
 *   label     - 表示用のラベル
 *   got       - arp_probe()/ipv6_dad() の戻り値(0=空き、1=使用中、-1=失敗)
 *   want_used - 1=使用中を期待、0=空きを期待
 *   mac       - got==1 のとき相手の MAC
 *   want_mac  - 期待する MAC。NULL なら照合しない
 * 戻り値:
 *   1=期待どおり、0=そうでない
 * コール元:
 *   shell_dadtest()
 * ===============================================================*/
static int shell_dad_check(const char *label, int got, int want_used,
                           const uint8_t mac[6], const uint8_t *want_mac)
{
    if (got < 0) {
        uart_printf("dadtest: NG %s -- 検査の送信に失敗\n", label);
        return 0;
    }
    if (got != want_used) {
        uart_printf("dadtest: NG %s -- %s と判定されました(期待は%s)\n", label,
                    got ? "使用中" : "空き", want_used ? "使用中" : "空き");
        return 0;
    }
    if (got == 0) {
        uart_printf("dadtest: OK %s -- 空き(応答なし)\n", label);
        return 1;
    }
    int mac_ok = 1;
    if (want_mac) {
        for (unsigned i = 0; i < 6u; i++) if (mac[i] != want_mac[i]) mac_ok = 0;
    }
    uart_printf("dadtest: %s %s -- 使用中 %02x:%02x:%02x:%02x:%02x:%02x%s\n",
                mac_ok ? "OK" : "NG", label,
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
                mac_ok ? "" : "(期待した MAC と不一致)");
    return mac_ok;
}

/*=================================================================
 * シェルの `dadtest`。A3(重複アドレス検出)の検証。
 *
 * **陰性だけを見ても意味が無い。** 「自分のアドレスは空き」は、検出が
 * 一切動いていなくても成立してしまう(応答が来ないことで判定するため)。
 * そこで対向 PF の実在するアドレスを検査する陽性対照を必ず組にする。
 * 2 ポートを同一プロセスで駆動しているので、相手役は自分自身の対向
 * インターフェースが務める。
 *
 * DAC 直結リンクはオンボード NIC(enp2s0)と物理的に繋がっていないので、
 * ここで出す ARP Probe / DAD NS はユーザの LAN には 1 フレームも出ない。
 *
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_dadtest(void)
{
    uint8_t peer_ll[16];
    netif_t *peer = shell_peer_ll6(peer_ll);
    netif_t *self = g_active_ctx;
    if (!peer || !self) {
        uart_printf("dadtest: 対向インターフェースが見つかりません(net init mlx5 が必要)\n");
        return;
    }

    uint8_t self_ll[16];
    ipv6_link_local_addr(self_ll);

    uint8_t mac[6];
    int ok = 1;

    uart_printf("dadtest: self=%s peer=%s (probes=%u interval=%ums)\n",
                self->name, peer->name, ARP_PROBE_NUM, ARP_PROBE_INTERVAL_MS);

    /* [1][2] IPv4: 自分のアドレスは空き、対向 PF のアドレスは使用中。 */
    ok &= shell_dad_check("[1] IPv4 自分のアドレス",
                          arp_probe(self->ip, ARP_PROBE_NUM, ARP_PROBE_INTERVAL_MS, mac),
                          0, mac, NULL);
    ok &= shell_dad_check("[2] IPv4 対向PFのアドレス(陽性対照)",
                          arp_probe(peer->ip, ARP_PROBE_NUM, ARP_PROBE_INTERVAL_MS, mac),
                          1, mac, peer->mac);

    /* [3][4] IPv6 も同じ組み合わせ。 */
    netif_activate(self);
    ok &= shell_dad_check("[3] IPv6 自分のリンクローカル",
                          ipv6_dad(self_ll, ARP_PROBE_NUM, ARP_PROBE_INTERVAL_MS, mac),
                          0, mac, NULL);
    netif_activate(self);
    ok &= shell_dad_check("[4] IPv6 対向PFのリンクローカル(陽性対照)",
                          ipv6_dad(peer_ll, ARP_PROBE_NUM, ARP_PROBE_INTERVAL_MS, mac),
                          1, mac, peer->mac);
    netif_activate(self);

    /* [5] netif_t への記録。起動時に走らせているので、この時点で両方
     *     PASSED になっているはず。念のため呼び直して同じ結果になることを見る。 */
    int r = net_dup_addr_detect(self);
    uart_printf("dadtest: [5] %s の記録 -- IPv4=%s IPv6=%s (戻り値=%d)\n", self->name,
                self->ipv4_dup == NETIF_DAD_PASSED ? "衝突なし"
                    : (self->ipv4_dup == NETIF_DAD_CONFLICT ? "衝突" : "未実施"),
                self->dad_state == NETIF_DAD_PASSED ? "衝突なし"
                    : (self->dad_state == NETIF_DAD_CONFLICT ? "衝突" : "未実施"),
                r);
    if (r != 0 || self->ipv4_dup != NETIF_DAD_PASSED || self->dad_state != NETIF_DAD_PASSED) {
        uart_printf("dadtest: NG [5] 自分のアドレスなのに衝突が記録されました\n");
        ok = 0;
    }
    netif_activate(self);

    uart_printf("dadtest: %s\n", ok ? "PASS" : "NG");
}

/* ---- slaac / slaactest: RA を注入して SLAAC の学習と適用を確かめる ---- */

static uint8_t s_ra_dump;  /* 1=注入した RA を 16 進で出す(tools/ra_check 用) */

/*=================================================================
 * Router Advertisement を 1 個組み立てて送る。ルータの役を対向インター
 * フェースが務める(pmtutest が ICMP エラーを注入するのと同じ手)。
 *
 * **オプションの並びとバイト配置が要点**。RA 本体は 16 バイト
 * (ICMPv6 ヘッダ 8 + reachable 4 + retrans 4)で、cur hop limit は byte 4、
 * フラグは byte 5、ルータ寿命は byte 6-7。オプションはそこから 8 バイト単位。
 * Prefix Information は 32 バイト固定で、プレフィックス本体は先頭から 16。
 * ここを間違えると受信側も同じ間違い方をして「自分の間違いを自分で受け入れて
 * PASS する」ので、`dump` の 16 進を `tools/ra_check`(glibc の
 * struct nd_router_advert / nd_opt_prefix_info のみ)に食わせて確かめる。
 *
 * 引数:
 *   to / to_mac  - 送り先(RA を受け取る側)
 *   prefix       - 広告するプレフィックス(上位 plen ビットのみ意味を持つ)
 *   plen         - プレフィックス長
 *   pio_flags    - PIO_FLAG_ONLINK / PIO_FLAG_AUTO
 *   valid / pref - 有効期間・優先期間(秒)
 *   rlife        - ルータ寿命(秒)。0 なら「デフォルトルータから外せ」
 *   mtu          - MTU オプションの値(0 なら付けない)
 *   hop_limit    - IPv6 ヘッダの hop limit。**255 以外は受信側が捨てるはず**
 * 戻り値:
 *   0=送信完了、-1=失敗
 * コール元:
 *   shell_slaactest()
 * ===============================================================*/
static int shell_inject_ra(const uint8_t to[16], const uint8_t to_mac[6],
                            const uint8_t prefix[16], uint8_t plen, uint8_t pio_flags,
                            uint32_t valid, uint32_t pref, uint16_t rlife,
                            uint32_t mtu, uint8_t hop_limit)
{
    static uint8_t msg[16u + 8u + 32u + 8u];
    unsigned len = 16u + 8u + 32u;
    for (unsigned i = 0; i < sizeof(msg); i++) msg[i] = 0;

    msg[0] = ICMPV6_TYPE_RA;
    msg[1] = 0;
    /* msg[2..3] はチェックサム。 */
    msg[RA_OFF_CUR_HOP_LIMIT] = 64u;
    msg[RA_OFF_FLAGS]         = 0;      /* M/O とも立てない(DHCPv6 は無い) */
    wr16be(msg + RA_OFF_ROUTER_LIFETIME, rlife);
    /* reachable time / retrans timer は 0 =「指定しない」(RFC 4861 4.2)。 */

    /* Source Link-Layer Address(ルータの MAC を教える)。 */
    uint8_t self_mac[6];
    eth_get_mac(self_mac);
    msg[16] = NDP_OPT_SRC_LLADDR;
    msg[17] = 1u;
    for (unsigned i = 0; i < 6u; i++) msg[18u + i] = self_mac[i];

    /* Prefix Information(32 バイト固定 = 長さ 4)。 */
    uint8_t *p = msg + 24u;
    p[0] = NDP_OPT_PREFIX_INFO;
    p[1] = 4u;
    p[PIO_OFF_PREFIX_LEN] = plen;
    p[PIO_OFF_FLAGS]      = pio_flags;
    wr32be(p + PIO_OFF_VALID, valid);
    wr32be(p + PIO_OFF_PREFERRED, pref);
    /* p[12..15] は reserved2。 */
    for (unsigned i = 0; i < 16u; i++) p[PIO_OFF_PREFIX + i] = prefix[i];

    if (mtu != 0u) {
        uint8_t *m = msg + 56u;
        m[0] = NDP_OPT_MTU;
        m[1] = 1u;
        /* m[2..3] は reserved。 */
        wr32be(m + 4u, mtu);
        len += 8u;
    }

    uint8_t src[16];
    ipv6_link_local_addr(src);
    wr16be(msg + 2, ipv6_pseudo_checksum(src, to, IPV6_NH_ICMPV6, msg, (uint16_t)len));

    if (s_ra_dump) {
        uart_printf("RADUMP len=%u", len);
        for (unsigned i = 0; i < len; i++) uart_printf(" %02x", msg[i]);
        uart_printf("\n");
    }

    /* **hop limit を変えられる必要がある**(255 以外を捨てることの確認)ので、
     * hop limit 255 固定の ipv6_send() ではなく自分でフレームを組む。 */
    net_buf_t *nb = net_buf_alloc();
    if (!nb) return -1;
    ipv6_build_header(nb->data, src, to, to_mac, IPV6_NH_ICMPV6, (uint16_t)len);
    nb->data[ETH_HDR_LEN + offsetof(ipv6_header_t, hop_limit)] = hop_limit;
    for (unsigned i = 0; i < len; i++) {
        nb->data[ETH_HDR_LEN + IPV6_HDR_LEN + i] = msg[i];
    }
    nb->len = (uint16_t)(ETH_HDR_LEN + IPV6_HDR_LEN + len);
    return eth_send(nb);
}

/*=================================================================
 * self が RA を処理し終えるまで受信を回す(注入は非同期なので待ちが要る)。
 *
 * 引数:
 *   ms - 待つ時間
 * コール元:
 *   shell_slaactest()
 * ===============================================================*/
static void shell_poll_ms(uint32_t ms)
{
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, ms); ) net_poll_all_and_dispatch();
}

/*=================================================================
 * netif のグローバルアドレスを SLAAC の状態ごと解除する(テストの各段の
 * 前提を揃えるため)。
 *
 * コール元:
 *   shell_slaactest()
 * ===============================================================*/
static void shell_clear_global6(netif_t *ni)
{
    ni->ip6_global_set         = 0;
    ni->ip6_global_from_ra     = 0;
    ni->ip6_global_valid_until = 0;
    ni->ip6_global_dad         = NETIF_DAD_UNKNOWN;
}

/*=================================================================
 * シェルの `slaac`。Router Solicitation を送って RA を待ち、結果を表示する。
 *
 * このリンクにはルータが居ないので、通常は「RA が来ませんでした」で終わる
 * (それが正しい)。**RA を出す相手が居るときにグローバルアドレスが生えるか**
 * を見るためのコマンドで、ループバックでの検証は `slaactest` が行う。
 *
 * 引数:
 *   args - "" で全インターフェース、"<if>" で 1 つ、続けて待ち時間(ms)
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_slaac(char *args)
{
    while (*args == ' ') args++;

    char name[32] = {0};
    unsigned k = 0;
    while (*args && *args != ' ' && k < sizeof(name) - 1u) name[k++] = *args++;
    name[k] = 0;
    while (*args == ' ') args++;
    uint32_t wait_ms = (*args >= '0' && *args <= '9') ? (uint32_t)atoi(args)
                                                      : SLAAC_RS_INTERVAL_MS;

    netif_t *prev = g_active_ctx;
    static const char *ifnames[] = { "mlx5-pf0", "mlx5-pf1" };
    for (unsigned i = 0; i < 2u; i++) {
        netif_t *ni = netif_find(ifnames[i]);
        if (!ni) continue;
        if (name[0] && strncmp(name, ni->name, sizeof(name)) != 0) continue;

        int r = ipv6_slaac_solicit(ni, SLAAC_RS_NUM, wait_ms);
        ipv6_slaac_age(ni);
        uart_printf("slaac: %-10s RS x%u(各 %ums)-> %s\n", ni->name, SLAAC_RS_NUM, wait_ms,
                    (r == 1) ? "グローバルアドレスを設定"
                             : (r == 0 ? "RA なし(このリンクにはルータが居ない)"
                                       : "RS の送信に失敗"));
        if (ni->ip6_global_set) {
            uart_printf("slaac: %-10s addr=", ni->name);
            for (unsigned j = 0; j < 8u; j++) {
                uart_printf("%s%02x%02x", (j ? ":" : ""),
                            ni->ip6_global[j * 2u], ni->ip6_global[j * 2u + 1u]);
            }
            uart_printf("/%u (%s, DAD=%s)\n", ni->ip6_prefix_len,
                        ni->ip6_global_from_ra ? "SLAAC" : "手動",
                        ni->ip6_global_dad == NETIF_DAD_PASSED ? "衝突なし"
                            : (ni->ip6_global_dad == NETIF_DAD_CONFLICT ? "衝突" : "未実施"));
        }
        if (ni->gateway6_set) {
            uart_printf("slaac: %-10s router=", ni->name);
            for (unsigned j = 0; j < 8u; j++) {
                uart_printf("%s%02x%02x", (j ? ":" : ""),
                            ni->gateway6[j * 2u], ni->gateway6[j * 2u + 1u]);
            }
            uart_printf(" (%s)\n", ni->gateway6_from_ra ? "RA 由来" : "手動");
        }
        if (ni->ra_link_mtu) {
            uart_printf("slaac: %-10s RA の MTU オプション=%u(記録のみ。mss_cap=%u は"
                        "変えない)\n", ni->name, (unsigned)ni->ra_link_mtu, ni->mss_cap);
        }
    }
    if (prev) netif_activate(prev);
}

/*=================================================================
 * シェルの `slaactest`。B1(RS/RA + SLAAC)の検証。
 *
 * **このリンクには RA を出すルータが居ない**ので、対向 PF にルータ役をさせて
 * RA を注入する(pmtutest と同じ)。B1 の実装範囲は「RS を出し、RA を解釈して
 * アドレスとデフォルトルータを設定する」側なので、注入側がテストコードでも
 * 検証の意味は失われない。ただし**注入する RA の形式そのものが自作**なので、
 * `dump` を付けて `tools/ra_check` に読ませること。
 *
 * 陰性対照(A フラグ無し / prefix_len != 64 / hop limit != 255)を必ず組で
 * 見る。「アドレスが設定された」だけを見ても、何でも受け入れる実装と区別が
 * つかない。
 *
 * 引数:
 *   args - "dump" で 16 進出力を有効化
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_slaactest(char *args)
{
    while (*args == ' ') args++;
    s_ra_dump = (strncmp(args, "dump", 4) == 0);

    uint8_t peer_ll[16];
    netif_t *peer = shell_peer_ll6(peer_ll);
    netif_t *self = g_active_ctx;
    if (!peer || !self) {
        uart_printf("slaactest: 対向インターフェースが見つかりません(net init mlx5 が必要)\n");
        return;
    }
    uint8_t self_ll[16];
    ipv6_link_local_addr(self_ll);
    uint8_t self_mac[6];
    for (unsigned i = 0; i < 6u; i++) self_mac[i] = self->mac[i];

    /* テスト用プレフィックス 2001:db8:0:7::/64(ドキュメント用アドレス)。 */
    uint8_t prefix[16] = { 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x07,
                           0, 0, 0, 0, 0, 0, 0, 0 };
    uint8_t want[16];
    for (unsigned i = 0; i < 8u; i++)  want[i] = prefix[i];
    for (unsigned i = 8u; i < 16u; i++) want[i] = self_ll[i];

    /* 元の状態を控えて最後に戻す。 */
    const uint8_t  save_gw_set  = self->gateway6_set;
    const uint8_t  save_gw_ra   = self->gateway6_from_ra;
    const uint64_t save_gw_till = self->gateway6_valid_until;
    uint8_t save_gw[16];
    for (unsigned i = 0; i < 16u; i++) save_gw[i] = self->gateway6[i];
    const uint16_t save_mss = self->mss_cap;
    const uint16_t save_mtu = self->mtu;
    /* **peer 側のデフォルトルータも一旦外す。** [6] は peer をクライアントに
     * するので、peer に(外部の RA などで)ゲートウェイが残っていると
     * サブネット外宛として L2 をルータへ向けてしまい、実データが届かない。
     * 実機でこれを踏んだ -- Pi5 から RA を受けた直後に slaactest を回すと
     * [6] だけが Destination Unreachable で落ちる。 */
    const uint8_t  save_pgw_set  = peer->gateway6_set;
    const uint8_t  save_pgw_ra   = peer->gateway6_from_ra;
    const uint64_t save_pgw_till = peer->gateway6_valid_until;

    int ok = 1;
    shell_clear_global6(self);
    self->gateway6_set = 0; self->gateway6_from_ra = 0; self->gateway6_valid_until = 0;
    self->ra_link_mtu = 0;
    peer->gateway6_set = 0; peer->gateway6_from_ra = 0; peer->gateway6_valid_until = 0;

    uart_printf("slaactest: self=%s peer(ルータ役)=%s\n", self->name, peer->name);

    /* ---- [1] 初期状態 ---- */
    if (self->ip6_global_set || self->gateway6_set) {
        uart_printf("slaactest: NG [1] 初期化したのに設定が残っている\n");
        ok = 0;
    } else {
        uart_printf("slaactest: OK [1] 初期状態 -- グローバルアドレス/ルータとも未設定\n");
    }

    /* ---- [2] RS を出せること ----
     * ここで見るのは「送信できること」だけ。**外部にルータが居るかどうかで
     * 判定を変えてはいけない** -- Pi5 で `send_ra.py ... listen`(ルータ役)を
     * 動かしたまま回すと本物の RA が返ってくる。実機でこれを踏んだので、
     * 「RA が来ないこと」を条件にせず、来たら状態を消してから先へ進む。 */
    int rs = ipv6_slaac_solicit(self, 1u, 100u);
    netif_activate(self);
    uart_printf("slaactest: %s [2] RS 送信 -> %s\n", (rs >= 0) ? "OK" : "NG",
                rs == 0 ? "RA なし(このリンクにルータは居ない)"
                        : (rs == 1 ? "RA あり(外部にルータが居る。以降は注入で検証する)"
                                   : "送信失敗"));
    if (rs < 0) ok = 0;
    shell_clear_global6(self);
    self->gateway6_set = 0; self->gateway6_from_ra = 0; self->gateway6_valid_until = 0;
    self->ra_link_mtu = 0;

    /* ---- [3] RA を注入 -> プレフィックス + EUI-64 のアドレスが生える ---- */
    netif_activate(peer);
    int inj = shell_inject_ra(self_ll, self_mac, prefix, 64u,
                              PIO_FLAG_ONLINK | PIO_FLAG_AUTO,
                              1800u, 900u, 1800u, 9000u, 255u);
    netif_activate(self);
    shell_poll_ms(200u);

    int addr_ok = self->ip6_global_set && self->ip6_global_from_ra &&
                  self->ip6_prefix_len == 64u;
    for (unsigned i = 0; addr_ok && i < 16u; i++) {
        if (self->ip6_global[i] != want[i]) addr_ok = 0;
    }
    uart_printf("slaactest: %s [3] RA -> addr=", (inj == 0 && addr_ok) ? "OK" : "NG");
    for (unsigned j = 0; j < 8u; j++) {
        uart_printf("%s%02x%02x", (j ? ":" : ""),
                    self->ip6_global[j * 2u], self->ip6_global[j * 2u + 1u]);
    }
    uart_printf("(期待 2001:0db8:0000:0007: + EUI-64)\n");
    if (inj != 0 || !addr_ok) ok = 0;

    /* ---- [4] デフォルトルータが RA の送信元になる ---- */
    int gw_ok = self->gateway6_set && self->gateway6_from_ra;
    for (unsigned i = 0; gw_ok && i < 16u; i++) {
        if (self->gateway6[i] != peer_ll[i]) gw_ok = 0;
    }
    uart_printf("slaactest: %s [4] デフォルトルータ = RA の送信元リンクローカル\n",
                gw_ok ? "OK" : "NG");
    if (!gw_ok) ok = 0;

    /* ---- [5] MTU オプションは記録するだけで適用しない ---- */
    int mtu_ok = (self->ra_link_mtu == 9000u) && (self->mss_cap == save_mss) &&
                 (self->mtu == save_mtu);
    uart_printf("slaactest: %s [5] MTU オプション=%u を記録(mss_cap=%u/mtu=%u は不変)\n",
                mtu_ok ? "OK" : "NG", (unsigned)self->ra_link_mtu,
                self->mss_cap, self->mtu);
    if (!mtu_ok) ok = 0;

    /* ---- [6] そのアドレスで実データが通る ----
     * peer(クライアント、リンクローカル)-> self(サーバ、SLAAC アドレス)で
     * 64KB を往復させる。**アドレスを名乗るだけでなく、受信の振り分け
     * (ipv6_addr_is_ours / netif_find_by_ip6)まで通ることを確認する。** */
    {
        netaddr_t dst = netaddr_v6(self->ip6_global);
        int echo = shell_tcp_echo_once("slaactest", peer, self, &dst, 6005u, NULL);
        uart_printf("slaactest: %s [6] SLAAC アドレス宛に 64KB 往復\n", echo ? "OK" : "NG");
        if (!echo) ok = 0;
        netif_activate(self);
    }

    /* ---- [7] 2 時間ルール: 既存アドレスの寿命は縮められない ---- */
    netif_activate(peer);
    shell_inject_ra(self_ll, self_mac, prefix, 64u, PIO_FLAG_ONLINK | PIO_FLAG_AUTO,
                    1u, 1u, 1800u, 0u, 255u);
    netif_activate(self);
    shell_poll_ms(200u);
    shell_poll_ms(1300u);          /* valid=1 が効いていれば、ここで消える */
    ipv6_slaac_age(self);
    uart_printf("slaactest: %s [7] valid=1s の RA で既存アドレスは縮まない"
                "(RFC 4862 の 2 時間ルール)\n", self->ip6_global_set ? "OK" : "NG");
    if (!self->ip6_global_set) ok = 0;

    /* ---- [8] 有効期間の満了で解除される(新規アドレスには 2 時間ルールが
     *          適用されないので、一度解除してから短い寿命で作り直す)---- */
    shell_clear_global6(self);
    netif_activate(peer);
    shell_inject_ra(self_ll, self_mac, prefix, 64u, PIO_FLAG_ONLINK | PIO_FLAG_AUTO,
                    1u, 1u, 1800u, 0u, 255u);
    netif_activate(self);
    shell_poll_ms(200u);
    int born = self->ip6_global_set;
    shell_poll_ms(1300u);
    ipv6_slaac_age(self);
    uart_printf("slaactest: %s [8] valid=1s で作り直すと 1 秒後に解除される"
                "(設定=%d -> 解除後=%d)\n",
                (born && !self->ip6_global_set) ? "OK" : "NG",
                born, self->ip6_global_set);
    if (!born || self->ip6_global_set) ok = 0;

    /* ---- [9] 陰性対照: A フラグ無し ---- */
    shell_clear_global6(self);
    netif_activate(peer);
    shell_inject_ra(self_ll, self_mac, prefix, 64u, PIO_FLAG_ONLINK,
                    1800u, 900u, 1800u, 0u, 255u);
    netif_activate(self);
    shell_poll_ms(200u);
    uart_printf("slaactest: %s [9] 陰性対照 -- A フラグ無しの prefix では設定しない\n",
                self->ip6_global_set ? "NG" : "OK");
    if (self->ip6_global_set) ok = 0;

    /* ---- [10] 陰性対照: prefix_len != 64(EUI-64 と合わせて 128 にならない)----
     * **プレフィックス長より下のビットは 0 でなければならない**(RFC 4861 4.6.2)
     * ので、/64 用のプレフィックスを長さだけ 48 にして使い回してはいけない。
     * 陰性対照は「試したい性質以外は正しい」形にする -- そうしないと、実装が
     * どちらの理由で捨てたのか区別できない(`tools/ra_check` がこの違反を
     * 検出したので気付いた)。 */
    {
        uint8_t prefix48[16] = { 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0, 0,
                                 0, 0, 0, 0, 0, 0, 0, 0 };
        shell_clear_global6(self);
        netif_activate(peer);
        shell_inject_ra(self_ll, self_mac, prefix48, 48u, PIO_FLAG_ONLINK | PIO_FLAG_AUTO,
                        1800u, 900u, 1800u, 0u, 255u);
    }
    netif_activate(self);
    shell_poll_ms(200u);
    uart_printf("slaactest: %s [10] 陰性対照 -- prefix_len=48 は無視する\n",
                self->ip6_global_set ? "NG" : "OK");
    if (self->ip6_global_set) ok = 0;

    /* ---- [11] 陰性対照: hop limit != 255(リンク外からの RA)----
     * **これが効いていないと、リンク外のノードが経路とプレフィックスを
     * 注入できる**(RFC 4861 6.1.2 が 255 を要求する理由)。 */
    shell_clear_global6(self);
    netif_activate(peer);
    shell_inject_ra(self_ll, self_mac, prefix, 64u, PIO_FLAG_ONLINK | PIO_FLAG_AUTO,
                    1800u, 900u, 1800u, 0u, 64u);
    netif_activate(self);
    shell_poll_ms(200u);
    uart_printf("slaactest: %s [11] 陰性対照 -- hop limit=64 の RA は破棄する\n",
                self->ip6_global_set ? "NG" : "OK");
    if (self->ip6_global_set) ok = 0;

    /* ---- [12] ルータ寿命 0 でデフォルトルータから外れる ---- */
    netif_activate(peer);
    shell_inject_ra(self_ll, self_mac, prefix, 64u, PIO_FLAG_ONLINK | PIO_FLAG_AUTO,
                    1800u, 900u, 0u, 0u, 255u);
    netif_activate(self);
    shell_poll_ms(200u);
    uart_printf("slaactest: %s [12] router_lifetime=0 でデフォルトルータが外れる\n",
                self->gateway6_set ? "NG" : "OK");
    if (self->gateway6_set) ok = 0;

    /* ---- [13] 後始末 ---- */
    shell_clear_global6(self);
    self->ra_link_mtu = 0;
    self->gateway6_set         = save_gw_set;
    self->gateway6_from_ra     = save_gw_ra;
    self->gateway6_valid_until = save_gw_till;
    for (unsigned i = 0; i < 16u; i++) self->gateway6[i] = save_gw[i];
    peer->gateway6_set         = save_pgw_set;
    peer->gateway6_from_ra     = save_pgw_ra;
    peer->gateway6_valid_until = save_pgw_till;
    netif_activate(self);
    s_ra_dump = 0;

    uart_printf("slaactest: %s(グローバルアドレスと RA 由来のルータは"
                "解除しました)\n", ok ? "PASS" : "NG");
}

/*=================================================================
 * IPv6 アドレスの文字列を 16 バイトへ変換する。**RFC 4291 の完全表記
 * (8 グループ)のみ**受け付け、`::` の省略記法は展開しない
 * (nvmet.c の IPv6 表記と同じ方針)。
 *
 * 引数:
 *   s   - "2001:0db8:0000:0009:0000:0000:0000:0020" のような文字列
 *   out - 16 バイトの格納先
 * 戻り値:
 *   1=解析できた、0=書式不正
 * コール元:
 *   shell_dispatch()(ip6addr / udp6send)
 * ===============================================================*/
static int shell_parse_ip6(const char *s, uint8_t out[16])
{
    unsigned gi = 0, v = 0, ndig = 0;
    for (;; s++) {
        if (*s == ':' || *s == 0) {
            if (ndig == 0 || gi >= 8u) return 0;
            out[gi * 2u] = (uint8_t)(v >> 8); out[gi * 2u + 1u] = (uint8_t)v;
            gi++; v = 0; ndig = 0;
            if (*s == 0) break;
        } else {
            unsigned d;
            if (*s >= '0' && *s <= '9')      d = (unsigned)(*s - '0');
            else if (*s >= 'a' && *s <= 'f') d = (unsigned)(*s - 'a') + 10u;
            else if (*s >= 'A' && *s <= 'F') d = (unsigned)(*s - 'A') + 10u;
            else return 0;
            v = (v << 4) | d; ndig++;
            if (ndig > 4u) return 0;
        }
    }
    return (gi == 8u);
}

/*=================================================================
 * シェルの `udp6send <addr> <port> <bytes>`。指定した IPv6 宛へ UDP を
 * 1 個送る。**リンク MTU を超える長さを指定すると送信側の断片化が走る**ので、
 * 外部ホスト(Linux)に再構成させて B4 を確かめるのに使う。
 *
 * データは `(i * 31 + 7) & 0xff` で埋める(`tools/udp6_echo.py` が同じ式で
 * 検算する)。
 *
 * 引数:
 *   args - "<addr> <port> <bytes>"
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_udp6send(char *args)
{
    char tok[3][80];
    unsigned nt = 0;
    const char *q = args;
    while (*q && nt < 3u) {
        while (*q == ' ') q++;
        if (!*q) break;
        unsigned k = 0;
        while (*q && *q != ' ' && k < 79u) tok[nt][k++] = *q++;
        tok[nt][k] = 0;
        nt++;
    }
    if (nt < 3u) {
        uart_printf("udp6send: 使い方 udp6send <完全表記のIPv6> <port> <bytes>\n"
                    "  例: udp6send 2001:0db8:0000:0009:0000:0000:0000:0020 7780 9300\n");
        return;
    }

    uint8_t dst[16];
    if (!shell_parse_ip6(tok[0], dst)) {
        uart_printf("udp6send: アドレスは完全表記(8 グループ)で指定してください\n");
        return;
    }
    uint16_t port  = (uint16_t)atoi(tok[1]);
    unsigned bytes = (unsigned)atoi(tok[2]);
    if (bytes > 10000u) bytes = 10000u;

    uint8_t mac[6];
    netaddr_t d6 = netaddr_v6(dst);
    if (net_resolve_mac(&d6, mac) != 0) {
        uart_printf("udp6send: 宛先 MAC を解決できません(NDP 失敗)\n");
        return;
    }

    static uint8_t buf[10000];
    for (unsigned i = 0; i < bytes; i++) buf[i] = (uint8_t)(i * 31u + 7u);

    int r = udp_send6(dst, mac, port, port, buf, (uint16_t)bytes);
    uart_printf("udp6send: %u バイトを :%u へ送信 -> %s(リンク MTU=%u なので"
                "%s)\n", bytes, port, (r == 0) ? "OK" : "失敗", net_active_ip_mtu(),
                ((unsigned)(bytes + 8u + 40u) > net_active_ip_mtu())
                    ? "断片化される" : "断片化されない");
}

/* ---- ext6test: IPv6 拡張ヘッダの走査と送信側の断片化 ---- */

#define EXT6_MAX_FRAGS 16u
static struct { uint16_t off; uint16_t len; int more; uint32_t id; uint8_t nh; }
    s_ext6_seen[EXT6_MAX_FRAGS];
static unsigned s_ext6_count;
static unsigned s_ext6_overflow;
static uint8_t  s_ext6_reasm[32768];
static uint8_t  s_ext6_dump;

/*=================================================================
 * 受信 IPv6 断片の観測フック。**受信側の再構成は実装していない**ので、
 * 送信側の断片化はここでしか確かめられない(`fragtest` の IPv4 版と同じ)。
 *
 * コール元:
 *   ipv6_skip_ext_headers() から関数ポインタ経由
 * ===============================================================*/
static void shell_ext6_frag_observer(uint32_t id, uint16_t frag_off, int more,
                                      uint8_t next_header, const uint8_t *payload,
                                      uint16_t len)
{
    if (s_ext6_count >= EXT6_MAX_FRAGS) { s_ext6_overflow++; return; }
    s_ext6_seen[s_ext6_count].off  = frag_off;
    s_ext6_seen[s_ext6_count].len  = len;
    s_ext6_seen[s_ext6_count].more = more;
    s_ext6_seen[s_ext6_count].id   = id;
    s_ext6_seen[s_ext6_count].nh   = next_header;
    s_ext6_count++;

    if ((uint32_t)frag_off + len <= sizeof(s_ext6_reasm)) {
        for (uint16_t i = 0; i < len; i++) s_ext6_reasm[frag_off + i] = payload[i];
    }
    if (s_ext6_dump) {
        uart_printf("IP6FRAG id=%u off=%u more=%d nh=%u len=%u\n",
                    (unsigned)id, frag_off, more, next_header, len);
    }
}

/* ext6test が注入する拡張ヘッダの種類。 */
#define EXT6_KIND_HBH        0   /* Hop-by-Hop(PadN のみ)*/
#define EXT6_KIND_DSTOPTS    1   /* Destination Options(PadN のみ)*/
#define EXT6_KIND_RT_SEG0    2   /* Routing、segments_left=0(読み飛ばす)*/
#define EXT6_KIND_RT_SEG1    3   /* Routing、segments_left=1(破棄すべき)*/
#define EXT6_KIND_BAD_TLV    4   /* 未知オプション、上位 2bit=01(破棄すべき)*/
#define EXT6_KIND_FRAGMENT   5   /* Fragment ヘッダ(破棄すべき)*/

/*=================================================================
 * 拡張ヘッダを 1 つ付けた UDP over IPv6 を 1 個組み立てて送る。
 *
 * **チェックサムの疑似ヘッダに入れるのは UDP の長さと next header=17** で、
 * 拡張ヘッダは含めない(MLD の Router Alert と同じ落とし穴)。IPv6 ヘッダの
 * next_header と、疑似ヘッダの next header は別物。
 *
 * 引数:
 *   to / to_mac - 送り先
 *   kind        - EXT6_KIND_*
 *   port        - UDP の送信元/宛先ポート
 *   body / blen - UDP ペイロード
 * 戻り値:
 *   0=送信完了、-1=失敗
 * コール元:
 *   shell_ext6test()
 * ===============================================================*/
static int shell_inject_ext6(const uint8_t to[16], const uint8_t to_mac[6],
                              int kind, uint16_t port,
                              const uint8_t *body, uint16_t blen)
{
    uint8_t src[16];
    ipv6_link_local_addr(src);

    /* UDP データグラム(ヘッダ 8 + 本体)。 */
    static uint8_t udp[256];
    uint16_t ulen = (uint16_t)(8u + blen);
    if (ulen > sizeof(udp)) return -1;
    for (unsigned i = 0; i < ulen; i++) udp[i] = 0;
    wr16be(udp + 0, port);
    wr16be(udp + 2, port);
    wr16be(udp + 4, ulen);
    for (uint16_t i = 0; i < blen; i++) udp[8u + i] = body[i];
    wr16be(udp + 6, ipv6_pseudo_checksum(src, to, IPV6_NH_UDP, udp, ulen));

    /* 拡張ヘッダ 8 バイト。 */
    uint8_t ext[8];
    uint8_t ext_nh;
    for (unsigned i = 0; i < 8u; i++) ext[i] = 0;
    switch (kind) {
    case EXT6_KIND_HBH:
    case EXT6_KIND_DSTOPTS:
        ext_nh = (kind == EXT6_KIND_HBH) ? IPV6_NH_HOPOPTS : IPV6_NH_DSTOPTS;
        ext[0] = IPV6_NH_UDP; ext[1] = 0;
        ext[2] = IPV6_TLV_PADN; ext[3] = 4;   /* PadN で 8 バイトへ揃える */
        break;
    case EXT6_KIND_RT_SEG0:
    case EXT6_KIND_RT_SEG1:
        ext_nh = IPV6_NH_ROUTING;
        ext[0] = IPV6_NH_UDP; ext[1] = 0;
        ext[2] = 0;                                        /* routing type 0 */
        ext[3] = (kind == EXT6_KIND_RT_SEG1) ? 1u : 0u;    /* segments left */
        break;
    case EXT6_KIND_BAD_TLV:
        ext_nh = IPV6_NH_DSTOPTS;
        ext[0] = IPV6_NH_UDP; ext[1] = 0;
        ext[2] = 0x41u;   /* 上位 2bit=01 = 「破棄せよ」、未知の type */
        ext[3] = 4;
        break;
    case EXT6_KIND_FRAGMENT:
    default:
        ext_nh = IPV6_NH_FRAGMENT;
        ext[0] = IPV6_NH_UDP; ext[1] = 0;
        wr16be(ext + 2, IPV6_FRAG_MORE);   /* offset=0、More=1 */
        wr32be(ext + 4, 0xABCD1234u);
        break;
    }

    if (s_ext6_dump) {
        uart_printf("EXT6DUMP kind=%d nh=%u len=8", kind, ext_nh);
        for (unsigned i = 0; i < 8u; i++) uart_printf(" %02x", ext[i]);
        uart_printf("\n");
    }

    net_buf_t *nb = net_buf_alloc();
    if (!nb) return -1;
    ipv6_build_header(nb->data, src, to, to_mac, ext_nh, (uint16_t)(8u + ulen));
    uint8_t *p = nb->data + ETH_HDR_LEN + IPV6_HDR_LEN;
    for (unsigned i = 0; i < 8u; i++) p[i] = ext[i];
    for (uint16_t i = 0; i < ulen; i++) p[8u + i] = udp[i];
    nb->len = (uint16_t)(ETH_HDR_LEN + IPV6_HDR_LEN + 8u + ulen);
    return eth_send(nb);
}

/*=================================================================
 * シェルの `ext6test`。B4(IPv6 拡張ヘッダ / フラグメント)の検証。
 *
 * 受信側のチェーン走査は B2(MLD)の前提として先に入れたもので、**Linux
 * ブリッジが出す Hop-by-Hop 付きの MLD Query を処理できている**ことで実
 * パケットでの確認は済んでいる。ここで確かめるのは、
 *   - Hop-by-Hop 以外(Destination Options / Routing)も辿れること
 *   - **Routing の segments_left != 0 は破棄する**こと(RFC 8200 4.4。
 *     一律に読み飛ばすと廃止された Routing Type 0 を受け入れてしまう)
 *   - **未知オプションの上位 2bit が「破棄」なら破棄する**こと(同 4.2)
 *   - Fragment ヘッダ付きは破棄すること
 *   - **送信側の断片化**(B4 の本体。IPv6 は経路上で分割されないので、
 *     MTU 超のデータグラムは送信元が割るしかない)
 *
 * 引数:
 *   args - "dump" で 16 進/断片情報も出す(tools/ip6_ext_check 用)
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_ext6test(char *args)
{
    while (*args == ' ') args++;
    s_ext6_dump = (strncmp(args, "dump", 4) == 0);

    uint8_t peer_ll[16];
    netif_t *peer = shell_peer_ll6(peer_ll);
    netif_t *self = g_active_ctx;
    if (!peer || !self) {
        uart_printf("ext6test: 対向インターフェースが見つかりません(net init mlx5 が必要)\n");
        return;
    }
    uint8_t self_ll[16], self_mac[6], peer_mac[6];
    ipv6_link_local_addr(self_ll);
    for (unsigned i = 0; i < 6u; i++) self_mac[i] = self->mac[i];
    for (unsigned i = 0; i < 6u; i++) peer_mac[i] = peer->mac[i];

    const uint16_t port = 7779u;
    int ok = 1;
    if (udp_bind(port, shell_udptest_handler) != 0) {
        uart_printf("ext6test: udp_bind 失敗\n");
        return;
    }

    static uint8_t body[32];
    for (unsigned i = 0; i < sizeof(body); i++) body[i] = (uint8_t)(0xA0u + i);

    /* ---- [1]〜[5] 受信側: 拡張ヘッダ付きのパケットを注入する ---- */
    static const struct { int kind; int expect_deliver; const char *name; } cases[] = {
        { EXT6_KIND_HBH,      1, "[1] Hop-by-Hop 付き -- 上位へ届く" },
        { EXT6_KIND_DSTOPTS,  1, "[2] Destination Options 付き -- 上位へ届く" },
        { EXT6_KIND_RT_SEG0,  1, "[3] Routing(segments_left=0)-- 読み飛ばして届く" },
        { EXT6_KIND_RT_SEG1,  0, "[4] 陰性対照 -- Routing(segments_left=1)は破棄" },
        { EXT6_KIND_BAD_TLV,  0, "[5] 陰性対照 -- 未知オプション(破棄指示)は破棄" },
    };
    for (unsigned c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
        uint32_t before = s_udptest_rx;
        netif_activate(peer);
        int inj = shell_inject_ext6(self_ll, self_mac, cases[c].kind, port,
                                    body, (uint16_t)sizeof(body));
        netif_activate(self);
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 150u); ) net_poll_all_and_dispatch();
        netif_activate(self);
        int got = (s_udptest_rx != before);
        int len_ok = !got || (s_udptest_len == (uint16_t)sizeof(body));
        int good = (inj == 0) && (got == cases[c].expect_deliver) && len_ok;
        uart_printf("ext6test: %s %s(受信=%d 期待=%d%s)\n", good ? "OK" : "NG",
                    cases[c].name, got, cases[c].expect_deliver,
                    got ? (len_ok ? " 長さ一致" : " **長さ不一致**") : "");
        if (!good) ok = 0;
    }

    /* ---- [6] 最初の断片だけでは上位へ渡らない(組み立ての途中)----
     * **組み立てを実装した後もこの検査は成立する。** 注入するのは
     * 「M=1 / offset=0」の 1 個だけなので、最終断片が来ておらず完成しない。
     * 完成させたときに届くことは [7b] で見る。 */
    s_ext6_count = 0; s_ext6_overflow = 0;
    ipv6_set_frag_observer(shell_ext6_frag_observer);
    {
        uint32_t before = s_udptest_rx;
        netif_activate(peer);
        shell_inject_ext6(self_ll, self_mac, EXT6_KIND_FRAGMENT, port,
                          body, (uint16_t)sizeof(body));
        netif_activate(self);
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 150u); ) net_poll_all_and_dispatch();
        netif_activate(self);
        int delivered = (s_udptest_rx != before);
        int good = (!delivered) && (s_ext6_count == 1u) &&
                   (s_ext6_seen[0].id == 0xABCD1234u) && (s_ext6_seen[0].more == 1) &&
                   (s_ext6_seen[0].off == 0u) && (s_ext6_seen[0].nh == IPV6_NH_UDP);
        uart_printf("ext6test: %s [6] 最初の断片だけでは上位へ渡さない(受信=%d)、"
                    "断片として観測できる(%u 個 / id=0x%08x more=%d nh=%u)\n",
                    good ? "OK" : "NG", delivered, s_ext6_count,
                    s_ext6_count ? (unsigned)s_ext6_seen[0].id : 0u,
                    s_ext6_count ? s_ext6_seen[0].more : -1,
                    s_ext6_count ? s_ext6_seen[0].nh : 0u);
        if (!good) ok = 0;
    }

    /* ---- [7] 送信側の断片化 ----
     * **PMTU を下げてから送る。** リンク MTU(9256)のままだと 1 断片に
     * 9208 バイト載るので、`udp_send6` のバッファ上限(NET_BUF_SIZE)では
     * 中間断片(MF=1 かつ offset 非 0)を作れない。A5/A6 で学習した PMTU が
     * そのまま分割に効くことの確認も兼ねる。 */
    const uint16_t test_mtu = 1400u;
    netaddr_t peer6 = netaddr_v6(peer_ll);
    pmtu_clear();
    pmtu_learn(&peer6, test_mtu);
    {
        static uint8_t big[4000];
        for (unsigned i = 0; i < sizeof(big); i++) big[i] = (uint8_t)(i * 31u + 7u);

        s_ext6_count = 0; s_ext6_overflow = 0;
        for (unsigned i = 0; i < sizeof(s_ext6_reasm); i++) s_ext6_reasm[i] = 0;

        uint32_t rx_before = s_udptest_rx;
        netif_activate(self);
        int sent = udp_send6(peer_ll, peer_mac, port, port, big, (uint16_t)sizeof(big));
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 300u); ) net_poll_all_and_dispatch();
        netif_activate(self);

        /* chunk = (1400 - 40 - 8) & ~7 = 1352。UDP ヘッダ 8 + 4000 = 4008 なので
         * 1352 + 1352 + 1304 の 3 断片。 */
        uint16_t want_chunk = (uint16_t)((test_mtu - 40u - 8u) & ~7u);
        int has_middle = 0;
        for (unsigned i = 0; i < s_ext6_count; i++) {
            if (s_ext6_seen[i].more && s_ext6_seen[i].off != 0u) has_middle = 1;
        }
        /* 再構成した UDP データグラムがバイト一致するか(先頭 8 バイトは
         * UDP ヘッダなので、その後ろを比べる)。 */
        unsigned bad = 0, first_bad = 0;
        for (unsigned i = 0; i < sizeof(big); i++) {
            if (s_ext6_reasm[8u + i] != big[i]) {
                if (bad == 0u) first_bad = i;
                bad++;
            }
        }
        int match = (s_ext6_count == 3u) && (bad == 0u);
        if (bad) {
            uart_printf("ext6test:   不一致 %u バイト、最初は i=%u:", bad, first_bad);
            for (unsigned k = 0; k < 8u && first_bad + k < sizeof(big); k++) {
                uart_printf(" %02x/%02x", s_ext6_reasm[8u + first_bad + k],
                            big[first_bad + k]);
            }
            uart_printf(" (受信/期待)\n");
        }
        int good = (sent == 0) && (s_ext6_count == 3u) && !s_ext6_overflow &&
                   (s_ext6_seen[0].len == want_chunk) && has_middle && match &&
                   (s_ext6_seen[0].nh == IPV6_NH_UDP);
        uart_printf("ext6test: %s [7] PMTU=%u で UDP 4000B を送信 -- 断片 %u 個 / "
                    "先頭 %u バイト(期待 3 個 / %u)/ 中間断片=%d / 再構成一致=%d\n",
                    good ? "OK" : "NG", test_mtu, s_ext6_count,
                    s_ext6_count ? s_ext6_seen[0].len : 0u, want_chunk, has_middle, match);
        if (!good) ok = 0;

        /* **受信側の組み立て。** 対向 PF は同じポートを待ち受けているので、
         * 3 つに割れた UDP データグラムが 1 つに戻って上位へ届くはず。
         * 組み立てが無かった頃は「断片として観測できた」までしか言えなかった。 */
        uint32_t want_sum = 0;
        for (unsigned i = 0; i < sizeof(big); i++) want_sum += big[i];
        int got    = (s_udptest_rx != rx_before);
        int len_ok = got && (s_udptest_len == (uint16_t)sizeof(big));
        int sum_ok = got && (s_udptest_sum == want_sum);
        uart_printf("ext6test: %s [7b] 受信側が組み立てて上位へ渡す "
                    "(受信=%d 長さ=%u/%u 総和=%s)\n",
                    (got && len_ok && sum_ok) ? "OK" : "NG", got,
                    got ? (unsigned)s_udptest_len : 0u, (unsigned)sizeof(big),
                    sum_ok ? "一致" : "不一致");
        if (!got || !len_ok || !sum_ok) ok = 0;
    }

    /* ---- [8] 陰性対照: MTU 以下は分割しない ---- */
    {
        static uint8_t small[512];
        for (unsigned i = 0; i < sizeof(small); i++) small[i] = (uint8_t)i;
        s_ext6_count = 0;
        uint32_t before = s_udptest_rx;
        netif_activate(self);
        udp_send6(peer_ll, peer_mac, port, port, small, (uint16_t)sizeof(small));
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 200u); ) net_poll_all_and_dispatch();
        netif_activate(self);
        int delivered = (s_udptest_rx != before);
        uart_printf("ext6test: %s [8] 陰性対照 -- PMTU 以下(512B)は分割せず"
                    "そのまま届く(断片 %u 個 / 受信=%d)\n",
                    (s_ext6_count == 0u && delivered) ? "OK" : "NG",
                    s_ext6_count, delivered);
        if (s_ext6_count != 0u || !delivered) ok = 0;
    }

    ipv6_set_frag_observer(NULL);
    pmtu_clear();
    udp_unbind(port);
    netif_activate(self);
    s_ext6_dump = 0;
    uart_printf("ext6test: %s(PMTU キャッシュはクリアしました)\n", ok ? "PASS" : "NG");
}

/* ---- nudtest: 到達不能検出(DELAY / ユニキャスト probe / 上位層の確認)---- */

static unsigned s_nud_uni;      /* 観測したユニキャストの確認要求 */
static unsigned s_nud_multi;    /* 観測したブロードキャスト/マルチキャストの要求 */
static unsigned s_nud_other;    /* 対向(サーバ役)側から出た確認要求 */
static uint8_t  s_nud_last_mac[6];
static netif_t *s_nud_self;     /* どちらのインターフェースの送信かを見分ける */

/*=================================================================
 * 確認要求の観測フック。**ユニキャストで出ているか**はここか相手側でしか
 * 見えない(送信後のフレームは誰も保持しない)。
 *
 * コール元:
 *   neigh_probe_notify() から関数ポインタ経由
 * ===============================================================*/
static void shell_nud_observer(int is_v6, int is_unicast, const uint8_t dst_mac[6])
{
    (void)is_v6;
    /* **どちらのインターフェースが出した確認要求か**を分ける。TCP の往復では
     * サーバ役(対向 PF)も送信するが、**データを受け取るだけの側には上位層の
     * 到達確認が存在しない**(相手が自分のデータを受け取った証拠が無い)ので、
     * そちらが確認要求を出すのは正しい動作。検証したいのは送信側。 */
    uart_printf("nudtest:   [観測] %s の確認要求 %s -> %02x:%02x:%02x:%02x:%02x:%02x (%s)\n",
                is_v6 ? "IPv6" : "IPv4", is_unicast ? "ユニキャスト" : "ブロードキャスト",
                dst_mac[0], dst_mac[1], dst_mac[2], dst_mac[3], dst_mac[4], dst_mac[5],
                g_active_ctx ? g_active_ctx->name : "?");
    if (s_nud_self && g_active_ctx != s_nud_self) {
        s_nud_other++;
        return;
    }
    if (is_unicast) s_nud_uni++; else s_nud_multi++;
    for (unsigned i = 0; i < 6u; i++) s_nud_last_mac[i] = dst_mac[i];
}

/*=================================================================
 * NS / NA を 1 個、中身を自由に振って組み立てて送る(RFC 4861 7.1 の妥当性の
 * 検査を確かめるため、Code や、長さ 0 の壊れたオプションも付けられる)。
 * 送信元はアクティブなインターフェースのリンクローカル。
 *
 * 引数:
 *   type / code   - ICMPv6 の Type と Code
 *   flags         - 本文先頭のバイト(NA の R/S/O)
 *   to / to_mac   - 送り先
 *   target        - Target Address
 *   opt_type      - 付けるリンク層アドレスのオプション(1=Source、2=Target)
 *   opt_mac       - そのオプションに入れる MAC
 *   zero_opt      - 1 なら、後ろに長さ 0 のオプションを付ける(壊れたメッセージ)
 * 戻り値:
 *   0=送信完了、-1=失敗
 * コール元:
 *   shell_inject_na(), shell_inject_ns(), shell_nudtest()
 * ===============================================================*/
static int shell_inject_ndp(uint8_t type, uint8_t code, uint8_t flags,
                            const uint8_t to[16], const uint8_t to_mac[6],
                            const uint8_t target[16], uint8_t opt_type,
                            const uint8_t opt_mac[6], int zero_opt)
{
    static uint8_t msg[8u + 16u + 8u + 8u];
    for (unsigned i = 0; i < sizeof(msg); i++) msg[i] = 0;
    msg[0] = type;
    msg[1] = code;
    msg[4] = flags;
    for (unsigned i = 0; i < 16u; i++) msg[8u + i] = target[i];
    msg[24] = opt_type;
    msg[25] = 1u;
    for (unsigned i = 0; i < 6u; i++) msg[26u + i] = opt_mac[i];
    uint16_t len = zero_opt ? (uint16_t)sizeof(msg) : (uint16_t)(sizeof(msg) - 8u);
    /* zero_opt のときは msg[32] = 種類 1、msg[33] = 長さ 0 のオプション。 */
    if (zero_opt) msg[32] = 1u;

    uint8_t src[16];
    ipv6_link_local_addr(src);
    wr16be(msg + 2, ipv6_pseudo_checksum(src, to, IPV6_NH_ICMPV6, msg, len));
    return ipv6_send(to, to_mac, IPV6_NH_ICMPV6, msg, len);
}

/*=================================================================
 * Neighbor Advertisement を 1 個組み立てて送る。**フラグ(Solicited /
 * Override)を自由に振れる**ことが要点で、これが無いと RFC 4861 7.2.5 の
 * 「Override 無しの NA は既存の MAC を書き換えない」を確かめられない。
 *
 * 引数:
 *   to / to_mac - 送り先(NA を受け取る側)
 *   target      - NA の Target Address
 *   tgt_mac     - Target Link-Layer Address オプションに入れる MAC
 *   solicited   - S フラグ、override_flag - O フラグ
 * 戻り値:
 *   0=送信完了、-1=失敗
 * コール元:
 *   shell_nudtest()
 * ===============================================================*/
static int shell_inject_na(const uint8_t to[16], const uint8_t to_mac[6],
                            const uint8_t target[16], const uint8_t tgt_mac[6],
                            int solicited, int override_flag)
{
    /* 本文先頭のバイトの上位 3 ビットが R/S/O。 */
    uint8_t flags = (uint8_t)((solicited ? 0x40u : 0u) | (override_flag ? 0x20u : 0u));
    return shell_inject_ndp(ICMPV6_TYPE_NA, 0u, flags, to, to_mac, target, 2u, tgt_mac, 0);
}

/*=================================================================
 * Neighbor Solicitation を 1 個組み立てて送る。**Source Link-Layer Address を
 * 自由に振れる**ことが要点で、RFC 4861 7.2.3(NS で覚える MAC が変わったら
 * stale にする)を確かめるのに使う。送信元はアクティブなインターフェースの
 * リンクローカル。
 *
 * 引数:
 *   to / to_mac - 送り先(NS を受け取る側。Target Address もこれ)
 *   sll         - Source Link-Layer Address オプションに入れる MAC
 * 戻り値:
 *   0=送信完了、-1=失敗
 * コール元:
 *   shell_nudtest()
 * ===============================================================*/
static int shell_inject_ns(const uint8_t to[16], const uint8_t to_mac[6], const uint8_t sll[6])
{
    return shell_inject_ndp(ICMPV6_TYPE_NS, 0u, 0u, to, to_mac, to, 1u, sll, 0);
}

/*=================================================================
 * ARP を 1 個、中身を自由に振って組み立てて送る(RFC 826 の受信手順の検査用)。
 * Ethernet の送信元はアクティブなインターフェースの MAC。
 *
 * 引数:
 *   oper     - 1=request、2=reply
 *   sha/spa  - 送信元として名乗る MAC と IPv4(ホストバイトオーダー)
 *   tpa/tha  - 宛先の IPv4 と MAC
 *   dst_mac  - Ethernet の宛先
 * 戻り値:
 *   0=送信完了、-1=失敗
 * コール元:
 *   shell_nudtest()
 * ===============================================================*/
static int shell_inject_arp(uint16_t oper, const uint8_t sha[6], uint32_t spa, uint32_t tpa,
                            const uint8_t tha[6], const uint8_t dst_mac[6])
{
    net_buf_t *nb = net_buf_alloc();
    if (!nb) return -1;
    uint8_t self_mac[6];
    eth_get_mac(self_mac);
    volatile uint8_t *o = nb->data;
    for (unsigned i = 0; i < 6u; i++) { o[i] = dst_mac[i]; o[6u + i] = self_mac[i]; }
    o[12] = 0x08; o[13] = 0x06;
    volatile uint8_t *a = o + ETH_HDR_LEN;
    wr16be(a + 0, 1u);        /* Ethernet */
    wr16be(a + 2, 0x0800u);   /* IPv4 */
    a[4] = 6u; a[5] = 4u;
    wr16be(a + 6, oper);
    for (unsigned i = 0; i < 6u; i++) { a[8u + i] = sha[i]; a[18u + i] = tha[i]; }
    wr32be(a + 14, spa);
    wr32be(a + 24, tpa);
    nb->len = ETH_HDR_LEN + 28u;
    return eth_send(nb);
}

/*=================================================================
 * シェルの `nudtest`。B3(到達不能検出)の検証。
 *
 * A2 で入った「失効 -> 確認 -> 延命/破棄」に対して、B3 で足したのは 3 つ:
 *   - **DELAY 相**: 失効したエントリを使った瞬間には確認要求を出さない
 *   - **ユニキャストの確認要求**: MAC を知っている相手にブロードキャストしない
 *   - **上位層の到達確認**: TCP の累積 ACK が進んだら確認要求を出さずに延命
 * 加えて **NA のフラグ解釈**(Solicited だけが到達確認、Override 無しは
 * 既存の MAC を書き換えない)。
 *
 * `arptest` と同じく TTL を一時的に縮めて実行し、**必ず元に戻す**。
 *
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_nudtest(void)
{
    uint8_t peer_ll[16];
    netif_t *peer = shell_peer_ll6(peer_ll);
    netif_t *self = g_active_ctx;
    if (!peer || !self) {
        uart_printf("nudtest: 対向インターフェースが見つかりません(net init mlx5 が必要)\n");
        return;
    }
    uint8_t self_ll[16], self_mac[6];
    ipv6_link_local_addr(self_ll);
    for (unsigned i = 0; i < 6u; i++) self_mac[i] = self->mac[i];

    /* **TTL は 1200ms**(DELAY=100ms、確認要求の間隔=20ms)。 */
    const uint32_t saved_ttl = g_neigh_cache_ttl_ms;
    const uint32_t ttl = 1200u;
    const uint32_t delay_ms = ttl / NEIGH_DELAY_DIVISOR;
    g_neigh_cache_ttl_ms = ttl;

    int ok = 1;
    uint8_t mac[6];
    s_nud_self = self;
    s_nud_other = 0;
    neigh_set_probe_observer(shell_nud_observer);
    uart_printf("nudtest: TTL=%ums DELAY=%ums で検証(終了時に %ums へ戻します)\n",
                ttl, delay_ms, saved_ttl);

    /* ---- 準備: 対向 PF の v4/v6 を解決し、**寿命の起点を作り直す** ----
     * **`arp_resolve()` / `ndp_resolve()` だけでは足りない。** キャッシュが
     * fresh なら何も送らずに帰るので、`expires_at` は前回入った時点の TTL の
     * ままになる。直前に `arptest`(TTL を 600ms へ変えて最後に 60000ms へ
     * 戻す)を走らせていると **60 秒先の期限が残り、この検証の待ち時間では
     * 失効しない**。実機で「nudtest 単独なら PASS、arptest の直後だけ NG」と
     * いう形で踏んだ。`*_cache_insert()` は必ず現在の TTL で入れ直す。 */
    netif_activate(self);
    if (arp_resolve(peer->ip, mac) != 0 || ndp_resolve(peer_ll, mac) != 0) {
        uart_printf("nudtest: NG -- 対向 PF の解決に失敗\n");
        neigh_set_probe_observer(NULL);
        g_neigh_cache_ttl_ms = saved_ttl;
        return;
    }
    netif_activate(self);
    arp_cache_insert(peer->ip, peer->mac);
    ndp_cache_insert(peer_ll, peer->mac);

    /* ---- [1] DELAY: 失効直後の lookup では確認要求を出さない ---- */
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, neigh_reachable_ms() + 20u); ) net_poll_all_and_dispatch();
    s_nud_uni = 0; s_nud_multi = 0;
    netif_activate(self);
    /* **「確認要求が 0 個」だけでは DELAY を確かめたことにならない** --
     * エントリがまだ fresh でも同じ結果になる。先に本当に失効しているかを
     * peek で確認する(これが無くて、fresh のまま PASS していた)。 */
    int stale4 = (arp_cache_peek(peer->ip, NULL) == 1);
    int stale6 = (ndp_cache_peek(peer_ll, NULL) == 1);
    int hit4 = (arp_cache_lookup(peer->ip, mac) == 0);
    int hit6 = (ndp_cache_lookup(peer_ll, mac) == 0);
    uart_printf("nudtest: %s [1] DELAY -- 失効済み(v4=%d v6=%d)の lookup は MAC を返し"
                "(v4=%d v6=%d)、確認要求は %u 個(期待 0)\n",
                (stale4 && stale6 && hit4 && hit6 &&
                 s_nud_uni == 0u && s_nud_multi == 0u) ? "OK" : "NG",
                stale4, stale6, hit4, hit6, s_nud_uni + s_nud_multi);
    if (!stale4 || !stale6 || !hit4 || !hit6 || s_nud_uni != 0u || s_nud_multi != 0u) ok = 0;

    /* ---- [2] DELAY 経過後はユニキャストで確認要求を出す ---- */
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, delay_ms + 20u); ) {
        net_poll_all_and_dispatch();
    }
    s_nud_uni = 0; s_nud_multi = 0;
    netif_activate(self);
    arp_cache_lookup(peer->ip, mac);
    int uni4 = s_nud_uni;
    int mac4_ok = 1;
    for (unsigned i = 0; i < 6u; i++) if (s_nud_last_mac[i] != peer->mac[i]) mac4_ok = 0;
    uart_printf("nudtest: %s [2] IPv4 の確認要求 -- ユニキャスト %u / ブロードキャスト %u、"
                "宛先 MAC が対向 PF=%d\n",
                (uni4 == 1 && s_nud_multi == 0u && mac4_ok) ? "OK" : "NG",
                s_nud_uni, s_nud_multi, mac4_ok);
    if (uni4 != 1 || s_nud_multi != 0u || !mac4_ok) ok = 0;

    s_nud_uni = 0; s_nud_multi = 0;
    netif_activate(self);
    ndp_cache_lookup(peer_ll, mac);
    int mac6_ok = 1;
    for (unsigned i = 0; i < 6u; i++) if (s_nud_last_mac[i] != peer->mac[i]) mac6_ok = 0;
    uart_printf("nudtest: %s [3] IPv6 の確認要求 -- ユニキャスト %u / マルチキャスト %u、"
                "宛先 MAC が対向 PF=%d(33:33:ff:.. ではない)\n",
                (s_nud_uni == 1u && s_nud_multi == 0u && mac6_ok) ? "OK" : "NG",
                s_nud_uni, s_nud_multi, mac6_ok);
    if (s_nud_uni != 1u || s_nud_multi != 0u || !mac6_ok) ok = 0;

    /* ---- [4] 上位層の到達確認: confirmed=1 なら確認要求を出さずに延命 ---- */
    netif_activate(self);
    arp_resolve(peer->ip, mac);
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, neigh_reachable_ms() + delay_ms + 30u); ) {
        net_poll_all_and_dispatch();
    }
    netif_activate(self);
    s_nud_uni = 0; s_nud_multi = 0;
    int was_stale = (arp_cache_peek(peer->ip, NULL) == 1);
    arp_cache_lookup_nud(peer->ip, mac, 1);
    int now_fresh = (arp_cache_peek(peer->ip, NULL) == 0);
    uart_printf("nudtest: %s [4] 上位層の到達確認 -- stale(%d)から確認要求 %u 個で"
                "fresh(%d)へ戻る\n",
                (was_stale && now_fresh && s_nud_uni == 0u && s_nud_multi == 0u)
                    ? "OK" : "NG", was_stale, s_nud_uni + s_nud_multi, now_fresh);
    if (!was_stale || !now_fresh || s_nud_uni != 0u || s_nud_multi != 0u) ok = 0;

    /* ---- [5] TCP を流すと確認要求が 1 個も出ない ----
     * **TCP が到達確認フラグを立てていることの端から端までの確認。**
     * わざと失効させた状態で往復させる。 */
    /* **この段だけ TTL を伸ばす。** 往復の途中に DELAY(TTL/12)より長い停止が
     * 入ると、ACK が進む前に DELAY が明けて確認要求が出る。ブリッジ越しの経路では
     * **RTO による 200ms の停止が実際に起きる**ので、TTL=1200ms の DELAY
     * 100ms では足りない。 */
    const uint32_t ttl5 = 3000u;   /* DELAY 250ms > RTO 200ms */
    g_neigh_cache_ttl_ms = ttl5;
    netif_activate(self);
    /* **`arp_resolve()` では起点を作り直せない。** キャッシュが fresh なら
     * 何も送らずに帰るので、`expires_at` は前の TTL のままになる(実機で
     * 「待ったのに DEAD」になって気付いた)。`arp_cache_insert()` は必ず
     * 現在の TTL で入れ直すので、こちらを使う(`arptest` と同じ手)。 */
    arp_cache_insert(peer->ip, peer->mac);
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, neigh_reachable_ms() + 20u); ) {
        net_poll_all_and_dispatch();
    }
    netif_activate(self);
    int stale_before = (arp_cache_peek(peer->ip, NULL) == 1);
    s_nud_uni = 0; s_nud_multi = 0; s_nud_other = 0;
    uint32_t confirm_before = g_neigh_confirm_count;
    netaddr_t peer_v4 = netaddr_v4(peer->ip);
    int echo = shell_tcp_echo_once("nudtest", self, peer, &peer_v4, 6007u, NULL);
    netif_activate(self);
    /* **往復後に fresh へ戻っていること**が上位層の確認が効いた証拠。確認要求を
     * 1 個も出していないのだから、延命できる経路は他に無い。 */
    int fresh_after = (arp_cache_peek(peer->ip, NULL) == 0);
    uint32_t confirms = g_neigh_confirm_count - confirm_before;
    /* **「確認要求が 0 個」だけでは足りない** -- DELAY 中で黙っていただけかも
     * しれない。上位層の確認が実際に適用された回数が増えていることを見る。 */
    uart_printf("nudtest: %s [5] stale(%d)のまま TCP を 64KB 往復 -- 上位層の確認 %u 回 / "
                "送信側の確認要求 %u 個(期待 0)、往復後に fresh(%d)/ 受信側 %u 個"
                "(こちらは正常 -- データを受けるだけの側に到達確認は無い)\n",
                (echo && stale_before && fresh_after && confirms > 0u &&
                 s_nud_uni == 0u && s_nud_multi == 0u) ? "OK" : "NG",
                stale_before, confirms, s_nud_uni + s_nud_multi, fresh_after, s_nud_other);
    if (!echo || !stale_before || !fresh_after || confirms == 0u ||
        s_nud_uni != 0u || s_nud_multi != 0u) {
        ok = 0;
    }
    g_neigh_cache_ttl_ms = ttl;

    /* ---- [6][7] NA のフラグ解釈(RFC 4861 7.2.5)----
     * 実在しないアドレスにエントリを仕込んで、そこへ偽の NA を投げる
     * (実際に使っているアドレスを汚さないため)。 */
    {
        uint8_t fake[16], real[6] = { 0x02, 0x00, 0x00, 0x00, 0xAA, 0xAA };
        uint8_t bogus[6] = { 0x02, 0x00, 0x00, 0x00, 0xBB, 0xBB };
        for (unsigned i = 0; i < 16u; i++) fake[i] = 0;
        fake[0] = 0xFE; fake[1] = 0x80; fake[14] = 0xDE; fake[15] = 0xAD;

        netif_activate(self);
        ndp_cache_insert(fake, real);

        /* [6] Override 無しで違う MAC を主張する NA は無視する。 */
        netif_activate(peer);
        shell_inject_na(self_ll, self_mac, fake, bogus, 1, 0);
        netif_activate(self);
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 150u); ) net_poll_all_and_dispatch();
        netif_activate(self);
        /* fresh だったので stale へ落ちる(RFC 4861 7.2.5)。MAC は変えない。 */
        int st6 = ndp_cache_peek(fake, NULL);
        ndp_cache_lookup(fake, mac);
        int kept = 1;
        for (unsigned i = 0; i < 6u; i++) if (mac[i] != real[i]) kept = 0;
        uart_printf("nudtest: %s [6] 陰性対照 -- Override 無しの NA は既存の MAC を"
                    "書き換えない(%d)、fresh は stale へ落とす(%d)\n",
                    (kept && st6 == 1) ? "OK" : "NG", kept, st6);
        if (!kept || st6 != 1) ok = 0;

        /* [7] Override 有りなら書き換わる(陽性対照)。 */
        netif_activate(peer);
        shell_inject_na(self_ll, self_mac, fake, bogus, 1, 1);
        netif_activate(self);
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 150u); ) net_poll_all_and_dispatch();
        netif_activate(self);
        ndp_cache_lookup(fake, mac);
        int changed = 1;
        for (unsigned i = 0; i < 6u; i++) if (mac[i] != bogus[i]) changed = 0;
        uart_printf("nudtest: %s [7] 陽性対照 -- Override 有りの NA は書き換える\n",
                    changed ? "OK" : "NG");
        if (!changed) ok = 0;

        /* [8] 非要請 NA(S=0)は延命しない。起点を作り直して失効直後に
         * 「注入 -> 読み取り」を 2 回やる。 */
        netif_activate(peer);
        shell_inject_na(self_ll, self_mac, fake, bogus, 1, 1);
        netif_activate(self);
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 30u); ) net_poll_all_and_dispatch();
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, neigh_reachable_ms() - 10u); ) {
            net_poll_all_and_dispatch();
        }
        netif_activate(self);
        int before = ndp_cache_peek(fake, NULL);
        netif_activate(peer);
        shell_inject_na(self_ll, self_mac, fake, bogus, 0, 1);
        netif_activate(self);
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 40u); ) net_poll_all_and_dispatch();
        netif_activate(self);
        int still_stale = (ndp_cache_peek(fake, NULL) == 1);
        netif_activate(peer);
        shell_inject_na(self_ll, self_mac, fake, bogus, 1, 1);
        netif_activate(self);
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 40u); ) net_poll_all_and_dispatch();
        netif_activate(self);
        int refreshed = (ndp_cache_peek(fake, NULL) == 0);
        uart_printf("nudtest: %s [8] 非要請 NA は延命せず(注入前=%d stale のまま=%d)、"
                    "solicited NA で fresh へ戻る(%d)\n",
                    (before == 1 && still_stale && refreshed) ? "OK" : "NG",
                    before, still_stale, refreshed);
        if (before != 1 || !still_stale || !refreshed) ok = 0;

        /* [9] 非要請 NA(S=0、O=1)で MAC が変わったら、書き換えて stale にする
         * (RFC 4861 7.2.5。到達は確かめていないので延命はしない)。 */
        netif_activate(peer);
        shell_inject_na(self_ll, self_mac, fake, real, 0, 1);
        netif_activate(self);
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 40u); ) net_poll_all_and_dispatch();
        netif_activate(self);
        int st9 = ndp_cache_peek(fake, NULL);
        ndp_cache_lookup(fake, mac);
        int is_real = 1;
        for (unsigned i = 0; i < 6u; i++) if (mac[i] != real[i]) is_real = 0;
        uart_printf("nudtest: %s [9] 非要請 NA で MAC が変わる -- 書き換え=%d、stale(%d)\n",
                    (st9 == 1 && is_real) ? "OK" : "NG", is_real, st9);
        if (st9 != 1 || !is_real) ok = 0;
    }

    /* ---- [10] 相手の NS の Source Link-Layer Address(RFC 4861 7.2.3)----
     * 同じ MAC を名乗る NS では fresh のまま、違う MAC を名乗る NS では書き換えて
     * stale にする。対向 PF のエントリを使うので、終わったら必ず入れ直す。 */
    {
        uint8_t bogus6[6] = { 0x02, 0x00, 0x00, 0x00, 0xCC, 0xCC };
        netif_activate(self);
        ndp_cache_insert(peer_ll, peer->mac);
        netif_activate(peer);
        shell_inject_ns(self_ll, self_mac, peer->mac);
        netif_activate(self);
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 40u); ) net_poll_all_and_dispatch();
        netif_activate(self);
        int same_fresh = (ndp_cache_peek(peer_ll, NULL) == 0);
        netif_activate(peer);
        shell_inject_ns(self_ll, self_mac, bogus6);
        netif_activate(self);
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 40u); ) net_poll_all_and_dispatch();
        netif_activate(self);
        int st10 = ndp_cache_peek(peer_ll, NULL);
        ndp_cache_lookup(peer_ll, mac);
        int is_bogus = 1;
        for (unsigned i = 0; i < 6u; i++) if (mac[i] != bogus6[i]) is_bogus = 0;
        ndp_cache_insert(peer_ll, peer->mac);
        uart_printf("nudtest: %s [10] NS -- 同じ MAC なら fresh のまま(%d)、違う MAC なら"
                    "書き換え(%d)て stale(%d)\n",
                    (same_fresh && is_bogus && st10 == 1) ? "OK" : "NG",
                    same_fresh, is_bogus, st10);
        if (!same_fresh || !is_bogus || st10 != 1) ok = 0;
    }

    /* ---- [11]〜[13] ARP の受信で表を書き換える(RFC 826 の merge)----
     * 対向 PF に任意の ARP を出させる。 */
    {
        const uint8_t bcast[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
        const uint8_t zero[6]  = { 0 };
        uint8_t bogus4[6] = { 0x02, 0x00, 0x00, 0x00, 0xDD, 0xDD };
        const uint32_t new_ip   = ip_from_octets(192, 168, 101, 98);
        const uint32_t other_ip = ip_from_octets(192, 168, 101, 97);
        const uint32_t other_tg = ip_from_octets(192, 168, 101, 96);

        /* [11] gratuitous ARP(送信元 = 宛先 = 名乗る IP)。同じ MAC なら fresh の
         * まま、違う MAC なら書き換えて stale。**誰も使っていない IP(.94)で試す。**
         * 対向 PF の IP で試すと、その ARP が対向 PF 自身にも届き、自分の IP を
         * 他人が名乗ったとして防御の Announcement を出すので、表が正しい MAC へ
         * 戻る(RFC 5227 2.4。それは [11b] で確かめる)。 */
        const uint32_t moved_ip = ip_from_octets(192, 168, 101, 94);
        uint8_t old4[6] = { 0x02, 0x00, 0x00, 0x00, 0x94, 0x94 };
        netif_activate(self);
        arp_cache_insert(moved_ip, old4);
        netif_activate(peer);
        shell_inject_arp(1u, old4, moved_ip, moved_ip, zero, bcast);
        netif_activate(self);
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 40u); ) net_poll_all_and_dispatch();
        netif_activate(self);
        int same_fresh4 = (arp_cache_peek(moved_ip, NULL) == 0);
        netif_activate(peer);
        shell_inject_arp(1u, bogus4, moved_ip, moved_ip, zero, bcast);
        netif_activate(self);
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 40u); ) net_poll_all_and_dispatch();
        netif_activate(self);
        int st11 = arp_cache_peek(moved_ip, NULL);
        arp_cache_lookup(moved_ip, mac);
        int is_bogus4 = 1;
        for (unsigned i = 0; i < 6u; i++) if (mac[i] != bogus4[i]) is_bogus4 = 0;
        uart_printf("nudtest: %s [11] gratuitous ARP -- 同じ MAC なら fresh のまま(%d)、"
                    "違う MAC なら書き換え(%d)て stale(%d)\n",
                    (same_fresh4 && is_bogus4 && st11 == 1) ? "OK" : "NG",
                    same_fresh4, is_bogus4, st11);
        if (!same_fresh4 || !is_bogus4 || st11 != 1) ok = 0;

        /* [11b] 対向 PF の IP を偽の MAC で名乗る ARP -> 対向 PF が防御の
         * Announcement を出し、こちらの表は対向 PF の本当の MAC に戻る。 */
        netif_activate(self);
        arp_cache_insert(peer->ip, peer->mac);
        netif_activate(peer);
        peer->arp_defend_at = 0;
        shell_inject_arp(1u, bogus4, peer->ip, peer->ip, zero, bcast);
        netif_activate(self);
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 40u); ) net_poll_all_and_dispatch();
        netif_activate(self);
        arp_cache_lookup(peer->ip, mac);
        int restored = 1;
        for (unsigned i = 0; i < 6u; i++) if (mac[i] != peer->mac[i]) restored = 0;
        arp_cache_insert(peer->ip, peer->mac);
        uart_printf("nudtest: %s [11b] 対向 PF の IP を騙る ARP -- 対向 PF の防御で本当の MAC に"
                    "戻る(%d)\n", restored ? "OK" : "NG", restored);
        if (!restored) ok = 0;

        /* [12] 表に無い相手からの、自分宛ての request -> stale で作る。
         * [13] 表に無い相手からの、他人宛ての request -> 作らない(陰性対照)。 */
        netif_activate(peer);
        shell_inject_arp(1u, bogus4, new_ip, self->ip, zero, bcast);
        shell_inject_arp(1u, bogus4, other_ip, other_tg, zero, bcast);
        netif_activate(self);
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 40u); ) net_poll_all_and_dispatch();
        netif_activate(self);
        int st12 = arp_cache_peek(new_ip, NULL);
        int st13 = arp_cache_peek(other_ip, NULL);
        uart_printf("nudtest: %s [12] 自分宛ての request の送信元を stale で覚える(%d)\n",
                    st12 == 1 ? "OK" : "NG", st12);
        uart_printf("nudtest: %s [13] 陰性対照 -- 他人宛ての request の送信元は覚えない(%d)\n",
                    st13 == -1 ? "OK" : "NG", st13);
        if (st12 != 1 || st13 != -1) ok = 0;
    }

    /* ---- [14][15] 同じ宛先への問い合わせは 1 秒に 1 回まで(RFC 1122 2.3.2.1 /
     * RFC 4861 7.2.2)----
     * 誰も名乗っていないアドレスを解決させ、ブロードキャストの問い合わせの数と、
     * 1 回の呼び出しが止まる時間を見る。続けてもう 1 回呼ぶと、前の問い合わせから
     * 1 秒たっているので 1 個出る。最後に「たった今出した」ことにしてから呼び、
     * 1 個も出さないことを見る(1 秒以内の再送の抑止)。 */
    {
        const uint32_t absent4 = ip_from_octets(192, 168, 101, 95);
        /* 誰も使っていないアドレス。ほかの試験が近隣キャッシュに残すもの(rfctest ipv6 の
         * Redirect の宛先 fe80::beef など)と重ならない値にする。 */
        uint8_t absent6[16] = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x95, 0x95, 0x95, 0x95 };
        for (int v6 = 0; v6 <= 1; v6++) {
            netif_activate(self);
            netaddr_t a = v6 ? netaddr_v6(absent6) : netaddr_v4(absent4);
            unsigned sent[3];
            uint32_t ms[3];
            int failed = 1;
            for (unsigned k = 0; k < 3u; k++) {
                s_nud_uni = 0; s_nud_multi = 0;
                if (k == 2u) *neigh_req_stamp(&a) = timer_now();   /* たった今出したことにする */
                uint64_t t0 = timer_now();
                int rc = v6 ? ndp_resolve(absent6, mac) : arp_resolve(absent4, mac);
                ms[k] = (uint32_t)((timer_now() - t0) / 1000000ull);
                sent[k] = s_nud_multi;
                if (rc == 0) failed = 0;
                netif_activate(self);
            }
            int good = failed && sent[0] == 1u && sent[1] == 1u && sent[2] == 0u &&
                       ms[0] >= 950u && ms[0] <= 1100u && ms[2] <= 1100u;
            uart_printf("nudtest: %s [%u] %s の問い合わせ -- 1 回目 %u 個 / %ums、続けて %u 個 / %ums、"
                        "直前に出していれば %u 個 / %ums(期待 1 / 1 / 0 個、各 1 秒以内)\n",
                        good ? "OK" : "NG", v6 ? 15u : 14u, v6 ? "NS" : "ARP",
                        sent[0], ms[0], sent[1], ms[1], sent[2], ms[2]);
            if (!good) ok = 0;
        }
    }

    /* ---- [16]〜[18] 壊れた NS / NA は捨てる(RFC 4861 7.1.1 / 7.1.2)----
     * どれも、壊れていなければ表を書き換えるメッセージにしてある(陽性対照は
     * [7] と [10])。 */
    {
        uint8_t fake[16], real[6] = { 0x02, 0x00, 0x00, 0x00, 0xAA, 0xAA };
        uint8_t bogus[6] = { 0x02, 0x00, 0x00, 0x00, 0xEE, 0xEE };
        uint8_t all_nodes[16] = { 0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01 };
        const uint8_t all_nodes_mac[6] = { 0x33, 0x33, 0x00, 0x00, 0x00, 0x01 };
        for (unsigned i = 0; i < 16u; i++) fake[i] = 0;
        fake[0] = 0xFE; fake[1] = 0x80; fake[14] = 0xDE; fake[15] = 0xAD;

        /* [16] Code が 0 でない NA(S=1、O=1)。 */
        netif_activate(self);
        ndp_cache_insert(fake, real);
        netif_activate(peer);
        shell_inject_ndp(ICMPV6_TYPE_NA, 1u, 0x60u, self_ll, self_mac, fake, 2u, bogus, 0);
        /* [17] マルチキャスト宛てで Solicited が立った NA。 */
        shell_inject_ndp(ICMPV6_TYPE_NA, 0u, 0x60u, all_nodes, all_nodes_mac, fake, 2u, bogus, 0);
        netif_activate(self);
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 40u); ) net_poll_all_and_dispatch();
        netif_activate(self);
        ndp_cache_lookup(fake, mac);
        int kept16 = 1;
        for (unsigned i = 0; i < 6u; i++) if (mac[i] != real[i]) kept16 = 0;
        uart_printf("nudtest: %s [16][17] Code が 0 でない NA と、マルチキャスト宛てで Solicited の"
                    "立った NA は捨てる(MAC が変わらない=%d)\n", kept16 ? "OK" : "NG", kept16);
        if (!kept16) ok = 0;

        /* [18] 長さ 0 のオプションが付いた NS。 */
        netif_activate(self);
        ndp_cache_insert(peer_ll, peer->mac);
        netif_activate(peer);
        shell_inject_ndp(ICMPV6_TYPE_NS, 0u, 0u, self_ll, self_mac, self_ll, 1u, bogus, 1);
        netif_activate(self);
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 40u); ) net_poll_all_and_dispatch();
        netif_activate(self);
        int st18 = ndp_cache_peek(peer_ll, NULL);
        ndp_cache_lookup(peer_ll, mac);
        int kept18 = 1;
        for (unsigned i = 0; i < 6u; i++) if (mac[i] != peer->mac[i]) kept18 = 0;
        ndp_cache_insert(peer_ll, peer->mac);
        uart_printf("nudtest: %s [18] 長さ 0 のオプションが付いた NS は捨てる(MAC が変わらない=%d、"
                    "fresh のまま=%d)\n", (kept18 && st18 == 0) ? "OK" : "NG", kept18, st18 == 0);
        if (!kept18 || st18 != 0) ok = 0;

        /* ---- [19] ルータをやめた相手をデフォルトルータから外す(RFC 4861 7.2.5)----
         * RA で覚えたデフォルトルータを fake にしておき、R=1 の NA では残り、
         * R=0 の NA で外れることを見る。終わったら元に戻す。 */
        netif_activate(self);
        uint8_t sv_gw6[16], sv_set = self->gateway6_set, sv_ra = self->gateway6_from_ra;
        uint64_t sv_until = self->gateway6_valid_until;
        for (unsigned i = 0; i < 16u; i++) { sv_gw6[i] = self->gateway6[i]; self->gateway6[i] = fake[i]; }
        self->gateway6_set = 1; self->gateway6_from_ra = 1; self->gateway6_valid_until = 0;
        netif_activate(peer);
        shell_inject_ndp(ICMPV6_TYPE_NA, 0u, 0x80u, self_ll, self_mac, fake, 2u, real, 0);
        netif_activate(self);
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 40u); ) net_poll_all_and_dispatch();
        int kept19 = self->gateway6_set;
        netif_activate(peer);
        shell_inject_ndp(ICMPV6_TYPE_NA, 0u, 0x00u, self_ll, self_mac, fake, 2u, real, 0);
        netif_activate(self);
        for (uint64_t t0 = timer_now(); !timeout_ms(t0, 40u); ) net_poll_all_and_dispatch();
        int removed19 = !self->gateway6_set;
        for (unsigned i = 0; i < 16u; i++) self->gateway6[i] = sv_gw6[i];
        self->gateway6_set = sv_set; self->gateway6_from_ra = sv_ra;
        self->gateway6_valid_until = sv_until;
        uart_printf("nudtest: %s [19] R=1 の NA ではデフォルトルータのまま(%d)、R=0 の NA で外す(%d)\n",
                    (kept19 && removed19) ? "OK" : "NG", kept19, removed19);
        if (!kept19 || !removed19) ok = 0;
    }

    /* ---- [20][21] 使用中の IPv4 アドレスの衝突(RFC 5227 2.4)と Announcement(2.3)----
     * 対向 PF に「自分の IPv4 を名乗る ARP」を出させる。1 回目は Announcement で
     * 守り、10 秒以内の 2 回目は出さない。自分の IP は表に入れない。
     * 続けて自分の IPv4 を検査し、検査が通ったら Announcement を 2 回出すことを見る。 */
    {
        const uint8_t bcast[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
        const uint8_t zero[6]  = { 0 };
        uint8_t thief[6] = { 0x02, 0x00, 0x00, 0x00, 0xFE, 0xFE };
        netif_activate(self);
        uint8_t sv_dup = self->ipv4_dup;
        uint32_t c0 = self->arp_conflicts;
        self->arp_defend_at = 0;
        unsigned ann[2];
        for (unsigned k = 0; k < 2u; k++) {
            s_nud_uni = 0; s_nud_multi = 0;
            netif_activate(peer);
            shell_inject_arp(1u, thief, self->ip, self->ip, zero, bcast);
            netif_activate(self);
            for (uint64_t t0 = timer_now(); !timeout_ms(t0, 40u); ) net_poll_all_and_dispatch();
            ann[k] = s_nud_multi;
        }
        netif_activate(self);
        uint32_t seen = self->arp_conflicts - c0;
        int self_cached = (arp_cache_peek(self->ip, NULL) != -1);
        self->ipv4_dup = sv_dup;
        uart_printf("nudtest: %s [20] 自分の IPv4 を名乗る ARP -- 衝突 %u 回、Announcement は 1 回目 %u 個 /"
                    " 10 秒以内の 2 回目 %u 個(期待 1 / 0)、自分の IP を表に入れない=%d\n",
                    (seen == 2u && ann[0] == 1u && ann[1] == 0u && !self_cached) ? "OK" : "NG",
                    seen, ann[0], ann[1], !self_cached);
        if (seen != 2u || ann[0] != 1u || ann[1] != 0u || self_cached) ok = 0;

        s_nud_uni = 0; s_nud_multi = 0;
        netif_activate(self);
        int pr = arp_probe(self->ip, 1u, 50u, NULL);
        netif_activate(self);
        uart_printf("nudtest: %s [21] 自分の IPv4 の検査(結果 %d)-- probe 1 個 + Announcement で %u 個"
                    "(期待 %u)\n", (pr == 0 && s_nud_multi == 1u + ARP_ANNOUNCE_NUM) ? "OK" : "NG",
                    pr, s_nud_multi, 1u + ARP_ANNOUNCE_NUM);
        if (pr != 0 || s_nud_multi != 1u + ARP_ANNOUNCE_NUM) ok = 0;
    }

    neigh_set_probe_observer(NULL);
    s_nud_self = NULL;
    g_neigh_cache_ttl_ms = saved_ttl;
    netif_activate(self);
    uart_printf("nudtest: %s(TTL は %ums へ戻しました)\n", ok ? "PASS" : "NG", saved_ttl);
}

/* ---- mld / mldtest: MLD の Report 送出と Query 応答を確かめる ---- */

static uint8_t  s_mld_dump;          /* 1=送信した MLD を 16 進で出す(tools/mld_check 用) */
static unsigned s_mld_seen;          /* 観測した MLD メッセージ数 */
static uint8_t  s_mld_last[256];     /* 直近に送った MLD メッセージ */
static unsigned s_mld_last_len;
static uint8_t  s_mld_last_dst[16];

/*=================================================================
 * 送信 MLD の観測フック。ルータもスヌーピングするスイッチも居ないので、
 * 自分が何を送ったかはここでしか確かめられない(`ip_set_frag_observer()` と
 * 同じ考え方)。
 *
 * コール元:
 *   mld_send() から関数ポインタ経由
 * ===============================================================*/
static void shell_mld_observer(const uint8_t *msg, unsigned len, const uint8_t dst[16])
{
    s_mld_seen++;
    if (len > sizeof(s_mld_last)) len = sizeof(s_mld_last);
    for (unsigned i = 0; i < len; i++) s_mld_last[i] = msg[i];
    s_mld_last_len = len;
    for (unsigned i = 0; i < 16u; i++) s_mld_last_dst[i] = dst[i];

    if (s_mld_dump) {
        uart_printf("MLDDUMP len=%u", len);
        for (unsigned i = 0; i < len; i++) uart_printf(" %02x", msg[i]);
        uart_printf("\n");
    }
}

/*=================================================================
 * MLD の Query を 1 個組み立てて送る。Querier の役を対向インターフェースが
 * 務める(`pmtutest` / `slaactest` と同じ手)。
 *
 * **v1 と v2 は長さで区別される**(v1=24、v2>=28)。受信側が長さではなく
 * 別の何かで判定していれば、ここで作り分けたときに食い違って露見する。
 * Router Alert と hop limit=1 も Query 側の必須条件なので、引数で外せる
 * ようにして陰性対照に使う。
 *
 * 引数:
 *   to / to_mac  - 送り先
 *   mca          - 対象グループ(全 0 なら General Query)
 *   v2           - 1=MLDv2 Query(28 バイト)、0=MLDv1 Query(24 バイト)
 *   hop_limit    - IPv6 ヘッダの hop limit(1 以外は受信側が捨てるはず)
 *   router_alert - 0 なら Hop-by-Hop を付けない(受信側が捨てるはず)
 * 戻り値:
 *   0=送信完了、-1=失敗
 * コール元:
 *   shell_mldtest()
 * ===============================================================*/
static int shell_inject_mld_query(const uint8_t to[16], const uint8_t to_mac[6],
                                   const uint8_t mca[16], int v2,
                                   uint8_t hop_limit, int router_alert)
{
    static uint8_t msg[28];
    unsigned len = v2 ? 28u : 24u;
    for (unsigned i = 0; i < sizeof(msg); i++) msg[i] = 0;

    msg[0] = ICMPV6_TYPE_MLD_QUERY;
    msg[1] = 0;
    /* msg[2..3] はチェックサム。msg[4..5] = Maximum Response Code(ms)。 */
    wr16be(msg + 4u, 1000u);
    /* msg[6..7] は reserved。msg[8..23] が Multicast Address。 */
    for (unsigned i = 0; i < 16u; i++) msg[8u + i] = mca[i];
    if (v2) {
        msg[24] = 2u;   /* QRV=2、S フラグ無し */
        msg[25] = 125u; /* QQIC */
        wr16be(msg + 26u, 0);  /* 送信元指定無し */
    }

    uint8_t src[16];
    ipv6_link_local_addr(src);
    wr16be(msg + 2, ipv6_pseudo_checksum(src, to, IPV6_NH_ICMPV6, msg, (uint16_t)len));

    if (s_mld_dump) {
        uart_printf("MLDDUMP len=%u", len);
        for (unsigned i = 0; i < len; i++) uart_printf(" %02x", msg[i]);
        uart_printf("\n");
    }

    net_buf_t *nb = net_buf_alloc();
    if (!nb) return -1;
    unsigned hbh = router_alert ? 8u : 0u;
    ipv6_build_header(nb->data, src, to, to_mac,
                      router_alert ? IPV6_NH_HOPOPTS : IPV6_NH_ICMPV6,
                      (uint16_t)(hbh + len));
    nb->data[ETH_HDR_LEN + offsetof(ipv6_header_t, hop_limit)] = hop_limit;

    uint8_t *p = nb->data + ETH_HDR_LEN + IPV6_HDR_LEN;
    if (router_alert) {
        p[0] = IPV6_NH_ICMPV6; p[1] = 0;
        p[2] = IPV6_TLV_ROUTER_ALERT; p[3] = 2; p[4] = 0; p[5] = 0;
        p[6] = IPV6_TLV_PADN;  p[7] = 0;
    }
    for (unsigned i = 0; i < len; i++) p[hbh + i] = msg[i];
    nb->len = (uint16_t)(ETH_HDR_LEN + IPV6_HDR_LEN + hbh + len);
    return eth_send(nb);
}

/*=================================================================
 * シェルの `mld`。参加グループと MLD の状態を表示する。`mld report` で
 * 非要請 Report を送る。
 *
 * 引数:
 *   args - "report" で Report を送る
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_mld(char *args)
{
    while (*args == ' ') args++;
    int do_report = (strncmp(args, "report", 6) == 0);
    /* **`mld leave` は実スイッチ配下では通信を止める。** スヌーピングする
     * スイッチが要請ノードマルチキャストの転送をやめるので、相手からの NS が
     * 届かなくなる(= B2 が効いていることの陰性対照そのもの)。戻すには
     * `mld report`。 */
    int do_leave  = (strncmp(args, "leave", 5) == 0);
    if (strncmp(args, "off", 3) == 0 || strncmp(args, "on", 2) == 0) {
        int on = (args[1] == 'n');
        ipv6_mld_set_enabled(on);
        uart_printf("mld: MLD の送信を%s(%s)\n", on ? "再開しました" : "止めました",
                    on ? "通常" : "**スヌーピングするスイッチ配下では通信が止まる。"
                                 "戻すのを忘れないこと**");
        return;
    }

    netif_t *prev = g_active_ctx;
    static const char *ifnames[] = { "mlx5-pf0", "mlx5-pf1" };
    for (unsigned i = 0; i < 2u; i++) {
        netif_t *ni = netif_find(ifnames[i]);
        if (!ni) continue;
        uint8_t groups[IPV6_MCAST_MAX][16];
        unsigned n = ipv6_mcast_groups(ni, groups, IPV6_MCAST_MAX);
        uart_printf("mld: %-10s 報告対象 %u グループ(ff02::1 は対象外)、%s%s\n",
                    ni->name, n, ipv6_mld_v1_mode() ? "v1 互換モード" : "v2",
                    ipv6_mld_enabled() ? "" : " ** 送信停止中(mld on で再開)**");
        for (unsigned k = 0; k < n; k++) {
            uart_printf("mld: %-10s   ", ni->name);
            for (unsigned j = 0; j < 8u; j++) {
                uart_printf("%s%02x%02x", (j ? ":" : ""),
                            groups[k][j * 2u], groups[k][j * 2u + 1u]);
            }
            uart_printf("\n");
        }
        if (do_report) {
            int sent = ipv6_mld_report_all(ni);
            uart_printf("mld: %-10s Report を %d 通送信\n", ni->name, sent);
        }
        if (do_leave) {
            netif_activate(ni);
            for (unsigned k = 0; k < n; k++) ipv6_mld_leave(groups[k]);
            uart_printf("mld: %-10s %u グループの離脱を通知(戻すには mld report)\n",
                        ni->name, n);
        }
    }
    if (prev) netif_activate(prev);
}

/*=================================================================
 * シェルの `mldtest`。B2(MLD)の検証。
 *
 * **このリンクには Querier が居ない**ので、対向 PF に Querier 役をさせて
 * Query を注入する。送信した Report は誰も受け取らない(ルータもスヌーピング
 * するスイッチも居ない)ので、`ipv6_set_mld_observer()` で送信直前に覗く。
 *
 * 陰性対照(hop limit != 1 / Router Alert 無し / 参加していないグループ)を
 * 必ず組で見る。「Report を送った」だけを見ても、何でも応答する実装と区別が
 * つかない。
 *
 * 引数:
 *   args - "dump" で 16 進出力(tools/mld_check 用)
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_mldtest(char *args)
{
    while (*args == ' ') args++;
    s_mld_dump = (strncmp(args, "dump", 4) == 0);

    uint8_t peer_ll[16];
    netif_t *peer = shell_peer_ll6(peer_ll);
    netif_t *self = g_active_ctx;
    if (!peer || !self) {
        uart_printf("mldtest: 対向インターフェースが見つかりません(net init mlx5 が必要)\n");
        return;
    }
    uint8_t self_ll[16], self_sol[16], self_mac[6];
    ipv6_link_local_addr(self_ll);
    ipv6_solicited_node_addr(self_ll, self_sol);
    for (unsigned i = 0; i < 6u; i++) self_mac[i] = self->mac[i];

    uint8_t any[16], other[16];
    for (unsigned i = 0; i < 16u; i++) { any[i] = 0; other[i] = 0; }
    /* 参加していないグループ(陰性対照用)。ff02::1:ff00:9999 */
    other[0] = 0xFF; other[1] = 0x02; other[11] = 0x01; other[12] = 0xFF;
    other[13] = 0x00; other[14] = 0x99; other[15] = 0x99;

    int ok = 1;
    ipv6_set_mld_observer(shell_mld_observer);

    /* ---- [1] 参加グループの列挙 ---- */
    {
        uint8_t groups[IPV6_MCAST_MAX][16];
        unsigned n = ipv6_mcast_groups(self, groups, IPV6_MCAST_MAX);
        int good = (n >= 1u);
        for (unsigned j = 0; good && j < 16u; j++) {
            if (groups[0][j] != self_sol[j]) good = 0;
        }
        /* ff02::1 が混ざっていないこと(RFC 3810 6 で報告対象外)。 */
        for (unsigned k = 0; k < n; k++) {
            if (groups[k][15] == 0x01 && groups[k][12] == 0x00) good = 0;
        }
        uart_printf("mldtest: %s [1] 報告対象は %u グループ(要請ノード。ff02::1 は含まない)\n",
                    good ? "OK" : "NG", n);
        if (!good) ok = 0;
    }

    /* ---- [2] 非要請 Report(v2)---- */
    s_mld_seen = 0; s_mld_last_len = 0;
    ipv6_mld_report_all(self);
    netif_activate(self);
    {
        /* v2 Report: type=143、レコード数は 6-7、レコードは 20 バイト。 */
        int good = (s_mld_seen == MLD_UNSOLICITED_REPORTS) &&
                   (s_mld_last_len >= 28u) &&
                   (s_mld_last[0] == ICMPV6_TYPE_MLD2_REPORT) &&
                   (s_mld_last[7] >= 1u) &&
                   (s_mld_last[8] == MLD2_CHANGE_TO_EXCLUDE) &&
                   (s_mld_last_dst[15] == 0x16);
        uart_printf("mldtest: %s [2] 非要請 Report -- %u 通 / type=%u / レコード %u 個 / "
                    "宛先 ff02::%02x\n", good ? "OK" : "NG", s_mld_seen,
                    s_mld_last[0], s_mld_last[7], s_mld_last_dst[15]);
        if (!good) ok = 0;
    }

    /* ---- [3] v2 General Query -> MODE_IS_EXCLUDE で応答 ---- */
    s_mld_seen = 0;
    netif_activate(peer);
    int inj = shell_inject_mld_query(self_ll, self_mac, any, 1, 1u, 1);
    netif_activate(self);
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, 200u); ) net_poll_all_and_dispatch();
    {
        int good = (inj == 0) && (s_mld_seen >= 1u) &&
                   (s_mld_last[0] == ICMPV6_TYPE_MLD2_REPORT) &&
                   (s_mld_last[8] == MLD2_MODE_IS_EXCLUDE);
        uart_printf("mldtest: %s [3] v2 General Query -> v2 Report(レコード種別 %u、"
                    "期待 %u=MODE_IS_EXCLUDE)\n", good ? "OK" : "NG",
                    s_mld_last[8], MLD2_MODE_IS_EXCLUDE);
        if (!good) ok = 0;
    }

    /* ---- [4] 陰性対照: hop limit != 1 の Query は無視 ---- */
    s_mld_seen = 0;
    netif_activate(peer);
    shell_inject_mld_query(self_ll, self_mac, any, 1, 64u, 1);
    netif_activate(self);
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, 200u); ) net_poll_all_and_dispatch();
    uart_printf("mldtest: %s [4] 陰性対照 -- hop limit=64 の Query は無視する\n",
                (s_mld_seen == 0u) ? "OK" : "NG");
    if (s_mld_seen != 0u) ok = 0;

    /* ---- [5] 陰性対照: Router Alert 無しの Query は無視 ---- */
    s_mld_seen = 0;
    netif_activate(peer);
    shell_inject_mld_query(self_ll, self_mac, any, 1, 1u, 0);
    netif_activate(self);
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, 200u); ) net_poll_all_and_dispatch();
    uart_printf("mldtest: %s [5] 陰性対照 -- Router Alert 無しの Query は無視する\n",
                (s_mld_seen == 0u) ? "OK" : "NG");
    if (s_mld_seen != 0u) ok = 0;

    /* ---- [6] 陰性対照: 参加していないグループ宛の Specific Query ----
     * **宛先はそのグループ**なので、自分宛と判定されるように self の
     * 要請ノードアドレス宛で送りつつ、本文のグループだけを別物にする。 */
    s_mld_seen = 0;
    netif_activate(peer);
    shell_inject_mld_query(self_sol, self_mac, other, 1, 1u, 1);
    netif_activate(self);
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, 200u); ) net_poll_all_and_dispatch();
    uart_printf("mldtest: %s [6] 陰性対照 -- 参加していないグループの Query には応答しない\n",
                (s_mld_seen == 0u) ? "OK" : "NG");
    if (s_mld_seen != 0u) ok = 0;

    /* ---- [7] Group-Specific Query -> そのグループだけ報告 ---- */
    s_mld_seen = 0;
    netif_activate(peer);
    shell_inject_mld_query(self_sol, self_mac, self_sol, 1, 1u, 1);
    netif_activate(self);
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, 200u); ) net_poll_all_and_dispatch();
    {
        int good = (s_mld_seen == 1u) && (s_mld_last[7] == 1u);
        uart_printf("mldtest: %s [7] Group-Specific Query -> %u 通 / レコード %u 個"
                    "(期待 1 通 / 1 個)\n", good ? "OK" : "NG", s_mld_seen, s_mld_last[7]);
        if (!good) ok = 0;
    }

    /* ---- [8] v1 Query(24 バイト)-> v1 互換モードへ落ちる ----
     * **Linux ブリッジの既定は `mcast_mld_version 1`** なので、実スイッチ
     * 配下ではこちらが本番の経路になる。 */
    s_mld_seen = 0;
    netif_activate(peer);
    shell_inject_mld_query(self_ll, self_mac, any, 0, 1u, 1);
    netif_activate(self);
    for (uint64_t t0 = timer_now(); !timeout_ms(t0, 200u); ) net_poll_all_and_dispatch();
    {
        /* v1 Report: type=131、24 バイト、8-23 がグループ、宛先はグループ自身。 */
        int good = (s_mld_seen >= 1u) && ipv6_mld_v1_mode() &&
                   (s_mld_last[0] == ICMPV6_TYPE_MLD_REPORT) && (s_mld_last_len == 24u);
        for (unsigned j = 0; good && j < 16u; j++) {
            if (s_mld_last[8u + j] != self_sol[j]) good = 0;
            if (s_mld_last_dst[j] != self_sol[j]) good = 0;
        }
        uart_printf("mldtest: %s [8] v1 Query -> v1 Report(type=%u len=%u、"
                    "互換モード=%d、宛先=グループ自身)\n", good ? "OK" : "NG",
                    s_mld_last[0], s_mld_last_len, ipv6_mld_v1_mode());
        if (!good) ok = 0;
    }

    /* ---- [9] v1 互換モード中の離脱は Done(type 132)---- */
    s_mld_seen = 0;
    ipv6_mld_leave(self_sol);
    {
        int good = (s_mld_seen == 1u) && (s_mld_last[0] == ICMPV6_TYPE_MLD_DONE) &&
                   (s_mld_last_dst[15] == 0x02);   /* ff02::2 全ルータ */
        uart_printf("mldtest: %s [9] 離脱通知 -- type=%u(期待 %u=Done)/ 宛先 ff02::%02x\n",
                    good ? "OK" : "NG", s_mld_last[0], ICMPV6_TYPE_MLD_DONE,
                    s_mld_last_dst[15]);
        if (!good) ok = 0;
    }

    /* ---- [10] 後始末: v1 互換モードを抜けて参加し直す ----
     * **`mldtest` は Done を送ってしまうので、必ず Report を送り直す**
     * (実スイッチ配下なら、ここを忘れると以後 NDP が届かなくなる)。 */
    ipv6_mld_clear_v1_mode();
    ipv6_mld_report_all(self);
    netif_activate(self);
    ipv6_set_mld_observer(NULL);
    s_mld_dump = 0;

    uart_printf("mldtest: %s(v1 互換モードを解除し、Report を送り直しました)\n",
                ok ? "PASS" : "NG");
}

/*=================================================================
 * シェルの `arpage`。近隣キャッシュ(ARP/NDP 共通)の有効期間を変更する。
 * 既定は 60 秒だが、それでは検証に 1 分以上かかるので短くできるようにして
 * ある。DELAY(TTL/12)と確認要求の間隔(TTL/60)もこれに連動する。
 *
 * 引数:
 *   args - "" で現在値の表示、"<ms>" で設定
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_arpage(char *args)
{
    while (*args == ' ') args++;
    if (*args >= '0' && *args <= '9') {
        uint32_t ms = (uint32_t)atoi(args);
        if (ms < 60u) {
            uart_printf("arpage: 短すぎます(確認要求の間隔が 1ms 未満になる)。60ms 以上を指定してください\n");
            return;
        }
        g_neigh_cache_ttl_ms = ms;
    }
    uart_printf("arpage: TTL=%ums(実際の有効期間 %ums、基準値の 0.5〜1.5 倍の乱数)DELAY=%ums "
                "確認要求の間隔=%ums x 最大 %u 回\n",
                g_neigh_cache_ttl_ms, neigh_reachable_ms(), neigh_delay_ms(),
                neigh_probe_interval_ms(), NEIGH_MAX_UNICAST_SOLICIT);
}

/*=================================================================
 * 近隣キャッシュの状態を 1 行で表示する(arptest の観測用)。
 *
 * 引数:
 *   label - 行頭のラベル
 *   state - arp_cache_peek()/ndp_cache_peek() の戻り値
 *   remain_ms - 同関数が返した残り時間
 * コール元:
 *   shell_arptest()
 * ===============================================================*/
static void shell_print_neigh(const char *label, int state, uint32_t remain_ms)
{
    if (state == 0) {
        uart_printf("  %s: fresh(失効まで %ums)\n", label, remain_ms);
    } else if (state == 1) {
        uart_printf("  %s: stale -- 使い続ける(次の確認要求まで %ums)\n", label, remain_ms);
    } else {
        uart_printf("  %s: 未登録(または確認要求がすべて無応答)\n", label);
    }
}

/*=================================================================
 * シェルの `arptest`。A2(ARP/NDP キャッシュのエージング)の検証。
 *
 * 見たいのは 3 つ。
 *  (a) 失効しても時間では捨てず、MAC を返し続けること
 *      (捨てると送信ホットパスで arp_resolve() がブロックする)
 *  (b) 相手が応答すれば延命して fresh へ戻ること
 *  (c) 確認要求(ユニキャスト、最大 NEIGH_MAX_UNICAST_SOLICIT 回)がすべて
 *      無応答なら破棄されること
 *
 * (c) は「応答が返ってこない相手」が要るので、誰も名乗っていない IP の
 * エントリを arp_cache_insert() で直接仕込む。実際に居ない相手なので
 * 確認要求への応答は永久に来ない。
 *
 * TTL は測定中だけ短くし、最後に必ず元へ戻す。
 *
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_arptest(void)
{
    const uint32_t test_ttl_ms = 600u;   /* DELAY 50ms、確認要求は 10ms 間隔 */
    const uint32_t dead_ip = ip_from_octets(192, 168, 101, 99);  /* 誰も名乗っていない */
    const uint8_t  dead_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x10, 0x99 };

    uint8_t peer_ll[16];
    netif_t *peer = shell_peer_ll6(peer_ll);
    netif_t *self = g_active_ctx;
    if (!peer || !self) {
        uart_printf("arptest: 対向インターフェースが見つかりません(net init mlx5 が必要)\n");
        return;
    }
    const uint32_t peer_ip = peer->ip;
    const uint32_t saved_ttl = g_neigh_cache_ttl_ms;
    g_neigh_cache_ttl_ms = test_ttl_ms;

    int ok = 1;
    uint8_t mac[6];
    uint32_t remain = 0;

    uart_printf("arptest: TTL=%ums DELAY=%ums 確認要求の間隔=%ums で検証(終了時に %ums へ戻します)\n",
                test_ttl_ms, neigh_delay_ms(), neigh_probe_interval_ms(), saved_ttl);

    /* --- 実在する相手(対向 PF)--- */
    netaddr_t peer_addr = netaddr_v4(peer_ip);
    netaddr_t peer_addr6 = netaddr_v6(peer_ll);
    if (net_resolve_mac(&peer_addr, mac) != 0 || net_resolve_mac(&peer_addr6, mac) != 0) {
        uart_printf("arptest: NG -- 対向 PF の解決に失敗\n");
        g_neigh_cache_ttl_ms = saved_ttl;
        return;
    }
    /* **解決だけでは起点を作り直せない。** 前の検査(`nudtest` など)が残した
     * 期限切れのエントリは時間では消えないので、解決はそれを返すだけになる。
     * `*_cache_insert()` は必ず現在の TTL で入れ直す。 */
    arp_cache_insert(peer_ip, peer->mac);
    ndp_cache_insert(peer_ll, peer->mac);
    /* peek の戻り値と remain は必ず別の文で受ける。同じ呼び出し式を
     * uart_printf の引数に並べると、C は引数の評価順序を規定していないので
     * remain が更新される前に読まれて 1 回ぶん古い値が出る(実際に踏んだ)。 */
    uart_printf("arptest: [1] 解決直後\n");
    int a1 = arp_cache_peek(peer_ip, &remain);
    shell_print_neigh("ARP 対向PF", a1, remain);
    int n1 = ndp_cache_peek(peer_ll, &remain);
    shell_print_neigh("NDP 対向PF", n1, remain);
    if (a1 != 0 || n1 != 0) {
        uart_printf("arptest: NG [1] 解決直後なのに fresh ではない\n");
        ok = 0;
    }

    /* 応答の来ない相手を仕込む。以後この 2 つを並べて追いかける。 */
    arp_cache_insert(dead_ip, dead_mac);

    /* --- TTL の 4 倍待つ(受信は回し続ける)。**使われないエントリは時間だけでは
     *     破棄されない**ことを見るため、TTL ちょうどではなく十分長く待つ。 --- */
    uint64_t t0 = timer_now();
    while (!timeout_ms(t0, test_ttl_ms * 4u)) {
        net_poll_all_and_dispatch();
        job_scheduler_tick();
    }

    uart_printf("arptest: [2] TTL の 4 倍経過(まだ lookup していない)\n");
    int a2 = arp_cache_peek(peer_ip, &remain);
    shell_print_neigh("ARP 対向PF", a2, remain);
    int d2 = arp_cache_peek(dead_ip, &remain);
    shell_print_neigh("ARP 応答無し", d2, remain);
    /* 対向 PF 側は、裏で NVMe セッションが動いていると待っている間に lookup
     * されて延命されることがある(それ自体は正しい動作)。ここで stale を
     * 断言できるのは、誰も触らない「応答の無い相手」のほうだけ。 */
    if (d2 != 1) {
        uart_printf("arptest: NG [2] stale ではない(時間だけで破棄されたか、まだ fresh)\n");
        ok = 0;
    }

    /* --- (a)(b) stale なエントリを lookup する。MAC は返り、確認要求が出る。
     *     実在する相手は応答するので fresh へ戻る。 --- */
    int hit4 = (arp_cache_lookup(peer_ip, mac) == 0);
    int hit6 = (ndp_cache_lookup(peer_ll, mac) == 0);
    int hit_dead = (arp_cache_lookup(dead_ip, mac) == 0);
    uart_printf("arptest: [3] stale なエントリの lookup -- 対向PF v4=%s v6=%s / 応答無し=%s\n",
                hit4 ? "MAC を返した" : "失敗", hit6 ? "MAC を返した" : "失敗",
                hit_dead ? "MAC を返した" : "失敗");
    if (!hit4 || !hit6 || !hit_dead) {
        uart_printf("arptest: NG [3] stale なのに MAC を返さなかった"
                    "(送信ホットパスがブロックする)\n");
        ok = 0;
    }

    /* **DELAY 相を跨いでからもう一度 lookup する**(B3 で入った RFC 4861 の
     * DELAY_FIRST_PROBE_TIME)。stale なエントリを使った最初の 1 回は確認要求を
     * 出さずに黙って MAC を返すので、そこで待っても応答は来ない。DELAY
     * (TTL/12)が明けてから引き直すと確認要求が出る。 */
    t0 = timer_now();
    while (!timeout_ms(t0, test_ttl_ms / NEIGH_DELAY_DIVISOR + 20u)) {
        net_poll_all_and_dispatch();
        job_scheduler_tick();
    }
    netif_activate(self);
    arp_cache_lookup(peer_ip, mac);
    ndp_cache_lookup(peer_ll, mac);

    /* 応答が届くまで少し回す。 */
    t0 = timer_now();
    while (!timeout_ms(t0, 50u)) {
        net_poll_all_and_dispatch();
        job_scheduler_tick();
    }
    uart_printf("arptest: [4] DELAY 経過後に引き直して確認要求 -> 応答後\n");
    int s4 = arp_cache_peek(peer_ip, &remain);
    shell_print_neigh("ARP 対向PF", s4, remain);
    int s6 = ndp_cache_peek(peer_ll, &remain);
    shell_print_neigh("NDP 対向PF", s6, remain);
    if (s4 != 0 || s6 != 0) {
        uart_printf("arptest: NG [4] 応答があったのに fresh へ戻っていない\n");
        ok = 0;
    }

    /* --- (c) 応答の来ない相手は、確認要求がすべて無応答になったところで破棄
     *     される。[3] で DELAY に入っているので、確認要求の間隔ごとに引き直し、
     *     **ユニキャストの確認要求の数**と、破棄されるまでに MAC を返した回数を
     *     数える。 --- */
    s_nud_self = self;
    s_nud_uni = 0; s_nud_multi = 0; s_nud_other = 0;
    neigh_set_probe_observer(shell_nud_observer);
    unsigned returned = 0;
    int discarded = 0;
    for (unsigned k = 0; k < 20u && !discarded; k++) {
        t0 = timer_now();
        while (!timeout_ms(t0, neigh_probe_interval_ms() + 5u)) {
            net_poll_all_and_dispatch();
            job_scheduler_tick();
        }
        netif_activate(self);
        if (arp_cache_lookup(dead_ip, mac) == 0) returned++; else discarded = 1;
    }
    int mac_ok = 1;
    for (unsigned i = 0; i < 6u; i++) if (s_nud_last_mac[i] != dead_mac[i]) mac_ok = 0;
    neigh_set_probe_observer(NULL);
    s_nud_self = NULL;
    uart_printf("arptest: [5] 応答の無い相手 -- 確認要求 ユニキャスト %u / ブロードキャスト %u"
                "(宛先が仕込んだ MAC=%d)、MAC を返した %u 回の後に %s\n",
                s_nud_uni, s_nud_multi, mac_ok, returned,
                discarded ? "未登録を返した(破棄された)" : "まだ破棄されていない");
    if (!discarded || s_nud_uni != NEIGH_MAX_UNICAST_SOLICIT || s_nud_multi != 0u ||
        !mac_ok || returned != NEIGH_MAX_UNICAST_SOLICIT) {
        uart_printf("arptest: NG [5] 期待は確認要求 %u 回(すべてユニキャスト)の後に破棄\n",
                    NEIGH_MAX_UNICAST_SOLICIT);
        ok = 0;
    }

    g_neigh_cache_ttl_ms = saved_ttl;
    /* 対向 PF のエントリを本来の TTL で入れ直す(短い TTL のまま残すと、
     * 以後のベンチ中に無用な確認要求が飛ぶ)。lookup は stale なエントリの
     * 期限を更新しないので、明示的に insert し直す必要がある。 */
    uint8_t mac4[6], mac6[6];
    if (arp_cache_lookup(peer_ip, mac4) == 0) arp_cache_insert(peer_ip, mac4);
    if (ndp_cache_lookup(peer_ll, mac6) == 0) ndp_cache_insert(peer_ll, mac6);

    uart_printf("arptest: %s(TTL は %ums へ戻しました)\n", ok ? "PASS" : "NG", saved_ttl);
}

/*=================================================================
 * シェルの `routetest`。A1(ルーティング/ゲートウェイ)の検証。
 *
 * DAC 直結の 2 ポートしか無いので「別セグメントの向こう側」を素直には作れ
 * ない。そこで対向 PF と同じ物理ポート(同じ nic/nic_priv/MAC)を共有する
 * 別名インターフェースを 10.9.9.9 として一時登録する。既存の
 * netif_resolve_frame_owner() が宛先 IP を見てフレームを別名側へ渡すので、
 * **宛先 IP(10.9.9.9)と次ホップ IP(192.168.101.11)が異なる状態で実データを
 * 流せる**。これが「ゲートウェイの MAC を引いている」ことの直接の証拠になる
 * (アドレス演算だけの確認では、宛先とゲートウェイが同じでも通ってしまう)。
 *
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_routetest(void)
{
    /* 別サブネットの宛先。対向 PF の別名として一時的に実在させる。 */
    const uint32_t far_ip = ip_from_octets(10, 9, 9, 9);
    const uint16_t port   = 6002u;
    static netif_t s_alias;   /* netif_t は登録表にポインタで載るので静的に置く */

    uint8_t peer_ll[16];
    netif_t *peer = shell_peer_ll6(peer_ll);
    netif_t *self = g_active_ctx;
    if (!peer || !self) {
        uart_printf("routetest: 対向インターフェースが見つかりません(net init mlx5 が必要)\n");
        return;
    }

    const uint32_t saved_mask = self->netmask;
    const uint32_t saved_gw   = self->gateway;
    const uint8_t  saved_gw6_set = self->gateway6_set;
    uint8_t saved_gw6[16];
    for (unsigned i = 0; i < 16; i++) saved_gw6[i] = self->gateway6[i];

    int ok = 1;

    /* [1] ゲートウェイ未設定なら、サブネット外でも宛先を直接解決する
     *     (A1 を入れる前の挙動と同じ)。 */
    self->netmask = ip_from_octets(255, 255, 255, 0);
    self->gateway = 0u;
    if (netif_next_hop4(self, far_ip) != far_ip) {
        uart_printf("routetest: NG [1] gw 未設定なのに次ホップが宛先と違う\n");
        ok = 0;
    } else {
        uart_printf("routetest: OK [1] gw 未設定 -- 次ホップ = 宛先(従来の挙動)\n");
    }

    /* [2] ゲートウェイを設定したときの次ホップ選択。 */
    self->gateway = peer->ip;
    struct { uint32_t dst; uint32_t want; const char *why; } cases[] = {
        { peer->ip,             peer->ip,            "同一サブネット -> 宛先を直接" },
        { far_ip,               peer->ip,            "サブネット外 -> ゲートウェイ" },
        { 0xFFFFFFFFu,          0xFFFFFFFFu,         "限定ブロードキャスト -> 宛先" },
        { ip_from_octets(224,0,0,1), ip_from_octets(224,0,0,1),
                                                     "マルチキャスト -> 宛先" },
    };
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint32_t hop = netif_next_hop4(self, cases[i].dst);
        if (hop != cases[i].want) {
            shell_print_ipv4("routetest: NG [2] 宛先 ", cases[i].dst);
            shell_print_ipv4(" の次ホップが ", hop);
            shell_print_ipv4(" (期待 ", cases[i].want);
            uart_printf(") -- %s\n", cases[i].why);
            ok = 0;
        }
    }
    if (ok) uart_printf("routetest: OK [2] 次ホップ選択 4 ケースすべて期待どおり\n");

    /* [3] サブネット外の宛先を解決すると、ゲートウェイ(対向 PF)の MAC が
     *     返ること。宛先 10.9.9.9 の MAC ではなく 192.168.101.11 の MAC を
     *     引いている、というのがここの主張。 */
    netaddr_t far_addr = netaddr_v4(far_ip);
    uint8_t got_mac[6];
    if (net_resolve_mac(&far_addr, got_mac) != 0) {
        uart_printf("routetest: NG [3] サブネット外宛の MAC 解決に失敗\n");
        ok = 0;
    } else {
        int same = 1;
        for (unsigned i = 0; i < 6u; i++) if (got_mac[i] != peer->mac[i]) same = 0;
        uart_printf("routetest: %s [3] 10.9.9.9 の次ホップ MAC = "
                    "%02x:%02x:%02x:%02x:%02x:%02x (%s の MAC%s)\n",
                    same ? "OK" : "NG",
                    got_mac[0], got_mac[1], got_mac[2], got_mac[3], got_mac[4], got_mac[5],
                    peer->name, same ? "" : " と不一致");
        if (!same) ok = 0;
    }

    /* [4] IPv6。グローバルアドレス宛は gateway6 へ、リンクローカルと
     *     マルチキャストは宛先へ。実データの往復は v6 のグローバルアドレスを
     *     名乗る手段がまだ無いので(B1 SLAAC 待ち)、解決までを確認する。 */
    for (unsigned i = 0; i < 16; i++) self->gateway6[i] = peer_ll[i];
    self->gateway6_set = 1u;
    uint8_t global6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01 };
    uint8_t mcast6[16]  = { 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01 };
    int v6_ok = (netif_next_hop6(self, global6) == self->gateway6) &&
                (netif_next_hop6(self, peer_ll) == peer_ll) &&
                (netif_next_hop6(self, mcast6)  == mcast6);
    netaddr_t g6 = netaddr_v6(global6);
    if (v6_ok && net_resolve_mac(&g6, got_mac) == 0) {
        for (unsigned i = 0; i < 6u; i++) if (got_mac[i] != peer->mac[i]) v6_ok = 0;
    } else {
        v6_ok = 0;
    }
    uart_printf("routetest: %s [4] IPv6 -- グローバル宛は gateway6(%s)へ、"
                "リンクローカル/マルチキャストは宛先へ\n",
                v6_ok ? "OK" : "NG", peer->name);
    if (!v6_ok) ok = 0;

    /* [5] エンドツーエンド。対向 PF の別名として 10.9.9.9 を一時的に実在させ、
     *     ゲートウェイ経路で 64KB を往復させる。 */
    s_alias = *peer;                /* MAC / nic / nic_priv / mss_cap 等を引き継ぐ */
    s_alias.name    = "route-far";
    s_alias.ip      = far_ip;
    s_alias.netmask = 0u;           /* 戻りは従来どおり宛先を直接 ARP する */
    s_alias.gateway = 0u;
    s_alias.gateway6_set = 0u;
    for (unsigned i = 0; i < ARP_CACHE_SIZE; i++) s_alias.arp_cache[i].valid = 0;
    for (unsigned i = 0; i < NDP_CACHE_SIZE; i++) s_alias.ndp_cache[i].valid = 0;
    netif_register(&s_alias);
    /* 受信キューは対向 PF が持っている。別名を巡回対象にすると同じ RQ を
     * 二重にポーリングしてしまうので、ポーリング主体からは外す。フレームは
     * netif_resolve_frame_owner() が宛先 IP を見てこちらへ回してくれる。 */
    s_alias.is_poll_owner = 0;

    netif_activate(self);
    int e2e = shell_tcp_echo_once("routetest", self, &s_alias, &far_addr, port, NULL);
    if (!e2e) ok = 0;

    /* [6] IPv6 のエンドツーエンド。別名に「別プレフィックスのグローバル
     *     アドレス」を名乗らせ、自分側にもグローバルアドレスを付けて、
     *     ゲートウェイ経路で 64KB を往復させる。
     *
     *     **宛先(2001:db8:0:9::9)と次ホップ(対向 PF のリンクローカル)が
     *     別物である状態で実データを流す**のがここの主張。別名側は
     *     gateway6 を持たないので、戻りは宛先を直接 NDP で引く。 */
    {
        static const uint8_t self6[16] = { 0x20,0x01,0x0d,0xb8,0,0,0,0x01,0,0,0,0,0,0,0,0x10 };
        static const uint8_t far6[16]  = { 0x20,0x01,0x0d,0xb8,0,0,0,0x09,0,0,0,0,0,0,0,0x09 };
        for (unsigned i = 0; i < 16u; i++) {
            self->ip6_global[i]    = self6[i];
            s_alias.ip6_global[i]  = far6[i];
        }
        self->ip6_global_set   = 1u;
        self->ip6_prefix_len   = 64u;
        s_alias.ip6_global_set = 1u;
        s_alias.ip6_prefix_len = 64u;

        netif_activate(self);
        netaddr_t far6_addr = netaddr_v6(far6);
        int e2e6 = shell_tcp_echo_once("routetest6", self, &s_alias, &far6_addr,
                                       (uint16_t)(port + 1u), NULL);
        uart_printf("routetest: %s [6] IPv6 エンドツーエンド(宛先 2001:db8:0:9::9 / "
                    "次ホップ %s)\n", e2e6 ? "OK" : "NG", peer->name);
        if (!e2e6) ok = 0;

        self->ip6_global_set = 0u;   /* 後始末(別名はこの後 unregister される) */
    }

    netif_unregister(&s_alias);

    /* [7] 設定を元に戻す。戻し忘れると以後の tcpbench/bench が全部
     *     ゲートウェイ経路を通ることになる。 */
    self->netmask = saved_mask;
    self->gateway = saved_gw;
    self->gateway6_set = saved_gw6_set;
    for (unsigned i = 0; i < 16; i++) self->gateway6[i] = saved_gw6[i];
    netif_activate(self);

    uart_printf("routetest: %s(設定は元に戻しました)\n", ok ? "PASS" : "NG");
}

/* ---- ベンチ引数パース + サマリ表示(bench/tcpbench 共通) ---- */
#define BENCH_MAX_CHUNKS 8u
typedef struct {
    uint32_t chunk;       /* 1 コマンドあたりの転送バイト数 */
    int      is_read;     /* 1=read、0=write */
    uint64_t bytes;       /* 転送できた総バイト数 */
    uint32_t count;       /* 完了コマンド数 */
    uint32_t elapsed_ms;  /* 実測時間(0 なら測定失敗) */
} bench_res_t;
typedef struct {
    uint32_t chunks[BENCH_MAX_CHUNKS];
    unsigned nchunks;
    int      do_r, do_w;
    uint32_t qd;
    uint8_t  hdgst, ddgst;  /* NVMe/TCP のみ。RDMA には digest の概念が無い */
    uint8_t  ipv6;          /* NVMe/TCP のみ。1=対向のリンクローカルへ IPv6 で繋ぐ */
    uint8_t  tls;           /* NVMe/TCP のみ。1=TLS 1.3 で繋ぐ(鍵は `nvmetls`)*/
    uint32_t runtime_ms;    /* 1 条件あたりの測定時間。`t<秒>` で上書きできる */
    uint8_t  twoport;       /* 1=2 ポート(PF0 をコア 0、PF1 をコア 1 で同時に回す。qd はポートごと)*/
    uint8_t  mc;            /* 1 ポートあたりの接続の数(`x<N>`、0 = 使わない)。接続ごとに専用のコアで回す */
} bench_plan_t;

/*=================================================================
 * ベンチ引数 "[KB[,KB...]] [r|w|rw] [qd] [hdgst] [ddgst] [ipv6]" を解析する。
 * 省略時は 8/64/256KB・read+write・qd=8・digest 無効。hdgst/ddgst は
 * 位置ではなくキーワードで判定するので、qd の有無に関わらず書ける
 * (NVMe/TCP 専用。RDMA トランスポートには digest の概念が無い)。
 *
 * 引数:
 *   args - 引数文字列(破壊される)
 *   pl   - 解析結果の格納先
 * コール元:
 *   shell_tcpbench(), shell_rdmabench()
 * ===============================================================*/
static void bench_plan_parse(char *args, bench_plan_t *pl)
{
    char *tok[10];
    unsigned nt = shell_tokenize(args, tok, 10);
    pl->qd = 8u; pl->do_r = 1; pl->do_w = 1;
    pl->hdgst = 0; pl->ddgst = 0; pl->ipv6 = 0; pl->tls = 0; pl->twoport = 0; pl->mc = 0;
    pl->runtime_ms = 3000u;

    /* 先に digest キーワードを抜き取り、残りを従来通り位置引数として扱う。 */
    unsigned kept = 0;
    for (unsigned i = 0; i < nt; i++) {
        if (strcmp(tok[i], "hdgst") == 0)  { pl->hdgst = 1; continue; }
        if (strcmp(tok[i], "ddgst") == 0)  { pl->ddgst = 1; continue; }
        if (strcmp(tok[i], "digest") == 0) { pl->hdgst = 1; pl->ddgst = 1; continue; }
        if (strcmp(tok[i], "ipv6") == 0)   { pl->ipv6 = 1; continue; }
        if (strcmp(tok[i], "ipv4") == 0)   { pl->ipv6 = 0; continue; }
        if (strcmp(tok[i], "tls") == 0)    { pl->tls = 1; continue; }
        if (strcmp(tok[i], "2port") == 0)  { pl->twoport = 1; continue; }
        /* `x<N>` -- 1 ポートあたり N 本の接続(接続ごとに専用のコア)。 */
        if (tok[i][0] == 'x' && tok[i][1] >= '1' && tok[i][1] <= '9' && tok[i][2] == '\0') {
            pl->mc = (uint8_t)(tok[i][1] - '0');
            continue;
        }
        /* `t<秒>` -- 1 条件あたりの測定時間。**Linux 側(fio / spdk_nvme_perf)と
         * 同じ秒数で測るために要る**。位置引数と紛れないようキーワードにする。 */
        if (tok[i][0] == 't' && tok[i][1] >= '0' && tok[i][1] <= '9') {
            uint32_t sec = (uint32_t)atoi(tok[i] + 1);
            if (sec) pl->runtime_ms = sec * 1000u;
            continue;
        }
        tok[kept++] = tok[i];
    }
    nt = kept;

    if (nt == 0) {
        pl->chunks[0] = 8192u; pl->chunks[1] = 65536u; pl->chunks[2] = 262144u; pl->nchunks = 3;
    } else {
        /* tok[0] = カンマ区切りのKBリスト。atoi は ',' で止まるので順に読む。 */
        pl->nchunks = 0;
        char *p = tok[0];
        while (*p && pl->nchunks < BENCH_MAX_CHUNKS) {
            uint32_t v = (uint32_t)atoi(p);
            /* 数字の直後の `b`/`B` は **バイト指定**(既定は KB)。
             * 512 バイト = 1 LBA を測れるようにするために足した。
             * KB 単位だけだと最小が 1KB で、**1 コマンドあたりのコストが
             * いちばん効く条件を測れない**。 */
            const char *q = p;
            while (*q >= '0' && *q <= '9') q++;
            int is_bytes = (*q == 'b' || *q == 'B');
            if (is_bytes) pl->chunks[pl->nchunks++] = v ? v : 512u;
            else          pl->chunks[pl->nchunks++] = (v ? v : 64u) * 1024u;
            while (*p && *p != ',') p++;
            if (*p == ',') p++;
        }
        if (pl->nchunks == 0) { pl->chunks[0] = 65536u; pl->nchunks = 1; }
    }
    if (nt >= 2) {
        if (tok[1][0] == 'r' && tok[1][1] == 0) pl->do_w = 0;
        else if (tok[1][0] == 'w' && tok[1][1] == 0) pl->do_r = 0;
        /* "rw" その他は read+write 両方 */
    }
    if (nt >= 3) { uint32_t q = (uint32_t)atoi(tok[2]); if (q) pl->qd = q; }
}

/*=================================================================
 * 符号なし 10 進を文字列にする。
 *
 * 引数:
 *   v   - 変換する値
 *   out - 出力先(NUL 終端する)
 *   cap - out のバイト数
 * 戻り値:
 *   書き込んだ文字数(NUL を除く)
 * コール元:
 *   bench_summary()
 * ===============================================================*/
static unsigned bench_u32_str(uint32_t v, char *out, unsigned cap)
{
    char rev[12];
    unsigned n = 0;
    if (v == 0u) rev[n++] = '0';
    while (v > 0u && n < sizeof(rev)) { rev[n++] = (char)('0' + (v % 10u)); v /= 10u; }
    unsigned o = 0;
    while (n > 0u && o + 1u < cap) out[o++] = rev[--n];
    out[o] = 0;
    return o;
}

/*=================================================================
 * 100 倍固定小数点値を "整数部.小数2桁" の文字列にする。uart_printf は
 * %f を持たないため、右詰めの数値列は一度文字列へ組み立ててから %s で出す。
 *
 * 引数:
 *   x100 - 実値の 100 倍
 *   out  - 出力先(NUL 終端する)
 *   cap  - out のバイト数
 * 戻り値:
 *   書き込んだ文字数(NUL を除く)
 * コール元:
 *   bench_lat_str(), bench_summary()
 * ===============================================================*/
static unsigned bench_fx2_str(uint64_t x100, char *out, unsigned cap)
{
    char rev[24];
    unsigned n = 0;
    uint64_t ip = x100 / 100ull;
    unsigned fp = (unsigned)(x100 % 100ull);
    if (ip == 0ull) rev[n++] = '0';
    while (ip > 0ull && n < sizeof(rev)) { rev[n++] = (char)('0' + (unsigned)(ip % 10ull)); ip /= 10ull; }
    unsigned o = 0;
    while (n > 0u && o + 4u < cap) out[o++] = rev[--n];
    if (o + 3u < cap) {
        out[o++] = '.';
        out[o++] = (char)('0' + fp / 10u);
        out[o++] = (char)('0' + fp % 10u);
    }
    out[o] = 0;
    return o;
}

/*=================================================================
 * 平均レイテンシ(ns)を linux_loopback.sh と同じ "N.NN us" / "N.NN ms"
 * 表記にする(1ms 以上なら ms)。
 *
 * 引数:
 *   ns  - 平均レイテンシ(ナノ秒)
 *   out - 出力先(NUL 終端する)
 *   cap - out のバイト数
 * コール元:
 *   bench_summary()
 * ===============================================================*/
static void bench_lat_str(uint64_t ns, char *out, unsigned cap)
{
    const char *unit;
    unsigned o;
    if (ns >= 1000000ull) { o = bench_fx2_str(ns / 10000ull, out, cap); unit = " ms"; }
    else                  { o = bench_fx2_str(ns / 10ull,    out, cap); unit = " us"; }
    for (unsigned i = 0; unit[i] && o + 1u < cap; i++) out[o++] = unit[i];
    out[o] = 0;
}

/*=================================================================
 * ベンチ結果を linux_loopback.sh と同じ書式の表で表示する
 * (rw / bs / qd / MiB/s / IOPS / avg latency)。行の並びも同じで、
 * write を全 chunk 分並べたあとに read を並べる。avg latency は、
 * このベンチが qd 本を常時 outstanding に保つ設計であることから
 * Little の法則(平均レイテンシ = qd / IOPS)で求めている。
 *
 * 引数:
 *   transport  - トランスポート名("tcp" / "rocev2")
 *   qd         - queue depth
 *   runtime_ms - 1 条件あたりの測定時間
 *   r          - 測定結果の配列
 *   n          - その件数
 * コール元:
 *   shell_tcpbench(), shell_rdmabench()
 * ===============================================================*/
static void bench_summary(const char *transport, uint32_t qd, uint32_t runtime_ms,
                          const bench_res_t *r, unsigned n)
{
    uart_printf("\nスタック: vfio_nvme / トランスポート: %s / qd=%u / runtime=%us\n\n",
                transport, qd, runtime_ms / 1000u);
    uart_printf("%-10s %-8s %-6s %12s %12s %14s\n",
                "rw", "bs", "qd", "MiB/s", "IOPS", "avg latency");
    uart_printf("%-10s %-8s %-6s %12s %12s %14s\n",
                "----------", "--------", "------", "------------", "------------", "--------------");

    for (int pass = 0; pass < 2; pass++) {   /* 0=write を先に、1=read を後に */
        for (unsigned i = 0; i < n; i++) {
            if (r[i].is_read != pass) continue;

            char bs[16], mib[24], iops[24], lat[24];
            unsigned o;
            if (r[i].chunk < 1024u) {   /* 1KB 未満はバイトで表示する */
                o = bench_u32_str(r[i].chunk, bs, sizeof(bs));
                if (o + 1u < sizeof(bs)) bs[o++] = 'b';
            } else {
                o = bench_u32_str(r[i].chunk / 1024u, bs, sizeof(bs));
                if (o + 1u < sizeof(bs)) bs[o++] = 'k';
            }
            bs[o] = 0;

            const char *rw = r[i].is_read ? "read" : "write";
            uint32_t el = r[i].elapsed_ms;
            if (el == 0u || r[i].count == 0u) {
                uart_printf("%-10s %-8s %-6u %12s %12s %14s\n", rw, bs, qd, "-", "-", "-");
                continue;
            }
            bench_fx2_str((r[i].bytes * 100000ull) / ((uint64_t)el * 1048576ull), mib, sizeof(mib));
            bench_fx2_str(((uint64_t)r[i].count * 100000ull) / (uint64_t)el, iops, sizeof(iops));
            bench_lat_str(((uint64_t)qd * (uint64_t)el * 1000000ull) / (uint64_t)r[i].count,
                          lat, sizeof(lat));
            uart_printf("%-10s %-8s %-6u %12s %12s %14s\n", rw, bs, qd, mib, iops, lat);
        }
    }
}

/*=================================================================
 * NVMe/TCP を 1 条件だけ 3 秒間回してスループットを測る。
 *
 * 引数:
 *   chunk   - 1 コマンドあたりの転送バイト数
 *   is_read - 1=read、0=write
 *   out     - 測定結果の格納先
 * コール元:
 *   shell_tcpbench()
 * ===============================================================*/
static void tcp_measure(uint32_t chunk, int is_read, uint32_t runtime_ms, bench_res_t *out)
{
    uint32_t nlb = chunk / s_nvme_ctx.lba_size;
    uint32_t cnt = 0, el = 0; uint64_t by = 0;
    if (is_read) nvme_read_pipelined_run(&s_nvme_ctx, 1u, 0u, s_nvmetcp_buf, nlb, runtime_ms, &cnt, &by, &el);
    else         nvme_write_pipelined_run(&s_nvme_ctx, 1u, 0u, s_nvmetcp_buf, nlb, runtime_ms, &cnt, &by, &el);
    uart_printf("[tcp] chunk=%u %s: %u 回, %u ms\n", chunk, is_read ? "read " : "write", cnt, el);
    out->chunk      = chunk;
    out->is_read    = is_read;
    out->bytes      = by;
    out->count      = cnt;
    out->elapsed_ms = el;
}

/* 2 ポートの測定で、PF1 側をコア 1 で回すための引数。 */
typedef struct {
    uint32_t nlb, runtime_ms;
    int      is_read;
    uint32_t cnt, el;
    uint64_t by;
} shell_tcp2_run_t;

static void shell_tcp2_run_fn(void *arg)
{
    shell_tcp2_run_t *r = (shell_tcp2_run_t *)arg;
    if (r->is_read) nvme_read_pipelined_run(&s_nvme_ctx2, 1u, 0u, s_nvmetcp_buf2, r->nlb, r->runtime_ms,
                                            &r->cnt, &r->by, &r->el);
    else            nvme_write_pipelined_run(&s_nvme_ctx2, 1u, 0u, s_nvmetcp_buf2, r->nlb, r->runtime_ms,
                                             &r->cnt, &r->by, &r->el);
}

/*=================================================================
 * 2 ポートで 1 条件を測る。PF1 側をコア 1 のジョブとして始めてから、PF0 側をこのコア(コア 0)で回し、
 * 両方の完了数・バイト数を足す。経過時間は長いほうを採る。
 * ===============================================================*/
static void tcp_measure2(uint32_t chunk, int is_read, uint32_t runtime_ms, bench_res_t *out)
{
    shell_tcp2_run_t r1 = { chunk / s_nvme_ctx2.lba_size, runtime_ms, is_read, 0, 0, 0 };
    shell_oncore_t o;
    int started = (shell_oncore_start(&o, 1u, shell_tcp2_run_fn, &r1) == 0);
    uint32_t nlb = chunk / s_nvme_ctx.lba_size;
    uint32_t cnt = 0, el = 0; uint64_t by = 0;
    if (is_read) nvme_read_pipelined_run(&s_nvme_ctx, 1u, 0u, s_nvmetcp_buf, nlb, runtime_ms, &cnt, &by, &el);
    else         nvme_write_pipelined_run(&s_nvme_ctx, 1u, 0u, s_nvmetcp_buf, nlb, runtime_ms, &cnt, &by, &el);
    if (started) shell_oncore_wait(&o);
    uart_printf("[tcp] chunk=%u %s: PF0 %u 回 %u ms / PF1 %u 回 %u ms\n", chunk, is_read ? "read " : "write",
                cnt, el, r1.cnt, r1.el);
    out->chunk      = chunk;
    out->is_read    = is_read;
    out->bytes      = by + r1.by;
    out->count      = cnt + r1.cnt;
    out->elapsed_ms = (el > r1.el) ? el : r1.el;
    if (el == 0u || r1.el == 0u) out->elapsed_ms = 0u;  /* 片方が失敗したら測定失敗 */
}

/* ---- 1 ポートに複数の接続(`tcpbench .. x<N>`)----
 * **接続 s は専用のコア s+1 で張り、そのコアで回す。** RSS(`netmt`)で受信をコア 1..S に散らし、
 * 各接続の送信元ポートは受信が自分のコアに来るものを選ぶ(tcp_connect_begin_addr())。
 * 2 ポートのときは接続を PF0 / PF1 に交互に割り当てる。NVMe としては接続ごとに別のコントローラ
 * (admin 1 本 + IO キュー 1 本)を張る。コアごとの作業領域(nvme.c / nvme_tcp.c)は 1 コア 1 接続で使う。 */
#define SHELL_MC_MAX 8u
static void shell_iscsi_mc_close(const char *reason);   /* iSCSI の x<N>(後ろで定義)*/
static nvme_ctx_t s_mc_ctx[SHELL_MC_MAX];
static uint8_t    s_mc_buf[SHELL_MC_MAX][262144] __attribute__((aligned(4096)));
static unsigned   s_mc_n;          /* 張っている接続の数(0 = 張っていない)*/
static uint8_t    s_mc_twoport, s_mc_hdgst, s_mc_ddgst, s_mc_tls;

static void shell_mc_close_fn(void *arg)
{
    nvme_ctx_t *c = (nvme_ctx_t *)arg;
    nvme_tcp_close(&c->io);
    nvme_tcp_close(&c->admin);
    uint64_t t0 = timer_now();
    while (!timeout_ms(t0, 300u)) net_poll_all_and_dispatch();
}

/* 複数接続のセッションを閉じ、受信の分散を 1 コアに戻す(ほかのベンチはコア 0 / コア 1 で受ける前提のため)。 */
static void shell_mc_close(const char *reason)
{
    if (s_mc_n == 0u) return;
    if (reason) uart_printf("tcpbench: %s\n", reason);
    for (unsigned i = 0; i < s_mc_n; i++) {
        shell_oncore_t o;
        if (shell_oncore_start(&o, i + 1u, shell_mc_close_fn, &s_mc_ctx[i]) == 0) shell_oncore_wait(&o);
        s_mc_ctx[i].io_connected = 0;
    }
    s_mc_n = 0;
    if (mlx5_net_set_rss(1u) == 0) g_net_mt_cores = 1u;
}

static int shell_ensure_tcp_mc(const bench_plan_t *pl)
{
    unsigned nports = pl->twoport ? 2u : 1u;
    unsigned want = (unsigned)pl->mc * nports;
    if (want < 2u || want > SHELL_MC_MAX || want > SMP_MAX_CORES - 1u) {
        uart_printf("tcpbench: 接続は合計 2〜%u 本(x<N> x ポート数)\n", (unsigned)SHELL_MC_MAX);
        return -1;
    }
    if (!s_tcp_remote.enabled || (pl->twoport && !s_tcp_remote2.enabled)) {
        uart_printf("tcpbench: x<N> には先に `tcptarget <ip> ..`(2port なら `tcptarget pf1 ..` も)で相手を指定すること\n");
        return -1;
    }
    if (pl->ipv6) { uart_printf("tcpbench: x<N> は IPv4 だけ\n"); return -1; }
    if (s_mc_n == want && s_mc_twoport == pl->twoport && s_mc_hdgst == pl->hdgst &&
        s_mc_ddgst == pl->ddgst && s_mc_tls == pl->tls) return 0;
    shell_mc_close("接続の数か設定が変わったので張り直します");
    shell_iscsi_mc_close("NVMe/TCP の x<N> のために閉じます");
    /* ほかの経路のセッション(コア 0 / コア 1)は受信を RSS に切り替えると動かなくなるので閉じる。 */
    shell_tcp_session_close("x<N> のために閉じます");
    if (pl->tls && !nvme_tls_client_enabled()) {
        uart_printf("tcpbench: tls には先に `nvmetls <NVMeTLSkey-1:..>` で鍵を入れること\n");
        return -1;
    }
    netif_t *ctx0 = netif_find("mlx5-pf0");
    netif_t *ctx1 = netif_find("mlx5-pf1");
    if (!ctx0 || (pl->twoport && !ctx1)) { uart_printf("netif 未登録\n"); return -1; }
    if (smp_boot_cores_upto(want) != 0) { uart_printf("tcpbench: コア 1..%u を起こせない\n", want); return -1; }
    if (mlx5_net_set_rss(want) != 0) { uart_printf("tcpbench: RSS の切り替えに失敗\n"); return -1; }
    g_net_mt_cores = want;
    netif_activate(ctx0);
    for (unsigned i = 0; i < want; i++) {
        unsigned pf = pl->twoport ? (i & 1u) : 0u;
        const shell_tcp_remote_t *r = pf ? &s_tcp_remote2 : &s_tcp_remote;
        nvme_ctx_t *c = &s_mc_ctx[i];
        c->req_hdgst = pl->hdgst; c->req_ddgst = pl->ddgst; c->req_tls = pl->tls;
        netaddr_t target = netaddr_v4(r->ip);
        if (nvme_connect_job_start_on(c, &target, r->port, r->subnqn, pf ? ctx1 : ctx0, (int)(i + 1u)) != 0) {
            s_mc_n = i; shell_mc_close(NULL); return -1;
        }
        uint64_t t = timer_now();
        while (c->busy) {
            job_scheduler_tick();
            net_poll_all_and_dispatch();
            if (timeout_ms(t, 15000u)) break;
        }
        if (c->busy || !c->io_connected) {
            uart_printf("tcpbench: 接続 %u(PF%u、コア %u)に失敗した\n", i, pf, i + 1u);
            s_mc_n = i; shell_mc_close(NULL); return -1;
        }
        uart_printf("tcpbench: 接続 %u 完了(PF%u、コア %u、lba_size=%u%s)\n", i, pf, i + 1u, c->lba_size,
                    pl->tls ? "、TLS 1.3" : "");
    }
    s_mc_n = want; s_mc_twoport = pl->twoport; s_mc_hdgst = pl->hdgst; s_mc_ddgst = pl->ddgst; s_mc_tls = pl->tls;
    return 0;
}

typedef struct {
    nvme_ctx_t *ctx; uint8_t *buf;
    uint32_t nlb, runtime_ms; int is_read;
    uint32_t cnt, el; uint64_t by;
} shell_mc_run_t;

static void shell_mc_run_fn(void *arg)
{
    shell_mc_run_t *r = (shell_mc_run_t *)arg;
    if (r->is_read) nvme_read_pipelined_run(r->ctx, 1u, 0u, r->buf, r->nlb, r->runtime_ms, &r->cnt, &r->by, &r->el);
    else            nvme_write_pipelined_run(r->ctx, 1u, 0u, r->buf, r->nlb, r->runtime_ms, &r->cnt, &r->by, &r->el);
}

/* 全接続を同時に回し、完了数とバイト数を足す。経過時間は最も長いもの。1 本でも失敗したら測定失敗。 */
static void tcp_measure_mc(uint32_t chunk, int is_read, uint32_t runtime_ms, bench_res_t *out)
{
    shell_mc_run_t r[SHELL_MC_MAX];
    shell_oncore_t o[SHELL_MC_MAX];
    int started[SHELL_MC_MAX];
    for (unsigned i = 0; i < s_mc_n; i++) {
        r[i] = (shell_mc_run_t){ &s_mc_ctx[i], s_mc_buf[i], chunk / s_mc_ctx[i].lba_size, runtime_ms, is_read, 0, 0, 0 };
        started[i] = (shell_oncore_start(&o[i], i + 1u, shell_mc_run_fn, &r[i]) == 0);
    }
    uint64_t by = 0; uint32_t cnt = 0, el = 0; int fail = 0;
    for (unsigned i = 0; i < s_mc_n; i++) {
        /* **待つ間は眠る。** RSS の間、コア 0 は受信を持たず、回すジョブも無い。空回りすると、論理 CPU が
         * 足りずに同じ CPU へ折り返したコア(OptiPlex なら コア 4 = CPU 0)の時間を奪う。 */
        while (started[i] && !__atomic_load_n(&o[i].done, __ATOMIC_ACQUIRE)) usleep(200);
        if (!started[i]) fail = 1;
        by += r[i].by; cnt += r[i].cnt;
        if (r[i].el > el) el = r[i].el;
        if (r[i].el == 0u) fail = 1;
        uart_printf("[tcp] chunk=%u %s: 接続 %u(コア %u)%u 回 %u ms\n", chunk, is_read ? "read " : "write",
                    i, i + 1u, r[i].cnt, r[i].el);
    }
    out->chunk = chunk; out->is_read = is_read; out->bytes = by; out->count = cnt;
    out->elapsed_ms = fail ? 0u : el;
}

/*=================================================================
 * シェルの `tcpbench`。セッションを確立(既にあれば再利用)し、指定 chunk ×
 * read/write でスループットを測って表を出す。
 *
 * 引数:
 *   args - "[KB[,KB...]] [r|w|rw]"
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_tcpbench(char *args)
{
    bench_plan_t pl; bench_plan_parse(args, &pl);
    /* **同時 outstanding 数は接続とは無関係**(コマンドの出し方だけの話)なので、
     * セッションを張り直さずに変えられる。 */
    nvme_set_io_qdepth(pl.qd);
    if (pl.mc) {
        if (shell_ensure_tcp_mc(&pl) != 0) return;
        for (unsigned i = 0; i < s_mc_n; i++)
            for (unsigned k = 0; k < sizeof(s_mc_buf[i]); k++) s_mc_buf[i][k] = (uint8_t)(0x5au ^ (k * 7u));
        bench_res_t mres[2u * BENCH_MAX_CHUNKS]; unsigned mnr = 0;
        for (unsigned c = 0; c < pl.nchunks; c++) {
            if (pl.do_w) tcp_measure_mc(pl.chunks[c], 0, pl.runtime_ms, &mres[mnr++]);
            if (pl.do_r) tcp_measure_mc(pl.chunks[c], 1, pl.runtime_ms, &mres[mnr++]);
        }
        char tr[48];
        uint8_t hd = s_mc_ctx[0].io.hdgst, dd = s_mc_ctx[0].io.ddgst;
        snprintf(tr, sizeof(tr), "tcp%s%s %s x%u", (hd && dd) ? "+hdgst+ddgst" : hd ? "+hdgst" : dd ? "+ddgst" : "",
                 pl.tls ? "+tls" : "", pl.twoport ? "2port" : "1port", (unsigned)pl.mc);
        /* qd は全接続の合計(平均レイテンシ = 合計の深さ / IOPS)。 */
        bench_summary(tr, nvme_io_qdepth() * s_mc_n, pl.runtime_ms, mres, mnr);
        return;
    }
    shell_mc_close("x<N> の接続を閉じて 1 本ずつの経路に戻します");
    shell_iscsi_mc_close("iSCSI の x<N> の接続を閉じます");
    if (shell_ensure_tcp_session(pl.hdgst, pl.ddgst, pl.ipv6, pl.tls) != 0) return;
    if (pl.twoport && shell_ensure_tcp_session2(pl.hdgst, pl.ddgst, pl.tls) != 0) return;
    if (pl.hdgst != s_nvme_ctx.io.hdgst || pl.ddgst != s_nvme_ctx.io.ddgst) {
        uart_printf("[!] tcpbench: digestの合意結果が要求と異なります "
                    "(要求 hdgst=%u ddgst=%u / 合意 hdgst=%u ddgst=%u)\n",
                    pl.hdgst, pl.ddgst, s_nvme_ctx.io.hdgst, s_nvme_ctx.io.ddgst);
    }
    for (unsigned i = 0; i < sizeof(s_nvmetcp_buf); i++) s_nvmetcp_buf[i] = (uint8_t)(0x5au ^ (i * 7u));
    for (unsigned i = 0; i < sizeof(s_nvmetcp_buf2); i++) s_nvmetcp_buf2[i] = (uint8_t)(0x5au ^ (i * 7u));
    bench_res_t res[2u * BENCH_MAX_CHUNKS]; unsigned nr = 0;
    for (unsigned c = 0; c < pl.nchunks; c++) {
        if (pl.twoport) {
            if (pl.do_w) tcp_measure2(pl.chunks[c], 0, pl.runtime_ms, &res[nr++]);
            if (pl.do_r) tcp_measure2(pl.chunks[c], 1, pl.runtime_ms, &res[nr++]);
            continue;
        }
        if (pl.do_w) tcp_measure(pl.chunks[c], 0, pl.runtime_ms, &res[nr++]);
        if (pl.do_r) tcp_measure(pl.chunks[c], 1, pl.runtime_ms, &res[nr++]);
    }
    char transport[32];
    unsigned o = 0;
    const char *base = "tcp";
    while (base[o]) { transport[o] = base[o]; o++; }
    if (s_nvme_ctx.io.hdgst || s_nvme_ctx.io.ddgst) {
        const char *suffix = s_nvme_ctx.io.hdgst && s_nvme_ctx.io.ddgst ? "+hdgst+ddgst"
                            : (s_nvme_ctx.io.hdgst ? "+hdgst" : "+ddgst");
        for (unsigned k = 0; suffix[k] && o + 1u < sizeof(transport); k++) transport[o++] = suffix[k];
    }
    if (pl.twoport) {
        const char *suffix = " 2port";
        for (unsigned k = 0; suffix[k] && o + 1u < sizeof(transport); k++) transport[o++] = suffix[k];
    }
    transport[o] = 0;
    /* 2 ポートのときの qd は 2 ポートの合計(平均レイテンシ = 合計の深さ / IOPS)。 */
    bench_summary(transport, nvme_io_qdepth() * (pl.twoport ? 2u : 1u), pl.runtime_ms, res, nr);
}

/* ---- iSCSI イニシエータ(PLAN_iscsi.md 段階 D)---- */
typedef struct {
    int      set;
    uint32_t ip;
    uint16_t port;
    char     iqn[224];
} shell_iscsi_remote_t;
static shell_iscsi_remote_t s_iscsi_remote;
/* 2 ポートのイニシエータの PF1 側の相手(`iscsitarget pf1 <ip> [port] [iqn]`)。PF1 側はコア 1 で動かす。 */
static shell_iscsi_remote_t s_iscsi_remote2;

/* PF1 側の iSCSI イニシエータをコア 1 で操作するための引数。 */
typedef struct {
    int op;                  /* 0=接続、1=測定、2=閉じる、3=状態 */
    netaddr_t addr; uint16_t port; const char *iqn; int hd, dd;
    int is_read; uint32_t chunk, qd, runtime_ms;
    uint64_t bytes; uint32_t count, el, mis;
    int rc, connected;
} shell_iscsi2_t;

static void shell_iscsi2_fn(void *arg)
{
    shell_iscsi2_t *a = (shell_iscsi2_t *)arg;
    switch (a->op) {
    case 0: a->rc = iscsi_ini_connect(&a->addr, a->port, a->iqn, a->hd, a->dd); break;
    case 1: a->rc = iscsi_ini_bench(a->is_read, a->chunk, a->qd, a->runtime_ms, &a->bytes, &a->count,
                                    &a->el, &a->mis); break;
    case 2: iscsi_ini_close(); break;
    default: break;
    }
    a->connected = iscsi_ini_digest(&a->hd, &a->dd);
}

/* PF1 側の操作をコア 1 で行い、終わるまで待つ。 */
static int shell_iscsi2_call(shell_iscsi2_t *a)
{
    netif_t *pf1 = netif_find("mlx5-pf1");
    if (!pf1 || smp_boot_core1() != 0) return -1;
    netif_set_owner_core(pf1, 1u);
    shell_oncore_t o;
    if (shell_oncore_start(&o, 1u, shell_iscsi2_fn, a) != 0) return -1;
    shell_oncore_wait(&o);
    return 0;
}

/* ---- iSCSI の 1 ポートに複数の接続(`iscsibench .. x<N>`)----
 * NVMe/TCP の x<N> と同じ形: 接続 i(セッション 1 本)をコア i+1 で張って回し、受信は RSS でコア 1..N に散らす
 * (送信元ポートは受信が自分のコアに来るものを選ぶ)。2 ポートのときは PF0 / PF1 に交互。実体(iscsi_init.c)は
 * コアごとにあり、ISID も実体ごとに違う。 */
static unsigned s_imc_n;
static uint8_t  s_imc_twoport, s_imc_hd, s_imc_dd;

typedef struct {
    unsigned pf; netaddr_t addr; uint16_t port; const char *iqn; int hd, dd;
    int is_read; uint32_t chunk, qd, runtime_ms;
    uint64_t bytes; uint32_t count, el, mis;
    int op, rc;              /* op: 0=接続、1=測定、2=閉じる */
} shell_imc_t;

static void shell_imc_fn(void *arg)
{
    shell_imc_t *a = (shell_imc_t *)arg;
    switch (a->op) {
    case 0: a->rc = iscsi_ini_connect_pf(a->pf, &a->addr, a->port, a->iqn, a->hd, a->dd);
            if (a->rc == 0) iscsi_ini_digest(&a->hd, &a->dd);
            break;
    case 1: a->rc = iscsi_ini_bench(a->is_read, a->chunk, a->qd, a->runtime_ms, &a->bytes, &a->count, &a->el, &a->mis);
            break;
    default: iscsi_ini_close(); break;
    }
}

/* コア core で op を行って終わるまで待つ。待つ間は眠る(RSS の間、コア 0 は受信も回すジョブも持たない)。 */
static int shell_imc_call(unsigned core, shell_imc_t *a)
{
    shell_oncore_t o;
    if (shell_oncore_start(&o, core, shell_imc_fn, a) != 0) return -1;
    while (!__atomic_load_n(&o.done, __ATOMIC_ACQUIRE)) usleep(200);
    return 0;
}

static void shell_iscsi_mc_close(const char *reason)
{
    if (s_imc_n == 0u) return;
    if (reason) uart_printf("iscsibench: %s\n", reason);
    for (unsigned i = 0; i < s_imc_n; i++) {
        shell_imc_t a; memset(&a, 0, sizeof(a)); a.op = 2;
        shell_imc_call(i + 1u, &a);
    }
    s_imc_n = 0;
    if (mlx5_net_set_rss(1u) == 0) g_net_mt_cores = 1u;
}

static void shell_iscsitarget(char *args)
{
    while (*args == ' ') args++;
    if (strncmp(args, "pf1", 3) == 0 && (args[3] == ' ' || args[3] == 0)) {
        args += 3;
        while (*args == ' ') args++;
        shell_iscsi2_t a; memset(&a, 0, sizeof(a)); a.op = 2;
        shell_iscsi2_call(&a);
        if (*args == 0 || strncmp(args, "off", 3) == 0) {
            if (*args) s_iscsi_remote2.set = 0;
            uart_printf("iscsitarget pf1: %s\n", s_iscsi_remote2.set ? "設定あり" : "未設定");
            return;
        }
        char *tok[3];
        unsigned nt = shell_tokenize(args, tok, 3);
        unsigned o[4] = {0};
        const char *q = tok[0];
        for (unsigned i = 0; i < 4; i++) {
            while (*q >= '0' && *q <= '9') { o[i] = o[i] * 10u + (unsigned)(*q - '0'); q++; }
            if (*q == '.') q++;
        }
        s_iscsi_remote2.ip = ip_from_octets((uint8_t)o[0], (uint8_t)o[1], (uint8_t)o[2], (uint8_t)o[3]);
        s_iscsi_remote2.port = (nt >= 2 && atoi(tok[1]) > 0) ? (uint16_t)atoi(tok[1]) : 3260u;
        s_iscsi_remote2.iqn[0] = 0;
        if (nt >= 3) strncpy(s_iscsi_remote2.iqn, tok[2], sizeof(s_iscsi_remote2.iqn) - 1u);
        s_iscsi_remote2.set = 1;
        uart_printf("iscsitarget pf1: 設定した(次の iscsibench .. 2port で繋ぐ)\n");
        return;
    }
    if (*args == 0) {
        if (!s_iscsi_remote.set) { uart_printf("iscsitarget: 未設定\n"); return; }
        uart_printf("iscsitarget: %u.%u.%u.%u:%u %s\n", (unsigned)(s_iscsi_remote.ip >> 24),
                    (unsigned)((s_iscsi_remote.ip >> 16) & 0xFFu), (unsigned)((s_iscsi_remote.ip >> 8) & 0xFFu),
                    (unsigned)(s_iscsi_remote.ip & 0xFFu), s_iscsi_remote.port,
                    s_iscsi_remote.iqn[0] ? s_iscsi_remote.iqn : "(Discovery の最初)");
        iscsi_ini_status();
        return;
    }
    iscsi_ini_close();
    if (strncmp(args, "off", 3) == 0) { s_iscsi_remote.set = 0; uart_printf("iscsitarget: 解除\n"); return; }
    char *tok[3];
    unsigned nt = shell_tokenize(args, tok, 3);
    unsigned o[4] = {0};
    const char *q = tok[0];
    for (unsigned i = 0; i < 4; i++) {
        while (*q >= '0' && *q <= '9') { o[i] = o[i] * 10u + (unsigned)(*q - '0'); q++; }
        if (*q == '.') q++;
    }
    s_iscsi_remote.ip = ip_from_octets((uint8_t)o[0], (uint8_t)o[1], (uint8_t)o[2], (uint8_t)o[3]);
    s_iscsi_remote.port = (nt >= 2 && atoi(tok[1]) > 0) ? (uint16_t)atoi(tok[1]) : 3260u;
    s_iscsi_remote.iqn[0] = 0;
    if (nt >= 3) strncpy(s_iscsi_remote.iqn, tok[2], sizeof(s_iscsi_remote.iqn) - 1u);
    s_iscsi_remote.set = 1;
    uart_printf("iscsitarget: 設定した(次の iscsibench で繋ぐ)\n");
}

/* `iscsitchap` / `iscsichap` の引数: <user> <secret> [<muser> <msecret>] | off。
 * 秘密は文字列のまま使う(LIO / open-iscsi と同じ)。戻り値 1 = 設定 / 0 = 解除 / -1 = 誤り。 */
static int shell_chap_parse(char *args, iscsi_chap_cfg_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    char *tok[4];
    const unsigned nt = shell_tokenize(args, tok, 4);
    if (nt == 1 && strcmp(tok[0], "off") == 0) return 0;
    if (nt != 2 && nt != 4) return -1;
    for (unsigned i = 0; i < nt; i++)
        if (strlen(tok[i]) >= ISCSI_CHAP_NAME_MAX) return -1;
    cfg->set = 1;
    memcpy(cfg->user, tok[0], strlen(tok[0]) + 1u);
    cfg->slen = (uint32_t)strlen(tok[1]);
    memcpy(cfg->secret, tok[1], cfg->slen);
    if (nt == 4) {
        cfg->mutual = 1;
        memcpy(cfg->muser, tok[2], strlen(tok[2]) + 1u);
        cfg->mlen = (uint32_t)strlen(tok[3]);
        memcpy(cfg->msecret, tok[3], cfg->mlen);
    }
    return 1;
}

static void shell_iscsi_chap(char *args, int target)
{
    const char *name = target ? "iscsitchap" : "iscsichap";
    while (*args == ' ') args++;
    if (*args == 0) {
        if (target) iscsit_status(); else iscsi_ini_status();
        return;
    }
    iscsi_chap_cfg_t cfg;
    const int r = shell_chap_parse(args, &cfg);
    if (r < 0) { uart_printf("%s: <user> <secret> [<muser> <msecret>] | off\n", name); return; }
    /* 双方向で 2 つの秘密が同じ設定は断る(RFC 7143 12.1.3。中で理由を表示する)。 */
    int rc;
    if (target) rc = iscsit_set_chap(r ? &cfg : NULL);
    else { iscsi_ini_close(); rc = iscsi_ini_set_chap(r ? &cfg : NULL); }   /* 認証はログインで 1 回だけなので張り直させる */
    if (rc < 0) { uart_printf("%s: 設定しませんでした\n", name); return; }
    uart_printf("%s: %s\n", name, r ? (cfg.mutual ? "CHAP(双方向)" : "CHAP(片方向)") : "解除");
}

/* iSER イニシエータの接続先(`isertarget <ip> <mac> [iqn]`)。PLAN_iscsi.md 段階 I。 */
typedef struct { int set; uint32_t ip; uint8_t mac[6]; char iqn[224]; } shell_iser_remote_t;
static shell_iser_remote_t s_iser_remote_i[2];   /* [1] = 2 ポートのときの PF1 側(`isertarget pf1 ..`)*/
#define s_iser_remote (s_iser_remote_i[0])

/* PF1 側の iSER イニシエータをコア 1 で操作するための引数。 */
typedef struct {
    int op;                  /* 0=接続、1=測定、2=閉じる、3=状態 */
    int is_read; uint32_t chunk, qd, runtime_ms;
    uint64_t bytes; uint32_t count, el, mis;
    int rc, connected;
} shell_iser2_t;

static void shell_iser2_fn(void *arg)
{
    shell_iser2_t *a = (shell_iser2_t *)arg;
    const shell_iser_remote_t *r = &s_iser_remote_i[1];
    switch (a->op) {
    case 0: a->rc = iscsi_iser_connect(&s_dev1, r->ip, r->mac, r->iqn); break;
    case 1: a->rc = iscsi_iser_bench(a->is_read, a->chunk, a->qd, a->runtime_ms, &a->bytes, &a->count,
                                     &a->el, &a->mis); break;
    case 2: iscsi_iser_close(); break;
    default: break;
    }
    a->connected = iscsi_iser_connected();
}

static int shell_iser2_call(shell_iser2_t *a)
{
    if (smp_boot_core1() != 0) return -1;
    shell_oncore_t o;
    if (shell_oncore_start(&o, 1u, shell_iser2_fn, a) != 0) return -1;
    shell_oncore_wait(&o);
    return 0;
}

static void shell_isertarget(char *args)
{
    while (*args == ' ') args++;
    unsigned inst = 0;
    if (strncmp(args, "pf1", 3) == 0 && (args[3] == ' ' || args[3] == 0)) {
        inst = 1; args += 3;
        while (*args == ' ') args++;
    }
    shell_iser_remote_t *rr = &s_iser_remote_i[inst];
    if (*args == 0) { if (inst) uart_printf("isertarget pf1: %s\n", rr->set ? "設定あり" : "未設定"); else iscsi_iser_status(); return; }
    if (inst) { shell_iser2_t a; memset(&a, 0, sizeof(a)); a.op = 2; shell_iser2_call(&a); }
    else iscsi_iser_close();
    if (strncmp(args, "off", 3) == 0) { rr->set = 0; uart_printf("isertarget: 解除\n"); return; }
    char *tok[3];
    const unsigned nt = shell_tokenize(args, tok, 3);
    if (nt < 2) { uart_printf("isertarget: <ip> <相手の MAC> [iqn]\n"); return; }
    unsigned o[4] = {0};
    const char *q = tok[0];
    for (unsigned i = 0; i < 4; i++) {
        while (*q >= '0' && *q <= '9') { o[i] = o[i] * 10u + (unsigned)(*q - '0'); q++; }
        if (*q == '.') q++;
    }
    rr->ip = ip_from_octets((uint8_t)o[0], (uint8_t)o[1], (uint8_t)o[2], (uint8_t)o[3]);
    q = tok[1];
    for (unsigned i = 0; i < 6; i++) {
        unsigned v = 0;
        for (unsigned k = 0; k < 2; k++) {
            const char ch = *q;
            const int d = (ch >= '0' && ch <= '9') ? ch - '0' : (ch >= 'a' && ch <= 'f') ? ch - 'a' + 10
                        : (ch >= 'A' && ch <= 'F') ? ch - 'A' + 10 : -1;
            if (d < 0) break;
            v = (v << 4) | (unsigned)d;
            q++;
        }
        rr->mac[i] = (uint8_t)v;
        if (*q == ':' || *q == '-') q++;
    }
    const char *iqn = nt >= 3 ? tok[2] : "iqn.2026-10.local.precision:ram0";
    const size_t l = strlen(iqn) < sizeof(rr->iqn) - 1u ? strlen(iqn) : sizeof(rr->iqn) - 1u;
    memcpy(rr->iqn, iqn, l);
    rr->iqn[l] = 0;
    rr->set = 1;
    uart_printf("isertarget: 設定した(次の iserbench で繋ぐ)\n");
}

/* ---- iSER の 1 ポートに複数の接続(`iserbench .. x<N>`)----
 * 接続 i をコア i+1 で張って回す(RDMA なので RSS は使わない)。2 ポートのときは PF0 / PF1 に交互。
 * **GSI は 1 ポートに 1 本**なので、同じ PF の 2 本目以降は 1 本目の GSI を借り、接続は 1 本ずつ張る。
 * 閉じるときは借りている側から(1 本目が GSI を壊すため)。 */
static unsigned s_xmc_n;
static uint8_t  s_xmc_twoport;

typedef struct {
    unsigned pf, slot; int gsi_core;
    int is_read; uint32_t chunk, qd, runtime_ms;
    uint64_t bytes; uint32_t count, el, mis;
    int op, rc;              /* op: 0=接続、1=測定、2=閉じる */
} shell_xmc_t;

static void shell_xmc_fn(void *arg)
{
    shell_xmc_t *a = (shell_xmc_t *)arg;
    const shell_iser_remote_t *r = &s_iser_remote_i[a->pf];
    switch (a->op) {
    case 0: a->rc = iscsi_iser_connect_ex(a->pf ? &s_dev1 : &s_dev0, a->pf, a->slot, a->gsi_core, r->ip, r->mac, r->iqn);
            break;
    case 1: a->rc = iscsi_iser_bench(a->is_read, a->chunk, a->qd, a->runtime_ms, &a->bytes, &a->count, &a->el, &a->mis);
            break;
    default: iscsi_iser_close(); break;
    }
}

static int shell_xmc_call(unsigned core, shell_xmc_t *a)
{
    shell_oncore_t o;
    if (shell_oncore_start(&o, core, shell_xmc_fn, a) != 0) return -1;
    while (!__atomic_load_n(&o.done, __ATOMIC_ACQUIRE)) usleep(200);
    return 0;
}

static void shell_iser_mc_close(const char *reason)
{
    if (s_xmc_n == 0u) return;
    if (reason) uart_printf("iserbench: %s\n", reason);
    for (unsigned i = s_xmc_n; i-- > 0; ) {
        shell_xmc_t a; memset(&a, 0, sizeof(a)); a.op = 2;
        shell_xmc_call(i + 1u, &a);
    }
    s_xmc_n = 0;
}

static int shell_ensure_iser_mc(const bench_plan_t *pl)
{
    unsigned want = (unsigned)pl->mc * (pl->twoport ? 2u : 1u);
    if (want < 2u || want > SHELL_MC_MAX || want > SMP_MAX_CORES - 1u) {
        uart_printf("iserbench: 接続は合計 2〜%u 本(x<N> x ポート数)\n", (unsigned)SHELL_MC_MAX);
        return -1;
    }
    if (pl->twoport && !s_iser_remote_i[1].set) {
        uart_printf("iserbench: 2port には先に isertarget pf1 <ip> <mac> [iqn]\n");
        return -1;
    }
    if (s_xmc_n == want && s_xmc_twoport == pl->twoport) return 0;
    shell_iser_mc_close("接続の数が変わったので張り直します");
    /* 1 本ずつの経路のセッション(コア 0 / コア 1)は GSI を持っているので先に閉じる。 */
    iscsi_iser_close();
    { shell_iser2_t a; memset(&a, 0, sizeof(a)); a.op = 2; shell_iser2_call(&a); }
    if (smp_boot_cores_upto(want) != 0) { uart_printf("iserbench: コア 1..%u を起こせない\n", want); return -1; }
    for (unsigned i = 0; i < want; i++) {
        shell_xmc_t a; memset(&a, 0, sizeof(a));
        a.op = 0;
        a.pf = pl->twoport ? (i & 1u) : 0u;
        a.slot = pl->twoport ? (i >> 1) : i;
        a.gsi_core = a.slot ? (int)((pl->twoport ? a.pf : 0u) + 1u) : -1;
        if (shell_xmc_call(i + 1u, &a) != 0 || a.rc < 0) {
            uart_printf("iserbench: 接続 %u(PF%u、コア %u)に失敗した\n", i, a.pf, i + 1u);
            s_xmc_n = i; shell_iser_mc_close(NULL); return -1;
        }
        uart_printf("iserbench: 接続 %u 完了(PF%u、コア %u)\n", i, a.pf, i + 1u);
    }
    s_xmc_n = want; s_xmc_twoport = pl->twoport;
    return 0;
}

static void iser_measure_mc(uint32_t chunk, int is_read, uint32_t qd, uint32_t runtime_ms, bench_res_t *out)
{
    shell_xmc_t a[SHELL_MC_MAX];
    shell_oncore_t o[SHELL_MC_MAX];
    int started[SHELL_MC_MAX];
    for (unsigned i = 0; i < s_xmc_n; i++) {
        memset(&a[i], 0, sizeof(a[i]));
        a[i].op = 1; a[i].is_read = is_read; a[i].chunk = chunk; a[i].qd = qd; a[i].runtime_ms = runtime_ms;
        started[i] = (shell_oncore_start(&o[i], i + 1u, shell_xmc_fn, &a[i]) == 0);
    }
    uint64_t by = 0; uint32_t cnt = 0, el = 0, mis = 0; int fail = 0;
    for (unsigned i = 0; i < s_xmc_n; i++) {
        while (started[i] && !__atomic_load_n(&o[i].done, __ATOMIC_ACQUIRE)) usleep(200);
        if (!started[i] || a[i].rc < 0 || a[i].el == 0u) fail = 1;
        by += a[i].bytes; cnt += a[i].count; mis += a[i].mis;
        if (a[i].el > el) el = a[i].el;
        uart_printf("[iser] chunk=%u %s: 接続 %u(コア %u)%u 回 %u ms\n", chunk, is_read ? "read " : "write",
                    i, i + 1u, a[i].count, a[i].el);
    }
    if (is_read) uart_printf("[iser] chunk=%u read : 照合の不一致 %u\n", chunk, mis);
    out->chunk = chunk; out->is_read = is_read; out->bytes = by; out->count = cnt;
    out->elapsed_ms = fail ? 0u : el;
}

static void shell_iserbench(char *args)
{
    if (!s_iser_remote.set) { uart_printf("iserbench: 先に isertarget <ip> <mac> [iqn]\n"); return; }
    bench_plan_t pl; bench_plan_parse(args, &pl);
    if (pl.mc) {
        if (shell_ensure_iser_mc(&pl) != 0) return;
        bench_res_t mres[2u * BENCH_MAX_CHUNKS]; unsigned mnr = 0;
        for (unsigned c = 0; c < pl.nchunks; c++) {
            if (pl.do_w) iser_measure_mc(pl.chunks[c], 0, pl.qd, pl.runtime_ms, &mres[mnr++]);
            if (pl.do_r) iser_measure_mc(pl.chunks[c], 1, pl.qd, pl.runtime_ms, &mres[mnr++]);
        }
        char tr[32];
        snprintf(tr, sizeof(tr), "iser %s x%u", pl.twoport ? "2port" : "1port", (unsigned)pl.mc);
        bench_summary(tr, pl.qd * s_xmc_n, pl.runtime_ms, mres, mnr);
        return;
    }
    shell_iser_mc_close("x<N> の接続を閉じて 1 本ずつの経路に戻します");
    shell_iser2_t a2; memset(&a2, 0, sizeof(a2));
    if (pl.twoport) {
        if (!s_iser_remote_i[1].set) { uart_printf("iserbench: 2port には先に isertarget pf1 <ip> <mac> [iqn]\n"); return; }
        a2.op = 3; shell_iser2_call(&a2);
        if (!a2.connected) {
            a2.op = 0;
            if (shell_iser2_call(&a2) != 0 || a2.rc < 0) { uart_printf("iserbench: PF1 側の接続に失敗\n"); return; }
            uart_printf("iserbench: PF1 側の接続完了(コア 1)\n");
        }
    }
    if (!iscsi_iser_connected() &&
        iscsi_iser_connect(&s_dev0, s_iser_remote.ip, s_iser_remote.mac, s_iser_remote.iqn) < 0) {
        uart_printf("iserbench: 接続に失敗\n");
        return;
    }
    bench_res_t res[2u * BENCH_MAX_CHUNKS]; unsigned nr = 0;
    for (unsigned c = 0; c < pl.nchunks; c++) {
        for (int is_read = 0; is_read < 2; is_read++) {
            if (!(is_read ? pl.do_r : pl.do_w)) continue;
            bench_res_t *e = &res[nr++];
            e->chunk = pl.chunks[c];
            e->is_read = is_read;
            uint32_t mis = 0;
            shell_oncore_t o2; int started = 0;
            if (pl.twoport) {
                a2.op = 1; a2.is_read = is_read; a2.chunk = pl.chunks[c]; a2.qd = pl.qd; a2.runtime_ms = pl.runtime_ms;
                a2.bytes = 0; a2.count = 0; a2.el = 0; a2.mis = 0;
                started = (shell_oncore_start(&o2, 1u, shell_iser2_fn, &a2) == 0);
            }
            if (iscsi_iser_bench(is_read, pl.chunks[c], pl.qd, pl.runtime_ms, &e->bytes, &e->count,
                                 &e->elapsed_ms, &mis) < 0) {
                e->count = 0;
                e->elapsed_ms = 0;
            }
            if (pl.twoport) {
                if (started) shell_oncore_wait(&o2);
                uart_printf("[iser] chunk=%u %s: PF0 %u 回 %u ms / PF1 %u 回 %u ms\n", pl.chunks[c],
                            is_read ? "read " : "write", e->count, e->elapsed_ms, a2.count, a2.el);
                if (!started || a2.rc < 0 || a2.el == 0u || e->elapsed_ms == 0u) { e->count = 0; e->elapsed_ms = 0; }
                else {
                    e->bytes += a2.bytes; e->count += a2.count; mis += a2.mis;
                    if (a2.el > e->elapsed_ms) e->elapsed_ms = a2.el;
                }
            }
            if (is_read)
                uart_printf("[iser] chunk=%u read : %u 回, %u ms, 照合の不一致 %u\n", pl.chunks[c], e->count,
                            e->elapsed_ms, mis);
            if (!iscsi_iser_connected()) break;
        }
    }
    bench_summary(pl.twoport ? "iser 2port" : "iser", pl.qd * (pl.twoport ? 2u : 1u), pl.runtime_ms, res, nr);
}

static void shell_iscsidiscover(void)
{
    if (!s_iscsi_remote.set) { uart_printf("iscsidiscover: 先に iscsitarget <ip>\n"); return; }
    netaddr_t a = netaddr_v4(s_iscsi_remote.ip);
    if (iscsi_ini_discover(&a, s_iscsi_remote.port, NULL, 0) < 0) uart_printf("iscsidiscover: 失敗\n");
}

/*=================================================================
 * シェルの `iscsibench`。書式は tcpbench と同じ "[KB[,KB...]] [r|w|rw] [qd] [hdgst|ddgst|digest] [t秒]"。
 * ダイジェストはログインで合意するので、指定が変われば張り直す。読み出しは抜き取りで
 * 書き込みと同じ模様かを照合する(書き込みを先に流すこと)。
 * ===============================================================*/
static int shell_ensure_iscsi_mc(const bench_plan_t *pl)
{
    unsigned want = (unsigned)pl->mc * (pl->twoport ? 2u : 1u);
    if (want < 2u || want > SHELL_MC_MAX || want > SMP_MAX_CORES - 1u) {
        uart_printf("iscsibench: 接続は合計 2〜%u 本(x<N> x ポート数)\n", (unsigned)SHELL_MC_MAX);
        return -1;
    }
    if (pl->twoport && !s_iscsi_remote2.set) {
        uart_printf("iscsibench: 2port には先に iscsitarget pf1 <ip> [port] [iqn]\n");
        return -1;
    }
    if (s_imc_n == want && s_imc_twoport == pl->twoport && s_imc_hd == pl->hdgst && s_imc_dd == pl->ddgst) return 0;
    shell_iscsi_mc_close("接続の数か設定が変わったので張り直します");
    shell_mc_close("iSCSI の x<N> のために NVMe/TCP の x<N> を閉じます");
    /* 1 本ずつの経路のセッション(コア 0 / コア 1)は、受信を RSS に切り替えると動かなくなるので閉じる。 */
    iscsi_ini_close();
    { shell_iscsi2_t a; memset(&a, 0, sizeof(a)); a.op = 2; shell_iscsi2_call(&a); }
    shell_tcp_session_close("iSCSI の x<N> のために閉じます");
    if (smp_boot_cores_upto(want) != 0) { uart_printf("iscsibench: コア 1..%u を起こせない\n", want); return -1; }
    if (mlx5_net_set_rss(want) != 0) { uart_printf("iscsibench: RSS の切り替えに失敗\n"); return -1; }
    g_net_mt_cores = want;
    for (unsigned i = 0; i < want; i++) {
        shell_imc_t a; memset(&a, 0, sizeof(a));
        a.op = 0;
        a.pf = pl->twoport ? (i & 1u) : 0u;
        const shell_iscsi_remote_t *r = a.pf ? &s_iscsi_remote2 : &s_iscsi_remote;
        a.addr = netaddr_v4(r->ip); a.port = r->port; a.iqn = r->iqn; a.hd = pl->hdgst; a.dd = pl->ddgst;
        if (shell_imc_call(i + 1u, &a) != 0 || a.rc < 0) {
            uart_printf("iscsibench: 接続 %u(PF%u、コア %u)に失敗した\n", i, a.pf, i + 1u);
            s_imc_n = i; shell_iscsi_mc_close(NULL); return -1;
        }
        if (a.hd != pl->hdgst || a.dd != pl->ddgst)
            uart_printf("[!] iscsibench: 接続 %u のダイジェストの合意が要求と違う(要求 %u/%u、合意 %u/%u)\n",
                        i, pl->hdgst, pl->ddgst, a.hd, a.dd);
        uart_printf("iscsibench: 接続 %u 完了(PF%u、コア %u)\n", i, a.pf, i + 1u);
    }
    s_imc_n = want; s_imc_twoport = pl->twoport; s_imc_hd = pl->hdgst; s_imc_dd = pl->ddgst;
    return 0;
}

/* 全接続を同時に回し、完了数とバイト数を足す。経過時間は最も長いもの。1 本でも失敗したら測定失敗。 */
static void iscsi_measure_mc(uint32_t chunk, int is_read, uint32_t qd, uint32_t runtime_ms, bench_res_t *out)
{
    shell_imc_t a[SHELL_MC_MAX];
    shell_oncore_t o[SHELL_MC_MAX];
    int started[SHELL_MC_MAX];
    for (unsigned i = 0; i < s_imc_n; i++) {
        memset(&a[i], 0, sizeof(a[i]));
        a[i].op = 1; a[i].is_read = is_read; a[i].chunk = chunk; a[i].qd = qd; a[i].runtime_ms = runtime_ms;
        started[i] = (shell_oncore_start(&o[i], i + 1u, shell_imc_fn, &a[i]) == 0);
    }
    uint64_t by = 0; uint32_t cnt = 0, el = 0, mis = 0; int fail = 0;
    for (unsigned i = 0; i < s_imc_n; i++) {
        while (started[i] && !__atomic_load_n(&o[i].done, __ATOMIC_ACQUIRE)) usleep(200);
        if (!started[i] || a[i].rc < 0 || a[i].el == 0u) fail = 1;
        by += a[i].bytes; cnt += a[i].count; mis += a[i].mis;
        if (a[i].el > el) el = a[i].el;
        uart_printf("[iscsi] chunk=%u %s: 接続 %u(コア %u)%u 回 %u ms\n", chunk, is_read ? "read " : "write",
                    i, i + 1u, a[i].count, a[i].el);
    }
    if (is_read) uart_printf("[iscsi] chunk=%u read : 照合の不一致 %u\n", chunk, mis);
    out->chunk = chunk; out->is_read = is_read; out->bytes = by; out->count = cnt;
    out->elapsed_ms = fail ? 0u : el;
}

static void shell_iscsibench(char *args)
{
    if (!s_iscsi_remote.set) { uart_printf("iscsibench: 先に iscsitarget <ip> [port] [iqn]\n"); return; }
    bench_plan_t pl; bench_plan_parse(args, &pl);
    if (pl.mc) {
        if (shell_ensure_iscsi_mc(&pl) != 0) return;
        bench_res_t mres[2u * BENCH_MAX_CHUNKS]; unsigned mnr = 0;
        for (unsigned c = 0; c < pl.nchunks; c++) {
            if (pl.do_w) iscsi_measure_mc(pl.chunks[c], 0, pl.qd, pl.runtime_ms, &mres[mnr++]);
            if (pl.do_r) iscsi_measure_mc(pl.chunks[c], 1, pl.qd, pl.runtime_ms, &mres[mnr++]);
        }
        char tr[48];
        snprintf(tr, sizeof(tr), "iscsi%s %s x%u",
                 (s_imc_hd && s_imc_dd) ? "+hdgst+ddgst" : s_imc_hd ? "+hdgst" : s_imc_dd ? "+ddgst" : "",
                 pl.twoport ? "2port" : "1port", (unsigned)pl.mc);
        bench_summary(tr, pl.qd * s_imc_n, pl.runtime_ms, mres, mnr);
        return;
    }
    shell_iscsi_mc_close("x<N> の接続を閉じて 1 本ずつの経路に戻します");
    shell_mc_close("NVMe/TCP の x<N> の接続を閉じます");
    shell_iscsi2_t a2; memset(&a2, 0, sizeof(a2));
    if (pl.twoport) {
        if (!s_iscsi_remote2.set) { uart_printf("iscsibench: 2port には先に iscsitarget pf1 <ip> [port] [iqn]\n"); return; }
        a2.op = 3; shell_iscsi2_call(&a2);
        if (a2.connected && (a2.hd != pl.hdgst || a2.dd != pl.ddgst)) { a2.op = 2; shell_iscsi2_call(&a2); a2.connected = 0; }
        if (!a2.connected) {
            a2.op = 0; a2.addr = netaddr_v4(s_iscsi_remote2.ip); a2.port = s_iscsi_remote2.port;
            a2.iqn = s_iscsi_remote2.iqn; a2.hd = pl.hdgst; a2.dd = pl.ddgst;
            if (shell_iscsi2_call(&a2) != 0 || a2.rc < 0) { uart_printf("iscsibench: PF1 側の接続に失敗\n"); return; }
            uart_printf("iscsibench: PF1 側の接続完了(コア 1)\n");
        }
    }
    int hd = 0, dd = 0;
    if (iscsi_ini_digest(&hd, &dd) && (hd != pl.hdgst || dd != pl.ddgst)) {
        uart_printf("iscsibench: ダイジェストの指定が変わったので張り直す\n");
        iscsi_ini_close();
    }
    if (!iscsi_ini_connected()) {
        netaddr_t a = netaddr_v4(s_iscsi_remote.ip);
        if (iscsi_ini_connect(&a, s_iscsi_remote.port, s_iscsi_remote.iqn, pl.hdgst, pl.ddgst) < 0) {
            uart_printf("iscsibench: 接続に失敗\n");
            return;
        }
        iscsi_ini_digest(&hd, &dd);
        if (hd != pl.hdgst || dd != pl.ddgst)
            uart_printf("[!] iscsibench: ダイジェストの合意が要求と違う(要求 %u/%u、合意 %u/%u)\n",
                        pl.hdgst, pl.ddgst, hd, dd);
    }
    bench_res_t res[2u * BENCH_MAX_CHUNKS]; unsigned nr = 0;
    for (unsigned c = 0; c < pl.nchunks; c++) {
        for (int is_read = 0; is_read < 2; is_read++) {
            if (!(is_read ? pl.do_r : pl.do_w)) continue;
            bench_res_t *e = &res[nr++];
            e->chunk = pl.chunks[c];
            e->is_read = is_read;
            uint32_t mis = 0;
            shell_oncore_t o2; int started = 0;
            if (pl.twoport) {
                a2.op = 1; a2.is_read = is_read; a2.chunk = pl.chunks[c]; a2.qd = pl.qd; a2.runtime_ms = pl.runtime_ms;
                a2.bytes = 0; a2.count = 0; a2.el = 0; a2.mis = 0;
                started = (shell_oncore_start(&o2, 1u, shell_iscsi2_fn, &a2) == 0);
            }
            if (iscsi_ini_bench(is_read, pl.chunks[c], pl.qd, pl.runtime_ms, &e->bytes, &e->count,
                                &e->elapsed_ms, &mis) < 0) {
                e->count = 0;
                e->elapsed_ms = 0;
            }
            if (pl.twoport) {
                if (started) shell_oncore_wait(&o2);
                uart_printf("[iscsi] chunk=%u %s: PF0 %u 回 %u ms / PF1 %u 回 %u ms\n", pl.chunks[c],
                            is_read ? "read " : "write", e->count, e->elapsed_ms, a2.count, a2.el);
                if (!started || a2.rc < 0 || a2.el == 0u || e->elapsed_ms == 0u) { e->count = 0; e->elapsed_ms = 0; }
                else {
                    e->bytes += a2.bytes; e->count += a2.count; mis += a2.mis;
                    if (a2.el > e->elapsed_ms) e->elapsed_ms = a2.el;
                }
            }
            if (is_read)
                uart_printf("[iscsi] chunk=%u read : %u 回, %u ms, 照合の不一致 %u\n", pl.chunks[c], e->count,
                            e->elapsed_ms, mis);
            else
                uart_printf("[iscsi] chunk=%u write: %u 回, %u ms\n", pl.chunks[c], e->count, e->elapsed_ms);
            if (!iscsi_ini_connected()) break;
        }
    }
    iscsi_ini_digest(&hd, &dd);
    bench_summary(pl.twoport ? (hd && dd ? "iscsi+hdgst+ddgst 2port" : "iscsi 2port")
                             : (hd && dd ? "iscsi+hdgst+ddgst" : hd ? "iscsi+hdgst" : dd ? "iscsi+ddgst" : "iscsi"),
                  pl.qd * (pl.twoport ? 2u : 1u), pl.runtime_ms, res, nr);
}

/*=================================================================
 * シェルの `bench`。NVMe-oF RDMA のスループットを指定 chunk × read/write ×
 * qdepth で測って表を出す。
 *
 * 引数:
 *   args - "[KB[,KB...]] [r|w|rw] [qd]"
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_rdmabench(char *args)
{
    bench_plan_t pl; bench_plan_parse(args, &pl);
    if (pl.hdgst || pl.ddgst) {
        /* ダイジェストは NVMe/TCP トランスポート固有の機能。RDMA には
         * 該当する仕組みが無い(RoCE のパケット CRC が担う)ので無視する。 */
        uart_printf("[!] bench: NVMe-oF RDMA に digest はありません(無視します。tcpbench で指定してください)\n");
    }
    /* nvme_rdma_run_bench() 側でも丸められるが、表と平均レイテンシ計算を
     * 実際に使われた qd に合わせるためここでも同じ上限を適用する。 */
    uint32_t qd = (pl.qd > NVME_RDMA_PL_QDEPTH_MAX) ? NVME_RDMA_PL_QDEPTH_MAX : pl.qd;
    bench_res_t res[2u * BENCH_MAX_CHUNKS]; unsigned nr = 0;
    for (unsigned c = 0; c < pl.nchunks; c++) {
        for (int is_read = 0; is_read < 2; is_read++) {
            if (!(is_read ? pl.do_r : pl.do_w)) continue;
            bench_res_t *e = &res[nr++];
            e->chunk = pl.chunks[c];
            e->is_read = is_read;
            if (pl.mc)
                nvme_rdma_run_bench_mc(&s_dev0, &s_dev1, (unsigned)pl.mc * (pl.twoport ? 2u : 1u), pl.twoport,
                                       pl.runtime_ms, is_read, pl.chunks[c], qd,
                                       &e->bytes, &e->count, &e->elapsed_ms);
            else if (pl.twoport)
                nvme_rdma_run_bench2(&s_dev0, &s_dev1, pl.runtime_ms, is_read, pl.chunks[c], qd,
                                     &e->bytes, &e->count, &e->elapsed_ms);
            else
                nvme_rdma_run_bench(&s_dev0, &s_dev1, pl.runtime_ms, is_read, pl.chunks[c], qd,
                                    &e->bytes, &e->count, &e->elapsed_ms);
        }
    }
    /* 2 ポート / 複数接続のときの qd は全接続の合計。 */
    unsigned nconn = (pl.mc ? pl.mc : 1u) * (pl.twoport ? 2u : 1u);
    char tr[32];
    snprintf(tr, sizeof(tr), "rocev2%s%s", pl.twoport ? " 2port" : "", pl.mc ? (pl.mc == 1 ? " x1" : pl.mc == 2 ? " x2" : " x3") : "");
    bench_summary(tr, qd * nconn, pl.runtime_ms, res, nr);
}

/*=================================================================
 * シェルの `ts`。ts_log リングのダンプと pause/resume/mode 切り替えを行う。
 *
 * 引数:
 *   args - "[core N] [num N] [mask M V] | pause | resume"
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_ts(char *args)
{
    char *tok[8];
    unsigned nt = shell_tokenize(args, tok, 8);
    unsigned core = 0, num = 20; uint32_t mask = 0, val = 0; int have_mask = 0; int pause = -1;
    for (unsigned i = 0; i < nt; ) {
        if (strcmp(tok[i], "pause") == 0) { pause = 1; i++; }
        else if (strcmp(tok[i], "resume") == 0) { pause = 0; i++; }
        else if (strcmp(tok[i], "mode") == 0 && i + 1 < nt) {
            ts_log_mode_set((uint32_t)strtoul(tok[i + 1], 0, 0));
            uart_printf("ts: mode=0x%x (bit0=cmd, bit2=hotpath per-frame)\n", ts_log_mode());
            return;
        }
        else if (strcmp(tok[i], "core") == 0 && i + 1 < nt) { core = (unsigned)atoi(tok[i + 1]); i += 2; }
        else if (strcmp(tok[i], "num") == 0 && i + 1 < nt) { num = (unsigned)atoi(tok[i + 1]); i += 2; }
        else if (strcmp(tok[i], "mask") == 0 && i + 2 < nt) {
            mask = (uint32_t)strtoul(tok[i + 1], 0, 0); val = (uint32_t)strtoul(tok[i + 2], 0, 0);
            have_mask = 1; i += 3;
        } else i++;
    }
    if (pause == 1) { ts_log_set_paused_core(core, 1); uart_printf("ts: core%u paused\n", core); return; }
    if (pause == 0) { ts_log_set_paused_core(core, 0); uart_printf("ts: core%u resumed\n", core); return; }
    uint64_t start = have_mask ? ts_log_query_start_last_n_matching(core, mask, val, num)
                               : ts_log_query_start_last_n(core, num);
    ts_log_dump_core(core, start, num, mask, val);
}

/*=================================================================
 * シェルの `simdelay`。指定コアのメインループへ注入する人為的遅延(us)を
 * 設定する(律速要因の切り分け用)。
 *
 * 引数:
 *   args - "<core> <us>" または "show"
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_simdelay(char *args)
{
    char *tok[2];
    unsigned nt = shell_tokenize(args, tok, 2);
    if (nt >= 1 && strcmp(tok[0], "show") == 0) {
        for (unsigned c = 0; c < SMP_MAX_CORES; c++)
            uart_printf("simdelay: core%u = %uus\n", c, (unsigned)g_sim_delay_us[c]);
        return;
    }
    if (nt < 2) { uart_printf("usage: simdelay <core> <us> | simdelay show\n"); return; }
    unsigned core = (unsigned)atoi(tok[0]);
    if (core >= SMP_MAX_CORES) { uart_printf("simdelay: core は 0..%u\n", SMP_MAX_CORES - 1); return; }
    g_sim_delay_us[core] = (uint32_t)atoi(tok[1]);
    uart_printf("simdelay: core%u = %uus\n", core, (unsigned)g_sim_delay_us[core]);
}

/*=================================================================
 * シェルの `ackthresh`。TCP の遅延 ACK 閾値(フルサイズ何セグメントごとに
 * ACK するか)を設定/表示する。
 *
 * 引数:
 *   args - 新しい閾値。省略時は現在値を表示
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_ackthresh(char *args)
{
    while (*args == ' ') args++;
    if (*args >= '0' && *args <= '9') {
        unsigned n = (unsigned)atoi(args);
        if (n < 1u) n = 1u;
        g_tcp_ack_threshold = n;
    }
    uart_printf("ackthresh: %u(大きい受信セグメント %u 個ごとに ACK。返していない ACK は受信の周回 %u 回で返す)\n",
                (unsigned)g_tcp_ack_threshold, (unsigned)g_tcp_ack_threshold, (unsigned)g_tcp_ack_hold);
}

/*=================================================================
 * シェルの `txdrop`。TCP のデータセグメントを人為的に N 個に 1 個捨てる
 * ロス注入を設定/表示する(0=無効)。
 *
 * DAC 直結ループバックではパケットロスがまず起きないので、高速再送
 * (3 dup ACK)の経路を実機で通すにはこれが要る。引数なしで現在値と
 * これまでに捨てた数、再送の内訳を表示する。
 *
 * 引数:
 *   args - N。省略時は現在値と統計を表示
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_txdrop(char *args)
{
    while (*args == ' ') args++;
    if (*args >= '0' && *args <= '9') {
        g_tcp_tx_drop_every = (uint32_t)atoi(args);
        /* 切り替えのたびに統計を 0 に戻す(前回の測定と混ざらないように)。 */
        for (unsigned c = 0; c < SMP_MAX_CORES; c++) {
            g_tcp_tx_dropped_count[c]      = 0;
            g_tcp_retransmit_count[c]      = 0;
            g_tcp_fast_retransmit_count[c] = 0;
            g_tcp_dup_ack_count[c]         = 0;
        }
        g_tcp_retransmit_segs    = 0;
        g_tcp_sack_skipped_count = 0;
    }

    uint32_t dropped = 0, retx = 0, fastretx = 0, dupack = 0;
    for (unsigned c = 0; c < SMP_MAX_CORES; c++) {
        dropped   += g_tcp_tx_dropped_count[c];
        retx      += g_tcp_retransmit_count[c];
        fastretx  += g_tcp_fast_retransmit_count[c];
        dupack    += g_tcp_dup_ack_count[c];
    }
    if (g_tcp_tx_drop_every == 0u) {
        uart_printf("txdrop: 無効\n");
    } else {
        uart_printf("txdrop: データセグメント %u 個に 1 個を破棄\n",
                    (unsigned)g_tcp_tx_drop_every);
    }
    uart_printf("txdrop: 破棄=%u 重複ACK=%u 再送=%u (うち高速再送=%u、残りはRTO由来=%u)\n",
                (unsigned)dropped, (unsigned)dupack, (unsigned)retx,
                (unsigned)fastretx, (unsigned)(retx - fastretx));
    /* **送り直したセグメント数**。Go-Back-N と SACK の差はここに出る
     * (再送を「何回始めたか」ではなく「何個送り直したか」)。 */
    uart_printf("txdrop: 送り直したセグメント=%u (破棄 1 個あたり %u/100) "
                "SACK で省略=%u\n",
                (unsigned)g_tcp_retransmit_segs,
                dropped ? (unsigned)((uint64_t)g_tcp_retransmit_segs * 100u / dropped) : 0u,
                (unsigned)g_tcp_sack_skipped_count);
}

/*=================================================================
 * Discovery Log Page を人が読める形で表示する。
 *
 * オフセットは nvme.h / nvmet.h の定数(tools/disc_log_check.c の offsetof で
 * 確認済み)を使う。文字列フィールドは NUL 終端されていない可能性があるので
 * 長さを見ながら出す。
 *
 * 引数:
 *   log / len - Discovery Log Page の生バイト列と長さ
 * コール元:
 *   shell_nvmediscover()
 * ===============================================================*/
static void shell_disc_log_print_str(const char *label, const uint8_t *p, uint32_t max)
{
    uint32_t n = 0;
    while (n < max && p[n] != 0) n++;
    uart_printf("    %-8s = \"", label);
    for (uint32_t i = 0; i < n; i++) uart_printf("%c", (char)p[i]);
    uart_printf("\"\n");
}

static void shell_disc_log_print(const uint8_t *log, uint32_t len)
{
    if (len < NVME_DISC_HDR_BYTES) return;
    uint64_t numrec = rd64le(&log[NVME_DISC_OFF_NUMREC]);
    uart_printf("  genctr=%u numrec=%u recfmt=%u\n",
                (unsigned)rd64le(&log[NVME_DISC_OFF_GENCTR]),
                (unsigned)numrec,
                rd16le(&log[NVME_DISC_OFF_RECFMT]));

    uint32_t avail = (len - NVME_DISC_HDR_BYTES) / NVME_DISC_ENTRY_BYTES;
    for (uint32_t i = 0; i < numrec && i < avail; i++) {
        const uint8_t *e = &log[NVME_DISC_HDR_BYTES + i * NVME_DISC_ENTRY_BYTES];
        static const char *trt[] = { "PCI", "RDMA", "FC", "TCP" };
        static const char *afm[] = { "PCI", "IPv4", "IPv6", "IB", "FC" };
        uint8_t trtype = e[NVMET_DISC_ENT_OFF_TRTYPE];
        uint8_t adrfam = e[NVMET_DISC_ENT_OFF_ADRFAM];
        uart_printf("  entry[%u]: trtype=%u(%s) adrfam=%u(%s) subtype=%u treq=%u\n",
                    i, trtype, (trtype < 4u) ? trt[trtype] : "?",
                    adrfam, (adrfam < 5u) ? afm[adrfam] : "?",
                    e[NVMET_DISC_ENT_OFF_SUBTYPE], e[NVMET_DISC_ENT_OFF_TREQ]);
        uart_printf("    portid=%u cntlid=0x%04x asqsz=%u\n",
                    rd16le(&e[NVMET_DISC_ENT_OFF_PORTID]),
                    rd16le(&e[NVMET_DISC_ENT_OFF_CNTLID]),
                    rd16le(&e[NVMET_DISC_ENT_OFF_ASQSZ]));
        shell_disc_log_print_str("trsvcid", &e[NVMET_DISC_ENT_OFF_TRSVCID], 32u);
        shell_disc_log_print_str("subnqn",  &e[NVMET_DISC_ENT_OFF_SUBNQN], 256u);
        shell_disc_log_print_str("traddr",  &e[NVMET_DISC_ENT_OFF_TRADDR], 256u);
    }
}

/*=================================================================
 * シェルの `nvmediscover`。Discovery コントローラ(固定 NQN)へ接続し、
 * Discovery Log Page を取得して内容を表示する。`nvme discover` 相当。
 *
 * ホストの実際の手順を再現する: まずヘッダ 1024 バイトだけを LPO=0 で読み、
 * NUMREC を見てから全体を読み直す。**ターゲットが Get Log Page のオフセット
 * (LPO)に対応していないとここで破綻する。**
 *
 * 引数:
 *   args - "dump" を付けると Discovery Log Page 全体を 16 進で出力する。
 *          その出力を tools/disc_log_check.c(Linux カーネルの構造体だけを
 *          使う独立したパーサ)へ食わせて妥当性を確認する。
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_nvmediscover(char *args)
{
    while (*args == ' ') args++;
    int want_dump = (args[0] == 'd' && args[1] == 'u' && args[2] == 'm' && args[3] == 'p');

    netif_t *ctx0 = netif_find("mlx5-pf0");
    netif_t *ctx1 = netif_find("mlx5-pf1");
    if (!ctx0 || !ctx1) { uart_printf("nvmediscover: netif 未登録\n"); return; }

    /* ターゲットが未起動なら起こす(tcpbench と同じ条件で 4421 番)。 */
    if (!s_shell_nvmet_started) {
        if (smp_boot_core1() == 0) netif_set_owner_core(ctx1, 1u);
        netif_activate(ctx1);
        if (nvmet_job_start(&s_x86_nvmet, 4421u, ctx1, "manual") != 0) {
            uart_printf("nvmediscover: ターゲット起動失敗\n"); return;
        }
        s_shell_nvmet_started = 1;
        uart_printf("nvmediscover: ターゲット常駐起動 (pf1, core1)\n");
    }

    /* discovery は通常セッションとは別のコントローラなので、既存の
     * tcpbench セッションが張られていたら閉じてから繋ぎ直す。 */
    if (s_shell_tcp_connected) {
        uart_printf("nvmediscover: 既存の tcpbench セッションを閉じます\n");
        nvme_tcp_close(&s_nvme_ctx.io);
        nvme_tcp_close(&s_nvme_ctx.admin);
        s_nvme_ctx.io_connected = 0;
        s_shell_tcp_connected   = 0;
        uint64_t t0 = timer_now();
        while (!timeout_ms(t0, 1500u)) { job_scheduler_tick(); net_poll_all_and_dispatch(); }
    }

    netif_activate(ctx0);
    s_nvme_ctx.req_hdgst     = 0;
    s_nvme_ctx.req_ddgst     = 0;
    s_nvme_ctx.discovery_mode = 1;

    netaddr_t target = netaddr_v4(ip_from_octets(192, 168, 101, 11));
    uart_printf("nvmediscover: 192.168.101.11:4421 へ discovery 接続 (subnqn=%s)\n",
                NVMET_DISCOVERY_NQN);
    nvme_connect_job_start_addr(&s_nvme_ctx, &target, 4421u, NVMET_DISCOVERY_NQN);

    uint64_t t = timer_now();
    while (s_nvme_ctx.busy) {
        job_scheduler_tick();
        net_poll_all_and_dispatch();
        if (timeout_ms(t, 15000u)) {
            uart_printf("nvmediscover: NG -- タイムアウト\n");
            s_nvme_ctx.discovery_mode = 0;
            return;
        }
    }
    s_nvme_ctx.discovery_mode = 0;

    if (s_nvme_ctx.disc_log_len == 0) {
        uart_printf("nvmediscover: NG -- Discovery Log Page を取得できませんでした\n");
    } else {
        uart_printf("nvmediscover: PASS -- %u バイト取得 (numrec=%u)\n",
                    s_nvme_ctx.disc_log_len, (unsigned)s_nvme_ctx.disc_numrec);
        shell_disc_log_print(s_nvme_ctx.disc_log, s_nvme_ctx.disc_log_len);
        if (want_dump) {
            uart_printf("---- BEGIN DISCOVERY LOG HEX (%u バイト) ----\n",
                        s_nvme_ctx.disc_log_len);
            for (uint32_t i = 0; i < s_nvme_ctx.disc_log_len; i++) {
                uart_printf("%02x", s_nvme_ctx.disc_log[i]);
                if ((i % 32u) == 31u) uart_printf("\n");
            }
            if ((s_nvme_ctx.disc_log_len % 32u) != 0u) uart_printf("\n");
            uart_printf("---- END DISCOVERY LOG HEX ----\n");
        }
    }

    /* discovery セッションは admin だけ。閉じて通常の tcpbench が張り直せる
     * 状態へ戻す。 */
    nvme_tcp_close(&s_nvme_ctx.admin);
    uint64_t t2 = timer_now();
    while (!timeout_ms(t2, 1000u)) { job_scheduler_tick(); net_poll_all_and_dispatch(); }
    netif_activate(ctx0);
}

/*=================================================================
 * シェルの `qploop`。RC QP の作成と破棄を N 回繰り返し、FW 側リソースが
 * 枯渇しないことを確認する。
 *
 * `mlx5_qp_create_rc()` は QP 1 本につき UAR / PD / MKey / CQ も確保する。
 * これらを解放しないと作り直すたびに FW のリソースが溜まり、いずれ確保が
 * 失敗する(過去に INIT2RTR_QP が BAD_RES_ERR=0x05 で落ちた実績がある)。
 * **何回目で失敗するかを数値で出すのが目的**なので、失敗したらその回数を
 * 報告して止める。
 *
 * 引数:
 *   args - 繰り返し回数。省略時は 8(FW を一気に枯渇させると復旧が重いので
 *          少しずつ増やして試すこと)
 * コール元:
 *   shell_dispatch()
 * ===============================================================*/
static void shell_qploop(char *args)
{
    while (*args == ' ') args++;
    unsigned n = (*args >= '0' && *args <= '9') ? (unsigned)atoi(args) : 8u;
    if (n == 0u) n = 1u;
    if (n > 256u) n = 256u;  /* 一気に枯渇させない */

    /* qp_index=0 は admin QP と DMA バッファを共有する。RDMA セッションが
     * 生きている間に叩くとそれを壊すので、bench の後は使わないこと。 */
    static mlx5_qp_t qp;
    mlx5_dev_t *dev = &s_dev0;

    uart_printf("qploop: RC QP の作成/破棄を %u 回繰り返します (PF0)\n", n);
    unsigned done = 0;
    for (unsigned i = 0; i < n; i++) {
        if (mlx5_qp_create_rc(dev, &qp, 0) != 0) {
            uart_printf("qploop: NG -- %u 回目の mlx5_qp_create_rc() が失敗 "
                        "(FW リソース枯渇の疑い)\n", i + 1u);
            return;
        }
        if (mlx5_qp_modify_rst2init(dev, &qp) != 0) {
            uart_printf("qploop: NG -- %u 回目の RST2INIT_QP が失敗\n", i + 1u);
            mlx5_qp_destroy(dev, &qp);
            return;
        }
        if (mlx5_qp_destroy(dev, &qp) != 0) {
            uart_printf("qploop: NG -- %u 回目の mlx5_qp_destroy() が失敗\n", i + 1u);
            return;
        }
        done++;
    }
    uart_printf("qploop: PASS -- %u 回すべて成功\n", done);
}

/*=================================================================
 * 入力 1 行をコマンドとして解釈し実行する(monitor / nvmet / tcpbench /
 * bench / simdelay / ackthresh / txdrop / qploop / ts / jobs / help / quit)。
 *
 * 引数:
 *   line   - 入力行(破壊される)
 *   s0, s1 - PF0/PF1 の VFIO スロット番号(monitor が config 空間を読む)
 * コール元:
 *   run_shell()
 * ===============================================================*/
static void shell_dispatch(char *line, int s0, int s1)
{
    /* 先頭の空白を飛ばし、コマンド語を取り出す。 */
    while (*line == ' ' || *line == '\t') line++;
    if (*line == 0) return;

    if (strncmp(line, "monitor", 7) == 0 || strncmp(line, "mon", 3) == 0) {
        /* 再初期化なし: 既にブリングアップ済みの s_dev0/s_dev1 を読むだけ。 */
        mlx5_monitor_summary3(&s_dev0, &s_dev1, x86_cfg_rd,
                              (void *)(intptr_t)s0, (void *)(intptr_t)s1);
    } else if (strncmp(line, "ip6addr", 7) == 0) {
        /* ip6addr                        -- 各インターフェースの設定を表示
         * ip6addr <if> <addr> [plen]     -- グローバル IPv6 アドレスを設定
         * ip6addr <if> off               -- 解除
         *
         * **アドレスは RFC 4291 の完全表記(8 グループ)のみ受け付ける。**
         * `::` の省略記法は展開しない(nvmet.c の IPv6 表記と同じ方針)。
         * 例: ip6addr mlx5-pf0 2001:0db8:0000:0001:0000:0000:0000:0010 64
         *
         * B1(SLAAC)を入れるまでの間、グローバルアドレスを名乗る手段が無くて
         * 保留になっていた A1 の IPv6 エンドツーエンドと A6 の IPv6 UDP 分割を
         * 動かすための手動設定。SLAAC が入ったら同じ netif_t の状態を
         * RA から埋めることになる。 */
        char tok[3][80];
        unsigned nt = 0;
        const char *q = line + 7;
        while (*q && nt < 3u) {
            while (*q == ' ') q++;
            if (!*q) break;
            unsigned k = 0;
            while (*q && *q != ' ' && k < 79u) tok[nt][k++] = *q++;
            tok[nt][k] = 0;
            nt++;
        }
        if (nt == 0) {
            static const char *ifnames[] = { "mlx5-pf0", "mlx5-pf1" };
            for (unsigned i = 0; i < 2u; i++) {
                netif_t *ni = netif_find(ifnames[i]);
                if (!ni) continue;
                ipv6_slaac_age(ni);   /* 表示は冷たい経路なのでここで満了を判定する */
                if (ni->ip6_global_set) {
                    uart_printf("ip6addr: %-10s global=", ni->name);
                    for (unsigned j = 0; j < 8u; j++) {
                        uart_printf("%s%02x%02x", (j ? ":" : ""),
                                    ni->ip6_global[j * 2u], ni->ip6_global[j * 2u + 1u]);
                    }
                    uart_printf("/%u %s", ni->ip6_prefix_len,
                                ni->ip6_global_from_ra ? "(SLAAC" : "(手動");
                    if (ni->ip6_global_valid_until != 0u) {
                        uint64_t now = timer_now();
                        uint64_t rem = ((int64_t)(ni->ip6_global_valid_until - now) > 0)
                                     ? (ni->ip6_global_valid_until - now) : 0u;
                        uart_printf("、残り %us", (unsigned)(rem / 1000000000ull));
                    }
                    uart_printf(")\n");
                } else {
                    uart_printf("ip6addr: %-10s global=(未設定、リンクローカルのみ)\n", ni->name);
                }
            }
        } else if (nt >= 2u) {
            netif_t *ni = netif_find(tok[0]);
            if (!ni) {
                uart_printf("ip6addr: インターフェース %s が見つかりません\n", tok[0]);
            } else if (strncmp(tok[1], "off", 3) == 0) {
                /* **解除の前に離脱を通知する。** そのアドレスの要請ノード
                 * マルチキャストにはもう用が無いので、スヌーピングする
                 * スイッチに転送をやめさせる(順序が逆だとグループが
                 * 分からなくなる)。 */
                if (ni->ip6_global_set) {
                    uint8_t sol[16];
                    ipv6_solicited_node_addr(ni->ip6_global, sol);
                    netif_t *prev6 = g_active_ctx;
                    netif_activate(ni);
                    ipv6_mld_leave(sol);
                    if (prev6) netif_activate(prev6);
                }
                ni->ip6_global_set         = 0;
                ni->ip6_global_from_ra     = 0;
                ni->ip6_global_valid_until = 0;
                ni->ip6_global_dad         = NETIF_DAD_UNKNOWN;
                uart_printf("ip6addr: %s のグローバルアドレスを解除しました\n", ni->name);
            } else {
                uint8_t a[16];
                unsigned gi = 0, v = 0, ndig = 0;
                const char *r = tok[1];
                int bad = 0;
                for (;; r++) {
                    if (*r == ':' || *r == 0) {
                        if (ndig == 0 || gi >= 8u) { bad = 1; break; }
                        a[gi * 2u] = (uint8_t)(v >> 8); a[gi * 2u + 1u] = (uint8_t)v;
                        gi++; v = 0; ndig = 0;
                        if (*r == 0) break;
                    } else {
                        unsigned d;
                        if (*r >= '0' && *r <= '9')      d = (unsigned)(*r - '0');
                        else if (*r >= 'a' && *r <= 'f') d = (unsigned)(*r - 'a') + 10u;
                        else if (*r >= 'A' && *r <= 'F') d = (unsigned)(*r - 'A') + 10u;
                        else { bad = 1; break; }
                        v = (v << 4) | d; ndig++;
                        if (ndig > 4u) { bad = 1; break; }
                    }
                }
                if (bad || gi != 8u) {
                    uart_printf("ip6addr: 完全表記(8 グループ)で指定してください "
                                "例 2001:0db8:0000:0001:0000:0000:0000:0010\n");
                } else {
                    for (unsigned j = 0; j < 16u; j++) ni->ip6_global[j] = a[j];
                    ni->ip6_global_set = 1;
                    ni->ip6_prefix_len = 64u;
                    /* **手動設定は寿命を持たない**(valid_until=0)。この 2 つを
                     * 落としておかないと、RA から作ったアドレスを上書きした
                     * ときに古い期限が残り、勝手に解除される。 */
                    ni->ip6_global_from_ra     = 0;
                    ni->ip6_global_valid_until = 0;
                    /* 新しい要請ノードマルチキャストへの参加を報告する。 */
                    ipv6_mld_report_all(ni);
                    if (nt >= 3u) {
                        unsigned pl = 0; const char *t = tok[2];
                        while (*t >= '0' && *t <= '9') { pl = pl * 10u + (unsigned)(*t - '0'); t++; }
                        if (pl > 0 && pl <= 128u) ni->ip6_prefix_len = (uint8_t)pl;
                    }
                    uart_printf("ip6addr: %s に設定しました(/%u)\n", ni->name, ni->ip6_prefix_len);
                }
            }
        }
    } else if (strncmp(line, "gidvlan", 7) == 0) {
        /* gidvlan <vid> -- **PF1 の GID だけ** VLAN 付きで登録する(0 で解除)。
         * FW の「自装置の GID 宛」判定が VLAN まで見ているかを切り分ける道具。
         * PF0 は素のままなので、PF0 が出すフレームはタグ無しで観測できる。 */
        const char *a = line + 7;
        while (*a == ' ') a++;
        unsigned v = 0;
        while (*a >= '0' && *a <= '9') { v = v * 10u + (unsigned)(*a - '0'); a++; }
        s_dev1.roce_gid_vlan = (uint16_t)v;
        uart_printf("gidvlan: PF1 の GID VLAN = %u (0=無効)\n", v);
    } else if (strncmp(line, "rdmans", 6) == 0) {
        /* rdmans [<lba_size> <nsze>] | off
         * Identify Namespace の値を手で上書きする。**相手の Identify が
         * 信用できないときだけの逃げ道**(Pi5 の nvmet は DMA 非コヒーレントな
         * 環境で Identify の中身を正しく返せない)。 */
        char *arg = line + 6;
        while (*arg == ' ') arg++;
        if (*arg == 0) {
            uint32_t lb = 0; uint64_t nz = 0;
            nvme_rdma_get_ns_override(&lb, &nz);
            if (lb == 0) uart_printf("rdmans: 上書きなし(Identify の値を使います)\n");
            else uart_printf("rdmans: lba_size=%u nsze=%u ブロック\n", lb, (unsigned)nz);
        } else if (strncmp(arg, "off", 3) == 0) {
            nvme_rdma_set_ns_override(0, 0);
            uart_printf("rdmans: 上書きを解除しました\n");
        } else {
            char *tok[4];
            unsigned nt = shell_tokenize(arg, tok, 4);
            if (nt < 2) {
                uart_printf("使い方: rdmans <lba_size> <nszeブロック数> | off\n");
            } else {
                uint32_t lb = (uint32_t)strtoul(tok[0], 0, 0);
                uint64_t nz = (uint64_t)strtoull(tok[1], 0, 0);
                nvme_rdma_set_ns_override(lb, nz);
                uart_printf("rdmans: lba_size=%u nsze=%u ブロック で上書きします\n",
                            lb, (unsigned)nz);
            }
        }
    } else if (strncmp(line, "rdmamtu", 7) == 0) {
        /* rdmamtu [256|512|1024|2048|4096|0]
         *
         * NVMe-oF RDMA イニシエータが CM REQ で名乗る経路 MTU(確立した RC QP も
         * この値で動く)。既定(0)は 4096。1024 が rdma_cm の従来値で、**交互に測って
         * 確かめるための切り替え**。値を変えると次の bench で接続を張り直す。 */
        char *arg = line + 7;
        while (*arg == ' ') arg++;
        if (*arg) {
            int v = atoi(arg);
            uint8_t code = v == 256 ? 1u : v == 512 ? 2u : v == 1024 ? 3u :
                           v == 2048 ? 4u : v == 4096 ? 5u : 0u;
            nvme_rdma_set_path_mtu(code);
        }
        uint8_t c = nvme_rdma_path_mtu();
        uart_printf("rdmamtu: %u%s\n", 128u << c, c == 5u ? " (既定)" : "");
    } else if (strncmp(line, "rdmarra", 7) == 0) {
        /* rdmarra [N]
         *
         * CM REQ で広告する RESPONDER_RESOURCES(= こちらが responder として
         * 受け付ける同時 RDMA_READ 数)を手で固定する。0 で HCA 上限へ戻す。
         *
         * **NVMe-oF の write は target が host のメモリから RDMA_READ で引く**
         * ので、この値が write の同時性の上限になる。**効いているかどうかを
         * 交互に測って確かめるための恒久デバッグ機能**(txdrop と同じ扱い。
         * 戻し忘れ注意)。値を変えると次の bench で接続を張り直す。 */
        char *arg = line + 7;
        while (*arg == ' ') arg++;
        if (*arg) {
            rdma_cm_set_responder_resources_override((uint8_t)atoi(arg));
            nvme_rdma_force_reconnect();
        }
        uint8_t ov = rdma_cm_responder_resources_override();
        uart_printf("rdmarra: %u%s\n", ov, ov ? " (手動)" : " (HCA 上限を使う)");
    } else if (strncmp(line, "rshort", 6) == 0) {
        /* 1〜32B の短い RDMA(write / read / cas / faa)。相手は
         * tools/rdma_short_peer(librdmacm)。詳細は rdma_short.c。 */
        rdma_short_shell(line + 6, &s_dev0, &s_dev1);
    } else if (strncmp(line, "rdmatarget", 10) == 0) {
        /* rdmatarget                       -- 現在の設定を表示
         * rdmatarget off                   -- 解除(同一プロセス内のターゲットへ戻す)
         * rdmatarget <ip> <mac> [port] [subnqn]
         *
         * **外部ホストの NVMe-oF RDMA ターゲットへ繋ぐための設定。**
         * PF0 -> PF1 の RoCEv2 は FW が内部で折り返して消すので
         * (CLAUDE.md「未解決」節)、RDMA を本当に往復させられる相手は
         * 外部ホストだけ。MAC まで要るのは、RoCEv2 では L2 の宛先も
         * こちらで決めるため。 */
        char *arg = line + 10;
        while (*arg == ' ') arg++;
        /* `rdmatarget pf1 ..` は 2 ポートのイニシエータの PF1 側の相手(`bench .. 2port` で使う)。 */
        unsigned rinst = 0;
        if (strncmp(arg, "pf1", 3) == 0 && (arg[3] == ' ' || arg[3] == 0)) {
            rinst = 1; arg += 3;
            while (*arg == ' ') arg++;
        }
        if (*arg == 0) {
            const nvme_rdma_remote_t *rt = nvme_rdma_remote_target_inst(rinst);
            if (!rt->enabled) {
                uart_printf("rdmatarget: 未設定(bench は同一プロセス内のターゲットを使います)\n");
            } else {
                uart_printf("rdmatarget: %u.%u.%u.%u:%u mac=%02x:%02x:%02x:%02x:%02x:%02x\n",
                            (unsigned)((rt->ip >> 24) & 0xFFu), (unsigned)((rt->ip >> 16) & 0xFFu),
                            (unsigned)((rt->ip >> 8) & 0xFFu), (unsigned)(rt->ip & 0xFFu),
                            (unsigned)rt->port, rt->mac[0], rt->mac[1], rt->mac[2],
                            rt->mac[3], rt->mac[4], rt->mac[5]);
                uart_printf("rdmatarget: subnqn=%s\n",
                            rt->subnqn[0] ? rt->subnqn : "(自作ターゲットの既定)");
            }
        } else if (strncmp(arg, "off", 3) == 0) {
            nvme_rdma_set_remote_target_inst(rinst, 0, 0, 0, 0, 0);
            uart_printf("rdmatarget: 解除しました\n");
        } else {
            char *tok[8];
            unsigned nt = shell_tokenize(arg, tok, 8);
            if (nt < 2) {
                uart_printf("使い方: rdmatarget <ip> <mac> [port] [subnqn] | off\n");
            } else {
                unsigned a = 0, b = 0, c = 0, d = 0;
                {   const char *q = tok[0];
                    unsigned *slot[4] = { &a, &b, &c, &d };
                    for (unsigned i = 0; i < 4u; i++) {
                        unsigned v = 0;
                        while (*q >= '0' && *q <= '9') { v = v * 10u + (unsigned)(*q - '0'); q++; }
                        *slot[i] = v;
                        if (*q == '.') q++;
                    }
                }
                uint8_t mac[6] = {0, 0, 0, 0, 0, 0};
                {   const char *q = tok[1];
                    for (unsigned i = 0; i < 6u; i++) {
                        unsigned v = 0;
                        for (unsigned k = 0; k < 2u; k++) {
                            char ch = *q;
                            unsigned dg;
                            if (ch >= '0' && ch <= '9')      dg = (unsigned)(ch - '0');
                            else if (ch >= 'a' && ch <= 'f') dg = (unsigned)(ch - 'a') + 10u;
                            else if (ch >= 'A' && ch <= 'F') dg = (unsigned)(ch - 'A') + 10u;
                            else break;
                            v = v * 16u + dg; q++;
                        }
                        mac[i] = (uint8_t)v;
                        if (*q == ':' || *q == '-') q++;
                    }
                }
                uint16_t port = (nt >= 3) ? (uint16_t)atoi(tok[2]) : 0u;
                const char *subnqn = (nt >= 4) ? tok[3] : 0;
                nvme_rdma_set_remote_target_inst(rinst, 1, ip_from_octets((uint8_t)a, (uint8_t)b,
                                                              (uint8_t)c, (uint8_t)d),
                                            mac, port, subnqn);
                const nvme_rdma_remote_t *rt = nvme_rdma_remote_target_inst(rinst);
                uart_printf("rdmatarget: %u.%u.%u.%u:%u mac=%02x:%02x:%02x:%02x:%02x:%02x へ繋ぎます\n",
                            a, b, c, d, (unsigned)rt->port,
                            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
                uart_printf("rdmatarget: subnqn=%s\n",
                            rt->subnqn[0] ? rt->subnqn : "(自作ターゲットの既定)");
            }
        }
    } else if (strncmp(line, "rocepeer", 8) == 0) {
        /* rocepeer <a.b.c.d> <pf1|pi5|bogus> -- 次の bench の宛先 GID と宛先 MAC を
         * 独立に指定する。**FW が「ローカル宛」を MAC で見ているのか GID で見て
         * いるのかを切り分けるための道具。** 引数なしで解除。 */
        const char *arg = line + 8;
        while (*arg == ' ') arg++;
        if (*arg == 0) {
            nvme_rdma_set_peer_override(0, 0, 0);
            uart_printf("rocepeer: 上書きを解除しました\n");
        } else {
            unsigned a = 0, b = 0, c = 0, d = 0;
            const char *pmac = arg;
            while (*pmac && *pmac != ' ') pmac++;
            while (*pmac == ' ') pmac++;
            {   /* a.b.c.d を手で読む(sscanf は使わない) */
                const char *q = arg;
                unsigned *slot[4] = { &a, &b, &c, &d };
                for (unsigned i = 0; i < 4u; i++) {
                    unsigned v = 0;
                    while (*q >= '0' && *q <= '9') { v = v * 10u + (unsigned)(*q - '0'); q++; }
                    *slot[i] = v;
                    if (*q == '.') q++;
                }
            }
            static const uint8_t mac_pf1[6]   = {0x02, 0x00, 0x00, 0x00, 0x10, 0x11};
            static const uint8_t mac_pi5[6]   = {0xb8, 0xce, 0xf6, 0x73, 0xbf, 0x7e};
            static const uint8_t mac_bogus[6] = {0x02, 0x00, 0x00, 0x00, 0xAA, 0xBB};
            const uint8_t *m = mac_pf1;
            if (strncmp(pmac, "pi5", 3) == 0)        m = mac_pi5;
            else if (strncmp(pmac, "bogus", 5) == 0) m = mac_bogus;
            nvme_rdma_set_peer_override(1, ip_from_octets((uint8_t)a, (uint8_t)b,
                                                          (uint8_t)c, (uint8_t)d), m);
            uart_printf("rocepeer: 次の bench は %u.%u.%u.%u / "
                        "%02x:%02x:%02x:%02x:%02x:%02x へ送ります\n",
                        a, b, c, d, m[0], m[1], m[2], m[3], m[4], m[5]);
        }
    } else if (strncmp(line, "fdbprobe", 8) == 0) {
        /* FDB でも転送先を指定できるか。**ルートには設定しない**(FDB のルートを
         * 自前テーブルにすると全通信が落ちうる)。
         * **ルートに設定しなくても、FDB に catch-all を置いた時点で転送が壊れる。**
         * 後始末で消しているが、通信がおかしくなったら vn_start.sh から
         * 立て直すこと(プロセス終了時に vfio-pci がデバイスをリセットする)。 */
        uart_printf("[!] fdbprobe: FDB を触るので通信が壊れる場合がある"
                    "(直らなければプロセスを再起動)\n");
        mlx5_force_tx_to_uplink(&s_dev0, "pf0-fdb", 4u /* FDB */, 0);
        mlx5_force_tx_to_uplink(&s_dev1, "pf1-fdb", 4u /* FDB */, 0);
    } else if (strncmp(line, "txuplink", 8) == 0) {
        mlx5_force_tx_to_uplink(&s_dev0, "pf0", 1u /* NIC_TX */, 1);
        mlx5_force_tx_to_uplink(&s_dev1, "pf1", 1u /* NIC_TX */, 1);
    } else if (strncmp(line, "ftprobe", 7) == 0) {
        mlx5_probe_flow_table_types(&s_dev0, "pf0");
        mlx5_probe_flow_table_types(&s_dev1, "pf1");
    } else if (strncmp(line, "nvmeauth", 8) == 0) {
        /* nvmeauth [<DHHC-1:..> [ctrl=<DHHC-1:..>] | off]
         *
         * 内蔵イニシエータ(tcpbench など)が、相手のターゲットに認証を求められた
         * ときに使う鍵(nvme_auth.c)。ctrl= を付けると双方向を求める。 */
        nvme_auth_host_shell(line + 8);
        /* 認証は接続のときに 1 回だけ行うので、鍵を変えたら張り直させる
         * (張ったままだと、次の tcpbench / bench は古い鍵で認証済みの接続を使い続ける)。 */
        const char *a = line + 8;
        while (*a == ' ') a++;
        if (*a != '\0') {
            shell_tcp_session_close("鍵を変えたのでセッションを張り直します");
            nvme_rdma_force_reconnect();
        }
    } else if (strncmp(line, "nvmetioccsz", 11) == 0) {
        /* [試験] in-capsule の上限の広告。`nvmet` を立てる前に */
        const char *a = line + 11;
        while (*a == ' ') a++;
        if (*a) {
            uint32_t v = (uint32_t)strtoul(a, NULL, 10);
            g_nvmet_ioccsz_bytes = (v > NVMET_IOCCSZ_MAX_BYTES) ? NVMET_IOCCSZ_MAX_BYTES : (v & ~15u);
        }
        uart_printf("nvmetioccsz: in-capsule の上限 %u バイト(次に立てる nvmet から)\n", (unsigned)g_nvmet_ioccsz_bytes);
    } else if (strncmp(line, "nvmetls", 7) == 0) {
        /* nvmetls [<NVMeTLSkey-1:..> [cnsa|mlkem|x25519] [id0] [keylog <path>] | off]
         *
         * 内蔵イニシエータの TLS 1.3 の鍵(段階 F)。`tcpbench ... tls` で使う。
         * 身元は自分の hostnqn と接続先の subnqn で決まる。鍵が NVMeTLSkey-1:02(SHA-384)なら
         * TLS_AES_256_GCM_SHA384。cnsa = ML-KEM-1024 だけ(CNSA 2.0、PLAN_cnsa2.md)、
         * mlkem / x25519 = 鍵共有の群を選ぶ、id0 = 身元の版 0 で名乗る(SPDK のターゲット向け)。 */
        nvme_tls_client_shell(line + 7);
        /* 握手は接続のときだけなので、鍵を変えたら張り直させる(nvmeauth と同じ。
         * 張ったままだと次の tcpbench は古い鍵で確立した接続を使い続け、陰性が素通りする)。 */
        const char *a = line + 7;
        while (*a == ' ') a++;
        if (*a != '\0') shell_tcp_session_close("TLS の鍵を変えたのでセッションを張り直します");
    } else if (strncmp(line, "nvmettls", 8) == 0) {
        /* nvmettls [<hostnqn> <NVMeTLSkey-1:..> [cnsa|mlkem|x25519] [keylog <path>] | off]
         *
         * NVMe/TCP ターゲットが ICReq の前に TLS 1.3 の握手を求める(nvmet_tls.c)。
         * 鍵は Linux の `nvme gen-tls-key` で作ったもの(--hmac=2 なら SHA-384 =
         * TLS_AES_256_GCM_SHA384)。cnsa = SHA-384 の PSK + ML-KEM-1024 だけを受ける(CNSA 2.0)。 */
        nvmet_tls_shell(line + 8);
    } else if (strncmp(line, "rdmaacktmo", 10) == 0) {
        /* rdmaacktmo [N] -- RC QP の ack timeout(4.096 us x 2^N、次に RTS にする QP から効く)*/
        const char *a = line + 10;
        while (*a == ' ') a++;
        if (*a >= '0' && *a <= '9') {
            unsigned v = (unsigned)strtoul(a, NULL, 10);
            if (v >= 1u && v <= 31u) g_mlx5_ack_timeout = (uint8_t)v;
        }
        const unsigned t = g_mlx5_ack_timeout;
        uart_printf("rdmaacktmo: %u(1 回 %llu us、再送 7 回で約 %llu ms)\n", t,
                    (unsigned long long)((4096ull << t) / 1000ull),
                    (unsigned long long)((4096ull << t) * 8ull / 1000000ull));
    } else if (strncmp(line, "wdog", 4) == 0) {
        /* wdog [on|off|limit <秒>|hang <core> <秒>] -- ワーカ / core0 の固まりの監視と L3(PLAN_recovery.md の R6) */
        app_wdog_cmd(line + 4);
    } else if (strncmp(line, "hcastat", 7) == 0) {
        /* hcastat [clear]            -- HCA の健康診断と作り直しの数(PLAN_recovery.md の R5)
         * hcastat recover on|off     -- 作り直しを止めて検出だけにする(陰性対照) */
        app_hca_stat(line + 7);
    } else if (strncmp(line, "hcafault", 8) == 0) {
        /* hcafault <pf0|pf1> flr|inject -- 試験用: 知らないところで FLR されたことにする / 診断に理由を足す */
        app_hca_fault(line + 8);
    } else if (strncmp(line, "linkstat", 8) == 0) {
        /* linkstat [clear]           -- リンクの上下の数と、上がったときの知らせ直し(PLAN_recovery.md の R4)
         * linkstat relearn on|off    -- 上がったときの知らせ直しを止める(陰性対照)
         * linkstat now               -- 試験用: 上下を待たずに PF1 で知らせ直しを 1 回走らせる */
        app_link_stat(line + 8);
    } else if (strncmp(line, "eqstat", 6) == 0) {
        /* eqstat [clear] -- EQ で受けた非同期イベント(リンクの上下・ページ要求・QP / CQ のエラー・温度)
         * の数と直近 16 件。PLAN_recovery.md の R2 */
        const char *a = line + 6;
        while (*a == ' ') a++;
        const int clear = strncmp(a, "clear", 5) == 0;
        mlx5_eq_poll(&s_dev0);
        mlx5_eq_poll(&s_dev1);
        mlx5_eq_stat_dump(&s_dev0, "PF0", clear);
        mlx5_eq_stat_dump(&s_dev1, "PF1", clear);
    } else if (strncmp(line, "qerr", 4) == 0) {
        /* qerr                       -- キュー単位の立ち直りの数と、動いている RC QP の枠(PLAN_recovery.md の R3)
         * qerr <pf0|pf1> sq|rq <q>   -- 試験用: Ethernet の SQ / RQ を ERR にする(次の送信 / 受信から立ち直る)
         * qerr <pf0|pf1> qp <枠>     -- 試験用: その枠の RC QP を ERR にする(2ERR_QP) */
        const char *a = line + 4;
        while (*a == ' ') a++;
        if (strncmp(a, "recover", 7) == 0) {
            const char *v = a + 7;
            while (*v == ' ') v++;
            if (strncmp(v, "on", 2) == 0) g_queue_recover = 1;
            else if (strncmp(v, "off", 3) == 0) g_queue_recover = 0;
            uart_printf("qerr: キュー単位の立ち直り = %s\n", g_queue_recover ? "on" : "off(陰性対照)");
        } else if (*a == 0) {
            uart_printf("キュー単位の立ち直り = %s\n", g_queue_recover ? "on" : "off(陰性対照)");
            mlx5_net_recover_stats_dump();
            uart_printf("RDMA ターゲット: IO キューの QP のエラーで枠を作り直した回数 %u\n",
                        (unsigned)g_nvmetr_qp_fatal_count);
            mlx5_dev_t *devs[2] = { &s_dev0, &s_dev1 };
            for (int p = 0; p < 2; p++)
                for (unsigned k = 0; k < MLX5_NUM_RCQP; k++)
                    if (devs[p]->rcqp[k].qpn) uart_printf("  PF%d RC QP の枠 %u: qpn=%u\n", p, k, devs[p]->rcqp[k].qpn);
        } else {
            int pf = -1;
            if (strncmp(a, "pf0", 3) == 0) pf = 0;
            else if (strncmp(a, "pf1", 3) == 0) pf = 1;
            const char *b = (pf >= 0) ? a + 3 : a;
            while (*b == ' ') b++;
            const int is_sq = strncmp(b, "sq", 2) == 0, is_rq = strncmp(b, "rq", 2) == 0, is_qp = strncmp(b, "qp", 2) == 0;
            const char *c = b + 2;
            while (*c == ' ') c++;
            const unsigned n = (unsigned)strtoul(c, NULL, 10);
            if (pf < 0 || !(is_sq || is_rq || is_qp) || *c == 0) {
                uart_printf("qerr: 使い方 qerr | qerr <pf0|pf1> sq|rq <キュー> | qerr <pf0|pf1> qp <枠>\n");
            } else if (is_qp) {
                mlx5_dev_t *d = pf ? &s_dev1 : &s_dev0;
                const uint32_t qpn = (n < MLX5_NUM_RCQP) ? d->rcqp[n].qpn : 0u;
                if (qpn == 0) uart_printf("qerr: PF%d の枠 %u に RC QP は無い\n", pf, n);
                else uart_printf("qerr: PF%d 枠 %u(qpn=%u)を ERR にした -> %s\n", pf, n, qpn,
                                 mlx5_qp_force_err(d, qpn) == 0 ? "ok" : "失敗");
            } else {
                uart_printf("qerr: PF%d %s%u を ERR にした -> %s\n", pf, is_sq ? "SQ" : "RQ", n,
                            mlx5_net_inject_err(pf, is_sq, n) == 0 ? "ok" : "失敗");
            }
        }
    } else if (strncmp(line, "nicstat", 7) == 0) {
        /* nicstat [clear] -- PAUSE・NIC の捨て・受信キューの WQE 切れ・送信キューの空き待ち・TCP の再送
         * (前回の clear からの差分)。性能が落ちたときに「線が止められていたか / どこで捨てたか」を見る */
        shell_nicstat(line + 7);
    } else if (strncmp(line, "twoport", 7) == 0) {
        /* twoport [on [1core]|off] -- 2 ポートで受ける準備。**ターゲットを起動する前に打つ。**
         * on [1core]: pf0 の受信を core2(1core なら core1)に受け持たせ、NVMe のターゲットが「複数コントローラ」(CMIC)と
         * 「共有の名前空間」(NMIC、RDMA は識別子も)を名乗るようにする。その後
         * `nvmet <port>` + `nvmet <port> pf0`、`nvmetrdma <mac1>` + `nvmetrdma <mac0> pf0`、
         * `iscsit both`、`iscsitiser <mac1>` + `iscsitiser <mac0> pf0` で両方の PF に立てる。 */
        const char *p = line + 7;
        while (*p == ' ') p++;
        if (strncmp(p, "on", 2) == 0) {
            /* 1core: pf0 の受信も core1 に受け持たせ、ターゲットの仕事を全部 core1 に集める
             * (`rdmacores 1` と組で使う。RDMA の IO キューはそちらで決まる)。 */
            s_pf0_core = strstr(p, "1core") ? 1u : 2u;
            if (shell_pf0_on_core2() != 0) return;
            g_nvmet_multi_ctrl = 1;
        } else if (strncmp(p, "off", 3) == 0) {
            g_nvmet_multi_ctrl = 0;
        }
        uart_printf("twoport: %s(CMIC / NMIC %s、pf0 の受信 core%u)\n", g_nvmet_multi_ctrl ? "on" : "off",
                    g_nvmet_multi_ctrl ? "あり" : "なし", netif_find("mlx5-pf0") ? netif_find("mlx5-pf0")->owner_core : 0u);
    } else if (strncmp(line, "ipsec", 5) == 0) {
        /* ipsec psk <相手> <鍵> [pf0|pf1] / up / down / del / stat / clear
         * iSCSI の IPsec(ESP AES-GCM-16-128 トランスポート + IKEv2 事前共有鍵)。 */
        shell_ipsec(line + 5);
    } else if (strncmp(line, "iscsitarget", 11) == 0) {
        /* iscsitarget                       -- 設定を表示
         * iscsitarget <ip> [port] [iqn]     -- iSCSI イニシエータの接続先(既定 3260、iqn 省略で Discovery の最初)
         * iscsitarget off                   -- 解除(セッションも閉じる)
         * PLAN_iscsi.md 段階 D。PF0 から繋ぐ(`tcptarget` と同じ)。 */
        shell_iscsitarget(line + 11);
    } else if (strncmp(line, "iscsidiscover", 13) == 0) {
        shell_iscsidiscover();
    } else if (strncmp(line, "iscsidisconnect", 15) == 0) {
        iscsi_ini_close();
        uart_printf("iscsi-ini: 閉じた\n");
    } else if (strncmp(line, "iscsizc", 7) == 0) {
        /* iscsizc [on|off|auto] -- 大きい PDU の本体をゼロコピーの長経路(LSO)で送るか(off = 短経路で刻む、
         * auto = ESP で包む相手だけ短経路。既定 auto)*/
        const char *p = line + 7;
        while (*p == ' ') p++;
        if (strncmp(p, "auto", 4) == 0) g_iscsi_pdu_zerocopy = ISCSI_PDU_ZC_AUTO;
        else if (strncmp(p, "on", 2) == 0) g_iscsi_pdu_zerocopy = 1;
        else if (strncmp(p, "off", 3) == 0) g_iscsi_pdu_zerocopy = 0;
        uart_printf("iscsizc: %s\n", g_iscsi_pdu_zerocopy == ISCSI_PDU_ZC_AUTO ? "auto(ESP の相手だけ短経路で刻む)"
                    : g_iscsi_pdu_zerocopy ? "on(本体はゼロコピーの長経路)" : "off(短経路で刻む)");
    } else if (strncmp(line, "iscsibench", 10) == 0) {
        shell_iscsibench(line + 10);
    } else if (strncmp(line, "iscsitchap", 10) == 0) {
        /* iscsitchap <user> <secret> [<muser> <msecret>] | off -- ターゲットが通常セッションに CHAP を求める */
        shell_iscsi_chap(line + 10, 1);
    } else if (strncmp(line, "isertarget", 10) == 0) {
        /* isertarget <ip> <相手の MAC> [iqn] -- iSER イニシエータの接続先(PF0。iqn 既定は Precision の LIO)*/
        shell_isertarget(line + 10);
    } else if (strncmp(line, "iserbench", 9) == 0) {
        /* iserbench <bs,..> <r|w|rw> <qd> [t秒] -- iSER のスループット(`iscsibench` と同じ要約表)*/
        shell_iserbench(line + 9);
    } else if (strncmp(line, "iserdisconnect", 14) == 0) {
        iscsi_iser_close();
        uart_printf("iser-ini: 閉じた\n");
    } else if (strncmp(line, "iscsitiser", 10) == 0) {
        /* iscsitiser <相手の MAC> [pf0] -- iSER ターゲットを PF1(pf0 なら PF0)で起動(RDMA CM、ポート 3260)
         * iscsitiser stat / clear -- 状態と統計。PLAN_iscsi.md 段階 I。 */
        const char *p = line + 10;
        while (*p == ' ') p++;
        if (*p == 0 || strncmp(p, "stat", 4) == 0) {
            iscsit_iser_status();
        } else if (strncmp(p, "clear", 5) == 0) {
            iscsit_iser_stats_clear();
        } else {
            uint8_t mac[6] = {0};
            unsigned got = 0;
            for (unsigned i = 0; i < 6 && *p; i++) {
                unsigned v = 0, nd = 0;
                while (nd < 2) {
                    const char ch = *p;
                    const int d = (ch >= '0' && ch <= '9') ? ch - '0' : (ch >= 'a' && ch <= 'f') ? ch - 'a' + 10
                                : (ch >= 'A' && ch <= 'F') ? ch - 'A' + 10 : -1;
                    if (d < 0) break;
                    v = (v << 4) | (unsigned)d;
                    p++;
                    nd++;
                }
                if (nd == 0) break;
                mac[i] = (uint8_t)v;
                got++;
                if (*p == ':' || *p == '-') p++;
            }
            if (got != 6) { uart_printf("iscsitiser: <相手の MAC>(例 b8:ce:f6:73:bf:7e)\n"); return; }
            /* pf0 を付けると PF0 で起動する(2 ポートで受けるとき。pf0 は core2 が受け持つ)。 */
            const int pf0 = strstr(p, "pf0") != NULL;
            netif_t *nc = netif_find(pf0 ? "mlx5-pf0" : "mlx5-pf1");
            if (!nc) { uart_printf("iscsitiser: %s 未登録\n", pf0 ? "mlx5-pf0" : "mlx5-pf1"); return; }
            if (pf0 && shell_pf0_on_core2() != 0) return;
            netif_activate(nc);
            /* 記憶域は TCP のターゲット(`iscsit`)と同じ LUN(NVMe の RAM ディスク)。 */
            scsi_set_lun(0, s_x86_nvmet.ram_disk, NVMET_NS1_LBA_COUNT, "vfionvme-lun0");
            scsi_set_lun(1, s_x86_nvmet.ram_disk2, NVMET_NS2_LBA_COUNT, "vfionvme-lun1");
            if (pf0) (void)iscsit_iser_start(&s_dev0, "mlx5-pf0", mac, 1u, s_pf0_core);
            else (void)iscsit_iser_start(&s_dev1, "mlx5-pf1", mac, 0u, 1u);
        }
    } else if (strncmp(line, "iscsichap", 9) == 0) {
        /* iscsichap <user> <secret> [<muser> <msecret>] | off -- イニシエータが CHAP で答える */
        shell_iscsi_chap(line + 9, 0);
    } else if (strncmp(line, "iscsit", 6) == 0) {
        /* iscsit [port] [both] -- iSCSI ターゲットを常駐起動(pf1、既定 3260)。起動済みなら状態を表示
         *                   both で pf0 にも来た接続を受ける(pf0 は core2 が受け持つ)
         * iscsit stat     -- 状態と統計 / iscsit clear -- 統計を 0 に
         * PLAN_iscsi.md 段階 A: Login / Discovery / Text / NOP / Logout。SCSI は段階 B まで
         * CHECK CONDITION を返す。NVMe/TCP ターゲット(`nvmet`)と同時に動かせる。 */
        const char *p = line + 6;
        while (*p == ' ') p++;
        if (strncmp(p, "stat", 4) == 0 || (*p == 0 && iscsit_started())) {
            iscsit_status();
        } else if (strncmp(p, "clear", 5) == 0) {
            iscsit_stats_clear();
            uart_printf("iscsit: 統計を 0 にした\n");
        } else if (strncmp(p, "nopin", 5) == 0) {
            /* iscsit nopin <秒> [待つ秒] -- 生存確認の NOP-In(0 = 打たない。既定 15 / 15)*/
            char *tk[3];
            char tmp[64];
            strncpy(tmp, p + 5, sizeof(tmp) - 1u);
            tmp[sizeof(tmp) - 1u] = 0;
            const unsigned n = shell_tokenize(tmp, tk, 3);
            if (n >= 1) g_iscsit_nopin_ms = (uint32_t)atoi(tk[0]) * 1000u;
            if (n >= 2) g_iscsit_nopin_wait_ms = (uint32_t)atoi(tk[1]) * 1000u;
            uart_printf("iscsit: NOP-In は無通信 %u 秒で打ち、%u 秒待つ\n", g_iscsit_nopin_ms / 1000u,
                        g_iscsit_nopin_wait_ms / 1000u);
        } else if (strncmp(p, "ackpiggy", 8) == 0) {
            /* iscsit ackpiggy [on|off] -- 受信の ACK を応答へ相乗りさせる(張ったままの接続にも効く。既定 off)*/
            const char *q = p + 8;
            while (*q == ' ') q++;
            if (strncmp(q, "on", 2) == 0) g_iscsit_ackpiggy = 1;
            else if (strncmp(q, "off", 3) == 0) g_iscsit_ackpiggy = 0;
            uart_printf("iscsit: ackpiggy %s\n", g_iscsit_ackpiggy ? "on" : "off");
        } else if (strncmp(p, "txyield", 7) == 0) {
            /* iscsit txyield [off|on|win|short] -- 送信キューの空きが半分を切ったら(win は TCP の窓が足りなくても、
             * short はさらに短経路の再送用の枠が半分を切っても)
             * 順番を譲る(既定 win。off が直す前)*/
            const char *q = p + 7;
            while (*q == ' ') q++;
            if (strncmp(q, "short", 5) == 0) g_iscsit_tx_yield = 3;
            else if (strncmp(q, "win", 3) == 0) g_iscsit_tx_yield = 2;
            else if (strncmp(q, "on", 2) == 0) g_iscsit_tx_yield = 1;
            else if (strncmp(q, "off", 3) == 0) g_iscsit_tx_yield = 0;
            uart_printf("iscsit: txyield %s\n", g_iscsit_tx_yield >= 3u ? "short(送信キュー + TCP の窓 + 短経路の枠)"
                        : g_iscsit_tx_yield >= 2u ? "win(送信キュー + TCP の窓)"
                        : g_iscsit_tx_yield ? "on(送信キュー)" : "off");
        } else if (strncmp(p, "logout", 6) == 0) {
            /* iscsit logout <接続番号> -- Async Message でログアウトを求める */
            iscsit_request_logout((unsigned)atoi(p + 6));
        } else if (strncmp(p, "corrupt", 7) == 0) {
            /* iscsit corrupt h|d [N] -- 次に送る N 個(既定 1)のヘッダ / データダイジェストを壊す */
            const char *q = p + 7;
            while (*q == ' ') q++;
            const char kind = *q;
            if (*q) q++;
            while (*q == ' ') q++;
            const uint32_t n = (*q >= '0' && *q <= '9') ? (uint32_t)atoi(q) : 1u;
            if (kind == 'h') g_iscsit_corrupt_hdgst = n;
            else if (kind == 'd') g_iscsit_corrupt_ddgst = n;
            uart_printf("iscsit: 次に送るダイジェストを壊す ヘッダ %u / データ %u\n",
                        g_iscsit_corrupt_hdgst, g_iscsit_corrupt_ddgst);
        } else {
            uint16_t port = ISCSI_PORT;
            if (*p >= '0' && *p <= '9') port = (uint16_t)atoi(p);
            const int both = strstr(p, "both") != NULL;
            netif_t *ctx1 = netif_find("mlx5-pf1");
            if (!ctx1) { uart_printf("iscsit: mlx5-pf1 未登録\n"); return; }
            if (smp_boot_core1() == 0) netif_set_owner_core(ctx1, 1u);
            if (both && shell_pf0_on_core2() != 0) return;
            /* 記憶域は NVMe の RAM ディスクを共有する(LUN 0 = nsid 1、LUN 1 = nsid 2)。
             * iSCSI で書いて NVMe/TCP で読む照合ができる。 */
            scsi_set_lun(0, s_x86_nvmet.ram_disk, NVMET_NS1_LBA_COUNT, "vfionvme-lun0");
            scsi_set_lun(1, s_x86_nvmet.ram_disk2, NVMET_NS2_LBA_COUNT, "vfionvme-lun1");
            /* both: どちらのポートに来た接続も受ける(待ち受けを PF に縛らない)。 */
            if (iscsit_start(port, both ? NULL : ctx1) == 0)
                uart_printf("iscsit: iSCSI ターゲット常駐起動(%s, port %u, %s)\n", both ? "pf0 + pf1" : "pf1",
                            port, ISCSIT_DEFAULT_IQN);
        }
    } else if (strncmp(line, "nvmetauth", 9) == 0) {
        /* nvmetauth                                      -- 設定を表示
         * nvmetauth <hostnqn> <DHHC-1:..:..:> [sha256|sha384|sha512]
         * nvmetauth off
         *
         * NVMe/TCP ターゲットが DH-HMAC-CHAP でホストを確かめる(nvmet_auth.c)。
         * 鍵は `nvme gen-dhchap-key` で作る。**効くのは次の Connect から。** */
        nvmet_auth_shell(line + 9);
    } else if (strncmp(line, "nvmettxyield", 12) == 0) {
        /* nvmettxyield [off|nic|tls|room|on] -- NVMe/TCP の IO ジョブが、送信キューの空きが半分を切ったら残りの
         * コマンドを次の周回へ回して同じコアのほかのジョブに順番を譲るか(nic、SPEC 27.15)。tls は
         * それに加えて、TLS の読み出しの前に短経路の再送用の枠と送信窓を見て、足りなければ譲る(SPEC 27.14)。
         * room(既定、on と同じ)はさらに、平文の大きい読み出しの前に長経路の枠と送信窓を見る(SPEC 27.18)。
         * **off / nic / tls が直す前の挙動**(陰性対照)。 */
        const char *p = line + 12;
        while (*p == ' ') p++;
        if (strncmp(p, "on", 2) == 0 || strncmp(p, "room", 4) == 0) g_nvmet_tx_yield = 3u;
        else if (strncmp(p, "tls", 3) == 0) g_nvmet_tx_yield = 2u;
        else if (strncmp(p, "nic", 3) == 0) g_nvmet_tx_yield = 1u;
        else if (strncmp(p, "off", 3) == 0) g_nvmet_tx_yield = 0u;
        uart_printf("nvmettxyield: %s\n", g_nvmet_tx_yield >= 3u ? "room" :
                    g_nvmet_tx_yield >= 2u ? "tls" : g_nvmet_tx_yield ? "nic" : "off");
    } else if (strncmp(line, "nvmetfair", 9) == 0) {
        /* nvmetfair [on|off] -- NVMe/TCP の IO ジョブが 1 回の step で処理するのを、入った時点で ready-ring に
         * 積まれていたコマンドまでにするか(既定 on)。**off が直す前の挙動**(陰性対照。送信の待ちの間に届いた
         * 同じ接続のコマンドも続けて処理し、1 コアの 256KiB 読み出しでほかの接続を飢えさせた。SPEC 27.18)。
         * `nvmetqueues` の「1 回の step で最大」で効き方が見える。 */
        const char *p = line + 9;
        while (*p == ' ') p++;
        if (strncmp(p, "on", 2) == 0) g_nvmet_fair = 1u;
        else if (strncmp(p, "off", 3) == 0) g_nvmet_fair = 0u;
        uart_printf("nvmetfair: %s\n", g_nvmet_fair ? "on" : "off");
    } else if (strncmp(line, "tlssplit", 8) == 0) {
        /* tlssplit [on|off] -- TLS の大きい応答を、相手の窓が足りなければ途中で止めて次の周回で続きを送るか
         * (既定 on。同じコアに TLS の IO ジョブが 2 本以上のときだけ働く)。**off が直す前の挙動**(陰性対照。
         * 応答を送り切るまでその場で窓を待ち、受信窓の小さい相手に 1 コアで読み出すとほかの接続が止まった。
         * SPEC 27.4)。`nvmetqueues` の「TLS の送り残しで譲った」で効き方が見える。 */
        const char *p = line + 8;
        while (*p == ' ') p++;
        if (strncmp(p, "on", 2) == 0) g_nvmet_tls_split = 1u;
        else if (strncmp(p, "off", 3) == 0) g_nvmet_tls_split = 0u;
        uart_printf("tlssplit: %s\n", g_nvmet_tls_split ? "on" : "off");
    } else if (strncmp(line, "ramdif", 6) == 0) {
        /* ramdif [on|cpu|off|fail|clear] -- ターゲットの RAM ディスクの保護情報(T10-DIF、dif.h)。
         * on(既定)= 付けて照合する(RDMA は HCA に署名のオフロードがあればそれで)/ cpu = すべて CPU で /
         * off = 付けない。off から戻すときは全部の PI を今のデータから作り直す。fail = 次の照合を 1 回
         * わざと失敗させる(陰性対照)。corrupt <lba> = そのブロックのデータだけを 1 ビット壊す(陰性対照。
         * 書き直せば戻る)。bench = 付与と照合の速さ。clear = 統計を消す。 */
        const char *p = line + 6;
        while (*p == ' ') p++;
        uint32_t old = g_dif_mode;
        if (strncmp(p, "on", 2) == 0) g_dif_mode = DIF_MODE_ON;
        else if (strncmp(p, "cpu", 3) == 0) g_dif_mode = DIF_MODE_CPU;
        else if (strncmp(p, "off", 3) == 0) g_dif_mode = DIF_MODE_OFF;
        else if (strncmp(p, "fail", 4) == 0) g_dif_fail_next = 1u;
        else if (strncmp(p, "clear", 5) == 0) dif_stat_clear();
        else if (strncmp(p, "bench", 5) == 0) dif_bench();
        else if (strncmp(p, "verify", 6) == 0) dif_verify_all();
        else if (strncmp(p, "test", 4) == 0) {
            /* ramdif test [none|umrnf,nowait] -- 署名のオフロードの費用を切り分ける試験
             * (mlx5_qp.h の MLX5_SIGT_*。正しさを捨てるので測定専用。none で戻す)。 */
            const char *q = p + 4;
            while (*q == ' ') q++;
            if (*q) {
                uint32_t v = 0;
                if (strstr(q, "umrnf"))   v |= MLX5_SIGT_UMRNF;
                if (strstr(q, "nowait"))  v |= MLX5_SIGT_NOWAIT;
                g_mlx5_sig_test = v;
            }
            const uint32_t v = g_mlx5_sig_test;
            uart_printf("ramdif test:%s%s%s\n", v ? "" : " none", (v & MLX5_SIGT_UMRNF) ? " umrnf" : "",
                        (v & MLX5_SIGT_NOWAIT) ? " nowait" : "");
        }
        else if (strncmp(p, "corrupt", 7) == 0) {
            unsigned long long lba = strtoull(p + 7, NULL, 0);
            uart_printf("ramdif: LBA %llu のデータを壊す -> %s\n", lba, dif_corrupt(lba) == 0 ? "壊した" : "範囲外");
        }
        if (old == DIF_MODE_OFF && g_dif_mode != DIF_MODE_OFF) {
            uint64_t n = dif_resync_all();
            uart_printf("ramdif: PI を作り直した(%llu ブロック)\n", (unsigned long long)n);
        }
        uart_printf("ramdif: %s%s\n", g_dif_mode == DIF_MODE_OFF ? "off" : g_dif_mode == DIF_MODE_CPU ? "cpu" : "on",
                    g_dif_fail_next ? "(次の照合を失敗させる)" : "");
        dif_stat_show();
    } else if (strncmp(line, "nvmetexcl", 9) == 0) {
        /* nvmetexcl [on|off] -- 動いている IO キューのジョブを、同じコントローラの admin / ほかの IO キューと
         * 排他するか(既定 off = 動き出したら排他を外す)。**on が直す前の挙動**(陰性対照。`netmt 2` で接続が
         * 3 本と 1 本に分かれると TLS の読み出しが半分以下になった。SPEC 27.4)。効くのは次の接続から。 */
        const char *p = line + 9;
        while (*p == ' ') p++;
        if (strncmp(p, "on", 2) == 0) g_nvmet_io_excl = 1u;
        else if (strncmp(p, "off", 3) == 0) g_nvmet_io_excl = 0u;
        uart_printf("nvmetexcl: %s\n", g_nvmet_io_excl ? "on(動いている IO キューも排他)" : "off(動き出したら排他を外す)");
    } else if (strncmp(line, "nvmetqueues", 11) == 0) {
        /* nvmetqueues [N]
         *
         * ターゲットが受け付ける IO キュー(= IO コネクション)の本数。
         * **1 にすると複数化を入れる前とまったく同じ挙動になる**ので、
         * txdrop / mld off と同じ「陰性対照を恒久的に残す」枠。
         *
         * **効くのは次のセッションから。** ホストとは Set Features
         * (Number of Queues)で 1 回だけ合意するので、確立済みのセッションの
         * 本数は変えられない。A/B するときは Pi5 側で nvme disconnect →
         * 値を変える → nvme connect の順にする。 */
        const char *p = line + 11;
        while (*p == ' ') p++;
        if (*p != '\0') {
            int n = atoi(p);
            if (n < 1 || n > (int)NVMET_IO_QUEUES) {
                uart_printf("usage: nvmetqueues [1..%u]\n", (unsigned)NVMET_IO_QUEUES);
                return;
            }
            g_nvmet_io_queues = (uint32_t)n;
        }
        nvmet_io_queues_show(&s_x86_nvmet);
    } else if (strncmp(line, "netmt", 5) == 0) {
        /* netmt [N]
         *
         * **受信を N コアへ分散する**(1 = 従来の単一コア = 陰性対照)。
         *
         * NIC の受信キューは PF に 1 本しか無いので、**RQ を見るのは常に
         * 1 コア**。そのコアが TCP/UDP の 4-tuple ハッシュで担当コアを決め、
         * 自分の担当でなければそのコアのリングへ渡す。**同じコネクションは
         * 必ず同じコアへ行く**ので、TCP の状態をコアまたぎで触らずに済む。
         *
         * nvmet のジョブは **accept した瞬間にそのコネクションのコアへ
         * 自分を移す**(job_pin_to_core)ので、受信 upcall と送信が同じ
         * コアに揃う。**送信 SQ は PF に 1 本なので、有効な間だけ
         * スピンロックで直列化する。**
         *
         * **変えるのは接続していないとき。** 既に確立しているコネクションの
         * 担当コアは変わらないので、混ざると受信と処理が別コアになる。 */
        const char *p = line + 5;
        while (*p == ' ') p++;
        if (*p != '\0') {
            int n = atoi(p);
            /* 使うのは core1..coreN(core0 はシェルなので載せない)。 */
            if (n < 1 || n > (int)SMP_MAX_CORES - 1) {
                uart_printf("usage: netmt [1..%u]  (core1..coreN を使う)\n",
                            (unsigned)SMP_MAX_CORES - 1u);
                return;
            }
            /* **受信キューを持たせるコアは先に起こす。** 起きていないコアの RQ は
             * 誰も見ないので、そこへハッシュされたコネクションが黙って止まる。 */
            if (smp_boot_cores_upto((unsigned)n) != 0) {
                uart_printf("[!] netmt: core1..core%d の起動に失敗\n", n);
                return;
            }
            /* **NIC 側の RSS を先に切り替える。** ここを忘れると、コアだけ
             * 増やしても全フレームが rxq[0] に来て core1 以外は空回りする。 */
            if (mlx5_net_set_rss((unsigned)n) != 0) {
                uart_printf("[!] netmt: RSS の切り替えに失敗(RQT/TIR が作れていない)\n");
                return;
            }
            g_net_mt_cores = (uint32_t)n;
            for (unsigned c = 0; c < SMP_MAX_CORES; c++) g_net_mt_consumed[c].v = 0;
        }
        uart_printf("netmt: %u コアへ分散 (1=従来。NIC の RSS が core1..coreN の RQ へ配る)\n",
                    g_net_mt_cores);
        for (unsigned c = 0; c < SMP_MAX_CORES; c++) {
            if (g_net_mt_consumed[c].v)
                uart_printf("  core%u が処理した受け渡し: %llu\n", c,
                            (unsigned long long)g_net_mt_consumed[c].v);
        }
    } else if (strncmp(line, "tcprxburst", 10) == 0) {
        /* tcprxburst [N]
         *
         * イニシエータのパイプラインが 1 周で受信処理を何回進めるか。
         * **1 が従来の挙動(陰性対照)。**
         *
         * 受信は 1 回で 1 状態しか進まない(ヘッダ → 本体)ので、1 周 1 回だと
         * **応答 1 個に 2 周かかり、1 周あたりの完了が 0.5 件**にしかならない。
         * すると送信ループに積まれるコマンドも 1 周 0.5 件になり、
         * **複数コマンドを 1 セグメントにまとめる余地が消える。** */
        const char *p = line + 10;
        while (*p == ' ') p++;
        if (*p != '\0') {
            int n = atoi(p);
            if (n < 1 || n > 256) { uart_printf("usage: tcprxburst [1..256]\n"); return; }
            g_nvme_rx_burst = (uint32_t)n;
        }
        uart_printf("tcprxburst: %u 回/周\n", g_nvme_rx_burst);
    } else if (strncmp(line, "tcpnagle", 8) == 0) {
        /* tcpnagle [off|<周回数>]
         *
         * **RFC 896(Nagle)と同じ考え方の溜め込み。** 送信ループ 1 周で
         * 積まれるコマンドは平均 0.5 個しかないので、毎周出すと結局
         * 1 コマンド 1 セグメントになる。**未 ACK が 0 なら必ず即送信する**
         * ので、深さ 1 のレイテンシは悪化しない(溜めるのは、どうせ相手の
         * ACK 待ちで止まっているときだけ)。
         *
         * 指定した周回数だけ保留したら、溜まり具合にかかわらず出す
         * (相手の遅延 ACK タイマと噛み合って止まらないようにする保険)。
         * **0 が従来の挙動 = 陰性対照。** */
        const char *p = line + 8;
        while (*p == ' ') p++;
        if (strncmp(p, "off", 3) == 0)   g_nvme_tcp_nagle = 0u;
        else if (*p >= '0' && *p <= '9') g_nvme_tcp_nagle = (uint32_t)atoi(p);
        else if (*p != '\0') {
            uart_printf("usage: tcpnagle [off|<周回数>]\n");
            return;
        }
        uart_printf("tcpnagle: %u 周まで保留  (保留した回数 %llu)\n",
                    g_nvme_tcp_nagle, (unsigned long long)g_nvme_tcp_nagle_held);
        g_nvme_tcp_nagle_held = 0;
    } else if (strncmp(line, "tcpbatch", 8) == 0) {
        /* tcpbatch [on|off]
         *
         * **複数コマンドの PDU を 1 つの TCP セグメントにまとめるか。**
         * off がまとめる前の挙動(陰性対照)。
         *
         * SPDK は 1 パケットに約 8 コマンドを載せてくる(実測 0.122
         * パケット/コマンド)のに対し、まとめないと 1.13 になる。相手の
         * 受信処理は**パケット単位**なので、まとめるほど相手の仕事が減る。
         *
         * `tcpcoalesce`(1 コマンド内のヘッダ+データをまとめる)とは別物で、
         * こちらは**コマンドをまたいで**まとめる。 */
        const char *p = line + 8;
        while (*p == ' ') p++;
        if (strncmp(p, "on", 2) == 0)       g_nvme_tcp_batch = 1u;
        else if (strncmp(p, "off", 3) == 0) g_nvme_tcp_batch = 0u;
        else if (*p >= '0' && *p <= '9')    g_nvme_tcp_batch = (uint32_t)atoi(p);
        else if (*p != '\0') {
            uart_printf("usage: tcpbatch [on|off|<バイト数>]\n");
            return;
        }
        if (g_nvme_tcp_batch == 0u)      uart_printf("tcpbatch: off (1コマンド1セグメント)\n");
        else if (g_nvme_tcp_batch == 1u) uart_printf("tcpbatch: on (上限は MSS)\n");
        else                             uart_printf("tcpbatch: on (上限 %u バイト)\n", g_nvme_tcp_batch);
    } else if (strncmp(line, "rdmacores", 9) == 0) {
        /* rdmacores [N]
         *
         * **RDMA ターゲットの IO キューを何コアへ散らすか**(1=従来)。
         * SPDK は CPU マスクぶんの reactor(poll group)へ qpair を
         * round-robin で配り、kernel nvmet-rdma はキューごとに comp_vector を
         * 変えて別 CPU で完了処理を回す。**どちらも複数コアを使う。**
         *
         * **`netmt`(Ethernet の RSS)とは独立**。RDMA は RC QP の CQ を
         * ジョブが直接ポーリングするので NIC 側の設定は要らず、
         * **ジョブの pin 先を散らすだけでよい。**
         *
         * **効くのは次のセッションから**(既に立っているジョブは動かさない)。
         * `txdrop` と同じ恒久デバッグ機能。 */
        const char *p = line + 9;
        while (*p == 32) p++;
        int n = (*p != 0) ? atoi(p) : 0;
        if (n >= 1 && n <= (int)SMP_MAX_CORES - 1) {
            if (smp_boot_cores_upto((unsigned)n) != 0) {
                uart_printf("[!] rdmacores: core1..core%d の起動に失敗\n", n);
                return;
            }
            g_nvmet_rdma_cores = (uint32_t)n;
        } else if (*p != 0) {
            uart_printf("usage: rdmacores [1..%u]\n", (unsigned)SMP_MAX_CORES - 1u);
            return;
        }
        uart_printf("rdmacores: %u コアへ round-robin (1=従来。次のセッションから)\n",
                    g_nvmet_rdma_cores);
    } else if (strncmp(line, "rdmastat", 8) == 0) {
        /* rdmastat [clear]
         *
         * **RDMA ターゲットのキューごとの処理量。** 4 本の IO キューが
         * 1 コアで順に回るので、**遅いときに「均等に分散している」のか
         * 「1 本に偏っている」のかを見分ける手段がこれしかない**
         * (TCP 側の `nvmetqueues` に相当するもの)。
         *
         * 空回りの割合はポーリングの余裕を表す。**空回りが多いのに遅いなら
         * CPU 律速ではなく相手待ち**(`plstat` と同じ読み方)。
         *
         * **負荷中は常駐シェルが応答しない**ので、`clear` -> 負荷 ->
         * `rdmastat` と前後で挟んで差を取ること。 */
        const char *p = line + 8;
        while (*p == 32) p++;
        if (*p == 99) {   /* 'c' = clear */
            for (unsigned q = 0; q <= NVMET_RDMA_IO_QUEUES; q++) {
                g_nvmetr_polls[q][0] = 0;
                g_nvmetr_empty[q][0] = 0;
                g_nvmetr_cmds[q][0]  = 0;
            }
            uart_printf("rdmastat: クリアしました\n");
            return;
        }
        uart_printf("rdmastat: キューごとの処理量(qid 0=admin)\n");
        uint64_t tot_cmds = 0, tot_polls = 0;
        for (unsigned q = 0; q <= NVMET_RDMA_IO_QUEUES; q++) {
            uint64_t polls = g_nvmetr_polls[q][0];
            uint64_t empty = g_nvmetr_empty[q][0];
            uint64_t cmds  = g_nvmetr_cmds[q][0];
            if (polls == 0 && cmds == 0) continue;
            tot_cmds += cmds;
            tot_polls += polls;
            uart_printf("  qid=%u polls=%llu empty=%llu (%lu%%) cmds=%llu 1周あたり=%lu.%02lu\n",
                        q, (unsigned long long)polls, (unsigned long long)empty,
                        (unsigned long)(polls ? (empty * 100u) / polls : 0u),
                        (unsigned long long)cmds,
                        (unsigned long)(polls ? cmds / polls : 0u),
                        (unsigned long)(polls ? ((cmds * 100u) / polls) % 100u : 0u));
        }
        uart_printf("  合計 polls=%llu cmds=%llu\n",
                    (unsigned long long)tot_polls, (unsigned long long)tot_cmds);
    } else if (strncmp(line, "ntcopy", 6) == 0) {
        /* ntcopy [N]
         *
         * RDMA の in-capsule write のコピーを**何バイト以上で非一時ストアに
         * するか**(既定 1024)。0 なら常に非一時。
         * **512B の write が直前のトラフィック次第で 600k と 777k を
         * 行き来する**ので、書き込み先がキャッシュに無いときの
         * read-for-ownership が効いているかを切り分けるために置いた。 */
        const char *p = line + 6;
        while (*p == 32) p++;
        if (*p >= 48 && *p <= 57) g_nvmetr_nt_copy_min = (uint32_t)atoi(p);
        else if (*p != 0) {
            uart_printf("usage: ntcopy [バイト数]\n");
            return;
        }
        uart_printf("ntcopy: %u バイト以上を非一時ストアでコピー\n",
                    g_nvmetr_nt_copy_min);
    } else if (strncmp(line, "ackpiggy", 8) == 0) {
        /* ackpiggy [on|off]
         *
         * 受信への ACK を、直後に出す応答セグメントへ**相乗り**させるか。
         * **off が相乗り前の挙動(陰性対照)。**
         *
         * 裸の ACK を毎回別セグメントで返すと 1 コマンドが 2 パケットに
         * なる。応答は同じ tick のうちに出るので、**遅延を増やさずに
         * パケットを減らせる**(`ackthresh` の間引きと違って待たせない)。
         * upcall を持つコネクション(nvmet の IO キュー)だけで効く。 */
        const char *p = line + 8;
        while (*p == 32) p++;
        if (strncmp(p, "on", 2) == 0)       g_tcp_ack_piggyback = 1u;
        else if (strncmp(p, "off", 3) == 0) g_tcp_ack_piggyback = 0u;
        else if (*p >= 48 && *p <= 57)      g_tcp_ack_piggyback = (uint32_t)atoi(p);
        else if (*p != 0) {
            uart_printf("usage: ackpiggy [on|off|<周回数>]\n");
            return;
        }
        uart_printf("ackpiggy: %u 周まで借りる (0=相乗りしない)\n",
                    g_tcp_ack_piggyback);
    } else if (strncmp(line, "nvmetbatch", 10) == 0) {
        /* nvmetbatch [on|off]
         *
         * **ターゲット側**で、複数コマンドの応答 PDU を 1 つの TCP セグメント
         * へ束ねるか。**既定は off。**
         *
         * **イニシエータ側の `tcpbatch`(既定 on)とは既定が逆なので、
         * 同じ旗にはできない。** 測ると相手の受信パケットは 1.53 -> 1.22 個/
         * コマンドへ減るのに、スループットは 233k -> 213k と 9% 落ちた
         * (相手の cpu0 は 85% -> 84% で変わらない)。**相手を律速して
         * いるのはパケット数ではなく、応答を溜めるぶんのレイテンシが
         * そのまま損になる。** 陰性の記録として残してある。 */
        const char *p = line + 10;
        while (*p == ' ') p++;
        if (strncmp(p, "on", 2) == 0)       g_nvmet_tcp_batch = 1u;
        else if (strncmp(p, "off", 3) == 0) g_nvmet_tcp_batch = 0u;
        else if (*p != '\0') {
            uart_printf("usage: nvmetbatch [on|off]\n");
            return;
        }
        uart_printf("nvmetbatch: %s (ターゲットの応答PDUを1セグメントへ束ねる)\n",
                    g_nvmet_tcp_batch ? "on" : "off");
    } else if (strncmp(line, "tcpcoalesce", 11) == 0) {
        /* tcpcoalesce [on|off]
         *
         * in-capsule write のヘッダ(72B)とデータを **1 つの TCP セグメント**
         * にまとめるか。**off がまとめる前の挙動(陰性対照)。**
         *
         * まとめないと 1 コマンドが 2 パケットになり、**相手のパケット処理
         * 能力を 2 倍消費する**(実測: Pi5 相手に 1 コマンド 2.13 パケット、
         * 512B write が 131k で頭打ち。まとめると 1.13 パケット / 190k)。
         *
         * **コネクション単位ではないので、同じセッションのまま交互に
         * 切り替えて A/B できる。** 戻し忘れに注意。 */
        /* **イニシエータ側(in-capsule write)とターゲット側(C2HData)の
         * 両方をまとめて切り替える。** どちらも「PDU のヘッダと本体を
         * 別々に送ると相手が 2 パケットとして処理する」という同じ形で、
         * 方向A ではイニシエータ側、方向B ではターゲット側だけが効くので、
         * 1 つの旗で両方を倒しても取り違えようがない。 */
        const char *p = line + 11;
        while (*p == ' ') p++;
        if (strncmp(p, "on", 2) == 0)       g_nvme_tcp_coalesce = g_nvmet_tcp_coalesce = 1u;
        else if (strncmp(p, "off", 3) == 0) g_nvme_tcp_coalesce = g_nvmet_tcp_coalesce = 0u;
        else if (*p != '\0') {
            uart_printf("usage: tcpcoalesce [on|off]\n");
            return;
        }
        uart_printf("tcpcoalesce: %s (ヘッダ+データを1セグメントにまとめる)\n",
                    g_nvme_tcp_coalesce ? "on" : "off");
    } else if (strncmp(line, "tcpconns", 8) == 0) {
        /* tcpconns -- 確立済みの全コネクションの送信側の状態(未確認量・cwnd・相手の窓・送信枠)。 */
        tcp_conns_show();
    } else if (strncmp(line, "tcpasync", 8) == 0) {
        /* tcpasync [N|clear]
         *
         * 短い非同期送信(<=512B)の再送リングの実効本数。**満杯になると
         * tcp_send_async_short() が ACK を待ってその場でブロックする**ので、
         * ここがイニシエータのスループット上限を決める。
         * **16 が従来値(陰性対照)。**
         *
         * **ベンチの合間に変えること。** リングに要素が残っている状態で
         * 変えると添字がずれて再送内容が壊れる。 */
        const char *p = line + 8;
        while (*p == ' ') p++;
        if (strncmp(p, "winlen", 6) == 0) {
            /* tcpasync winlen on|off -- 送る長さまで含めて受信ウィンドウを守るか。
             * off が直す前の判定(陰性対照)。**戻し忘れると相手の窓を超えて
             * 送り、Linux に捨てられて再送タイムアウトを待つ。** */
            const char *q = p + 6;
            while (*q == ' ') q++;
            if (strncmp(q, "on", 2) == 0) g_tcp_short_win_len = 1u;
            else if (strncmp(q, "off", 3) == 0) g_tcp_short_win_len = 0u;
            uart_printf("tcpasync winlen: %s\n", g_tcp_short_win_len ? "on(既定)" : "off(従来の判定)");
            return;
        } else if (strncmp(p, "clear", 5) == 0) {
            g_tcp_async_short_stalls = 0;
            g_tcp_async_short_winwait = 0;
            g_tcp_win_over[0] = g_tcp_win_over[1] = 0;
            g_tcp_async_long_winwait = g_tcp_async_long_cwndlim = g_tcp_async_long_full = 0;
        } else if (*p != '\0') {
            int n = atoi(p);
            if (n < 1 || n > (int)TCP_ASYNC_SHORT_CAP_MAX) {
                uart_printf("usage: tcpasync [1..%u|clear]\n", (unsigned)TCP_ASYNC_SHORT_CAP_MAX);
                return;
            }
            g_tcp_async_short_cap = (unsigned)n;
            g_tcp_async_short_stalls = 0;
            g_tcp_async_short_winwait = 0;
        }
        uart_printf("tcpasync: 実効 %u 本 (最大 %u、従来値 16)  満杯待ち %llu 回\n",
                    g_tcp_async_short_cap, (unsigned)TCP_ASYNC_SHORT_CAP_MAX,
                    (unsigned long long)g_tcp_async_short_stalls);
        uart_printf("  送信ウィンドウ待ち %llu 回 (最後: usable=%u outstanding=%u cwnd=%u snd_win=%u)\n",
                    (unsigned long long)g_tcp_async_short_winwait,
                    g_tcp_win_last_usable, g_tcp_win_last_outstanding,
                    g_tcp_win_last_cwnd, g_tcp_win_last_sndwin);
        uart_printf("  長経路: 窓待ち %llu 回(うち cwnd < 相手の窓 %llu 回、最後: outstanding=%u cwnd=%u snd_win=%u)"
                    "  再送スロット満杯待ち %llu 回\n",
                    (unsigned long long)g_tcp_async_long_winwait, (unsigned long long)g_tcp_async_long_cwndlim,
                    g_tcp_long_last_outstanding, g_tcp_long_last_cwnd, g_tcp_long_last_sndwin,
                    (unsigned long long)g_tcp_async_long_full);
        uart_printf("  受信ウィンドウ超えの送信 通常 %llu 回 / LSO %llu 回 (最後: 未確認から %u バイト先に %u バイト、窓 %u)"
                    "  窓の確認 %llu 回\n",
                    (unsigned long long)g_tcp_win_over[0], (unsigned long long)g_tcp_win_over[1],
                    g_tcp_win_over_last_off, g_tcp_win_over_last_len, g_tcp_win_over_last_win,
                    (unsigned long long)g_tcp_zwp_count);
    } else if (strncmp(line, "plstat", 6) == 0) {
        /* plstat [clear]
         *
         * イニシエータのパイプライン計装。**深さを上げてもスループットが
         * 伸びない**とき、CPU 律速なのか待ちなのかを分ける唯一の手段
         * (ポーリングループなので CPU 使用率は常に 100% に見える)。
         *
         * **completes/loops が 1 前後なら、1 周のコストがそのまま
         * 1 コマンドのコストになっている = CPU 律速。** 1 を大きく下回る
         * なら空回り(待ち)。 */
        const char *p = line + 6;
        while (*p == ' ') p++;
        if (strncmp(p, "clear", 5) == 0) {
            g_pl_loops = 0; g_pl_submits = 0; g_pl_completes = 0;
            g_pl_scan_steps = 0; g_pl_slot_steps = 0;
        }
        uint64_t lo = g_pl_loops, su = g_pl_submits, co = g_pl_completes;
        uart_printf("plstat: ループ %llu / 送信 %llu / 完了 %llu\n",
                    (unsigned long long)lo, (unsigned long long)su,
                    (unsigned long long)co);
        uart_printf("  1周あたり完了 %llu.%03llu 件 (1 前後なら CPU 律速)\n",
                    (unsigned long long)(lo ? co / lo : 0u),
                    (unsigned long long)(lo ? (co * 1000u / lo) % 1000u : 0u));
        uart_printf("  1完了あたり走査: cid探索 %llu 要素 / スロット走査 %llu 要素\n",
                    (unsigned long long)(co ? g_pl_scan_steps / co : 0u),
                    (unsigned long long)(co ? g_pl_slot_steps / co : 0u));
    } else if (strncmp(line, "jobpark", 7) == 0) {
        /* jobpark [on|off|clear]
         *
         * 眠っているジョブ(未接続の IO キュー、コマンド待ちの IO キュー)を
         * スケジューラがロックを取らずに飛ばす最適化の on/off。
         * **off が「複数キュー化したまま park を入れる前」の挙動**なので、
         * txdrop / incapsule / nvmetqueues と同じ恒久的な陰性対照。
         *
         * **RDMA と違い TCP はコネクション単位の設定ではない**ので、
         * セッションを張り直さずに交互 A/B できる(この環境の A/B は
         * 必ず交互に組むこと)。**off のまま忘れないこと。** */
        const char *p = line + 7;
        while (*p == ' ') p++;
        if (strncmp(p, "on", 2) == 0)        g_job_park_enable = 1;
        else if (strncmp(p, "off", 3) == 0)  g_job_park_enable = 0;
        else if (strncmp(p, "clear", 5) == 0) job_park_stats_clear();
        else if (*p != '\0') {
            uart_printf("usage: jobpark [on|off|clear]\n");
            return;
        }
        job_park_stats_dump();
    } else if (strncmp(line, "nvmetpr", 7) == 0) {
        /* 予約(Reservation)の状態: 名前空間ごとの登録者・保持者・世代。 */
        nvmet_pr_show();
    } else if (strncmp(line, "nvmens", 6) == 0) {
        /* 名前空間の一覧 / 追加 / 削除。**稼働中に叩くと D6 の AER が発火し、
         * ホストが名前空間を再スキャンする**(D8 と組で確かめる項目)。 */
        const char *p = line + 6;
        while (*p == ' ') p++;
        if (*p == '\0') { nvmet_ns_show(&s_x86_nvmet); return; }
        int add = (strncmp(p, "add", 3) == 0);
        int del = (strncmp(p, "del", 3) == 0);
        if (!add && !del) {
            uart_printf("usage: nvmens [add <nsid> | del <nsid>]\n");
            return;
        }
        p += 3;
        while (*p == ' ') p++;
        uint32_t nsid = (uint32_t)atoi(p);
        if (nvmet_ns_set_active(&s_x86_nvmet, nsid, add) == 0) {
            nvmet_ns_show(&s_x86_nvmet);
        }
    } else if (strncmp(line, "incapsule", 9) == 0) {
        /* incapsule [on|off]
         *
         * write を Command Capsule に載せる(in-capsule)か、R2T を待ってから
         * H2CData で送るかを切り替える恒久デバッグ機能。txdrop / mld off と
         * 同じ位置づけで、**off に戻し忘れると以後の測定が全部変わる**。
         *
         * 相手が Linux の nvmet-tcp のときは off にすると write が固まる
         * (「長さが inline_data_size 以下の write は in-capsule のはず」と
         * 決め打ちして R2T を送らないため)。自作ターゲット相手なら
         * どちらでも通るので、この 2 つを交互に測れば A/B できる。 */
        char *arg = line + 9;
        while (*arg == ' ') arg++;
        if (strncmp(arg, "off", 3) == 0)     s_incapsule_disable = 1;
        else if (strncmp(arg, "on", 2) == 0) s_incapsule_disable = 0;
        /* **TCP と RDMA で相手の広告値が違う**ので両方出す(片方だけ出すと、
         * RDMA を測っているのに TCP 側の 0 が見えて「効いていない」と誤読する)。 */
        uart_printf("incapsule: %s  TCP: 広告=%u 実効=%u / RDMA: 広告=%u 実効=%u (バイト)\n",
                    s_incapsule_disable ? "off (R2T / keyed SGL 経路)" : "on",
                    s_nvme_ctx.icdsz, s_incapsule_disable ? 0u : s_nvme_ctx.icdsz,
                    nvme_rdma_icdsz(), s_incapsule_disable ? 0u : nvme_rdma_icdsz());
        nvme_set_incapsule_disable(s_incapsule_disable);
        nvme_rdma_set_incapsule_disable(s_incapsule_disable);
    } else if (strncmp(line, "nvmetrdma", 9) == 0) {
        /* nvmetrdma [<mac>] [pf0]
         *
         * pf0 を付けると PF0 で 2 つ目の組を起動する(2 ポートで受けるとき。PF1 の組と同じ
         * サブシステム・同じ RAM ディスクで、cntlid だけ 2 を名乗る)。
         * 外部ホスト(Linux 等)向けの NVMe-oF RDMA ターゲットを PF1 で常駐
         * 起動する。TCP 側の nvmet コマンドの RDMA 版。
         *
         * MAC を引数で渡すのは、IBTA の CM メッセージに L2 アドレスが一切
         * 含まれないため。REQ からは相手の GID しか分からないので、REP を
         * 返す AV に入れる宛先 MAC はこちらで与えるしかない(rdmatarget が
         * MAC を要求するのと同じ理由)。省略すると Pi5 eth1 の値を使う。 */
        char *arg = line + 9;
        while (*arg == ' ') arg++;
        uint8_t mac[6] = {0xb8, 0xce, 0xf6, 0x73, 0xbf, 0x7e};
        if (*arg) {
            const char *q = arg;
            for (unsigned i = 0; i < 6u; i++) {
                unsigned v = 0;
                for (unsigned k = 0; k < 2u; k++) {
                    char ch = *q;
                    unsigned dg = 0;
                    if (ch >= '0' && ch <= '9')      dg = (unsigned)(ch - '0');
                    else if (ch >= 'a' && ch <= 'f') dg = (unsigned)(ch - 'a') + 10u;
                    else if (ch >= 'A' && ch <= 'F') dg = (unsigned)(ch - 'A') + 10u;
                    else break;
                    v = (v << 4) | dg;
                    q++;
                }
                mac[i] = (uint8_t)v;
                if (*q == ':' || *q == '-') q++;
            }
        }
        /* pf0 を付けると PF0 で 2 つ目の組を起動する(2 ポートで受けるとき。cntlid は 2)。 */
        const int pf0 = strstr(arg, "pf0") != NULL;
        netif_t *ctx1 = netif_find(pf0 ? "mlx5-pf0" : "mlx5-pf1");
        if (!ctx1) { uart_printf("nvmetrdma: %s 未登録\n", pf0 ? "mlx5-pf0" : "mlx5-pf1"); return; }
        if (pf0 && shell_pf0_on_core2() != 0) return;
        netif_activate(ctx1);
        uart_printf("nvmetrdma: %s peer mac=%02x:%02x:%02x:%02x:%02x:%02x\n", pf0 ? "pf0" : "pf1",
                    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        if (pf0) nvmet_rdma_run_standalone(&s_dev0, "mlx5-pf0", mac, 1u, s_pf0_core);
        else nvmet_rdma_run_standalone(&s_dev1, "mlx5-pf1", mac, 0u, 1u);
    } else if (strncmp(line, "nvmet", 5) == 0 && strstr(line, "pf0")) {
        /* nvmet [port] pf0 -- 2 ポートで受けるとき、PF0 にも同じサブシステムの 2 つ目の
         * コントローラを立てる(cntlid 2、RAM ディスクは pf1 の実体と共有、PF0 は core2)。 */
        if (s_shell_nvmet2_started) { uart_printf("nvmet: pf0 は既に常駐起動済み\n"); return; }
        uint16_t port = 4421u;
        const char *p = line + 5;
        while (*p == ' ') p++;
        if (*p >= '0' && *p <= '9') port = (uint16_t)atoi(p);
        netif_t *ctx0 = netif_find("mlx5-pf0");
        if (!ctx0) { uart_printf("nvmet: mlx5-pf0 未登録\n"); return; }
        if (shell_pf0_on_core2() != 0) return;
        s_x86_nvmet2.cntlid_cfg  = 2u;
        s_x86_nvmet2.share_disk  = s_x86_nvmet.ram_disk;
        s_x86_nvmet2.share_disk2 = s_x86_nvmet.ram_disk2;
        if (nvmet_job_start(&s_x86_nvmet2, port, ctx0, "pf0") != 0) {
            uart_printf("nvmet: nvmet_job_start 失敗(pf0)\n"); return;
        }
        s_shell_nvmet2_started = 1;
        uart_printf("nvmet: ターゲット常駐起動 (pf0, port %u、cntlid 2、RAM ディスクは pf1 と共有) -- 接続待ち\n", port);
    } else if (strncmp(line, "nvmet", 5) == 0) {
        if (s_shell_nvmet_started) {
            uart_printf("nvmet: 既に常駐起動済み\n");
            return;
        }
        uint16_t port = 4421u;
        const char *p = line + 5;
        while (*p == ' ') p++;
        if (*p >= '0' && *p <= '9') port = (uint16_t)atoi(p);
        netif_t *ctx1 = netif_find("mlx5-pf1");
        if (!ctx1) { uart_printf("nvmet: mlx5-pf1 未登録\n"); return; }
        if (smp_boot_core1() == 0) netif_set_owner_core(ctx1, 1u);
        if (nvmet_job_start(&s_x86_nvmet, port, ctx1, "manual") != 0) {
            uart_printf("nvmet: nvmet_job_start 失敗\n"); return;
        }
        s_shell_nvmet_started = 1;
        uart_printf("nvmet: ターゲット常駐起動 (pf1, port %u) -- 接続待ち\n", port);
    } else if (strncmp(line, "tcptarget", 9) == 0) {
        /* tcptarget                          -- 現在の設定を表示
         * tcptarget off                      -- 解除(同一プロセス内のターゲットへ戻す)
         * tcptarget <ip> [port] [subnqn]
         *
         * **外部ホストの NVMe/TCP ターゲットへ繋ぐための設定。** RDMA 側の
         * `rdmatarget` と対になる。指定すると `tcpbench` は同一プロセス内の
         * ターゲットを立てず、PF0 から相手へ繋ぎに行くだけになる。
         * MAC が要らないのは、TCP は L2 の宛先を ARP で解決するため。 */
        char *arg = line + 9;
        while (*arg == ' ') arg++;
        /* `tcptarget pf1 ..` は 2 ポートのイニシエータの PF1 側の相手(`tcpbench .. 2port` で使う)。 */
        shell_tcp_remote_t *rt = &s_tcp_remote;
        if (strncmp(arg, "pf1", 3) == 0 && (arg[3] == ' ' || arg[3] == 0)) {
            rt = &s_tcp_remote2;
            arg += 3;
            while (*arg == ' ') arg++;
            if (*arg == 0) {
                uart_printf("tcptarget pf1: %s %u.%u.%u.%u:%u subnqn=%s\n", rt->enabled ? "" : "(未設定)",
                            (unsigned)((rt->ip >> 24) & 0xFFu), (unsigned)((rt->ip >> 16) & 0xFFu),
                            (unsigned)((rt->ip >> 8) & 0xFFu), (unsigned)(rt->ip & 0xFFu),
                            (unsigned)rt->port, rt->subnqn);
                return;
            }
            if (strncmp(arg, "off", 3) == 0) {
                shell_tcp2_session_close("PF1 側の相手を解除");
                rt->enabled = 0; rt->ip = 0; rt->port = 0; rt->subnqn[0] = 0;
                uart_printf("tcptarget pf1: 解除しました\n");
                return;
            }
            shell_tcp2_session_close(NULL);
        }
        if (*arg == 0) {
            if (!s_tcp_remote.enabled) {
                uart_printf("tcptarget: 未設定(tcpbench は同一プロセス内のターゲットを使います)\n");
            } else {
                uart_printf("tcptarget: %u.%u.%u.%u:%u subnqn=%s\n",
                            (unsigned)((s_tcp_remote.ip >> 24) & 0xFFu),
                            (unsigned)((s_tcp_remote.ip >> 16) & 0xFFu),
                            (unsigned)((s_tcp_remote.ip >> 8) & 0xFFu),
                            (unsigned)(s_tcp_remote.ip & 0xFFu),
                            (unsigned)s_tcp_remote.port,
                            s_tcp_remote.subnqn[0] ? s_tcp_remote.subnqn : "(自作ターゲットの既定)");
            }
        } else if (strncmp(arg, "off", 3) == 0) {
            s_tcp_remote.enabled = 0;
            s_tcp_remote.ip = 0; s_tcp_remote.port = 0; s_tcp_remote.subnqn[0] = 0;
            uart_printf("tcptarget: 解除しました\n");
        } else {
            char *tok[4];
            unsigned nt = shell_tokenize(arg, tok, 4);
            unsigned a = 0, b = 0, c = 0, d = 0;
            const char *q = tok[0];
            unsigned *slot[4] = { &a, &b, &c, &d };
            for (unsigned i = 0; i < 4u; i++) {
                unsigned v = 0;
                while (*q >= '0' && *q <= '9') { v = v * 10u + (unsigned)(*q - '0'); q++; }
                *slot[i] = v;
                if (*q == '.') q++;
            }
            rt->ip   = ip_from_octets((uint8_t)a, (uint8_t)b, (uint8_t)c, (uint8_t)d);
            rt->port = (nt >= 2) ? (uint16_t)atoi(tok[1]) : 4420u;
            if (rt->port == 0) rt->port = 4420u;
            rt->subnqn[0] = 0;
            if (nt >= 3) {
                unsigned k = 0;
                while (tok[2][k] && k + 1u < sizeof(rt->subnqn)) {
                    rt->subnqn[k] = tok[2][k]; k++;
                }
                rt->subnqn[k] = 0;
            }
            rt->enabled = 1;
            uart_printf("tcptarget%s: %u.%u.%u.%u:%u へ繋ぎます (subnqn=%s)\n", rt == &s_tcp_remote2 ? " pf1" : "",
                        a, b, c, d, (unsigned)rt->port,
                        rt->subnqn[0] ? rt->subnqn : "(自作ターゲットの既定)");
        }
    } else if (strncmp(line, "tcpdisconnect", 13) == 0) {
        shell_tcpdisconnect();
    } else if (strncmp(line, "fragrecv", 8) == 0) {
        shell_fragrecv(line + 8);
    } else if (strncmp(line, "rxstat", 6) == 0) {
        /* [計数] 受信の周回。`rxstat on|off|clear`、引数なしで表示 */
        if (strstr(line + 6, "on")) { g_rxstat_on = 1u; netif_rxstat_show(1); }
        else if (strstr(line + 6, "off")) { g_rxstat_on = 0u; uart_printf("rxstat: off\n"); }
        else netif_rxstat_show(strstr(line + 6, "clear") != NULL);
    } else if (strncmp(line, "rocedup", 7) == 0) {
        const char *pp = strstr(line + 7, "port");
        if (pp) ip_roce_dup_set_port((uint16_t)strtoul(pp + 4, NULL, 10));
        else ip_roce_dup_show(strstr(line + 7, "clear") != NULL);
    } else if (strncmp(line, "mcpromisc", 9) == 0) {
        int on = strstr(line + 9, "off") == NULL;
        s_mcpromisc_on = on;
        uart_printf("mcpromisc: %s(%s)\n", on ? "on" : "off",
                    mlx5_net_set_allmulti(on) == 0 ? "ok" : "失敗");
    } else if (strncmp(line, "fragstat", 8) == 0) {
        shell_fragstat(line + 8);
    } else if (strncmp(line, "fraglimit", 9) == 0) {
        shell_fraglimit(line + 9);
    } else if (strncmp(line, "hdgstcorrupt", 12) == 0) {
        shell_hdgstcorrupt(line + 12);
    } else if (strncmp(line, "termtest", 8) == 0) {
        shell_termtest();
    } else if (strncmp(line, "tcpbench", 8) == 0) {
        shell_tcpbench(line + 8);
    } else if (strncmp(line, "bench", 5) == 0) {
        shell_rdmabench(line + 5);
    } else if (strncmp(line, "simdelay", 8) == 0) {
        shell_simdelay(line + 8);
    } else if (strncmp(line, "tcprwin", 7) == 0) {
        /* [試験] 受信窓の上限。接続の無いときに設定すること(Window Scale は次の SYN から)。 */
        const char *a = line + 7;
        while (*a == ' ') a++;
        if (*a) {
            g_tcp_rwin_cap = (uint32_t)strtoul(a, NULL, 10);
            g_tcp_rcv_wscale = (g_tcp_rwin_cap > (65535u << 7)) ? 9u : 7u;
        }
        uart_printf("tcprwin: 受信窓の上限 %u バイト(0 = 既定)、Window Scale %u(次に張る接続から)\n",
                    (unsigned)g_tcp_rwin_cap, (unsigned)g_tcp_rcv_wscale);
    } else if (strncmp(line, "tcprcvbuf", 9) == 0) {
        /* 接続ごとの受信の予算(順序外の置き場の上限、窓はその半分)。次に送る ACK から効く。 */
        const char *a = line + 9;
        while (*a == ' ') a++;
        if (*a) {
            unsigned long v = strtoul(a, NULL, 0);
            if (v < 65536ul || v > 64ul * 1024ul * 1024ul) {
                uart_printf("tcprcvbuf: 65536 〜 67108864 バイトで指定してください\n");
            } else {
                g_tcp_rcvbuf = (uint32_t)v;
            }
        }
        uint32_t used = 0, total = 0, peak = 0;
        tcp_ooo_pool_stats(&used, &total, &peak);
        uint32_t pdrop = 0;
        for (unsigned c = 0; c < SMP_MAX_CORES; c++) pdrop += g_tcp_rx_ooo_pool_drop[c];
        uart_printf("tcprcvbuf: 接続ごとの予算 %u バイト(窓はその半分、既定 8388608)、順序外の扱い=%s\n",
                    (unsigned)g_tcp_rcvbuf, g_tcp_ooo_legacy ? "legacy(64 個)" : "bytes");
        uart_printf("tcprcvbuf: 共有の置き場 使用 %u / %u バイト(最大 %u)、置き場が尽きて捨てた %u\n",
                    (unsigned)used, (unsigned)total, (unsigned)peak, (unsigned)pdrop);
    } else if (strncmp(line, "tcpooo", 6) == 0) {
        /* 陰性対照: legacy = 接続ごとに 64 セグメント・窓 64 x MSS(以前の作り)、bytes = 予算で抑える(既定)。 */
        const char *a = line + 6;
        while (*a == ' ') a++;
        if (strncmp(a, "legacy", 6) == 0) g_tcp_ooo_legacy = 1u;
        else if (strncmp(a, "bytes", 5) == 0) g_tcp_ooo_legacy = 0u;
        uart_printf("tcpooo: %s\n", g_tcp_ooo_legacy ? "legacy(接続ごとに 64 セグメント、窓 64 x MSS)"
                                                     : "bytes(接続ごとの予算 tcprcvbuf で抑える)");
    } else if (strncmp(line, "ackthresh", 9) == 0) {
        shell_ackthresh(line + 9);
    } else if (strncmp(line, "ackhold", 7) == 0) {
        const char *a = line + 7;
        while (*a == ' ') a++;
        if (*a >= '0' && *a <= '9') g_tcp_ack_hold = (uint32_t)strtoul(a, NULL, 10);
        if (strstr(a, "clear")) {
            for (unsigned c = 0; c < SMP_MAX_CORES; c++) {
                g_tcp_ack_by_count[c] = 0; g_tcp_ack_by_expiry[c] = 0; g_tcp_ack_thin_off[c] = 0;
            }
        }
        uint32_t bc = 0, be = 0, bo = 0;
        for (unsigned c = 0; c < SMP_MAX_CORES; c++) {
            bc += g_tcp_ack_by_count[c]; be += g_tcp_ack_by_expiry[c]; bo += g_tcp_ack_thin_off[c];
        }
        uart_printf("ackhold: %u(間引いて返していない ACK を受信の周回この回数で返す。0 = 次に送るまで待つ)\n"
                    "  間引いた ACK の返し方: 溜まって返した %u / 期限切れで返した %u(%u%%)、間引きをやめた接続 %u(ackadapt %u%%)\n",
                    (unsigned)g_tcp_ack_hold, (unsigned)bc, (unsigned)be,
                    (unsigned)((bc + be) ? (uint64_t)be * 100u / (bc + be) : 0u), (unsigned)bo, (unsigned)g_tcp_ack_adapt);
    } else if (strncmp(line, "ackadapt", 8) == 0) {
        const char *a = line + 8;
        while (*a == ' ') a++;
        if (*a >= '0' && *a <= '9') g_tcp_ack_adapt = (uint32_t)strtoul(a, NULL, 10);
        uart_printf("ackadapt: %u%%(間引いた ACK のうち期限切れで返した割合がこれ以上の接続は、間引きをやめる。0 = 判定しない)\n",
                    (unsigned)g_tcp_ack_adapt);
    } else if (strncmp(line, "txdrop", 6) == 0) {
        shell_txdrop(line + 6);
    } else if (strncmp(line, "backlogtest", 11) == 0) {
        shell_backlogtest();
    } else if (strncmp(line, "backlog", 7) == 0) {
        shell_backlog(line + 7);
    } else if (strncmp(line, "synackdrop", 10) == 0) {
        shell_synackdrop(line + 10);
    } else if (strncmp(line, "tcptstest", 9) == 0) {
        shell_tcptstest();
    } else if (strncmp(line, "tcpts", 5) == 0) {
        shell_tcpts(line + 5);
    } else if (strncmp(line, "sacktest", 8) == 0) {
        shell_sacktest(line + 8);
    } else if (strncmp(line, "tcpsack", 7) == 0) {
        shell_tcpsack(line + 7);
    } else if (strncmp(line, "tcprack", 7) == 0) {
        shell_tcprack(line + 7);
    } else if (strncmp(line, "keepalivetest", 13) == 0) {
        shell_keepalivetest();
    } else if (strncmp(line, "tcpkeepalive", 12) == 0) {
        shell_tcpkeepalive(line + 12);
    } else if (strncmp(line, "ackdrop", 7) == 0) {
        shell_ackdrop(line + 7);
    } else if (strncmp(line, "qploop", 6) == 0) {
        shell_qploop(line + 6);
    } else if (strncmp(line, "nvmediscover", 12) == 0) {
        shell_nvmediscover(line + 12);
    } else if (strncmp(line, "ts", 2) == 0 && (line[2] == 0 || line[2] == ' ')) {
        shell_ts(line + 2);
    } else if (strncmp(line, "ping6", 5) == 0) {
        shell_ping6();
    } else if (strncmp(line, "udptest6", 8) == 0) {
        shell_udptest6();
    } else if (strncmp(line, "udptest", 7) == 0) {
        shell_udptest();
    } else if (strncmp(line, "tcp6test", 8) == 0) {
        shell_tcp6test();
    } else if (strncmp(line, "rsttest", 7) == 0) {
        shell_rsttest();
    } else if (strncmp(line, "routetest", 9) == 0) {
        shell_routetest();
    } else if (strncmp(line, "route", 5) == 0) {
        shell_route(line + 5);
    } else if (strncmp(line, "arptest", 7) == 0) {
        shell_arptest();
    } else if (strncmp(line, "dadtest", 7) == 0) {
        shell_dadtest();
    } else if (strncmp(line, "fragtest", 8) == 0) {
        shell_fragtest(line + 8);
    } else if (strncmp(line, "pmtutest", 8) == 0) {
        shell_pmtutest(line + 8);
    } else if (strncmp(line, "slaactest", 9) == 0) {
        shell_slaactest(line + 9);
    } else if (strncmp(line, "slaac", 5) == 0) {
        shell_slaac(line + 5);
    } else if (strncmp(line, "udp6send", 8) == 0) {
        shell_udp6send(line + 8);
    } else if (strncmp(line, "ext6test", 8) == 0) {
        shell_ext6test(line + 8);
    } else if (strncmp(line, "nudtest", 7) == 0) {
        shell_nudtest();
    } else if (strncmp(line, "rfctest", 7) == 0) {
        shell_rfctest(line + 7);
    } else if (strncmp(line, "ipttl", 5) == 0) {
        /* 送る IPv4 の TTL(RFC 1122 3.2.1.7:設定できること MUST)。 */
        const char *a = line + 5;
        while (*a == ' ') a++;
        if (*a >= '0' && *a <= '9') { int v = atoi(a); if (v >= 1 && v <= 255) g_ip_ttl = (uint8_t)v; }
        uart_printf("ipttl: %u\n", (unsigned)g_ip_ttl);
    } else if (strncmp(line, "iptos", 5) == 0) {
        /* 送る IPv4 の TOS(RFC 1122 3.2.1.6)。 */
        const char *a = line + 5;
        while (*a == ' ') a++;
        if (*a >= '0' && *a <= '9') { int v = atoi(a); if (v >= 0 && v <= 255) g_ip_tos = (uint8_t)v; }
        uart_printf("iptos: %u\n", (unsigned)g_ip_tos);
    } else if (strncmp(line, "icmprate", 8) == 0) {
        /* ICMP エラーを送る頻度の上限(1 秒あたり、0 = 制限なし)。 */
        const char *a = line + 8;
        while (*a == ' ') a++;
        if (*a >= '0' && *a <= '9') g_icmp_err_rate = (uint32_t)atoi(a);
        uart_printf("icmprate: 1 秒に %u 個まで(送った %u / 制限で送らなかった %u)\n",
                    (unsigned)g_icmp_err_rate, (unsigned)g_icmp_err_sent, (unsigned)g_icmp_err_limited);
    } else if (strncmp(line, "mldtest", 7) == 0) {
        shell_mldtest(line + 7);
    } else if (strncmp(line, "mld", 3) == 0) {
        shell_mld(line + 3);
    } else if (strncmp(line, "arpage", 6) == 0) {
        shell_arpage(line + 6);
    } else if (strncmp(line, "jobs", 4) == 0) {
        job_list_dump();
    } else if (strncmp(line, "help", 4) == 0) {
        uart_printf("commands:\n"
                    "  monitor                              HW状態(温度/エラー/PCIe/リンク)\n"
                    "  bench [KB[,KB...]] [r|w|rw] [qd]      NVMe-oF RDMA スループット\n"
                    "  rshort [connect|verify|lat|bw|sweep|caps|disconnect]  1〜32B の短い RDMA\n"
                    "  tcpbench [KB[,KB...]] [r|w|rw] [hdgst] [ddgst] [digest]\n"
                    "                                        NVMe/TCP スループット(qdは内部固定)\n"
                    "                                        hdgst/ddgst/digest でCRC32Cダイジェストを有効化\n"
                    "                                        (指定が前回と変わるとセッションを張り直す)\n"
                    "  ts [core N] [num N] [mask M V] | ts pause|resume   ts_log ダンプ\n"
                    "  simdelay <core> <us> | simdelay show   律速切り分け(遅延注入)\n"
                    "  ping6                                 対向PFへICMPv6 Echo(IPv6疎通確認)\n"
                    "  udptest | udptest6                    対向PFへUDP往復(v4はPort Unreachableも確認)\n"
                    "  tcp6test                              対向PFとIPv6上でTCP確立+データ往復\n"
                    "  rsttest                               待ち受け無しポートへ接続しRSTで即失敗するか(v4/v6)\n"
                    "  route [<if> <netmask> <gateway>]      経路表示/設定(gateway 0.0.0.0 で解除)\n"
                    "  routetest                             サブネット外宛がゲートウェイのMACで送られるか(v4/v6)\n"
                    "  arpage [ms]                           ARP/NDPキャッシュの有効期間(既定60000ms)\n"
                    "  arptest                               キャッシュのエージング(失効→確認→延命/破棄)\n"
                    "  udp6send <addr> <port> <bytes>        指定IPv6宛にUDPを1個送る(MTU超で断片化)\n"
                    "  ext6test [dump]                       IPv6拡張ヘッダの走査と送信側の断片化\n"
                    "  nudtest                               到達不能検出(DELAY/ユニキャスト確認/上位層の確認)\n"
                    "  dadtest                               重複アドレス検出(ARP Probe / IPv6 DAD)\n"
                    "  fragtest [dump]                       送信側IP断片化(MTU超のUDP/IPを分割)\n"
                    "  pmtutest [dump]                       経路MTU探索(ICMP Frag Needed/PTBを注入)\n"
                    "  slaac [<if>] [ms]                     RSを送りRAを待つ(IPv6アドレス自動設定)\n"
                    "  slaactest [dump]                      SLAAC(RAを注入してプレフィックス+EUI-64)\n"
                    "  mld [report|leave|off|on]             参加グループ表示/Report送出/離脱/送信停止\n"
                    "  mldtest [dump]                        MLD(Queryを注入してReportを確認)\n"
                    "  ip6addr [<if> <addr>|<if> off]        グローバルIPv6アドレスの表示/手動設定\n"
                    "  txdrop [N]                            ロス注入(データN個に1個破棄、0=無効)+再送統計\n"
                    "  backlog [N]                           listen backlogの深さ表示/変更(0=無効)+統計\n"
                    "  backlogtest                           受け皿の用意前に届いたSYNを拾えるか(陰性対照つき)\n"
                    "  synackdrop [N]                        次のSYN|ACKをN個捨てる(握手のロス注入)\n"
                    "  tcpts [on|off]                        TCP Timestamps(RFC 7323)の有効/無効+統計\n"
                    "  tcptstest                             ロス注入下でRTT推定が更新され続けるか(陰性対照つき)\n"
                    "  tcpsack [on|off]                      SACK(RFC 2018)の有効/無効+統計\n"
                    "  sacktest [N,N..]                      ロス率を振ってSACKとGo-Back-Nの再送数を比べる\n"
                    "  tcpkeepalive [on|off|<idle秒> <間隔秒> <回数>] TCP Keepalive(既定 7200/75/9)+統計\n"
                    "  keepalivetest                         Keepaliveのprobeと切断(陰性/陽性対照つき)\n"
                    "  ackdrop [N]                           次のデータ無しセグメントをN個捨てる\n"
                    "  tcpdisconnect                         内蔵イニシエータのセッションを閉じる(外部接続の前に)\n"
                    "  hdgstcorrupt [t|i] [N]                ヘッダダイジェストをN個わざと壊す(TermReqの検証)\n"
                    "  termtest                              NVMe/TCP Terminate Connection Request(陰性対照つき)\n"
                    "  fragrecv [ポート] [秒]                UDPを待ち受けて長さと総和を報告(外部から断片化して送る用)\n"
                    "  fragstat [clear]                      受信側のIP断片組み立ての統計\n"
                    "  fraglimit [バイト]                    断片の組み立てに使う領域の上限(既定 4MB)\n"
                    "  rxstat [on|off|clear]                 受信の周回の計数(1 回に拾うフレーム数・待っていた CQE・時間)\n"
                    "  rocedup [clear|port N]                Ethernet の受信キューへ届いた RoCEv2 の数(port は陽性対照用)\n"
                    "  mcpromisc on|off                      vport の promisc_mc(全マルチキャスト受信)\n"
                    "  qploop [N]                            RC QPの作成/破棄をN回繰り返しFWリソース枯渇を見る\n"
                    "  nvmediscover [dump]                   Discovery Log Pageを取得(dumpで16進出力)\n"
                    "  nvmens [add <nsid> | del <nsid>]      名前空間の一覧/追加/削除(AERで通知)\n"
                    "  nvmetpr                               予約(Reservation)の登録者・保持者・世代\n"
                    "  nvmetqueues [N]                       ターゲットのIOキュー本数(1=従来、最大4。次のセッションから)\n"
                    "  jobpark [on|off|clear]                眠っているジョブをスケジューラが飛ばす(off=陰性対照)\n"
                    "  nvmet [port] | jobs | help | quit    (↑↓で履歴呼び出し)\n"
                    "  例: bench 8,64,256 rw 8 / tcpbench 64,256 w digest / ts core 1 num 40\n");
    } else if (strncmp(line, "quit", 4) == 0 || strncmp(line, "exit", 4) == 0) {
        app_shutdown("quit", 0);
    } else {
        uart_printf("unknown: %s  (help でコマンド一覧)\n", line);
    }
}

/* ---- 常駐シェルの行編集(64件履歴 + ↑↓ 呼び出し + backspace) ---- */
/* 512: `nvmetauth <hostnqn> <DHHC-1:..>` が 1 行で 150 文字を超える(128 だと鍵が
 * 黙って切り詰められ、「長さが合わない」で弾かれた)。 */
#define SHELL_LINE_MAX 512
#define SHELL_HIST_MAX 64

static char     s_hist[SHELL_HIST_MAX][SHELL_LINE_MAX];
static unsigned s_hist_count = 0;

typedef struct {
    char     line[SHELL_LINE_MAX];
    unsigned len;
    char     draft[SHELL_LINE_MAX];
    unsigned draft_len;
    unsigned hist_idx;
    int      browsing;   /* 履歴閲覧中か */
    int      esc;        /* 0=通常, 1=ESC受信, 2=ESC[受信 */
} shell_editor_t;

/*=================================================================
 * 確定した入力行をコマンド履歴へ積む(上下キーで呼び出せるようにする)。
 *
 * 引数:
 *   l - 積む行
 * コール元:
 *   run_shell()
 * ===============================================================*/
static void shell_hist_push(const char *l)
{
    if (l[0] == 0) return;
    if (s_hist_count > 0 && strcmp(s_hist[s_hist_count - 1], l) == 0) return; /* 直前と同一は積まない */
    if (s_hist_count == SHELL_HIST_MAX) {                                     /* 満杯なら最古を捨てる */
        for (unsigned i = 1; i < SHELL_HIST_MAX; i++) memcpy(s_hist[i - 1], s_hist[i], SHELL_LINE_MAX);
        s_hist_count--;
    }
    unsigned i = 0;
    for (; l[i] && i < SHELL_LINE_MAX - 1; i++) s_hist[s_hist_count][i] = l[i];
    s_hist[s_hist_count][i] = 0;
    s_hist_count++;
}

/*=================================================================
 * 行編集バッファの内容を src で置き換え、画面の表示も更新する
 * (履歴の呼び出しに使う)。
 *
 * 引数:
 *   ed  - 行エディタ状態
 *   src - 新しい行内容
 * コール元:
 *   shell_editor_byte()
 * ===============================================================*/
static void shell_set_line(shell_editor_t *ed, const char *src)
{
    unsigned i = 0;
    for (; src[i] && i < SHELL_LINE_MAX - 1; i++) ed->line[i] = src[i];
    ed->line[i] = 0; ed->len = i;
    uart_printf("\r\033[K> %s", ed->line);   /* 行クリア + プロンプト + 再描画 */
}

/*=================================================================
 * 入力 1 バイトを行エディタへ与える。通常文字の挿入・バックスペース・
 * 上下キー(履歴)・改行による行確定を扱う。
 *
 * 引数:
 *   ed - 行エディタ状態
 *   ch - 入力バイト
 * 戻り値:
 *   1=行が確定した(ed->line が有効)、0=編集継続中
 * コール元:
 *   run_shell()
 * ===============================================================*/
static int shell_editor_byte(shell_editor_t *ed, unsigned char ch)
{
    if (ed->esc == 1) { ed->esc = (ch == '[') ? 2 : 0; return 0; }
    if (ed->esc == 2) {
        ed->esc = 0;
        if (ch == 'A') {                          /* ↑: 履歴を遡る */
            if (s_hist_count == 0) return 0;
            if (!ed->browsing) {
                for (unsigned i = 0; i < ed->len; i++) ed->draft[i] = ed->line[i];
                ed->draft_len = ed->len; ed->browsing = 1; ed->hist_idx = s_hist_count;
            }
            if (ed->hist_idx > 0) { ed->hist_idx--; shell_set_line(ed, s_hist[ed->hist_idx]); }
        } else if (ch == 'B') {                   /* ↓: 履歴を進む/下書きへ */
            if (!ed->browsing) return 0;
            ed->hist_idx++;
            if (ed->hist_idx >= s_hist_count) {
                ed->draft[ed->draft_len] = 0; shell_set_line(ed, ed->draft); ed->browsing = 0;
            } else {
                shell_set_line(ed, s_hist[ed->hist_idx]);
            }
        }
        return 0;   /* C/D(左右カーソル)は未対応 -- 末尾編集のみ */
    }
    if (ch == 0x1b) { ed->esc = 1; return 0; }
    if (ch == '\r' || ch == '\n') { ed->line[ed->len] = 0; uart_putc('\r'); uart_putc('\n'); return 1; }
    if (ch == 0x7f || ch == 0x08) { if (ed->len > 0) { ed->len--; ed->line[ed->len] = 0; uart_puts("\b \b"); } return 0; }
    if (ch >= 0x20 && ch < 0x7f) {
        if (ed->len < SHELL_LINE_MAX - 1) { ed->line[ed->len++] = (char)ch; ed->line[ed->len] = 0; uart_putc((char)ch); }
        return 0;
    }
    return 0;
}

static struct termios s_orig_tio;
static int s_raw_active = 0;
static void shell_restore_tty(void) { if (s_raw_active) { tcsetattr(0, TCSANOW, &s_orig_tio); s_raw_active = 0; } }
/*=================================================================
 * 端末を raw モード(canonical/echo 無効)にする。矢印キーと 1 文字ずつの
 * 即時エコーのため。プロセス終了時に元へ戻す atexit ハンドラも登録する。
 *
 * コール元:
 *   run_shell()
 * ===============================================================*/
static void shell_raw_mode(void)
{
    if (!isatty(0)) return;
    if (tcgetattr(0, &s_orig_tio) != 0) return;
    struct termios t = s_orig_tio;
    t.c_lflag &= ~((tcflag_t)(ICANON | ECHO));
    t.c_cc[VMIN] = 0; t.c_cc[VTIME] = 0;
    if (tcsetattr(0, TCSANOW, &t) == 0) { s_raw_active = 1; atexit(shell_restore_tty); }
}

/*=================================================================
 * 常駐シェル。起動時に 1 回だけ arp/ip ハンドラ登録と netif 登録を行い、
 * 以後はコマンドを対話的に受け付けつつ、アイドル時に job_scheduler_tick()
 * と net_poll_all_and_dispatch() を回し続ける(戻らない)。
 *
 * 引数:
 *   s0, s1 - PF0/PF1 の VFIO スロット番号
 * コール元:
 *   run_dual_pf()
 * ===============================================================*/
static void run_shell(int s0, int s1)
{
    /* Ethernet/TCP/nvmet 用の net_ctx を1回だけ登録(以後のコマンドで再利用)。 */
    arp_init();
    ip_init();
    ipv6_init();
    udp_init();
    mlx5_net_register_dual(&s_dev0, &s_dev1);

    /* アドレスを使い始める前に重複アドレス検出を行う(IPv4=RFC 5227 の
     * ARP Probe、IPv6=RFC 4862 の DAD)。ハンドラ登録と netif 登録の両方が
     * 済んでいないと応答を受け取れないので、必ずこの位置で呼ぶ。
     * 衝突が無ければ待ち時間ぶん(4 アドレス x 100ms 程度)かかる。 */
    net_dup_addr_detect(netif_find("mlx5-pf0"));
    net_dup_addr_detect(netif_find("mlx5-pf1"));

    /* アドレスの検査が済んだら Router Solicitation を出し、RA が来れば
     * SLAAC でグローバルアドレスを作る(RFC 4861/4862)。**このリンクには
     * ルータが居ないので通常は何も起きない**が、非要請 RA を受け取ったときの
     * 経路と同じものなので、外部にルータが居る構成へ持って行けばそのまま
     * 効く。RS の回数と間隔は ipv6.h の SLAAC_RS_* で短くしてある
     * (RFC 値の 3 回 x 4 秒だと起動が 12 秒延びるだけになる)。 */
    ipv6_slaac_solicit(netif_find("mlx5-pf0"), SLAAC_RS_NUM, SLAAC_RS_INTERVAL_MS);
    ipv6_slaac_solicit(netif_find("mlx5-pf1"), SLAAC_RS_NUM, SLAAC_RS_INTERVAL_MS);

    /* 参加しているマルチキャストグループを MLD で報告する(RFC 2710/3810)。
     * **スヌーピングするスイッチの配下では、これを出さないと要請ノード
     * マルチキャストが転送されず NDP が一切通らない。** アドレスが確定した
     * 後(DAD と SLAAC の後)でなければ報告するグループが決まらないので、
     * 必ずこの位置。 */
    ipv6_mld_report_all(netif_find("mlx5-pf0"));
    ipv6_mld_report_all(netif_find("mlx5-pf1"));

    int fl = fcntl(0, F_GETFL, 0);
    if (fl != -1) (void)fcntl(0, F_SETFL, fl | O_NONBLOCK);
    shell_raw_mode();
    setvbuf(stdout, NULL, _IONBF, 0);

    uart_printf("\n==== x86 常駐シェル(bring-up 済み、再初期化なし、↑↓で履歴呼び出し) ====\n");
    uart_printf("commands: monitor | bench [KB[,KB..]] [r|w|rw] [qd] | tcpbench [..] | ts [..] | nvmet [port] | jobs | help | quit\n> ");

    shell_editor_t ed = {0};
    ed.hist_idx = s_hist_count;
    const int in_tty = isatty(0);
    /* R6: 起動時のコマンド(VFIO_NVME_INIT="nvmet 4421;iscsit")。外の監視が起動し直したときに
     * ターゲットを立て直すため。`;` で区切る。 */
    {
        const char *init = getenv("VFIO_NVME_INIT");
        if (init != NULL && *init) {
            char buf[SHELL_LINE_MAX];
            size_t n = strlen(init);
            if (n >= sizeof(buf)) n = sizeof(buf) - 1u;
            memcpy(buf, init, n);
            buf[n] = 0;
            for (char *c = strtok(buf, ";"); c != NULL; c = strtok(NULL, ";")) {
                while (*c == ' ') c++;
                if (!*c) continue;
                uart_printf("[main] 起動時のコマンド: %s\n", c);
                s_shell_busy = 1;
                shell_dispatch(c, s0, s1);
                s_shell_busy = 0;
            }
        }
    }
    for (;;) {
        unsigned char ch;
        ssize_t n;
        while ((n = read(0, &ch, 1)) == 1) {
            if (shell_editor_byte(&ed, ch)) {
                if (ed.len > 0) {
                    shell_hist_push(ed.line);
                    s_shell_busy = 1;
                    shell_dispatch(ed.line, s0, s1);
                    s_shell_busy = 0;
                }
                ed.len = 0; ed.line[0] = 0; ed.browsing = 0; ed.hist_idx = s_hist_count;
                uart_printf("> ");
            }
            if (s_app_stop_req) break;
        }
        /* **標準入力が閉じたら終える**(パイプ / FIFO の書き手が居なくなった)。端末の raw モード
         * (VMIN=0)は「入力が無い」でも 0 を返すので、端末のときは EOF とみなさない。 */
        if (n == 0 && !in_tty && !s_app_stop_req) {
            s_app_stop_reason = "標準入力が閉じた";
            s_app_stop_req = 1;
        }
        if (s_app_stop_req) app_shutdown(s_app_stop_reason ? s_app_stop_reason : "?", s_app_stop_code);
        /* アイドル: 常駐ジョブ(nvmet ターゲット等)と受信ポーリングを回す。 */
        job_scheduler_tick();
        net_poll_all_and_dispatch();
        /* 自作の iSCSI イニシエータが繋がっていれば、ベンチの合間も相手の NOP-In と
         * Async(event 1 = Parameter3 の期限内にログアウト、4 = Text Request)に答える
         * (RFC 7143 11.9.1 / 11.18)。繋がっていなければ旗を 1 つ見て戻る。 */
        iscsi_ini_poll();
        usleep(1000);
    }
}

/*=================================================================
 * PF0/PF1 を両方 bring-up し、常駐シェルへ入る(戻らない)。
 *
 * 引数:
 *   bdf0, bdf1 - 2 つの PF の PCI アドレス
 * 戻り値:
 *   -1=bring-up 失敗(成功時は run_shell() から戻らない)
 * コール元:
 *   main()
 * ===============================================================*/
static const char *s_bdf[2];
static int s_slot[2] = { -1, -1 };

/*=================================================================
 * BAR0 の一部を **write-combining** に張り替える(rdma_short.c の BlueFlame 用)。
 * 仮想アドレスは変えない(dev->bar0_base + off のまま)。
 *
 * VFIO の BAR マップは UC なので、64 バイトの WQE を MMIO へ書くと複数回の
 * 書き込みに分かれて BlueFlame にならない。sysfs の resource0_wc は
 * prefetchable BAR に対して WC の mmap を許す。**vfio-pci が掴んでいても
 * 開ける**のは CONFIG_IO_STRICT_DEVMEM が無効なとき(この OptiPlex の
 * 7.0.0-31-generic はそう)。PAT の衝突を避ける手順は vfio_bar_set_wc()。
 *
 * 引数:
 *   dev - PF(pf_index で sysfs のパスを選ぶ)
 *   off - BAR0 内のオフセット(4KB 境界)
 *   len - バイト数
 * 戻り値:
 *   CPU アドレス、失敗なら NULL
 * コール元:
 *   rs_connect()
 * ===============================================================*/
void *hal_bar0_map_wc(const mlx5_dev_t *dev, uint64_t off, uint64_t len)
{
    const int pf = dev->pf_index ? 1 : 0;
    if (s_bdf[pf] == NULL) return NULL;
    if (vfio_bar_set_wc(s_slot[pf], 0, (void *)(uintptr_t)dev->bar0_base, off, len, 1) != 0) {
        return NULL;
    }
    return (void *)(uintptr_t)(dev->bar0_base + off);
}

/* hal_bar0_map_wc() で WC にしたページを vfio の UC マップへ戻す。**戻さないと、
 * 同じ UAR 番号を後で割り当てられた QP のドアベル(sfence 無しの 8B 書き)が
 * WC バッファに溜まったまま NIC へ届かない。** */
void hal_bar0_unmap_wc(const mlx5_dev_t *dev, void *p, uint64_t len)
{
    if (p == NULL) return;
    const int pf = dev->pf_index ? 1 : 0;
    vfio_bar_set_wc(s_slot[pf], 0, (void *)(uintptr_t)dev->bar0_base,
                    (uint64_t)((uintptr_t)p - (uintptr_t)dev->bar0_base), len, 0);
}

/* ====================================================================== */
/* 終了の手順・シグナル・REQ / ERR 割り込み(PLAN_recovery.md の R1)      */
/* ====================================================================== */

/* 監視スレッドが受けるシグナル。main() の最初に全スレッドで止め(以後に作るスレッドも
 * 受け継ぐ)、監視スレッドだけが signalfd で読む。 */
static sigset_t s_watch_sigs;
static int s_req_fd[2] = { -1, -1 };
static int s_err_fd[2] = { -1, -1 };
static volatile uint32_t s_err_irq_count[2];

/*=================================================================
 * 終了を求める(監視スレッドから呼ぶ)。実行中のコマンドがあれば止めさせ、
 * シェルのループが app_shutdown() を呼ぶ。
 * ===============================================================*/
static void app_request_stop(const char *reason)
{
    if (!s_app_stop_req) s_app_stop_reason = reason;
    s_app_stop_req = 1;
    g_uart_abort = 1;
}

/* 終了コード付きで終わらせる(R6 の L3)。外の監視(プロセスを起動し直す仕組み)が見分けられるように 0 以外を返す。
 *   3 = HCA の作り直しを諦めた、4 = ジョブ / core0 が固まった、5 = 終了の手順が 15 秒で終わらなかった */
static void app_request_stop_code(const char *reason, int code)
{
    if (!s_app_stop_req) { s_app_stop_reason = reason; s_app_stop_code = code; }
    s_app_stop_req = 1;
    g_uart_abort = 1;
}

/*=================================================================
 * **監視(R6 の L3)**。監視スレッドが 1 秒ごとに見る:
 *  - ワーカのハートビート(worker_main() の 1 周ごと、眠っている間も増える)が wdog_worker_s 秒止まった
 *  - core0 のハートビート(監視ジョブの 1 周ごと)が 60 秒(シェルのコマンドの最中は 600 秒)止まった
 *  - 終了を求めてから 15 秒たっても終わらない(core0 が固まっている)-> DMA を止めて _exit
 * 固まったら記録し、`wdog on`(または VFIO_NVME_L3=1)なら終了コード 4 で終わる。起動し直すのは外の監視の役目。
 * ===============================================================*/
static volatile int      s_l3_exit;            /* 1 = 固まり・作り直しの諦めでプロセスを終える */
static volatile uint32_t s_wdog_worker_s = 120u;
static volatile uint64_t s_core0_beat;
static volatile int      s_wdog_stuck;
static uint32_t          s_wdog_events;

static void app_watchdog_tick(void)
{
    static uint64_t s_stop_at, s_last_hb[SMP_MAX_CORES], s_last_at[SMP_MAX_CORES];
    const uint64_t now = timer_now();
    if (s_app_stop_req) {
        if (s_stop_at == 0) s_stop_at = now;
        else if (now - s_stop_at > 15000000000ull) {
            static const char msg[] = "\n[監視] 終了の手順が 15 秒で終わらない -- NIC の DMA を止めて終わる\n";
            (void)!write(2, msg, sizeof(msg) - 1);
            vfio_emergency_stop_dma();
            _exit(s_app_stop_code ? s_app_stop_code : 5);
        }
        return;
    }
    char what[64] = "";
    for (unsigned c = 1; c < SMP_MAX_CORES && !what[0]; c++) {
        uint64_t hb = 0;
        if (!smp_core_progress(c, &hb)) continue;
        if (hb != s_last_hb[c] || g_smp_halt_req || s_last_at[c] == 0) { s_last_hb[c] = hb; s_last_at[c] = now; continue; }
        if (now - s_last_at[c] > (uint64_t)s_wdog_worker_s * 1000000000ull)
            snprintf(what, sizeof(what), "core%u のワーカ(%llu 秒進まない)", c,
                     (unsigned long long)((now - s_last_at[c]) / 1000000000ull));
    }
    if (!what[0] && s_core0_beat) {
        const uint64_t lim = (s_shell_busy ? 600ull : 60ull) * 1000000000ull;
        if (now - s_core0_beat > lim)
            snprintf(what, sizeof(what), "core0(%llu 秒進まない)", (unsigned long long)((now - s_core0_beat) / 1000000000ull));
    }
    if (what[0]) {
        if (!s_wdog_stuck) {
            s_wdog_events++;
            uart_printf("\n[監視] %s が固まった%s\n", what, s_l3_exit ? " -- 終わる(L3)" : "(wdog off なので記録だけ)");
        }
        s_wdog_stuck = 1;
        if (s_l3_exit) app_request_stop_code("ジョブが固まった(監視)", 4);
        return;
    }
    s_wdog_stuck = 0;
}

/* 試験用(`wdog hang <core> <秒>`): そのコアでジョブを固まらせる(何も返さずに回り続ける)。 */
static job_result_t app_hang_step(job_t *self)
{
    const uint64_t t0 = timer_now();
    const unsigned sec = (unsigned)(uintptr_t)self->ctx;
    while (!timeout_ms(t0, sec * 1000u)) { }
    return JOB_DONE;
}

static void app_wdog_cmd(const char *a)
{
    while (*a == ' ') a++;
    if (strncmp(a, "on", 2) == 0) s_l3_exit = 1;
    else if (strncmp(a, "off", 3) == 0) s_l3_exit = 0;
    else if (strncmp(a, "limit", 5) == 0) {
        const unsigned v = (unsigned)strtoul(a + 5, NULL, 10);
        if (v >= 2u) s_wdog_worker_s = v;
    } else if (strncmp(a, "hang", 4) == 0) {
        char *e;
        const unsigned core = (unsigned)strtoul(a + 4, &e, 10);
        const unsigned sec = (unsigned)strtoul(e, NULL, 10);
        if (core == 0u || core >= SMP_MAX_CORES || sec == 0u || smp_boot_core(core) != 0) {
            uart_printf("wdog hang <core 1..> <秒>\n");
            return;
        }
        job_t *j = job_spawn(app_hang_step, (void *)(uintptr_t)sec, "wdog-hang");
        if (j) job_pin_to_core(j, core);
        uart_printf("wdog: core%u で %u 秒固まるジョブを入れた\n", core, sec);
        return;
    }
    uart_printf("wdog: 固まったら終わる(L3)= %s、ワーカの上限 %u 秒、core0 の上限 60 秒(コマンドの最中 600 秒)、"
                "固まった回数 %u、いま %s\n",
                s_l3_exit ? "on" : "off", (unsigned)s_wdog_worker_s, s_wdog_events,
                s_wdog_stuck ? "固まっている" : "正常");
}

/*=================================================================
 * 監視スレッド。SIGINT / SIGTERM / SIGHUP と、各 PF の REQ / ERR 割り込みの eventfd を
 * poll で待つ。**装置にもネットワークの状態にも触らず、旗を立てるだけ。**
 *
 *   SIGTERM / SIGHUP       -> 終了
 *   SIGINT                 -> コマンドの実行中ならそのコマンドを止める。待ち受け中か、
 *                             2 秒以内に 2 度目なら終了
 *   REQ(unbind の要求)   -> 終了(vfio-pci は装置が放されるまで unbind を止めている)
 *   ERR(AER)            -> 記録するだけ(立ち直りは R5)
 * コール元:
 *   app_watch_start() から pthread_create
 * ===============================================================*/
static void *app_watch_main(void *arg)
{
    (void)arg;
    const int sfd = signalfd(-1, &s_watch_sigs, SFD_CLOEXEC);
    uint64_t last_int = 0;
    for (;;) {
        struct pollfd pf[5];
        int n = 0;
        if (sfd >= 0) { pf[n].fd = sfd; pf[n].events = POLLIN; n++; }
        for (int i = 0; i < 2; i++) {
            if (s_req_fd[i] >= 0) { pf[n].fd = s_req_fd[i]; pf[n].events = POLLIN; n++; }
            if (s_err_fd[i] >= 0) { pf[n].fd = s_err_fd[i]; pf[n].events = POLLIN; n++; }
        }
        /* 終了を求めている間は、実行中のコマンドが中断の旗を飲み込んでも何度でも立て直す。 */
        const int pr = poll(pf, (nfds_t)n, 100);
        {   /* R5 の HCA の診断(100 ms ごと)と R6 の監視(1 秒ごと)。どちらも core0 が塞がっていても回る */
            static uint64_t s_det, s_wd;
            const uint64_t now = timer_now();
            if (!s_app_stop_req && now - s_det >= 100000000ull) { s_det = now; app_hca_detect(); }
            if (now - s_wd >= 1000000000ull) { s_wd = now; app_watchdog_tick(); }
        }
        if (pr <= 0) {
            if (s_app_stop_req && s_shell_busy) g_uart_abort = 1;
            continue;
        }
        if (sfd >= 0 && (pf[0].revents & POLLIN)) {
            struct signalfd_siginfo si;
            if (read(sfd, &si, sizeof(si)) == (ssize_t)sizeof(si)) {
                if (si.ssi_signo == SIGINT) {
                    const uint64_t now = timer_now();
                    const int again = last_int != 0 && now - last_int < 2000000000ull;
                    last_int = now;
                    if (s_shell_busy && !again) {
                        uart_printf("\n[シグナル] SIGINT: 実行中のコマンドを止める(2 秒以内にもう一度で終了)\n");
                        g_uart_abort = 1;
                    } else {
                        app_request_stop("SIGINT");
                    }
                } else {
                    app_request_stop(si.ssi_signo == SIGTERM ? "SIGTERM" : "SIGHUP");
                }
            }
        }
        for (int i = 0; i < 2; i++) {
            uint64_t v;
            if (s_req_fd[i] >= 0 && read(s_req_fd[i], &v, sizeof(v)) == (ssize_t)sizeof(v)) {
                uart_printf("\n[vfio] PF%d: カーネルが装置の返却を求めている(unbind)。終了する\n", i);
                app_request_stop("unbind の要求(REQ 割り込み)");
            }
            if (s_err_fd[i] >= 0 && read(s_err_fd[i], &v, sizeof(v)) == (ssize_t)sizeof(v)) {
                s_err_irq_count[i] += (uint32_t)v;
                uart_printf("\n[vfio] PF%d: PCIe のエラー(ERR 割り込み = AER)を受けた(累計 %u 回)\n",
                            i, (unsigned)s_err_irq_count[i]);
            }
        }
    }
    return NULL;
}

/*=================================================================
 * **致命的なシグナル**(SIGSEGV / SIGBUS / SIGILL / SIGFPE / SIGABRT)。
 * 片付けはできないが、NIC の DMA だけは止めてから既定の動作(コアダンプ)で死ぬ。
 * 止めないと、プロセスが死んで IOMMU のマップが外れた後も NIC が書きに行く。
 * async-signal-safe な関数だけを使う。
 * ===============================================================*/
static void fatal_signal(int sig)
{
    static const char msg[] = "\n[シグナル] 致命的なシグナル。NIC の DMA を止めて終わる\n";
    (void)!write(2, msg, sizeof(msg) - 1);
    vfio_emergency_stop_dma();
    signal(sig, SIG_DFL);
    raise(sig);
}

/*=================================================================
 * **HCA 全体の作り直し**(PLAN_recovery.md の R5 = L2)。core0 の監視ジョブが 100 ms ごとに
 * mlx5_health_poll() で健康診断し、致命的なら PF ごとに作り直す:
 *
 *  1. その PF を「死んだ」とし(コマンドを出さない、送信の空き待ちをすぐ抜ける)、
 *     全ワーカを止める(smp_halt_workers()。上限 3 秒。超えたら諦める = L3)
 *  2. その PF の上の RDMA の常駐ターゲットを、装置に触らずに畳む
 *  3. FLR(VFIO_DEVICE_RESET)-> bus master -> mlx5_hca_bringup()(世代 +1。DMA 領域は使い回す)
 *  4. 設定を流し直す(RSS の本数、promisc_mc)、送受信の数え方を戻す。**近隣キャッシュと
 *     TCP の接続は残す**(飛んでいたフレームは TCP の再送が埋める)
 *  5. ワーカを動かし直し、RDMA の常駐ターゲットを立て直す
 *
 * 同じ PF で 60 秒に 3 回を超えたら諦める(壊れた装置で回り続けない)。
 * `hcarecover off` で検出だけにする(比べるため)。
 * ===============================================================*/
#define APP_HCA_POLL_MS      100u
#define APP_HCA_MAX_IN_WIN   3u
#define APP_HCA_WIN_MS       60000u
typedef struct {
    unsigned reason_last;
    uint32_t detected, recovered, failed, gave_up, stalls;
    uint64_t last_ms;          /* 直近の作り直しにかかった時間 */
    uint64_t last_halt_ms;     /* そのうち全コアを止めるまで */
    uint64_t win_start;
    uint32_t win_count;
    int      stalled;
    unsigned inject;           /* hcafault で注入した理由 */
    volatile unsigned pending;   /* 監視スレッドが見つけた理由(core0 が作り直したら 0 に戻す)*/
    volatile unsigned now_reason;/* 監視スレッドの直近の診断 */
    volatile int rebuilding;     /* 作り直しの最中(監視スレッドは装置を読まない。dev を 0 にしている間がある)*/
    int deferred_logged;         /* 「待つ」の表示を 1 回の障害で 1 回だけ出す */
} app_hca_t;
static app_hca_t s_hca[2];
static volatile int s_hca_recover = 1;


static void app_hca_recover(unsigned pf, unsigned reason)
{
    app_hca_t *H = &s_hca[pf];
    mlx5_dev_t *dev = pf ? &s_dev1 : &s_dev0;
    const char *label = pf ? "PF1" : "PF0";
    const uint64_t t0 = timer_now();
    if (H->win_start == 0 || timeout_ms(H->win_start, APP_HCA_WIN_MS)) { H->win_start = t0; H->win_count = 0; }
    if (++H->win_count > APP_HCA_MAX_IN_WIN) {
        if (H->win_count == APP_HCA_MAX_IN_WIN + 1u) {
            H->gave_up++;
            uart_printf("[hca] %s: %u 秒に %u 回を超えた -- 作り直しを諦める(プロセスの起動し直しが要る)\n",
                        label, APP_HCA_WIN_MS / 1000u, APP_HCA_MAX_IN_WIN);
            if (s_l3_exit) app_request_stop_code("HCA の作り直しを諦めた", 3);   /* R6: 外の監視に起動し直させる */
        }
        return;
    }
    uart_printf("[hca] %s: 作り直す(理由: %s)\n", label, mlx5_health_str(reason));
    dev->hca_dead = 1;
    g_net_hw_dead = 1;

    /* 1. 全コアを止める */
    const unsigned left = smp_halt_workers(3000u);
    H->last_halt_ms = (timer_now() - t0) / 1000000u;
    if (left) {
        H->failed++;
        uart_printf("[hca] %s: %u 本のワーカが止まらない -- 作り直さない(プロセスの起動し直しが要る)\n", label, left);
        smp_resume_workers();
        return;
    }

    /* 2. RDMA を使うものを装置に触らずに畳む(NVMe-oF RDMA の常駐ターゲットは後で立て直す。
     *    iSER のターゲットは自分で待ち受けに戻る。iSER のイニシエータと rshort は次の接続で張り直す。
     *    NVMe-oF RDMA のイニシエータは世代の違いを見て次の bench で張り直す)*/
    const unsigned rdma = nvmet_rdma_hca_lost(dev);
    const unsigned isert = iscsit_iser_hca_lost(dev);
    const unsigned iseri = iscsi_iser_hca_lost(dev);
    const unsigned rsl = rshort_hca_lost(dev);

    /* 3. FLR -> bring-up(この間は監視スレッドに読ませない。dev を 0 にしている間がある)*/
    H->rebuilding = 1;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    const int slot = s_slot[pf];
    const int frc = vfio_device_reset(slot);
    vfio_enable_bus_master(slot);
    const uint64_t   bar0 = dev->bar0_base;
    const uint8_t    pfi  = dev->pf_index;
    const uint32_t   gen  = dev->bringup_generation;
    memset(dev, 0, sizeof(*dev));
    dev->bar0_base = bar0;
    dev->pf_index = pfi;
    dev->bringup_generation = gen;
    int rc = mlx5_hca_bringup(dev, label, 0);

    /* 4. 設定を流し直す */
    if (rc == 0) {
        if (g_net_mt_cores > 1u && mlx5_set_rss_enable(dev, g_net_mt_cores) != 0) rc = -1;
        if (!s_mcpromisc_on) (void)mlx5_net_set_allmulti(0);
        mlx5_net_hca_reset_state(dev);
        H->pending = 0;   /* 作り直すまでに監視スレッドが見つけた分は片付いた */
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    H->rebuilding = 0;
    g_net_hw_dead = (s_dev0.hca_dead || s_dev1.hca_dead) ? 1 : 0;

    /* 5. 動かし直す */
    smp_resume_workers();
    const uint64_t ms = (timer_now() - t0) / 1000000u;
    H->last_ms = ms;
    if (rc != 0) {
        dev->hca_dead = 1;   /* dev を 0 にしたので印も消えている。立て直す(次の周回でもう一度試す)*/
        g_net_hw_dead = 1;
        H->failed++;
        uart_printf("[hca] %s: 作り直しに失敗(FLR=%d、bring-up=%d、%llu ms)\n", label, frc, rc, (unsigned long long)ms);
        return;
    }
    H->recovered++;
    const unsigned rs = rdma ? nvmet_rdma_hca_restart(dev) : 0u;
    uart_printf("[hca] %s: 作り直した(%llu ms、うち全コアを止めるまで %llu ms、世代 %u、FLR=%d、"
                "NVMe-oF RDMA の常駐ターゲット %u 組を立て直した、iSER ターゲット %u・iSER イニシエータ %u・rshort %u 本を捨てた)\n",
                label, (unsigned long long)ms, (unsigned long long)H->last_halt_ms,
                dev->bringup_generation, frc, rs, isert, iseri, rsl);
}

/*=================================================================
 * **診断は監視スレッドで行う**(100 ms ごと)。core0 はシェルのコマンド(自作がイニシエータのときのベンチなど)で
 * 長く塞がることがあり、そこで診断すると、死んだ装置に向けた送信とコマンドの待ち切れでコマンドが止まったまま
 * 誰も気付かない。診断は init segment の MMIO を読むだけなので、どのスレッドからでも読める。致命的なら
 * すぐ「死んだ」印を立て(コマンドも送信の空き待ちも即座に抜ける)、作り直しは core0 に任せる。
 * 作り直しの最中(dev を 0 にしている間がある)は読まない。
 * コール元: app_watch_main()
 * ===============================================================*/
static void app_hca_detect(void)
{
    for (unsigned pf = 0; pf < 2u; pf++) {
        mlx5_dev_t *dev = pf ? &s_dev1 : &s_dev0;
        app_hca_t *H = &s_hca[pf];
        if (s_slot[pf] < 0 || H->rebuilding || dev->bar0_base == 0) continue;
        int stall = 0;
        const unsigned r = mlx5_health_poll(dev, &stall);
        H->now_reason = r;
        if (stall != H->stalled) {
            H->stalled = stall;
            if (stall) {
                H->stalls++;
                uart_printf("[hca] PF%u: health_counter が 3 秒増えていない(記録だけ)\n", pf);
            }
        }
        if (!r) continue;
        H->reason_last = r;
        if (!dev->hca_dead) {
            H->detected++;   /* 1 回の障害で 1 回だけ数える */
            dev->hca_dead = 1;
            g_net_hw_dead = 1;   /* 待ちのループを早く抜けさせる(NVMe/TCP のベンチなど)*/
            uart_printf("[hca] PF%u: 致命的(%s)\n", pf, mlx5_health_str(r));
        }
        H->pending |= r;
    }
}

/* core0 の監視ジョブ: 監視スレッドが見つけたもの(と hcafault inject)を作り直す。 */
static void app_hca_watch(void)
{
    for (unsigned pf = 0; pf < 2u; pf++) {
        mlx5_dev_t *dev = pf ? &s_dev1 : &s_dev0;
        app_hca_t *H = &s_hca[pf];
        if (s_slot[pf] < 0) continue;
        const unsigned r = H->pending | H->inject;
        H->inject = 0;
        if (!r) continue;
        if ((r & MLX5_HEALTH_INJECT) && !dev->hca_dead) { H->detected++; H->reason_last = r; }
        dev->hca_dead = 1;
        g_net_hw_dead = 1;
        if (!s_hca_recover) {
            if (!H->deferred_logged) uart_printf("[hca] PF%u: hcarecover off なので作り直さない\n", pf);
            H->deferred_logged = 1;
            H->pending = r;
            continue;
        }
        /* **シェルのコマンドの途中では作り直さない**(core0 のコマンドが装置を使っている最中に作り直すと、
         * 戻ったコマンドが古い QP を使い続ける)。死んだ印でコマンドを早く終わらせ、戻ってから作り直す。 */
        if (s_shell_busy) {
            if (!H->deferred_logged)
                uart_printf("[hca] PF%u: 致命的(%s)-- シェルのコマンドが終わってから作り直す\n", pf, mlx5_health_str(r));
            H->deferred_logged = 1;
            H->pending = r;
            continue;
        }
        H->deferred_logged = 0;
        app_hca_recover(pf, r);
    }
}

static void app_hca_stat(const char *a)
{
    while (*a == ' ') a++;
    if (strncmp(a, "recover", 7) == 0) {
        a += 7;
        while (*a == ' ') a++;
        if (strncmp(a, "on", 2) == 0) s_hca_recover = 1;
        else if (strncmp(a, "off", 3) == 0) s_hca_recover = 0;
        uart_printf("hcastat: 作り直し = %s\n", s_hca_recover ? "on" : "off(検出だけ)");
        return;
    }
    const int clear = strncmp(a, "clear", 5) == 0;
    uart_printf("hcastat: 作り直し = %s(%u 秒に %u 回まで)\n", s_hca_recover ? "on" : "off(検出だけ)",
                APP_HCA_WIN_MS / 1000u, APP_HCA_MAX_IN_WIN);
    for (unsigned pf = 0; pf < 2u; pf++) {
        app_hca_t *H = &s_hca[pf];
        mlx5_dev_t *dev = pf ? &s_dev1 : &s_dev0;
        const unsigned now = H->now_reason;   /* 監視スレッドの直近の診断 */
        uart_printf("  PF%u: 世代 %u %s 検出 %u / 作り直し 成功 %u・失敗 %u・諦め %u、直近 %llu ms(止めるまで %llu ms)"
                    "、直近の理由 %s、health_counter の停止 %u 回、いまの診断 %s\n",
                    pf, dev->bringup_generation, dev->hca_dead ? "死" : "生", H->detected, H->recovered,
                    H->failed, H->gave_up, (unsigned long long)H->last_ms, (unsigned long long)H->last_halt_ms,
                    mlx5_health_str(H->reason_last), H->stalls, now ? mlx5_health_str(now) : "正常");
        if (clear) {
            H->detected = H->recovered = H->failed = H->gave_up = H->stalls = 0;
            H->win_start = 0; H->win_count = 0; H->reason_last = 0;
        }
    }
}

/* hcafault <pf0|pf1> flr|inject -- 試験用。flr = 自分の知らないところで FLR されたことにする
 * (VFIO_DEVICE_RESET だけを行い、作り直しは監視に気付かせる)。inject = 診断に理由を足す。 */
static void app_hca_fault(const char *a)
{
    while (*a == ' ') a++;
    unsigned pf = 1;
    if (strncmp(a, "pf0", 3) == 0) { pf = 0; a += 3; }
    else if (strncmp(a, "pf1", 3) == 0) { pf = 1; a += 3; }
    while (*a == ' ') a++;
    if (strncmp(a, "flr", 3) == 0) {
        const int rc = vfio_device_reset(s_slot[pf]);
        vfio_enable_bus_master(s_slot[pf]);
        uart_printf("hcafault: PF%u を FLR した(rc=%d)。監視が気付くのを待つ\n", pf, rc);
    } else if (strncmp(a, "cmdto", 5) == 0) {
        mlx5_dev_t *dev = pf ? &s_dev1 : &s_dev0;
        dev->cmd_drop = 2;
        uart_printf("hcafault: PF%u の次の 2 回のコマンドのドアベルを鳴らさない(待ち切れ 2 回で作り直しへ)\n", pf);
    } else if (strncmp(a, "inject", 6) == 0) {
        s_hca[pf].inject = MLX5_HEALTH_INJECT;
        uart_printf("hcafault: PF%u の診断に「試験」を足した\n", pf);
    } else {
        uart_printf("hcafault <pf0|pf1> flr|cmdto|inject\n");
    }
}

/*=================================================================
 * **リンクの上下**(PLAN_recovery.md の R4)。core0 の監視ジョブが EQ の
 * PORT_CHANGE(R2 の mlx5_eq_link_state() の通番)を見て、保険として 1 秒ごとに
 * PAOS の oper_status も読む。
 *
 *  - 下がったとき: **何も畳まない**(TCP は RTO / Keepalive、NVMe は KATO、RDMA は
 *    QP のリトライ超過がそれぞれ時間で判断する。Linux と同じ)。送信も止めず、
 *    NIC に捨てさせる。記録だけする。
 *  - 上がったとき: そのインターフェースの受信を見るコアで net_link_up() を 1 回走らせる
 *    (ARP Probe + Announcement、DAD、非要請 NA、MLD Report、近隣キャッシュを STALE に)。
 *    受信を回す処理なので core0 の監視ジョブの中では行わない。
 *
 * `linkstat relearn off` で上がったときの処理を止める(陰性対照)。
 * ===============================================================*/
#define APP_LINK_OPER_POLL_MS 1000u
typedef struct {
    int      up;              /* 1=UP / 0=DOWN / -1=未確認 */
    uint32_t gen;             /* 最後に見た PORT_CHANGE の通番 */
    uint32_t ups, downs;      /* 数えた上がり / 下がり */
    uint32_t by_paos;         /* そのうち PAOS の読み取りで気付いた数(EQ の取りこぼし)*/
    uint32_t relearns, relearn_skipped, relearn_conflicts;
    uint64_t down_at, up_at;  /* ns */
    uint64_t last_down_ms;    /* 直近の下がっていた時間 */
    uint64_t relearn_ms;      /* 直近の net_link_up() にかかった時間 */
    shell_oncore_t oc;
    int      oc_busy;
} app_link_t;
static app_link_t s_link[2] = { { .up = -1 }, { .up = -1 } };
static volatile int s_link_relearn = 1;

static void app_link_relearn_fn(void *arg)
{
    const unsigned pf = (unsigned)(uintptr_t)arg;
    netif_t *ni = netif_find(pf ? "mlx5-pf1" : "mlx5-pf0");
    if (!ni) return;
    const uint64_t t0 = timer_now();
    if (net_link_up(ni) != 0) s_link[pf].relearn_conflicts++;
    s_link[pf].relearn_ms = (timer_now() - t0) / 1000000u;
    s_link[pf].relearns++;
    /* RoCE の GID 表と vport の roce_en はリンクの上下では消えない見込み。読み戻して残す。 */
    mlx5_dev_t *dev = pf ? &s_dev1 : &s_dev0;
    uint8_t gid[16], mac[6], l3 = 0, ver = 0;
    mlx5_dump_nic_vport_context(dev, "リンクが上がった後");
    if (mlx5_query_roce_address(dev, 0, 0, gid, mac, &l3, &ver) == 0) {
        uart_printf("[link] PF%u: GID[0] = ...%u.%u.%u.%u mac=%02x:%02x:%02x:%02x:%02x:%02x l3=%u ver=%u\n",
                    pf, gid[12], gid[13], gid[14], gid[15],
                    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], l3, ver);
    }
}

static void app_link_change(unsigned pf, int up, int by_paos)
{
    app_link_t *L = &s_link[pf];
    const uint64_t now = timer_now();
    const int was = L->up;
    L->up = up;
    if (was < 0 || was == up) return;   /* 最初の確認、または同じ状態の重ね */
    if (by_paos) L->by_paos++;
    if (!up) {
        L->downs++;
        L->down_at = now;
        uart_printf("[link] PF%u: リンクが下がった(%s)-- 何も畳まず、上がるのを待つ\n",
                    pf, by_paos ? "PAOS で気付いた" : "PORT_CHANGE");
        return;
    }
    L->ups++;
    L->up_at = now;
    L->last_down_ms = L->down_at ? (now - L->down_at) / 1000000u : 0u;
    uart_printf("[link] PF%u: リンクが上がった(%s、%llu ms 下がっていた)\n",
                pf, by_paos ? "PAOS で気付いた" : "PORT_CHANGE", (unsigned long long)L->last_down_ms);
    if (!s_link_relearn) return;
    if (L->oc_busy && !__atomic_load_n(&L->oc.done, __ATOMIC_ACQUIRE)) {
        L->relearn_skipped++;   /* 前の分がまだ走っている(すぐ上下を繰り返した)*/
        return;
    }
    netif_t *ni = netif_find(pf ? "mlx5-pf1" : "mlx5-pf0");
    if (!ni) return;
    /* RSS のときは core1..N が受信を見る(core0 は持たない)。ARP 等は RQ0 = core1 に来る。 */
    const unsigned core = g_net_mt_cores > 1u ? 1u : ni->owner_core;
    L->oc_busy = (shell_oncore_start(&L->oc, core, app_link_relearn_fn, (void *)(uintptr_t)pf) == 0);
}

static void app_link_watch(uint64_t now)
{
    static uint64_t s_last_paos;
    for (unsigned pf = 0; pf < 2u; pf++) {
        int up = -1;
        const uint32_t gen = mlx5_eq_link_state(pf, &up);
        if (gen != s_link[pf].gen) {
            s_link[pf].gen = gen;
            if (up >= 0) app_link_change(pf, up, 0);
        }
    }
    if (s_last_paos == 0 || now - s_last_paos >= (uint64_t)APP_LINK_OPER_POLL_MS * 1000000u) {
        s_last_paos = now;
        for (unsigned pf = 0; pf < 2u; pf++) {
            const int up = mlx5_port_oper_up(pf ? &s_dev1 : &s_dev0);
            if (up >= 0 && up != s_link[pf].up) app_link_change(pf, up, s_link[pf].up >= 0);
        }
    }
}

static void app_link_stat(const char *a)
{
    while (*a == ' ') a++;
    if (strncmp(a, "relearn", 7) == 0) {
        a += 7;
        while (*a == ' ') a++;
        if (strncmp(a, "on", 2) == 0) s_link_relearn = 1;
        else if (strncmp(a, "off", 3) == 0) s_link_relearn = 0;
        uart_printf("linkstat: 上がったときの知らせ直し = %s\n", s_link_relearn ? "on" : "off(陰性対照)");
        return;
    }
    if (strncmp(a, "now", 3) == 0) {
        /* 試験用: リンクの上下を待たずに知らせ直しを 1 回走らせる(PF1)。 */
        app_link_t *L = &s_link[1];
        s_link_relearn = 1;
        L->up = 0;
        L->down_at = timer_now();
        app_link_change(1, 1, 0);
        return;
    }
    const int clear = strncmp(a, "clear", 5) == 0;
    uart_printf("linkstat: 上がったときの知らせ直し = %s\n", s_link_relearn ? "on" : "off(陰性対照)");
    for (unsigned pf = 0; pf < 2u; pf++) {
        app_link_t *L = &s_link[pf];
        uart_printf("  PF%u: %s 下がった %u 回 / 上がった %u 回(PAOS で気付いた %u)直近の断 %llu ms、"
                    "知らせ直し %u 回(衝突 %u、重なって飛ばした %u、直近 %llu ms)\n",
                    pf, L->up < 0 ? "未確認" : L->up ? "UP" : "DOWN", L->downs, L->ups, L->by_paos,
                    (unsigned long long)L->last_down_ms, L->relearns, L->relearn_conflicts,
                    L->relearn_skipped, (unsigned long long)L->relearn_ms);
        if (clear) {
            L->downs = L->ups = L->by_paos = 0;
            L->relearns = L->relearn_conflicts = L->relearn_skipped = 0;
            L->last_down_ms = L->relearn_ms = 0;
        }
    }
}

/*=================================================================
 * **core0 の監視ジョブ**(PLAN_recovery.md の R2)。10 ms ごとに両 PF の EQ を読む。
 * 普段は眠っていて、スケジューラの様子見(JOB_IDLE_TICK_DIVISOR 回に 1 回)で起きたときに
 * 時刻だけ見る。ほかのコアの tick には何も足さない(core0 に pin してあるので、
 * ほかのコアのスケジューラはロックの前に飛ばす)。
 * ===============================================================*/
#define APP_EQ_POLL_MS 10u
static job_result_t app_eq_job_step(job_t *self)
{
    static uint64_t s_last, s_last_hca;
    const uint64_t now = timer_now();
    s_core0_beat = now;   /* R6 の監視: core0 が回っている印 */
    if (s_last_hca == 0 || now - s_last_hca >= (uint64_t)APP_HCA_POLL_MS * 1000000u) {
        s_last_hca = now;
        app_hca_watch();   /* R5: 致命的ならここで作り直す(全コアを止めて FLR から)*/
    }
    if (s_last == 0 || now - s_last >= (uint64_t)APP_EQ_POLL_MS * 1000000u) {
        s_last = now;
        if (!s_dev0.hca_dead) (void)mlx5_eq_poll(&s_dev0);
        if (!s_dev1.hca_dead) (void)mlx5_eq_poll(&s_dev1);
        app_link_watch(now);
    }
    job_park(self, NULL, NULL);
    return JOB_WAITING;
}

static void app_eq_job_start(void)
{
    job_t *j = job_spawn(app_eq_job_step, NULL, "eq-poll");
    if (j == NULL) {
        uart_printf("[main] !! EQ の監視ジョブを作れない(EQ は eqstat でだけ読む)\n");
        return;
    }
    job_pin_to_core(j, 0u);
}

/*=================================================================
 * REQ / ERR 割り込みを登録し、監視スレッドと致命的なシグナルのハンドラを用意する。
 * bring-up の後に 1 回だけ呼ぶ。
 * コール元:
 *   run_dual_pf()
 * ===============================================================*/
static void app_watch_start(void)
{
    /* R6: 固まったら終わる(VFIO_NVME_L3=1)。 */
    const char *l3 = getenv("VFIO_NVME_L3");
    if (l3 != NULL && strcmp(l3, "1") == 0) s_l3_exit = 1;
    for (int i = 0; i < 2; i++) {
        s_req_fd[i] = vfio_req_eventfd(s_slot[i]);
        s_err_fd[i] = vfio_err_eventfd(s_slot[i]);
    }
    pthread_t th;
    if (pthread_create(&th, NULL, app_watch_main, NULL) == 0) pthread_detach(th);
    const int fatal[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT };
    for (unsigned i = 0; i < sizeof(fatal) / sizeof(fatal[0]); i++) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = fatal_signal;
        sa.sa_flags = SA_RESETHAND | SA_NODEFER;
        sigemptyset(&sa.sa_mask);
        sigaction(fatal[i], &sa, NULL);
    }
    uart_printf("[main] 終了の監視: SIGINT/SIGTERM/SIGHUP、REQ 割り込み(PF0 %s / PF1 %s)、ERR 割り込み(PF0 %s / PF1 %s)\n",
                s_req_fd[0] >= 0 ? "有" : "無", s_req_fd[1] >= 0 ? "有" : "無",
                s_err_fd[0] >= 0 ? "有" : "無", s_err_fd[1] >= 0 ? "有" : "無");
}

/*=================================================================
 * **終了の手順。** 戻らない。順序は Linux の mlx5_core の remove と同じ考え方で、
 *   1. 相手に切断を知らせる(RDMA のイニシエータと iSER のイニシエータの DREQ)
 *   2. ワーカを止める(以後、装置に触るのはこのスレッドだけ)
 *   3. RDMA ターゲットの相手にも DREQ を送る
 *   4. FW を止める(TEARDOWN_HCA。この後は FW にコマンドを出さない)。Bus Master を落とす
 *   5. 装置 / グループ / コンテナを閉じる(IOMMU のマップが外れる。vfio-pci が FLR を試みる)
 * どれかが失敗しても先へ進む(装置の fd を閉じれば vfio-pci が FLR を試みる)。
 *
 * 引数:
 *   reason - ログに出す理由
 *   code   - 終了コード
 * コール元:
 *   shell_dispatch() の quit、run_shell()(シグナル / REQ / 標準入力の EOF)
 * ===============================================================*/
static void app_shutdown(const char *reason, int code)
{
    static int s_in = 0;
    if (s_in) return;
    s_in = 1;
    const uint64_t st = timer_now();
    uart_printf("\n[終了] 理由: %s\n", reason);
    nvme_rdma_shutdown();   /* 相手に接続を残さない(CM の DREQ)*/
    iscsi_iser_close();     /* 同上(iSER のイニシエータ)*/
    const unsigned left = smp_halt_workers(1000u);
    if (left) uart_printf("[終了] 止まらないワーカが %u 本ある(このまま進める)\n", left);
    const unsigned dreq = nvmet_rdma_shutdown();   /* RDMA ターゲットの相手にも知らせる(ワーカを止めた後)*/
    if (dreq) uart_printf("[終了] RDMA ターゲット: %u 本のキューに DREQ を送った\n", dreq);
    mlx5_dev_t *devs[2] = { &s_dev0, &s_dev1 };
    for (int i = 0; i < 2; i++) {
        if (s_slot[i] < 0) continue;
        (void)mlx5_hca_shutdown(devs[i], i ? "PF1" : "PF0");
        vfio_disable_bus_master(s_slot[i]);
    }
    vfio_close_all();
    uart_printf("[終了] 装置を返した (%u ms)。bye\n", (unsigned)((timer_now() - st) / 1000000u));
    exit(code);
}

static int run_dual_pf(const char *bdf0, const char *bdf1)
{
    s_bdf[0] = bdf0;
    s_bdf[1] = bdf1;
    uart_printf("\n========== dual-PF bring-up: %s + %s ==========\n", bdf0, bdf1);
    int s0 = vfio_init(bdf0);
    int s1 = vfio_init(bdf1);
    s_slot[0] = s0;
    s_slot[1] = s1;
    if (bringup_pf(s0, &s_dev0, 0u, "PF0") != 0) return -1;
    if (bringup_pf(s1, &s_dev1, 1u, "PF1") != 0) return -1;
    app_watch_start();
    app_eq_job_start();
    run_shell(s0, s1);
    return 0;
}

/*=================================================================
 * エントリポイント。自己テスト(crc32c / timer / spinlock / smp)を行い、
 * 引数に 2 つの PCI アドレスが与えられていれば bring-up + 常駐シェルへ。
 *
 * 引数:
 *   argc, argv - argv[1], argv[2] が PF0/PF1 の PCI アドレス
 * 戻り値:
 *   0=正常、1=自己テスト失敗または bring-up 失敗
 * ===============================================================*/
int main(int argc, char **argv)
{
    /* **最初に全スレッドで止める**(この後に作るワーカ / 監視スレッドも受け継ぐ)。
     * 受けるのは監視スレッドの signalfd だけ(app_watch_main())。 */
    sigemptyset(&s_watch_sigs);
    sigaddset(&s_watch_sigs, SIGINT);
    sigaddset(&s_watch_sigs, SIGTERM);
    sigaddset(&s_watch_sigs, SIGHUP);
    pthread_sigmask(SIG_BLOCK, &s_watch_sigs, NULL);

    uart_puts("\nvfio_nvme -- ConnectX-4 / VFIO / NVMe-oF (RoCEv2 + TCP)\n\n");

    int rc = 0;
    rc |= crc32c_selftest();
    rc |= crc16t10_selftest();
    {
        /* 認証 / TLS 用の暗号部品(crypto.c)。期待値は OpenSSL で作り直した
         * FIPS 180-4 / RFC 4231 / RFC 5869 / RFC 8448 の値と、CNSA 2.0 用の
         * SHA-3 / SHAKE / AES-256-GCM / ML-KEM-1024(PLAN_cnsa2.md)。 */
        char err[64];
        const int crc = crypto_selftest(err, sizeof(err));
        uart_printf("[selftest] crypto(SHA-2, SHA-3/SHAKE, HMAC, HKDF, Expand-Label, base64, CRC-32, ffdhe, "
                    "AES-128/256-GCM, X25519, ML-KEM-1024) -> %s%s%s\n",
                    crc == 0 ? "OK" : "NG(", crc == 0 ? "" : err, crc == 0 ? "" : ")");
        rc |= crc;
        const int trc = tls13_selftest(err, sizeof(err));
        uart_printf("[selftest] TLS 1.3(RFC 8448 4 章の ServerHello と暗号化レコードを全バイト再現)-> %s%s%s\n",
                    trc == 0 ? "OK" : "NG(", trc == 0 ? "" : err, trc == 0 ? "" : ")");
        rc |= trc;
    }
    timer_selftest();
    spinlock_selftest();
    smp_selftest();

    if (argc >= 3) {
        return run_dual_pf(argv[1], argv[2]) ? 1 : 0;
    }

    uart_puts("\n使い方:\n"
              "  sudo ./vfio_nvme <BDF0> <BDF1>   dual PF bring-up + 常駐シェル\n"
              "  例: sudo ./vfio_nvme 0000:01:00.0 0000:01:00.1\n");
    uart_printf("\nself-tests %s\n", (rc == 0) ? "PASSED" : "had FAILURES");
    return rc ? 1 : 0;
}
