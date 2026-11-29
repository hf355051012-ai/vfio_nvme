# vfio_nvme -- x86-64 Linux ユーザ空間 + VFIO で ConnectX-4 を直接駆動し、
# NVMe-oF (RoCEv2) / NVMe/TCP のターゲットとイニシエータを同一プロセスに立てる。
#
# hosted target なので libc/pthread にリンクする(-ffreestanding/-nostdlib 無し)。
#   -msse4.2      crc32c.c のハードウェア CRC32C (Castagnoli) バックエンド
#   -D_GNU_SOURCE pthread_setaffinity_np / MAP_HUGETLB / pread など
#   --gc-sections 到達しない関数をリンクから落とす

CC      := gcc
CFLAGS  := -Wall -Wextra -O2 -ffunction-sections -fdata-sections -MMD -MP \
           -Iinclude -Isrc -msse4.2 -mpclmul -pthread -D_GNU_SOURCE
# 防御(Ubuntu の gcc は既定で入れるが、移植先でも同じになるよう明示する)。
#   スタックの保護 / スタックの衝突の検査 / CET(IBT + シャドースタック)/ PIE / RELRO + BIND_NOW。
#   _FORTIFY_SOURCE は最適化が要るので -O0 の mlx5.c では外す(下の専用ルール)。
HARDEN_CFLAGS  := -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -fPIE \
                  -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3
HARDEN_LDFLAGS := -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack
CFLAGS  += $(HARDEN_CFLAGS)
# 試験用に定数を差し替える(例: make -B EXTRA_CFLAGS=-DMLX5_RQ_NUM_WQES=256u)
CFLAGS  += $(EXTRA_CFLAGS)
LDFLAGS := -pthread -Wl,--gc-sections $(HARDEN_LDFLAGS)

SRC_DIR   := src
BUILD_DIR := build

# サニタイザのビルド(例: make SAN=address,undefined)。出力は build-san/(既定のビルドと混ぜない)。
#   UBSan は報告して続ける(1 回の試験でまとめて拾う)。ASan は最初の 1 件で止まる。
#   ASan は _FORTIFY_SOURCE と重ねない。
ifneq ($(SAN),)
BUILD_DIR := build-san
CFLAGS    := $(filter-out -D_FORTIFY_SOURCE=3,$(CFLAGS)) -fsanitize=$(SAN) \
             -fno-omit-frame-pointer -g
LDFLAGS   += -fsanitize=$(SAN)
endif
# gcc の静的解析(make ANALYZE=1)。リンクはしない。出力は build-analyze/。
ifneq ($(ANALYZE),)
BUILD_DIR := build-analyze
CFLAGS    += -fanalyzer
endif
TARGET    := $(BUILD_DIR)/vfio_nvme

# VFIO HAL(コンソール / タイマ / SMP / DMA / VFIO / エントリ)。
PLATFORM_OBJS := console hal_timer hal_smp hal_dma vfio main rfctest_tcp rfctest_ipv6 rfctest_sec rfctest_iscsi rfctest_ipv4

# アーキ非依存コア: mlx5 ドライバ + RoCEv2/NVMe-oF + TCP/IP + 計測基盤。
CORE_OBJS := crc32c crc16t10 dif crypto crypto_dh crypto_aes crypto_aes_x86 crypto_x25519 crypto_mlkem tls13 timer mlx5 mlx5_qp timestamp netif net_buf \
             job rdma_cm nvme_rdma nvmet_rdma rdma_short \
             mlx5_net tcp ip ipv6 ipfrag udp arp icmp pmtu \
             nvmet nvmet_pr nvme_auth nvmet_auth nvmet_tls nvme nvmet_tcp nvme_tcp \
             iscsi_text iscsi_pdu iscsit scsi iscsi_init iscsi_chap iscsit_iser iscsi_iser_init ipsec ike

OBJS := $(addprefix $(BUILD_DIR)/,$(addsuffix .o,$(PLATFORM_OBJS) $(CORE_OBJS)))

.PHONY: all clean

all: $(TARGET)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

# platform ソースは専用サブディレクトリにあるので、先に評価される専用ルールを置く。
$(BUILD_DIR)/%.o: $(SRC_DIR)/platform/x86-linux/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.S | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

# mlx5.c は -O0 固定。-O2 だと ENABLE_HCA 直後の QUERY_ISSI が実機で毎回失敗する
# 未解明の問題があり、-O0 では確実に成功する。explicit rule が pattern rule に優先する。
$(BUILD_DIR)/mlx5.o: $(SRC_DIR)/mlx5.c | $(BUILD_DIR)
	$(CC) $(filter-out -O2 -D_FORTIFY_SOURCE=3,$(CFLAGS)) -O0 -c $< -o $@

$(TARGET): $(OBJS)
	$(CC) $(LDFLAGS) $(OBJS) -o $@

.PHONY: analyze
analyze: $(OBJS)

clean:
	rm -rf build build-san build-analyze

-include $(OBJS:.o=.d)
