#ifndef SCSI_H
#define SCSI_H

/* SCSI のブロック装置(SBC-3 / SPC-4 の最小集合)。**トランスポートを知らない**:
 * CDB を受け取って「読み出すデータの場所と長さ」か「書き込み先の場所と長さ」、または
 * 状態とセンスを返す。iSCSI(iscsit.c)が使う。将来 iSER / SRP に載せ替えられる形にする。
 * 応答の形は Linux の LIO(drivers/target/target_core_spc.c / target_core_sbc.c)が
 * 返しているものを手本にした(PLAN_iscsi.md 段階 0 の記録)。 */

#include <stdint.h>

#define SCSI_MAX_LUNS    2u
#define SCSI_BLOCK_SIZE  512u

/* センスキー / ASC(SPC-4 4.5)。 */
#define SCSI_SK_NO_SENSE        0x0u
#define SCSI_SK_NOT_READY       0x2u
#define SCSI_SK_MEDIUM_ERROR    0x3u
#define SCSI_SK_ILLEGAL_REQUEST 0x5u
#define SCSI_SK_UNIT_ATTENTION  0x6u
#define SCSI_SK_ABORTED_COMMAND 0xBu
#define SCSI_ASC_INVALID_OPCODE 0x20u
#define SCSI_ASC_LBA_OUT_OF_RANGE 0x21u
#define SCSI_ASC_INVALID_FIELD_CDB 0x24u
#define SCSI_ASC_LUN_NOT_SUPPORTED 0x25u
#define SCSI_ASC_SAVING_NOT_SUPPORTED 0x39u

typedef struct {
    uint8_t  *disk;          /* NULL = その LUN は無い */
    uint64_t  nblocks;
    char      serial[24];    /* VPD 0x80 */
} scsi_lun_t;

#define SCSI_SK_MISCOMPARE      0xEu
#define SCSI_ASC_MISCOMPARE_VERIFY 0x1Du

/* VERIFY(BYTCHK=1 / 3)は「データを受け取って媒体と比べる」ので、WRITE と同じく
 * データを受けるが書き込まない。 */
typedef enum { SCSI_DIR_NONE = 0, SCSI_DIR_READ, SCSI_DIR_WRITE, SCSI_DIR_VERIFY } scsi_dir_t;

typedef struct {
    uint8_t   status;        /* SCSI_STATUS_GOOD / CHECK_CONDITION */
    uint8_t   sk, asc, ascq; /* CHECK CONDITION のときのセンス */
    uint8_t   dir;           /* scsi_dir_t */
    uint8_t   verify_mode;   /* VERIFY: 1 = 受けたデータと範囲全体を比べる / 3 = 1 ブロックを範囲の全ブロックと比べる */
    uint32_t  verify_blocks; /* VERIFY の範囲のブロック数 */
    uint8_t  *data;          /* READ: 送るデータ / WRITE: 書き込み先 / VERIFY: 比べる媒体の先頭 */
    uint32_t  len;           /* 転送するバイト数(SCSI 側の長さ。iSCSI の EDTL との差は residual)*/
} scsi_result_t;

/* VERIFY の比較。off は受けたデータの範囲の位置。0 = 一致 / 1 = 食い違い。 */
int scsi_verify_cmp(const scsi_result_t *r, uint32_t off, const uint8_t *buf, uint32_t len);

/* LUN の表を登録する(disk = NULL で外す)。 */
void scsi_set_lun(unsigned lun, uint8_t *disk, uint64_t nblocks, const char *serial);
const scsi_lun_t *scsi_get_lun(unsigned lun);
/* 書き込みが終わった範囲(data からの len バイト)に PI を付ける。どの LUN かは data から引く。 */
void scsi_dif_written(const uint8_t *data, uint32_t len);
/* 書き込みを始める前に、その範囲の PI を「照合しない」にする(dif_busy())。 */
void scsi_dif_busy(const uint8_t *data, uint32_t len);
/* data がある LUN の PI の配列と LBA を返す(PI を持たない / 切ってあれば -1)。HCA に付けさせる・照合させるとき。 */
int  scsi_dif_locate(const uint8_t *data, uint8_t **disk, uint64_t *lba);
/* 1 にすると、この後の scsi_exec() の READ は保護情報を照合しない(呼び出し側が HCA に照合させる)。 */
void scsi_dif_defer_read(int on);

/* CDB の LUN の欄(SAM の 8 バイト)から LUN 番号を取り出す(周辺 / フラット。それ以外は 0xFFFF)。 */
unsigned scsi_decode_lun(const uint8_t lun8[8]);

/*=================================================================
 * Unit Attention(SAM-5 5.14 / SPC-4 5.14)。I_T nexus(= iSCSI のセッション)ごと・LUN ごとに 1 つ持つ。
 * LOGICAL UNIT RESET / TARGET RESET / 他の nexus の CLEAR TASK SET で立て、次のコマンドを
 * CHECK CONDITION / UNIT ATTENTION で断って消す。INQUIRY と REPORT LUNS は報告せずに通し
 * (SPC-4 5.14)、REQUEST SENSE はセンスとして返して消す。トランスポートは「1 つでも立っているか」
 * (any)だけをホットパスで見る。
 * ===============================================================*/
#define SCSI_ASC_RESET_OCCURRED      0x29u   /* 29/00 POWER ON, RESET, OR BUS DEVICE RESET OCCURRED */
#define SCSI_ASCQ_BUS_DEVICE_RESET   0x03u   /* 29/03 BUS DEVICE RESET FUNCTION OCCURRED(LU RESET)*/
#define SCSI_ASC_CMDS_CLEARED        0x2Fu   /* 2F/00 COMMANDS CLEARED BY ANOTHER INITIATOR */
#define SCSI_ASC_PROTOCOL_CRC        0x47u   /* 47/05 PROTOCOL SERVICE CRC ERROR(RFC 7143 11.4.7.2)*/
#define SCSI_ASCQ_PROTOCOL_CRC       0x05u

typedef struct {
    uint8_t any;                       /* 1 つでも立っているか */
    uint8_t asc[SCSI_MAX_LUNS], ascq[SCSI_MAX_LUNS];   /* asc = 0 なら無し */
} scsi_ua_t;

/* lun_mask のビットの LUN に UA を立てる(既に立っていれば上書きしない = 古いほうを先に報告)。 */
void scsi_ua_set(scsi_ua_t *u, unsigned lun_mask, uint8_t asc, uint8_t ascq);
/* scsi_exec() の後に呼ぶ(u->any のときだけ)。報告したら 1(r を書き換えた / 消した)。 */
int  scsi_ua_apply(scsi_ua_t *u, unsigned lun, const uint8_t cdb[16], scsi_result_t *r);

/* 標準 INQUIRY の版記述子の iSCSI(0960h)に、合意した iSCSIProtocolLevel を足す(RFC 7144 4.2:
 * 0960h + レベル)。level = 0 なら何もしない(呼び出し側もそのときは呼ばない)。 */
void scsi_inquiry_set_iscsi_level(const uint8_t cdb[16], scsi_result_t *r, unsigned level);

/* 1 コマンドを解釈する。buf は INQUIRY などの応答を組み立てる作業場所(cap バイト)。
 * READ / WRITE はディスクの位置を返すだけで、データの移動は呼び出し側がする。 */
void scsi_exec(unsigned lun, const uint8_t cdb[16], uint8_t *buf, uint32_t cap, scsi_result_t *r);

#endif /* SCSI_H */
