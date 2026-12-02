// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * udeco_txstat: per-station TX attempt and failure counts of the Garage
 * AP's 5 GHz radio (JioFiber JCOW414, EcoNet EN7528, Linux 3.18.21,
 * MIPS32el; MT7663 driver built into Jio's kernel) for the udeco agent's
 * per-client TX retries.
 *
 * The MT7663 firmware counts each station's MPDU transmit attempts and
 * failed attempts. The driver asks for them every second (MacTableMaintenance
 * -> HW_GET_TX_STATISTIC) but keeps only the successes, and no iwpriv
 * command prints them. This module asks the firmware itself, with the
 * driver's own synchronous query, MtCmdGetTxStatistic(pAd,
 * GET_TX_STAT_ENTRY_TX_CNT, band, wcid, &result) -- the call `iwpriv rai0
 * stat` (RTMPIoctlStatistics) makes from ioctl context -- and sums the
 * answers per station. Nothing in the driver is changed: no code is
 * patched, no field written.
 *
 * Everything below that is not a kernel API was read from the running
 * kernel (`#6 SMP Tue Sep 22 15:42:42 IST 2026`, JCOW414_R2.59.1) and is
 * checked again at load: the module refuses to load (-ENODEV) unless each
 * symbol resolves into the kernel's own text and the driver's code at those
 * symbols is the code these offsets were read from (vmlinux bytes, below).
 *
 *   RtmpOsGetNetDevPriv(dev)  = *(dev + 0x440): the radio's RTMP_ADAPTER
 *   HcGetMaxStaNum(pAd)       = the MAC table's size (<= 0x88)
 *   pAd + 0x468 + wcid*0x19a0 = MacTab.Content[wcid] (MAC_TABLE_ENTRY)
 *     +0x000 u32 EntryType    (0x20001 = a client)
 *     +0x1c3 u8[6] Addr
 *     +0x1d4 u16 Aid
 *     +0x1d8 u32 Sst          (2 = associated)
 *   (Show_StaCount_Proc 0x803053b0 walks the table with exactly these;
 *    AndesMTRxEventHandler's EXT_EVENT_GET_TX_STATISTIC case, 0x80488dd0,
 *    indexes it the same way.)
 *     +0x194c u32 TotalTxSuccessCnt: the driver's own sum of the
 *            successes (count - failures) of its once-a-second query
 *   EXT_EVENT_TX_STATISTIC_RESULT_T (0x40 bytes): +0x04 u4Field,
 *     +0x20 u4EntryTxCount, +0x24 u4EntryTxFailCount (MtCmdGetTxStatistic's
 *     response size 0x40; padavan-ng rtpci/5.1.0.0 ra_ctrl.h; the response
 *     copier MtCmdGetTxStatisticRsp 0x8048a554 copies exactly these).
 *
 * The firmware clears a station's counts as each query reads them (the
 * driver sums the successes of its once-a-second query into
 * TotalTxSuccessCnt, which is right only so; still to be confirmed on the
 * unit, tools/udeco_txstat/README.md). Each read of this module therefore
 * gets what the station sent since the driver's last query: a sample of
 * its attempts and failures, whose successes the driver's sum misses. The
 * module keeps the last answer and its own sums of the answers, and prints
 * the driver's TotalTxSuccessCnt beside them: the agent counts the
 * station's packets as drv_succ + (sum_cnt - sum_fail) and its failed
 * attempts as sum_fail plus drv_succ at the sample's failure rate. A
 * station's sums restart when its association changes (its slot holds
 * another MAC, or it left and came back); the driver zeroes
 * TotalTxSuccessCnt then too.
 *
 * Interface: /proc/udeco_txstat (0400). Each read asks the firmware once
 * per associated client of the radio (sleeps; process context only), then
 * prints:
 *   "udeco_txstat 1 dev=rai0 stations=N queries=Q failed=F"
 *   one line per station: "<mac> <aid> <wcid> <last_cnt> <last_fail>
 *                          <sum_cnt> <sum_fail> <reads> <drv_succ>"
 * Unload (rmmod udeco_txstat) leaves nothing behind.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/netdevice.h>
#include <linux/kallsyms.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include <linux/etherdevice.h>

static char *dev_name_param = "rai0";
module_param_named(dev, dev_name_param, charp, 0400);
MODULE_PARM_DESC(dev, "the radio's first BSS netdev (rai0: the MT7663)");

#define TS_MAX_STA          0x88   /* HcGetMaxStaNum's cap */
#define TS_PRIV_OFF         0x440  /* net_device -> RTMP_ADAPTER */
#define TS_MACTAB_OFF       0x468  /* RTMP_ADAPTER -> MacTab.Content[0] */
#define TS_ENTRY_SIZE       0x19a0 /* sizeof(MAC_TABLE_ENTRY) */
#define TS_E_TYPE           0x000
#define TS_E_ADDR           0x1c3
#define TS_E_AID            0x1d4
#define TS_E_SST            0x1d8
#define TS_E_DRV_SUCC       0x194c
#define TS_ENTRY_CLIENT     0x20001
#define TS_SST_ASSOC        2
#define TS_GET_ENTRY_TX_CNT 0x00000008
#define TS_RES_SIZE         0x40
#define TS_RES_FIELD        0x04
#define TS_RES_CNT          0x20
#define TS_RES_FAIL         0x24

typedef int (*get_tx_stat_t)(void *pAd, u32 field, u8 band, u8 wcid, void *res);
typedef void *(*get_priv_t)(struct net_device *dev);
typedef u8 (*max_sta_t)(void *pAd);

static get_tx_stat_t ts_get;
static get_priv_t ts_priv;
static max_sta_t ts_max;

struct ts_sta {
	u8 mac[ETH_ALEN];
	bool used;
	u32 last_cnt, last_fail;
	u64 sum_cnt, sum_fail;
	u32 reads;
};

static DEFINE_MUTEX(ts_lock); /* one firmware walk at a time; ts_sta */
static struct ts_sta ts_sta[TS_MAX_STA];
static u32 ts_queries, ts_failed;

/*
 * The first instructions of each function, as read from the running kernel
 * (vmlinux at the kallsyms address). A kernel whose code differs (another
 * Jio firmware) is refused: the offsets above would be wrong for it.
 */
static const struct {
	const char *name;
	unsigned off; /* bytes into the function */
	u32 words[5]; /* 0: not checked */
} ts_expect[] = {
	{ "MtCmdGetTxStatistic", 0, { 0x27bdff88, 0xafb4006c, 0xafb20064, 0xafb0005c } },
	{ "RtmpOsGetNetDevPriv", 0, { 0x03e00008, 0x8c820440 } },
	{ "HcGetMaxStaNum", 0, { 0x27bdffe8, 0x3c020073, 0xafbf0014, 0x00821021 } },
	/* its EXT_EVENT_GET_TX_STATISTIC case: lbu TxStatRspCnt 0x1949(entry);
	 * lw count 0x2c(event); beqz; lw fail 0x30(event); lw
	 * TotalTxSuccessCnt 0x194c(entry), TS_E_DRV_SUCC */
	{ "AndesMTRxEventHandler", 0xb90, { 0x92621949, 0x8e05002c, 0x10400006, 0x8e030030, 0x8e64194c } },
};

static unsigned long ts_sym(const char *name)
{
	unsigned long a = kallsyms_lookup_name(name);
	unsigned long t0 = kallsyms_lookup_name("_stext"), t1 = kallsyms_lookup_name("_etext");
	unsigned i, j;

	for (i = 0; i < ARRAY_SIZE(ts_expect); i++) {
		const u32 *w;

		if (strcmp(ts_expect[i].name, name))
			continue;
		/* the kernel's own text only (core_kernel_text is not exported;
		 * a module could carry the same name) */
		if (!a || !t0 || !t1 || a < t0 || a + ts_expect[i].off + sizeof(ts_expect[i].words) > t1) {
			pr_err("udeco_txstat: %s is not in the kernel's text\n", name);
			return 0;
		}
		w = (const u32 *)(a + ts_expect[i].off);
		for (j = 0; j < ARRAY_SIZE(ts_expect[i].words); j++) {
			if (ts_expect[i].words[j] && w[j] != ts_expect[i].words[j]) {
				pr_err("udeco_txstat: %s+%#x at %08lx is not the expected code (word %u %08x)\n",
				       name, ts_expect[i].off, a, j, w[j]);
				return 0;
			}
		}
		return a;
	}
	return 0;
}

static int ts_show(struct seq_file *s, void *v)
{
	struct net_device *dev;
	u8 *pAd, *e;
	unsigned n, wcid, stations = 0;
	u8 res[TS_RES_SIZE] __aligned(4);

	dev = dev_get_by_name(&init_net, dev_name_param);
	if (!dev) {
		seq_printf(s, "udeco_txstat 1 dev=%s absent\n", dev_name_param);
		return 0;
	}
	if (!netif_running(dev)) {
		seq_printf(s, "udeco_txstat 1 dev=%s down\n", dev_name_param);
		dev_put(dev);
		return 0;
	}
	mutex_lock(&ts_lock);
	pAd = ts_priv(dev);
	n = pAd ? ts_max(pAd) : 0;
	if (n > TS_MAX_STA)
		n = TS_MAX_STA;
	for (wcid = 1; wcid < n; wcid++) {
		struct ts_sta *t = &ts_sta[wcid];
		u32 cnt, fail;
		u8 mac[ETH_ALEN];

		e = pAd + TS_MACTAB_OFF + wcid * TS_ENTRY_SIZE;
		if (*(u32 *)(e + TS_E_TYPE) != TS_ENTRY_CLIENT || *(u32 *)(e + TS_E_SST) != TS_SST_ASSOC) {
			t->used = false;
			continue;
		}
		memcpy(mac, e + TS_E_ADDR, ETH_ALEN);
		if (!t->used || !ether_addr_equal(t->mac, mac)) {
			memset(t, 0, sizeof(*t));
			memcpy(t->mac, mac, ETH_ALEN);
			t->used = true;
		}
		memset(res, 0, sizeof(res));
		ts_queries++;
		if (ts_get(pAd, TS_GET_ENTRY_TX_CNT, 0, (u8)wcid, res) != 0 ||
		    !(le32_to_cpup((__le32 *)(res + TS_RES_FIELD)) & TS_GET_ENTRY_TX_CNT)) {
			ts_failed++;
		} else {
			cnt = *(u32 *)(res + TS_RES_CNT);
			fail = *(u32 *)(res + TS_RES_FAIL);
			if (fail <= cnt) {
				t->last_cnt = cnt;
				t->last_fail = fail;
				t->sum_cnt += cnt;
				t->sum_fail += fail;
				t->reads++;
			} else {
				ts_failed++;
			}
		}
		stations++;
	}
	seq_printf(s, "udeco_txstat 1 dev=%s stations=%u queries=%u failed=%u\n",
		   dev_name_param, stations, ts_queries, ts_failed);
	for (wcid = 1; wcid < n; wcid++) {
		struct ts_sta *t = &ts_sta[wcid];

		e = pAd + TS_MACTAB_OFF + wcid * TS_ENTRY_SIZE;
		if (!t->used)
			continue;
		/* an aligned u32 the event handler writes: one load */
		seq_printf(s, "%pM %u %u %u %u %llu %llu %u %u\n", t->mac,
			   *(u16 *)(e + TS_E_AID), wcid, t->last_cnt, t->last_fail,
			   t->sum_cnt, t->sum_fail, t->reads, ACCESS_ONCE(*(u32 *)(e + TS_E_DRV_SUCC)));
	}
	mutex_unlock(&ts_lock);
	dev_put(dev);
	return 0;
}

static int ts_open(struct inode *inode, struct file *file)
{
	return single_open(file, ts_show, NULL);
}

static const struct file_operations ts_fops = {
	.owner = THIS_MODULE,
	.open = ts_open,
	.read = seq_read,
	.llseek = seq_lseek,
	.release = single_release,
};

static int __init ts_init(void)
{
	ts_get = (get_tx_stat_t)ts_sym("MtCmdGetTxStatistic");
	ts_priv = (get_priv_t)ts_sym("RtmpOsGetNetDevPriv");
	ts_max = (max_sta_t)ts_sym("HcGetMaxStaNum");
	if (!ts_get || !ts_priv || !ts_max || !ts_sym("AndesMTRxEventHandler")) {
		pr_err("udeco_txstat: the MT7663 driver is not the one this module was built for\n");
		return -ENODEV;
	}
	if (!proc_create("udeco_txstat", 0400, NULL, &ts_fops))
		return -ENOMEM;
	pr_info("udeco_txstat: loaded (dev=%s)\n", dev_name_param);
	return 0;
}

static void __exit ts_exit(void)
{
	remove_proc_entry("udeco_txstat", NULL);
	mutex_lock(&ts_lock); /* no read in progress */
	mutex_unlock(&ts_lock);
}

module_init(ts_init);
module_exit(ts_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("udeco");
MODULE_DESCRIPTION("udeco per-station TX attempts and failures of the MT7663 (5 GHz)");
