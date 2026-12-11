/*
 * 4.19 版 selinux_hide（Nova 上游原版依赖 struct selinux_policy / backup_sepolicy，
 * 那些结构 5.10 才引入，4.19 没有）。
 *
 * 本文件只做三件事：
 *   1. 定义 ksu_selinux_hide_enabled / ksu_selinux_hide_running 两个门控变量
 *      （SUSFS 在 security/selinux/selinuxfs.c 里的包装层靠它们判断是否接管）
 *   2. 注册 KSU_FEATURE_SELINUX_HIDE 的 feature handler，让管理器里的开关可用
 *   3. 维护一份假的 status 页（把 policyload 伪造成 1、sequence 伪造成 2，
 *      即 stock 设备"装载过一次策略"的自然值），供 sel_read_status()
 *      在对 app 进程返回时使用
 *
 * 不复制 policydb、不动 sidtab —— 那是上游做双策略校验用的，4.19 上既没有
 * struct selinux_policy，也不需要它：SUSFS 的 susfs_security_compute_av_user()
 * 直接用 live policy 计算，sus type 的过滤在 avc_dump_query / setxattr 层完成。
 */
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/mutex.h>
#include <linux/mm.h>
#include <linux/cred.h>
#include <linux/version.h>
#include <linux/sched.h>
#include <linux/uidgid.h>

#include <security.h>

#include "selinux_hide.h"
#include "../policy/feature.h"

static DEFINE_MUTEX(selinux_hide_mutex);

bool ksu_selinux_hide_enabled __read_mostly = false;
bool ksu_selinux_hide_running __read_mostly = false;

struct page *ksu_selinux_hide_fake_status __read_mostly = NULL;

/* 4.19 的 selinux_state 是全局变量，定义在 security/selinux/hooks.c */
extern struct selinux_state selinux_state;

static void ksu_selinux_hide_build_fake_status(void)
{
	struct selinux_kernel_status *real, *fake;
	struct page *page;

	if (ksu_selinux_hide_fake_status)
		return;

	if (!selinux_state.ss || !selinux_state.ss->status_page) {
		pr_warn("selinux_hide: status_page not created yet\n");
		return;
	}

	mutex_lock(&selinux_state.ss->status_lock);
	if (!ksu_selinux_hide_fake_status && selinux_state.ss->status_page) {
		real = page_address(selinux_state.ss->status_page);
		page = alloc_page(GFP_KERNEL | __GFP_ZERO);
		if (!page) {
			pr_err("selinux_hide: failed to allocate fake status page\n");
		} else {
			fake = page_address(page);
			memcpy(fake, real, sizeof(*fake));
			/* 伪造值必须内部自洽，否则比不伪造更可疑：
			 *
			 * policyload：stock 设备 init 在 selinux 初始化阶段会走一次
			 *   security_load_policy()，该路径调到 selinux_status_update_policyload()
			 *   把 policyload 写成 seqno（=1）。KSU/Magisk 是运行时直接改
			 *   policydb，不经过 load_policy，真值永远停在 0 —— 这就是指纹。
			 *   所以这里要伪造成 1，而不是 0。
			 *
			 * sequence：内核里 update_policyload() 与 update_enforce() 都是
			 *   sequence++ → 写字段 → smp_wmb() → sequence++，即每次操作 +2。
			 *   因此稳定态必为偶数；写奇数等于向检测器宣称"策略切换正在进行中"
			 *   （Duck Detector 原文：Status sequence in transition）。
			 *   真值 0 → 伪造成 2（= load 一次之后的自然值），与 policyload=1、
			 *   avc avd.seqno=1 三者自洽。
			 */
			fake->policyload = 1;
			fake->sequence = 2;
			ksu_selinux_hide_fake_status = page;
			pr_info("selinux_hide: fake status ready seq=%u policyload=%u enforcing=%u deny_unknown=%u\n",
				fake->sequence, fake->policyload, fake->enforcing,
				fake->deny_unknown);
		}
	}
	mutex_unlock(&selinux_state.ss->status_lock);
}

/*
 * 供 security/selinux/selinuxfs.c 的 sel_read_status() 调用：
 * 只对 app 进程（uid >= 10000）返回假页，system_server(1000)/root 仍看真页。
 */
struct page *ksu_selinux_hide_status_page(void)
{
	if (!ksu_selinux_hide_running || current_uid().val < 10000)
		return NULL;
	ksu_selinux_hide_build_fake_status();
	return ksu_selinux_hide_fake_status;
}

static int selinux_hide_feature_get(u64 *value)
{
	*value = ksu_selinux_hide_enabled ? 1 : 0;
	return 0;
}

static int selinux_hide_feature_set(u64 value)
{
	bool enable = value != 0;

	pr_info("selinux_hide: set to %d\n", enable);
	mutex_lock(&selinux_hide_mutex);
	ksu_selinux_hide_enabled = enable;
	if (enable) {
		ksu_selinux_hide_build_fake_status();
		ksu_selinux_hide_running = true;
	} else {
		ksu_selinux_hide_running = false;
	}
	pr_info("selinux_hide: enabled=%d running=%d\n",
		ksu_selinux_hide_enabled, ksu_selinux_hide_running);
	mutex_unlock(&selinux_hide_mutex);
	return 0;
}

static const struct ksu_feature_handler selinux_hide_handler = {
	.feature_id = KSU_FEATURE_SELINUX_HIDE,
	.name = "selinux_hide",
	.get_handler = selinux_hide_feature_get,
	.set_handler = selinux_hide_feature_set,
};

void __init ksu_selinux_hide_init(void)
{
	if (ksu_register_feature_handler(&selinux_hide_handler))
		pr_err("selinux_hide: failed to register feature handler\n");
	else
		pr_info("selinux_hide: feature handler registered (4.19 backend)\n");
}

void __exit ksu_selinux_hide_exit(void)
{
	mutex_lock(&selinux_hide_mutex);
	ksu_selinux_hide_running = false;
	mutex_unlock(&selinux_hide_mutex);

	ksu_unregister_feature_handler(KSU_FEATURE_SELINUX_HIDE);

	mutex_lock(&selinux_state.ss->status_lock);
	if (ksu_selinux_hide_fake_status)
		__free_page(ksu_selinux_hide_fake_status);
	ksu_selinux_hide_fake_status = NULL;
	mutex_unlock(&selinux_state.ss->status_lock);
}
