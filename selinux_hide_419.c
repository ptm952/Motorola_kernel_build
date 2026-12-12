/*
 * 4.19 版 selinux_hide（Nova 上游原版依赖 struct selinux_policy / backup_sepolicy，
 * 那些结构 5.10 才引入，4.19 没有）。
 *
 * 本文件只做三件事：
 *   1. 定义 ksu_selinux_hide_enabled / ksu_selinux_hide_running 两个门控变量
 *      （SUSFS 在 security/selinux/selinuxfs.c 里的包装层靠它们判断是否接管）
 *   2. 注册 KSU_FEATURE_SELINUX_HIDE 的 feature handler，让管理器里的开关可用
 *   3. status 页不伪造，直接透传真值（见 ksu_selinux_hide_status_page 说明）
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
#include <linux/string.h>

#include <security.h>

#include "selinux_hide.h"
#include "../policy/feature.h"

static DEFINE_MUTEX(selinux_hide_mutex);

bool ksu_selinux_hide_enabled __read_mostly = false;
bool ksu_selinux_hide_running __read_mostly = false;

/*
 * 把 KSU / LSPosed 相关的 SELinux type 名就地替换成同长度的不存在名字。
 *
 * 为什么不直接 return -EINVAL：
 *   Duck Detector 用 A/B 时序对比识别"捷径"——A=查 ksu type 的耗时，
 *   B=查一个真不存在的 type 的耗时。命中 strstr 后提前 return，会跳过
 *   security_context_str_to_sid() 的完整解析流程；而真未知 type 要走
 *   完整解析才失败，于是 A 比 B 快 100~400ns。这个差值就是证据
 *   （报告原文：ksu_types timing with invalid types: A<B: ksu 13058/13500）。
 *
 *   改成同长度改写之后，内核照常走完整解析，只是 type 查表失败，
 *   返回的 errno 仍是 -EINVAL，但耗时与"真未知 type"不可区分。
 *
 * 选择 zzz / zzzzzzz 而不是别的：保持字符串分段结构（u:r:X:s0）与
 * 长度完全不变，让解析器走过完全相同的分支后才在"查 type"这一步失败。
 *
 * 返回非 0 表示命中并已改写。
 */
int ksu_selinux_hide_scrub_context(char *s)
{
	size_t n, i;
	int hit = 0;

	if (!s || !ksu_selinux_hide_running)
		return 0;

	/* 单次 strlen + 单次线性扫描完成两个 needle 的替换。
	 *
	 * 早先的写法用 strstr 循环 + 二次确认，命中时总共要扫 4 遍字符串，
	 * 实测让 ksu 路径比"真未知 type"慢 416ns（报告：ksu per pair
	 * median 416 ns），把 A/B 计时从"A 快"翻成"A 慢"，同样过不了
	 * 3×(反向+平局) 的判据。这里压到一遍扫描，命中时只多写 3~7 字节。 */
	n = strlen(s);
	for (i = 0; i < n; i++) {
		if (s[i] == 'k' && n - i >= 3 &&
		    s[i + 1] == 's' && s[i + 2] == 'u') {
			s[i] = 'z';
			s[i + 1] = 'z';
			s[i + 2] = 'z';
			i += 2;
			hit = 1;
		} else if (s[i] == 'l' && n - i >= 7 &&
			   s[i + 1] == 's' && s[i + 2] == 'p' && s[i + 3] == 'o' &&
			   s[i + 4] == 's' && s[i + 5] == 'e' && s[i + 6] == 'd') {
			s[i] = 'z';
			s[i + 1] = 'z';
			s[i + 2] = 'z';
			s[i + 3] = 'z';
			s[i + 4] = 'z';
			s[i + 5] = 'z';
			s[i + 6] = 'z';
			i += 6;
			hit = 1;
		}
	}

	return hit;
}


/*
 * 供 security/selinux/selinuxfs.c 的 sel_open_handle_status() 调用。
 *
 * 恒返回 NULL，即让读取方回退到内核真页。
 *
 * 为什么不做 status 伪造（v8 决策，有实测依据）：
 *   v4~v7 曾经把假页伪造成 stock 设备"装载过一次策略"的样子
 *   （先 1/0，后 2/1），理由是以为 policyload 非零才是自然态。
 *   但 XT2125-4 的真值就是 0/0 —— 这个 4.19 内核上 KSU 注入规则不经过
 *   security_load_policy()，status 计数根本不递增。stock 的自然态就是全零。
 *
 *   于是三次扫描，三种假值，全部被 DirtySepolicy 2.2 判 WARNING：
 *     v4   sequence=1 policyload=0  -> "Status sequence in transition=1"
 *     v5~7 sequence=2 policyload=1  -> "Non-initial status counters"
 *   检测器把全零称作 initial，把任何非零都当"策略在运行期被 reload 过"的
 *   脏策略特征。我们等于在一台本来就正常的机器上主动制造异常。
 *
 *   撤掉之后 app 与 root 读到完全相同的真值 0/0，顺带消除了
 *   "app 视角 / root 视角不一致"这个旧隐患，也不再需要分配假页。
 */
struct page *ksu_selinux_hide_status_page(void)
{
	return NULL;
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
}
