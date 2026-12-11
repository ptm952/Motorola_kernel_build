#!/usr/bin/env python3
"""
把 Nova 的 selinux_hide 特性移植到 4.19（Lite 版，不复制 policydb）。

用法：
    python3 patch_selinux_hide_419.py <kernel_dir> <ksu_kernel_dir>

    <kernel_dir>      nio 内核源码根目录（含 security/selinux/）
    <ksu_kernel_dir>  KSU/Nova 源码的 kernel 目录（含 ksu_main.c、feature/、policy/）

做的事：
    1. 在 <ksu_kernel_dir>/feature/ 写 selinux_hide_419.c（4.19 后端）
    2. 在 ksu_main.c 的 `#if >= 5.10` 后面补 #else 分支，4.19 走新后端
    3. 在 security/selinux/selinuxfs.c 恢复 SEL_ACCESS / SEL_CONTEXT 包装层
    4. 在 sel_read_status() 里对 app 进程返回假 status 页（policyload=0）

每一步都做唯一性断言，重复运行会因匹配到已插入内容而报错退出，避免叠加。
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def rep(path: Path, old: str, new: str, tag: str, expect: int = 1) -> None:
    src = path.read_text(encoding="utf-8", errors="surrogateescape")
    n = src.count(old)
    if n != expect:
        raise SystemExit(
            f"[{tag}] 匹配 {n} 次（期望 {expect}）：{path}\n"
            f"  片段开头: {old[:80]!r}\n"
            f"  可能已经打过补丁，或源码版本不匹配。"
        )
    src = src.replace(old, new, 1)
    path.write_text(src, encoding="utf-8", errors="surrogateescape")
    print(f"[ok] {tag}")


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)

    kdir = Path(sys.argv[1]).resolve()
    ksudir = Path(sys.argv[2]).resolve()

    selinuxfs = kdir / "security" / "selinux" / "selinuxfs.c"
    selhooks = kdir / "security" / "selinux" / "hooks.c"
    ksu_main = ksudir / "ksu_main.c"
    feat_dir = ksudir / "feature"

    for p in (selinuxfs, selhooks, ksu_main):
        if not p.is_file():
            raise SystemExit(f"找不到文件: {p}")

    # ---------- 1. 落地 4.19 后端 ----------
    tpl = HERE / "selinux_hide_419.c"
    if not tpl.is_file():
        raise SystemExit(f"缺少模板文件: {tpl}")
    dst = feat_dir / "selinux_hide_419.c"
    if dst.exists():
        print(f"[skip] {dst} 已存在")
    else:
        dst.write_text(tpl.read_text(encoding="utf-8"), encoding="utf-8")
        print(f"[ok] 写入 {dst}")

    # ---------- 2. ksu_main.c 增加 #else 分支 ----------
    rep(
        ksu_main,
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)\n'
        '#include "feature/selinux_hide.c"\n'
        '#endif\n',
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)\n'
        '#include "feature/selinux_hide.c"\n'
        '#else\n'
        '/* 4.19 后端：只定义门控变量 + 注册 feature handler + 假 status 页 */\n'
        '#include "feature/selinux_hide_419.c"\n'
        '#endif\n',
        "ksu_main.include",
    )

    rep(
        ksu_main,
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)\n'
        '    ksu_selinux_hide_init();\n'
        '#endif\n',
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)\n'
        '    ksu_selinux_hide_init();\n'
        '#else\n'
        '    ksu_selinux_hide_init();\n'
        '#endif\n',
        "ksu_main.init",
    )

    # ---------- 3. selinuxfs.c 恢复 SEL_ACCESS / SEL_CONTEXT 包装 ----------
    # 前置声明：sel_open_handle_status() 在文件前部就要调用，必须放在 include 之后
    rep(
        selinuxfs,
        '#include "conditional.h"\n',
        '#include "conditional.h"\n'
        '\n'
        '#ifdef CONFIG_KSU_SUSFS\n'
        '/* 由 ksu_main.c 中的 feature/selinux_hide_419.c 提供 */\n'
        'extern bool ksu_selinux_hide_running;\n'
        'extern struct page *ksu_selinux_hide_status_page(void);\n'
        '#endif /* CONFIG_KSU_SUSFS */\n',
        "selinuxfs.front_decls",
    )

    rep(
        selinuxfs,
        "static ssize_t sel_write_member(struct file *file, char *buf, size_t size);\n",
        'static ssize_t sel_write_member(struct file *file, char *buf, size_t size);\n'
        '\n'
        '#ifdef CONFIG_KSU_SUSFS\n'
        '/* 4.19 后端：由 selinux_hide_419.c 定义，feature 开关为真且调用者\n'
        ' * 是 app 进程（uid >= 10000）时接管 selinuxfs 的 access/context 查询。 */\n'
        'extern void susfs_security_compute_av_user(struct selinux_state *state,\n'
        '\t\t\t\t\t   u32 ssid, u32 tsid, u16 tclass,\n'
        '\t\t\t\t\t   struct av_decision *avd);\n'
        '\n'
        'static ssize_t susfs_sel_write_access(struct file *file, char *buf, size_t size)\n'
        '{\n'
        '\tstruct selinux_fs_info *fsi = file_inode(file)->i_sb->s_fs_info;\n'
        '\tstruct selinux_state *state = fsi->state;\n'
        '\tchar *scon = NULL, *tcon = NULL;\n'
        '\tu32 ssid, tsid;\n'
        '\tu16 tclass;\n'
        '\tstruct av_decision avd;\n'
        '\tssize_t length;\n'
        '\n'
        '\tlength = avc_has_perm(&selinux_state, current_sid(),\n'
        '\t\t\t      SECINITSID_SECURITY, SECCLASS_SECURITY,\n'
        '\t\t\t      SECURITY__COMPUTE_AV, NULL);\n'
        '\tif (length)\n'
        '\t\treturn length;\n'
        '\n'
        '\tlength = -ENOMEM;\n'
        '\tscon = kzalloc(size + 1, GFP_KERNEL);\n'
        '\tif (!scon)\n'
        '\t\tgoto out;\n'
        '\ttcon = kzalloc(size + 1, GFP_KERNEL);\n'
        '\tif (!tcon)\n'
        '\t\tgoto out;\n'
        '\n'
        '\tlength = -EINVAL;\n'
        '\tif (sscanf(buf, "%s %s %hu", scon, tcon, &tclass) != 3)\n'
        '\t\tgoto out;\n'
        '\n'
        '\t/* 敏感 type 过滤：selinux_hide 开启时，凡涉及 KSU / LSPosed 注入 type 的\n'
        '\t * access 查询一律返回 deny。Duck Detector 用 checkSELinuxAccess 做 access\n'
        '\t * oracle，会主动查 untrusted_app -> ksu_file / lsposed_file 这类 dirty\n'
        '\t * policy allow 规则；这里把它伪装成 stock deny。字符串匹配只命中 ksu /\n'
        '\t * lsposed 相关 domain/type，不影响正常 type。 */\n'
        '\tif (ksu_selinux_hide_running &&\n'
        '\t    (strstr(scon, "ksu") || strstr(scon, "lsposed") ||\n'
        '\t     strstr(tcon, "ksu") || strstr(tcon, "lsposed"))) {\n'
        '\t\t/* 必须返回 -EINVAL，不能返回"六字段 allowed=0"：\n'
        '\t\t * 检测器把"有六字段响应"当作 type 存在于策略中的证据\n'
        '\t\t * （VALID_ACCESS），把 -EINVAL 当作未知 context 的正常表现\n'
        '\t\t * （与 stock 上不存在的 magisk type 完全一致）。\n'
        '\t\t * 典型触发：u:r:ksu:s0 -> u:r:ksu:s0 class=0 自查询。 */\n'
        '\t\tlength = -EINVAL;\n'
        '\t\tgoto out;\n'
        '\t}\n'
        '\n'
        '\t/* sus type 的过滤在 susfs_security_compute_av_user 里完成（susfs_spoof_avd_allowed_rcu） */\n'
        '\tlength = security_context_str_to_sid(state, scon, &ssid, GFP_KERNEL);\n'
        '\tif (length)\n'
        '\t\tgoto out;\n'
        '\tlength = security_context_str_to_sid(state, tcon, &tsid, GFP_KERNEL);\n'
        '\tif (length)\n'
        '\t\tgoto out;\n'
        '\n'
        '\tsusfs_security_compute_av_user(state, ssid, tsid, tclass, &avd);\n'
        '\t/* seqno 固定 1：与正常设备"装载过一次策略"的表现一致 */\n'
        '\tavd.seqno = 1;\n'
        '\tlength = scnprintf(buf, SIMPLE_TRANSACTION_LIMIT, "%x %x %x %x %u %x",\n'
        '\t\t\t    avd.allowed, 0xffffffff, avd.auditallow,\n'
        '\t\t\t    avd.auditdeny, avd.seqno, avd.flags);\n'
        'out:\n'
        '\tkfree(tcon);\n'
        '\tkfree(scon);\n'
        '\treturn length;\n'
        '}\n'
        '\n'
        'static ssize_t susfs_sel_write_context(struct file *file, char *buf, size_t size)\n'
        '{\n'
        '\tstruct selinux_fs_info *fsi = file_inode(file)->i_sb->s_fs_info;\n'
        '\tstruct selinux_state *state = fsi->state;\n'
        '\tchar *canon = NULL;\n'
        '\tu32 sid, len;\n'
        '\tssize_t length;\n'
        '\n'
        '\tlength = avc_has_perm(&selinux_state, current_sid(),\n'
        '\t\t\t      SECINITSID_SECURITY, SECCLASS_SECURITY,\n'
        '\t\t\t      SECURITY__CHECK_CONTEXT, NULL);\n'
        '\tif (length)\n'
        '\t\treturn length;\n'
        '\n'
        '\t/* 敏感 type 过滤（与 access 层对称）：context 有效性校验也把\n'
        '\t * KSU / LSPosed 注入的 type 伪装成不存在，返回 -EINVAL，与 stock\n'
        '\t * 未知 type 的表现一致。Duck Detector 会往 /sys/fs/selinux/context\n'
        '\t * 写 u:r:ksu:s0 / u:object_r:ksu_file:s0 / u:object_r:lsposed_file:s0\n'
        '\t * 做 context oracle，能解析成功即判定这些 type 仍在策略里（判红）。\n'
        '\t * buf 由 selinuxfs 的 kstrndup_user 提供，保证 NUL 结尾。 */\n'
        '\tif (ksu_selinux_hide_running &&\n'
        '\t    (strstr(buf, "ksu") || strstr(buf, "lsposed"))) {\n'
        '\t\tlength = -EINVAL;\n'
        '\t\tgoto out;\n'
        '\t}\n'
        '\n'
        '\tlength = security_context_str_to_sid(state, buf, &sid, GFP_KERNEL);\n'
        '\tif (length)\n'
        '\t\tgoto out;\n'
        '\n'
        '\tlength = security_sid_to_context(state, sid, &canon, &len);\n'
        '\tif (length)\n'
        '\t\tgoto out;\n'
        '\n'
        '\tlength = -ERANGE;\n'
        '\tif (len > SIMPLE_TRANSACTION_LIMIT) {\n'
        '\t\tpr_err("SELinux: %s: context size (%u) exceeds payload max\\n",\n'
        '\t\t       __func__, len);\n'
        '\t\tgoto out;\n'
        '\t}\n'
        '\n'
        '\tmemcpy(buf, canon, len);\n'
        '\tlength = len;\n'
        'out:\n'
        '\tkfree(canon);\n'
        '\treturn length;\n'
        '}\n'
        '\n'
        'static ssize_t handle_sel_write_access(struct file *file, char *buf, size_t size)\n'
        '{\n'
        '\tif (likely(current_uid().val >= 10000 && ksu_selinux_hide_running))\n'
        '\t\treturn susfs_sel_write_access(file, buf, size);\n'
        '\treturn sel_write_access(file, buf, size);\n'
        '}\n'
        '\n'
        'static ssize_t handle_sel_write_context(struct file *file, char *buf, size_t size)\n'
        '{\n'
        '\tif (likely(current_uid().val >= 10000 && ksu_selinux_hide_running))\n'
        '\t\treturn susfs_sel_write_context(file, buf, size);\n'
        '\treturn sel_write_context(file, buf, size);\n'
        '}\n'
        '#endif /* CONFIG_KSU_SUSFS */\n',
        "selinuxfs.wrappers",
    )

    rep(
        selinuxfs,
        "\t[SEL_ACCESS] = sel_write_access,\n",
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\t[SEL_ACCESS] = handle_sel_write_access,\n"
        "#else\n"
        "\t[SEL_ACCESS] = sel_write_access,\n"
        "#endif\n",
        "selinuxfs.op_access",
    )

    rep(
        selinuxfs,
        "\t[SEL_CONTEXT] = sel_write_context,\n",
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\t[SEL_CONTEXT] = handle_sel_write_context,\n"
        "#else\n"
        "\t[SEL_CONTEXT] = sel_write_context,\n"
        "#endif\n",
        "selinuxfs.op_context",
    )

    # ---------- 4. sel_read_status() 返回假 status 页 ----------
    rep(
        selinuxfs,
        "\tstruct page    *status = selinux_kernel_status_page(fsi->state);\n",
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\tstruct page    *status = ksu_selinux_hide_status_page();\n"
        "\tif (!status)\n"
        "\t\tstatus = selinux_kernel_status_page(fsi->state);\n"
        "#else\n"
        "\tstruct page    *status = selinux_kernel_status_page(fsi->state);\n"
        "#endif\n",
        "selinuxfs.read_status",
    )

    # ---------- 5. hooks.c: selinux_setprocattr 的 current 写入伪装 ----------
    rep(
        selhooks,
        'static int selinux_setprocattr(const char *name, void *value, size_t size)\n'
        '{\n',
        '#ifdef CONFIG_KSU_SUSFS\n'
        '/* 由 ksu_main.c 中的 feature/selinux_hide_419.c 提供 */\n'
        'extern bool ksu_selinux_hide_running;\n'
        '#endif /* CONFIG_KSU_SUSFS */\n'
        '\n'
        'static int selinux_setprocattr(const char *name, void *value, size_t size)\n'
        '{\n',
        "hooks.setprocattr.extern",
    )

    rep(
        selhooks,
        '\t/* Obtain a SID for the context, if one was specified. */\n'
        '\tif (size && str[0] && str[0] != \'\\n\') {\n'
        '\t\tif (str[size-1] == \'\\n\') {\n',
        '\t/* Obtain a SID for the context, if one was specified. */\n'
        '\tif (size && str[0] && str[0] != \'\\n\') {\n'
        '\t\t/* 敏感 type 过滤：把 KSU / LSPosed 注入 type 的 current 写入伪装成\n'
        '\t\t * 未知 type。Duck Detector 会往 /proc/self/attr/current 写\n'
        '\t\t * u:r:ksu:s0 与 u:r:magisk:s0 做对比：真实存在的 type 能解析成功，\n'
        '\t\t * 后续 setcurrent 校验被拒 → EACCES(13)；不存在的 type 在解析阶段\n'
        '\t\t * 就失败 → EINVAL(22)。据此即可判定 ksu type 仍在策略里。\n'
        '\t\t * 这里让 ksu/lsposed 相关 context 也走"解析失败"路径，返回 EINVAL。\n'
        '\t\t * value 由 proc_pid_attr_write() 的 memdup_user_nul() 提供，保证\n'
        '\t\t * NUL 结尾，strstr 安全。 */\n'
        '\t\tif (ksu_selinux_hide_running && current_uid().val >= 10000 &&\n'
        '\t\t    (strstr(str, "ksu") || strstr(str, "lsposed")))\n'
        '\t\t\treturn -EINVAL;\n'
        '\n'
        '\t\tif (str[size-1] == \'\\n\') {\n',
        "hooks.setprocattr.filter",
    )

    print("\n全部完成。请务必确认下面两处：")
    print(f"  1. {kdir}/security/selinux/selinuxfs.c 中 grep -n 'handle_sel_write_' 应有 2 处定义 + 2 处表项")
    print(f"  2. {ksu_main} 中 grep -n 'selinux_hide_419' 应有 2 处")
    print("  3. CONFIG_KSU_SUSFS 必须为 y，否则包装层不参与编译")


if __name__ == "__main__":
    main()
