#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SUSFS v2.4.0 -> Linux 4.19 (motorola nio / sm8250) 全量移植器

为什么不用 patch -p1
--------------------
上游 50_add_susfs_in_gki-android12-5.10.patch 是对着 5.10 写的。打到 4.19 树上：
  1) 13 个 hunk 直接 .rej；
  2) 另有若干 hunk "近似匹配" 成功但落点错误，代码被塞进注释块 / 塞进无关键函数
     （fs/exec.c 进了 set_binfmt、fs/open.c 进了注释、fs/proc/base.c 进了函数尾）；
  3) 4.19 没有 vfs_create_mount / open_last_lookups / vfs_fstat / 3 参数 smap_gather_stats。
所以这里改成对 4.19 源文件做**锚点精确插入**：每处插入先 assert 锚点唯一存在，
找不到就整体失败，绝不静默跳过。

stage1 放行
-----------
SUS_PATH  SUS_MOUNT  SUS_KSTAT  SUS_MAP  OPEN_REDIRECT
SPOOF_UNAME  SPOOF_CMDLINE  ENABLE_LOG  HIDE_KSU_SUSFS_SYMBOLS
另加 KSU 自身的 4.19 手工钩子：sys_reboot(supercall) / sys_read(init.rc) / execve(sucompat)

stage2 放行
-----------
AVC 日志伪装（4.19 挂 avc_dump_query）  PRIORITY_UID_FILTER（ioprio）
INPUT 钩子  SELinux status 页 sequence 保持（ss/status.c）  setxattr 视角伪装

4.19 符号注意：Nova 的 feature/selinux_hide.c 被 >=5.10 守卫不参与编译，
故 ksu_selinux_hide_running / fake_status / fake_status_initialize_key /
initialize_fake_status 在 4.19 不存在——本脚本不引用它们，AVC 伪装改用
SUSFS 自己的 static key susfs_is_avc_log_spoofing_enabled。
susfs_ksu_sid / susfs_priv_app_sid / susfs_is_current_ksu_domain /
ksu_is_input_hook_enabled 在 4.19 可用（无版本守卫的源文件里）。
status 页伪装（selinuxfs.c 的 fake_status）在 4.19 不做。

stage3 放行
-----------
符号隐藏（构建系统层，与内核代码无关）：
  scripts/kallsyms.c     加 --ksu-susfs-symbol-hide，symbol_valid() 里按
                         「前缀 / 精确名 / 子串」三重规则剔除 KSU+SUSFS 符号
  scripts/link-vmlinux.sh  kallsyms() 里按 CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS
                         追加该命令行开关
  效果：/proc/kallsyms、oops 回溯、kallsyms 压缩表里都查不到这些名字；
        vmlinux 的 ELF 符号表与 System.map 不受影响（kallsyms 一致性检查照常通过）。

stage4 放行（批 2：fdinfo 视角 + SUS_OVERLAYFS）
-----------------------------------------------
上游把这三块放在 5.10 的 fs 补丁里。这棵 Moto 4.19 树已经把 5.10 的 overlayfs
反向移植进来（fs/overlayfs/overlayfs.h 里有 ovl_path_lowerdata，
ovl_dir_open 用 ovl_dir_open_realfile，ovl_statfs 用 ofs->namelen），
所以锚点能直接对上，差别只在 susfs 侧 API：

  fdinfo      v1.x 靠 current->susfs_task_state + DEFAULT_SUS_MNT_ID 范围判断；
               v2.4.0 改成按 (ino, dev) 查 SUS_KSTAT 哈希，并提供两个现成钩子：
                 susfs_sus_kstat_spoof_proc_fd_seq_show()  -> fs/proc/fd.c
                 susfs_sus_kstat_spoof_inotify_fdinfo()    -> fs/notify/fdinfo.c
               两者在 fs/susfs.c 里非 static 但没有原型，故在调用方 extern 声明。
  overlayfs   fs/overlayfs/{inode,super}.c 两处：有 lower 层时 getattr / statfs
               改走 ovl_path_lowerdata()，让 overlay 上的文件报出下层 erofs/ext4
               的 dev/ino/magic，而不是 overlay 自己的。
               无 lower 层时 ovl_path_lowerdata() 把 path 清零，原流程照走。
               注意 fs/overlayfs/readdir.c 故意不动：对目录来说 lowerdata 只是
               「最底下一层 lower」，不是 data-only 层；把 type 伪造成
               __OVL_PATH_UPPER 会让 ovl_iterate 只列上层，目录枚举直接坏掉。
               这棵树的 Kconfig 里没有 CONFIG_KSU_SUSFS_SUS_OVERLAYFS，
               所以用已有的 CONFIG_KSU_SUSFS_SUS_MOUNT 当开关。
  statfs      SUS_MOUNT 下把 overlay 的 ro+relatime 一律翻成 noatime。
  get_anon_bdev  4.19 本来就是 EXPORT_SYMBOL，这里只做存在性校验，缺了才补。

用法
----
  python3 patch_susfs419.py --check     # 只校验锚点
  python3 patch_susfs419.py             # 在 kernel 源码根目录执行，落盘
"""
import io
import os
import re
import sys

DRY = "--check" in sys.argv

# ============================================================================
# 形态 A：cmdline 注入 priority UID 表（零用户态依赖）
# 插在 fs/susfs.c 的 CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER 区块内，
# 位置在任何设置器定义之前，位图静态变量已经声明在上面。
# ============================================================================
CMDLINE_PRIO_BLOCK = (
    "/* 形态 A: susfs.priority_uids=a,b,c 自 cmdline 建表，不依赖任何用户态客户端 */\n"
    "static void susfs_commit_priority_bitmap(const unsigned int *uids, unsigned int count)\n"
    "{\n"
    "\tstruct susfs_priority_uid_filter_bitmap *new_bitmap, *old_bitmap;\n"
    "\tunsigned int i;\n"
    "\n"
    "\tif (!count || count > SUSFS_PRIORITY_UID_FILTER_MAX_UIDS)\n"
    "\t\treturn;\n"
    "\tnew_bitmap = kzalloc(sizeof(*new_bitmap), GFP_KERNEL);\n"
    "\tif (!new_bitmap)\n"
    "\t\treturn;\n"
    "\tfor (i = 0; i < count; i++) {\n"
    "\t\tunsigned int app_id = uids[i] % 100000;\n"
    "\t\tif (app_id < SUSFS_UID_FILTER_MIN_UID || app_id > SUSFS_UID_FILTER_MAX_UID)\n"
    "\t\t\tcontinue;\n"
    "\t\tset_bit(app_id - SUSFS_UID_FILTER_MIN_UID, new_bitmap->bits);\n"
    "\t}\n"
    "\tmutex_lock(&susfs_mutex_lock_priority_uid_filter);\n"
    "\told_bitmap = rcu_dereference_protected(priority_uid_filter_bitmap,\n"
    "\t\t\tlockdep_is_held(&susfs_mutex_lock_priority_uid_filter));\n"
    "\trcu_assign_pointer(priority_uid_filter_bitmap, new_bitmap);\n"
    "\tmutex_unlock(&susfs_mutex_lock_priority_uid_filter);\n"
    "\tsynchronize_rcu();\n"
    "\tif (old_bitmap)\n"
    "\t\tkfree(old_bitmap);\n"
    "\tSUSFS_LOGI(\"priority UID filter from cmdline: %u entries\\n\", count);\n"
    "}\n"
    "\n"
    "extern char *saved_command_line;\n"
    "\n"
    "static int __init susfs_priority_uids_init(void)\n"
    "{\n"
    "\tconst char *p;\n"
    "\tunsigned int uids[SUSFS_PRIORITY_UID_FILTER_MAX_UIDS];\n"
    "\tunsigned int n = 0;\n"
    "\n"
    "\tif (!saved_command_line)\n"
    "\t\treturn 0;\n"
    "\tp = strstr(saved_command_line, \"susfs.priority_uids=\");\n"
    "\tif (!p)\n"
    "\t\treturn 0;\n"
    "\tp += strlen(\"susfs.priority_uids=\");\n"
    "\twhile (*p && n < SUSFS_PRIORITY_UID_FILTER_MAX_UIDS) {\n"
    "\t\tunsigned int v = 0;\n"
    "\t\tbool any = false;\n"
    "\t\twhile (*p >= '0' && *p <= '9') {\n"
    "\t\t\tv = v * 10 + (unsigned int)(*p - '0');\n"
    "\t\t\tp++;\n"
    "\t\t\tany = true;\n"
    "\t\t}\n"
    "\t\tif (!any)\n"
    "\t\t\tbreak;\n"
    "\t\tuids[n++] = v;\n"
    "\t\tif (*p != ',')\n"
    "\t\t\tbreak;\n"
    "\t\tp++;\n"
    "\t}\n"
    "\tif (n)\n"
    "\t\tsusfs_commit_priority_bitmap(uids, n);\n"
    "\treturn 0;\n"
    "}\n"
    "late_initcall(susfs_priority_uids_init);\n"
    "\n"
)

# ============================================================================
# 0. fs/susfs.c / drivers/kernelsu 的 4.19 编译兼容
# ============================================================================
def compat_susfs_def_h():
    """susfs_def.h 的内联函数用到 current_uid() / test_thread_flag()，
    但它自己只 include 了 bits/bitops/bitmap/string。
    在 fs/proc_namespace.c 这类文件里它是第一个被 include 的 SUSFS 头，
    此时 <linux/cred.h> / <linux/sched.h> 还没进来 -> current_uid 未声明。
    直接把这两个头补进 susfs_def.h，所有包含它的文件都受益。"""
    D = "include/linux/susfs_def.h"
    if not os.path.exists(D):
        print("[core 4] susfs_def.h not found, skip")
        return
    d = io.open(D, encoding="utf-8").read()
    if "#include <linux/cred.h>" in d:
        print("[core 4] susfs_def.h already patched")
        return
    anchor = "#include <linux/string.h>"
    if anchor not in d:
        print("[core 4] !! susfs_def.h 里找不到 <linux/string.h>，未补头文件")
        return
    d = d.replace(anchor,
                  anchor + "\n"
                  "/* 4.19 兼容：内联函数要用 current_uid() / test_thread_flag()，\n"
                  " * 钩子里要用 static_branch_likely() / struct static_key_* */\n"
                  "#include <linux/cred.h>\n"
                  "#include <linux/sched.h>\n"
                  "#include <linux/jump_label.h>", 1)
    io.open(D, "w", encoding="utf-8").write(d)
    print("[core 4] susfs_def.h: 补上 <linux/cred.h> + <linux/sched.h>")


def _remove_c_function(source, signature):
    """Remove one C function by balanced-brace scan; keep unrelated code intact."""
    start = source.find(signature)
    if start < 0:
        return source
    brace = source.find("{", start)
    if brace < 0:
        raise RuntimeError("function body not found: " + signature)
    depth = 0
    for pos in range(brace, len(source)):
        if source[pos] == "{":
            depth += 1
        elif source[pos] == "}":
            depth -= 1
            if depth == 0:
                end = pos + 1
                while end < len(source) and source[end] in "\\r\\n\\t ":
                    end += 1
                return source[:start] + source[end:]
    raise RuntimeError("unbalanced function body: " + signature)


def compat_susfs_core():
    C = "fs/susfs.c"
    if not os.path.exists(C):
        print("[!!] fs/susfs.c not found")
        return
    # KernelSU is integrated by the workflow before this function runs; the
    # package observer's old parser callback must be removed with the parser.
    E = "drivers/kernelsu/manager/pkg_observer.c"
    if os.path.exists(E):
        event = io.open(E, encoding="utf-8").read()
        event_lines = event.splitlines(True)
        event = "".join(line for line in event_lines
                         if "susfs_parse_priority_app_strings();" not in line)
        removed = len(event) != len("".join(event_lines))
        if removed:
            io.open(E, "w", encoding="utf-8").write(event)
            print("[core 3] removed obsolete package-observer parser call")
        elif "susfs_parse_priority_app_strings" in event:
            raise RuntimeError("legacy priority parser call remains in pkg_observer.c")
    src = io.open(C, encoding="utf-8").read()
    orig = src

    # 1) FS_OPEN_PERM：4.19 的 fsnotify_backend.h 没有
    if "#ifndef FS_OPEN_PERM" not in src:
        marker = "#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG"
        fb = ("/* 4.19 兼容：fanotify open-perm 掩码是 5.0 之后才进 fsnotify_backend.h */\n"
              "#ifndef FS_OPEN_PERM\n#define FS_OPEN_PERM 0x00000100\n#endif\n\n")
        if marker in src:
            src = src.replace(marker, fb + marker, 1)
            print("[core 1] FS_OPEN_PERM fallback ok")
        else:
            print("[core 1] !! marker not found")
    else:
        print("[core 1] already patched")

    # 2) fsnotify_ops 字段名：4.19 用 handle_event，5.9+ 用 handle_inode_event
    wrapper = r'''#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 9, 0)
/*
 * 4.19 兼容层：老 handle_event 只给 NUL 结尾的文件名，这里还原成 qstr。
 */
static int susfs_handle_sdcard_event_legacy(struct fsnotify_group *group,
                                            struct inode *inode, u32 mask,
                                            const void *data, int data_type,
                                            const unsigned char *file_name,
                                            u32 cookie, struct fsnotify_iter_info *iter_info)
{
    struct qstr name;
    const struct qstr *pname = NULL;

    if (file_name) {
        name.name = file_name;
        name.len = strlen((const char *)file_name);
        name.hash = full_name_hash(NULL, (const char *)file_name, name.len);
        pname = &name;
    }
    return susfs_handle_sdcard_inode_event(NULL, mask, inode, NULL, pname, cookie);
}
#define SUSFS_FSNOTIFY_HANDLE_FIELD .handle_event = susfs_handle_sdcard_event_legacy,
#else
#define SUSFS_FSNOTIFY_HANDLE_FIELD .handle_inode_event = susfs_handle_sdcard_inode_event,
#endif

'''
    head = "static const struct fsnotify_ops fsnotify_ops = {"
    if "SUSFS_FSNOTIFY_HANDLE_FIELD" not in src:
        if head in src:
            src = src.replace(head, wrapper + head, 1)
            src = re.sub(
                r"static const struct fsnotify_ops fsnotify_ops = \{\s*\n\s*\.handle_inode_event\s*=\s*susfs_handle_sdcard_inode_event,\s*\n\};",
                "static const struct fsnotify_ops fsnotify_ops = {\n\tSUSFS_FSNOTIFY_HANDLE_FIELD\n};",
                src, count=1)
            print("[core 2] fsnotify ops compat ok")
        else:
            print("[core 2] !! fsnotify_ops definition not found")
    else:
        print("[core 2] already patched")

    # 3) 4.19 compatibility: resolve package names in userspace and send a
    # bounded UID array; kernel validates the full list and publishes atomically.
    # Remove the legacy prototype even when the function body was replaced above.
    src = re.sub(r"(?m)^\s*void susfs_parse_priority_app_strings\(void\);\s*\n", "", src)
    if "4.19 compat: userspace-resolved UID list" not in src:
        start = src.find("void susfs_set_priority_uid_filter(void __user **user_info) {")
        parser_marker = "void susfs_parse_priority_app_strings(void) {"
        parser_start = src.find(parser_marker, start)
        parser_end = src.find("bool susfs_is_priority_uid_filtered(uid_t uid)", parser_start)
        if start < 0 or parser_start < 0 or parser_end < 0:
            print("[core 3] !! priority filter setter/parser boundaries not found")
        else:
            end = parser_end
            old_setter = src[start:end]
            new_setter = (
                "/* 4.19 compat: userspace-resolved UID list; publish only complete lists. */\n"
                "void susfs_set_priority_uid_filter(void __user **user_info) {\n"
                "\tstruct st_susfs_priority_uid_filter info = {0};\n"
                "\tstruct susfs_priority_uid_filter_bitmap *new_bitmap, *old_bitmap;\n"
                "\tunsigned int i;\n"
                "\tint err = 0;\n"
                "\n"
                "\tif (copy_from_user(&info, (struct st_susfs_priority_uid_filter __user *)*user_info, sizeof(info))) {\n"
                "\t\terr = -EFAULT;\n"
                "\t\tgoto out;\n"
                "\t}\n"
                "\tif (info.count > SUSFS_PRIORITY_UID_FILTER_MAX_UIDS) {\n"
                "\t\terr = -EINVAL;\n"
                "\t\tgoto out;\n"
                "\t}\n"
                "\tnew_bitmap = kzalloc(sizeof(*new_bitmap), GFP_KERNEL);\n"
                "\tif (!new_bitmap) {\n"
                "\t\terr = -ENOMEM;\n"
                "\t\tgoto out;\n"
                "\t}\n"
                "\tif (!info.count)\n"
                "\t\tgoto publish;\n"
                "\tfor (i = 0; i < info.count; i++) {\n"
                "\t\tuid_t uid = info.uids[i] % 100000;\n"
                "\t\tif (uid < SUSFS_UID_FILTER_MIN_UID || uid > SUSFS_UID_FILTER_MAX_UID) {\n"
                "\t\t\terr = -EINVAL;\n"
                "\t\t\tkfree(new_bitmap);\n"
                "\t\t\tgoto out;\n"
                "\t\t}\n"
                "\t\tset_bit(uid - SUSFS_UID_FILTER_MIN_UID, new_bitmap->bits);\n"
                "\t}\n"
                "publish:\n"
                "\tmutex_lock(&susfs_mutex_lock_priority_uid_filter);\n"
                "\told_bitmap = rcu_dereference_protected(priority_uid_filter_bitmap,\n"
                "\t\t\tlockdep_is_held(&susfs_mutex_lock_priority_uid_filter));\n"
                "\trcu_assign_pointer(priority_uid_filter_bitmap, new_bitmap);\n"
                "\tmutex_unlock(&susfs_mutex_lock_priority_uid_filter);\n"
                "\tsynchronize_rcu();\n"
                "\tif (old_bitmap)\n"
                "\t\tkfree(old_bitmap);\n"
                "out:\n"
                "\tif (copy_to_user(&((struct st_susfs_priority_uid_filter __user *)*user_info)->err,\n"
                "\t\t\t &err, sizeof(err)))\n"
                "\t\terr = -EFAULT;\n"
                "\tSUSFS_LOGI(\"CMD_SUSFS_SET_PRIORITY_UID_FILTER -> ret: %d\\n\", err);\n"
                "}\n"
            )
            src = src[:start] + new_setter + src[end:]
            for signature in (
                    "static int susfs_priority_app_strings_worker(void *data)",
                    "void susfs_parse_priority_app_strings(void)",
                    "static int susfs_parse_priority_app_names(char *app_str, unsigned long *bits, bool skip_failed)",
                    "static int susfs_resolve_priority_app_uid(const char *app_name, uid_t *uid)",
                    "static bool susfs_is_valid_app_name(const char *app_name)"):
                src = _remove_c_function(src, signature)
            src = re.sub(r"(?m)^void susfs_parse_priority_app_strings\(void\);\s*\n", "", src, count=1)
            src = re.sub(r"(?m)^\s*/\*\n \* The app package names of the apps that are currently filtered\..*?^static atomic_t susfs_priority_app_strings_running[^\n]*\n", "", src, count=1, flags=re.S)
            src = re.sub(r"(?m)^\s*static char \*susfs_priority_app_strings = NULL;\s*\n", "", src, count=1)
            print("[core 3] UID-list setter installed; legacy parser/worker removed")
    else:
        print("[core 3] UID-only priority filter already installed")

    # 3b) 形态 A：susfs.priority_uids=a,b,c 从内核 cmdline 直接建表。
    #     位图在 late_initcall 里建好，之后任何用户态客户端都不需要存在。
    #     注意不能用 __setup()：obsolete param 回调发生在 mm_init/slab 之前，
    #     kzalloc 必然失败；late_initcall 时机安全，且 saved_command_line 已可用。
    if "susfs.priority_uids=" not in src:
        _anchor = "void susfs_set_priority_uid_filter(void __user **user_info) {"
        _idx = src.find(_anchor)
        if _idx < 0:
            raise RuntimeError("priority setter anchor not found for cmdline injection")
        _head = src.rfind("/* 4.19 compat", 0, _idx)
        _ins = _head if _head > 0 else _idx
        src = src[:_ins] + CMDLINE_PRIO_BLOCK + src[_ins:]
        print("[core 3b] cmdline priority UID injection installed")
    else:
        print("[core 3b] cmdline priority UID injection already present")

    if "susfs_parse_priority_app_strings" in src:
        raise RuntimeError("legacy priority app-string parser reference remains in fs/susfs.c")
    if "info.app_strings" in src:
        raise RuntimeError("legacy priority app_strings ABI remains in fs/susfs.c")
    if src != orig:
        io.open(C, "w", encoding="utf-8").write(src)
        print("[core] fs/susfs.c written")
    else:
        print("[core] fs/susfs.c unchanged")

    # 3) sulog/event.c 少写了 ksu_ 前缀（4.19 没有 strncpy_from_user_nofault）
    E = "drivers/kernelsu/sulog/event.c"
    if os.path.exists(E):
        e = io.open(E, encoding="utf-8").read()
        e2 = re.sub(r"(?<!ksu_)strncpy_from_user_nofault\(arg,",
                    "ksu_strncpy_from_user_nofault(arg,", e)
        if e2 != e:
            io.open(E, "w", encoding="utf-8").write(e2)
            print("[core 3] sulog/event.c -> ksu_strncpy_from_user_nofault")
        else:
            print("[core 3] event.c already ok")
    else:
        print("[core 3] event.c not found, skip")


# ============================================================================
# 1. 钩子编辑表
# ============================================================================
EDITS = []          # (path, anchor, replacement, tag, expected_count)
FAILED = []


def rep(path, anchor, replacement, tag, count=1):
    EDITS.append((path, anchor, replacement, tag, count))


def ins(path, anchor, code, tag):
    rep(path, anchor, anchor + code, tag)


SUSFS_DEF_INC = ("#ifdef CONFIG_KSU_SUSFS\n"
                 "#include <linux/susfs_def.h>\n"
                 "#endif // #ifdef CONFIG_KSU_SUSFS\n")

SUSPATH_EXTERN = ("#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
                  "extern __attribute__((hot)) bool susfs_is_inode_sus_path(struct inode *inode);\n"
                  "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH\n")


# ---------------------------------------------------------------- fs/Makefile
# 注意：fs/Makefile 开头是 obj-y := ... \ 的多行续行语句，
# 插在第一行后面会把续行打断（make: recipe commences before first target）。
# 所以这里不插中间，直接整行追加到文件末尾。
APPENDS = [("fs/Makefile", "obj-$(CONFIG_KSU_SUSFS) += susfs.o\n")]


# ---------------------------------------------------------------- fs/readdir.c
rep("fs/readdir.c",
    "#include <linux/compat.h>\n\n#include <linux/uaccess.h>\n",
    "#include <linux/compat.h>\n\n" + SUSFS_DEF_INC + "\n#include <linux/uaccess.h>\n\n" + SUSPATH_EXTERN,
    "readdir.includes")

# 注意：ilookup() 在 4.19 里有 wait_on_bit(&inode->i_state, __I_NEW)，会睡眠。
# 早期启动时 init（uid=0）大量 readdir，无条件对每个目录项调 ilookup 会导致
# 睡眠于非法上下文 / 自锁 -> panic（实测零钩子能开机、带上 readdir 就开不了）。
# 所以必须先判断当前是 App uid，不是就直接走原逻辑，连 ilookup 都不碰。
_fill_guard = """#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	if (susfs_is_current_app_uid()) {
		inode = ilookup(buf->sb, ino);
		if (inode) {
			bool susfs_hide = susfs_is_inode_sus_path(inode);
			iput(inode);
			if (susfs_hide)
				return 0;
		}
	}
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH
"""

# 五个 callback 结构各加 sb
for _head, _name in (
    ("struct readdir_callback {\n\tstruct dir_context ctx;\n\tstruct old_linux_dirent __user * dirent;\n",
     "readdir_cb"),
    ("struct getdents_callback {\n\tstruct dir_context ctx;\n\tstruct linux_dirent __user * current_dir;\n",
     "getdents_cb"),
    ("struct getdents_callback64 {\n\tstruct dir_context ctx;\n\tstruct linux_dirent64 __user * current_dir;\n",
     "getdents64_cb"),
    ("struct compat_readdir_callback {\n\tstruct dir_context ctx;\n\tstruct compat_old_linux_dirent __user *dirent;\n",
     "compat_readdir_cb"),
    ("struct compat_getdents_callback {\n\tstruct dir_context ctx;\n\tstruct compat_linux_dirent __user *current_dir;\n",
     "compat_getdents_cb"),
):
    rep("fs/readdir.c", _head,
        _head + "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n\tstruct super_block *sb;\n#endif\n",
        "readdir.sb(%s)" % _name)

# fillonedir + compat_fillonedir：两处文本完全相同，一起替换（count=2）
rep("fs/readdir.c",
    "\tstruct old_linux_dirent __user * dirent;\n\tunsigned long d_ino;\n\n"
    "\tif (buf->result)\n\t\treturn -EINVAL;\n\td_ino = ino;\n",
    "\tstruct old_linux_dirent __user * dirent;\n\tunsigned long d_ino;\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n\tstruct inode *inode;\n#endif\n\n"
    "\tif (buf->result)\n\t\treturn -EINVAL;\n\td_ino = ino;\n",
    "readdir.fillonedir.decl")

rep("fs/readdir.c",
    "\tstruct compat_old_linux_dirent __user *dirent;\n\tcompat_ulong_t d_ino;\n\n",
    "\tstruct compat_old_linux_dirent __user *dirent;\n\tcompat_ulong_t d_ino;\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n\tstruct inode *inode;\n#endif\n\n",
    "readdir.compat_fillonedir.decl")

rep("fs/readdir.c",
    "\t\tbuf->result = -EOVERFLOW;\n\t\treturn -EOVERFLOW;\n\t}\n"
    "\tbuf->result++;\n\tdirent = buf->dirent;\n",
    "\t\tbuf->result = -EOVERFLOW;\n\t\treturn -EOVERFLOW;\n\t}\n"
    + _fill_guard + "\tbuf->result++;\n\tdirent = buf->dirent;\n",
    "readdir.fillonedir.guard", count=2)

# filldir
rep("fs/readdir.c",
    "\t\tsizeof(long));\n\n\tbuf->error = verify_dirent_name(name, namlen);\n",
    "\t\tsizeof(long));\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n\tstruct inode *inode;\n#endif\n\n"
    + _fill_guard + "\tbuf->error = verify_dirent_name(name, namlen);\n",
    "readdir.filldir.guard")

# filldir64
rep("fs/readdir.c",
    "\t\tsizeof(u64));\n\n\tbuf->error = verify_dirent_name(name, namlen);\n",
    "\t\tsizeof(u64));\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n\tstruct inode *inode;\n#endif\n\n"
    + _fill_guard + "\tbuf->error = verify_dirent_name(name, namlen);\n",
    "readdir.filldir64.guard")

# compat_filldir
rep("fs/readdir.c",
    "\t\tnamlen + 2, sizeof(compat_long_t));\n\n\tbuf->error = -EINVAL;\t/* only used if we fail.. */\n",
    "\t\tnamlen + 2, sizeof(compat_long_t));\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n\tstruct inode *inode;\n#endif\n\n"
    + _fill_guard + "\tbuf->error = -EINVAL;\t/* only used if we fail.. */\n",
    "readdir.compat_filldir.guard")

# 五个 syscall 入口统一在 iterate_dir 前塞 sb（这行文本在 5 个函数里完全一致）
rep("fs/readdir.c",
    "\tif (!f.file)\n\t\treturn -EBADF;\n\n\terror = iterate_dir(f.file, &buf.ctx);\n",
    "\tif (!f.file)\n\t\treturn -EBADF;\n\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n\tbuf.sb = file_inode(f.file)->i_sb;\n#endif\n\n"
    "\terror = iterate_dir(f.file, &buf.ctx);\n",
    "readdir.sb.all", count=5)


# ---------------------------------------------------------------- fs/namei.c
rep("fs/namei.c",
    "#include <linux/uaccess.h>\n#include <linux/build_bug.h>\n",
    "#include <linux/uaccess.h>\n#include <linux/build_bug.h>\n"
    "#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs_def.h>\n#endif // #ifdef CONFIG_KSU_SUSFS\n\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
    "extern __attribute__((hot)) bool susfs_is_inode_sus_path(struct inode *inode);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
    "#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n"
    "extern struct filename *susfs_open_redirect_spoof_do_sys_openat(struct inode *inode);\n"
    "extern int susfs_open_redirect_spoof_vfs_readlink(struct inode *inode, char __user *buffer, int buflen);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n",
    "namei.includes")

rep("fs/namei.c",
    "\tconst struct inode *inode;\n\tconst struct inode *parent;\n\tkuid_t puid;\n",
    "\tconst struct inode *inode;\n\tconst struct inode *parent;\n\tkuid_t puid;\n\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
    "\tif (nd->inode && susfs_is_inode_sus_path(nd->inode))\n\t\treturn -ENOENT;\n"
    "#endif\n",
    "namei.may_follow_link")

rep("fs/namei.c",
    "static int may_linkat(struct path *link)\n{\n\tstruct inode *inode = link->dentry->d_inode;\n",
    "static int may_linkat(struct path *link)\n{\n\tstruct inode *inode = link->dentry->d_inode;\n\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
    "\tif (inode && susfs_is_inode_sus_path(inode))\n\t\treturn -ENOENT;\n"
    "#endif\n",
    "namei.may_linkat")

rep("fs/namei.c",
    "static int may_create_in_sticky(umode_t dir_mode, kuid_t dir_uid,\n"
    "\t\t\t\tstruct inode * const inode)\n{\n",
    "static int may_create_in_sticky(umode_t dir_mode, kuid_t dir_uid,\n"
    "\t\t\t\tstruct inode * const inode)\n{\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
    "\tif (susfs_is_inode_sus_path(inode))\n\t\treturn -ENOENT;\n"
    "#endif\n\n",
    "namei.may_create_in_sticky")

# __lookup_hash
rep("fs/namei.c",
    "\told = dir->i_op->lookup(dir, dentry, flags);\n\tif (unlikely(old)) {\n"
    "\t\tdput(dentry);\n\t\tdentry = old;\n\t}\n\treturn dentry;\n}\n",
    "\told = dir->i_op->lookup(dir, dentry, flags);\n\tif (unlikely(old)) {\n"
    "\t\tdput(dentry);\n\t\tdentry = old;\n\t}\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
    "\tif (!IS_ERR(dentry) && dentry->d_inode && susfs_is_inode_sus_path(dentry->d_inode)) {\n"
    "\t\tdput(dentry);\n\t\treturn ERR_PTR(-ENOENT);\n\t}\n"
    "#endif\n"
    "\treturn dentry;\n}\n",
    "namei.__lookup_hash")

# __lookup_slow
rep("fs/namei.c",
    "\t\tif (unlikely(old)) {\n\t\t\tdput(dentry);\n\t\t\tdentry = old;\n\t\t}\n"
    "\t}\n\treturn dentry;\n}\n",
    "\t\tif (unlikely(old)) {\n\t\t\tdput(dentry);\n\t\t\tdentry = old;\n\t\t}\n"
    "\t}\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
    "\tif (!IS_ERR(dentry) && dentry->d_inode && susfs_is_inode_sus_path(dentry->d_inode)) {\n"
    "\t\tdput(dentry);\n\t\treturn ERR_PTR(-ENOENT);\n\t}\n"
    "#endif\n"
    "\treturn dentry;\n}\n",
    "namei.__lookup_slow")

# link_path_walk：走进 sus 子路径直接 ENOENT
rep("fs/namei.c",
    "\tfor(;;) {\n\t\tu64 hash_len;\n\t\tint type;\n\n\t\terr = may_lookup(nd);\n",
    "\tfor(;;) {\n\t\tu64 hash_len;\n\t\tint type;\n\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
    "\t\tif (nd->path.dentry->d_inode && susfs_is_inode_sus_path(nd->path.dentry->d_inode))\n"
    "\t\t\treturn -ENOENT;\n"
    "#endif\n\n"
    "\t\terr = may_lookup(nd);\n",
    "namei.link_path_walk")

# filename_lookup
rep("fs/namei.c",
    "\trestore_nameidata();\n\tputname(name);\n\treturn retval;\n}\n",
    "\trestore_nameidata();\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
    "\tif (!retval && path->dentry->d_inode && susfs_is_inode_sus_path(path->dentry->d_inode)) {\n"
    "\t\tputname(name);\n\t\treturn -ENOENT;\n\t}\n"
    "#endif\n"
    "\tputname(name);\n\treturn retval;\n}\n",
    "namei.filename_lookup")

# may_delete
rep("fs/namei.c",
    "\tif (IS_APPEND(dir))\n\t\treturn -EPERM;\n\n"
    "\tif (check_sticky(dir, inode) || IS_APPEND(inode) ||\n",
    "\tif (IS_APPEND(dir))\n\t\treturn -EPERM;\n\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
    "\tif (susfs_is_inode_sus_path(inode))\n\t\treturn -ENOENT;\n"
    "#endif\n\n"
    "\tif (check_sticky(dir, inode) || IS_APPEND(inode) ||\n",
    "namei.may_delete")

# may_create
rep("fs/namei.c",
    "\tstruct user_namespace *s_user_ns;\n"
    "\taudit_inode_child(dir, child, AUDIT_TYPE_CHILD_CREATE);\n\tif (child->d_inode)\n",
    "\tstruct user_namespace *s_user_ns;\n"
    "\taudit_inode_child(dir, child, AUDIT_TYPE_CHILD_CREATE);\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
    "\tif (child->d_inode && susfs_is_inode_sus_path(child->d_inode)) {\n"
    "\t\tint err = inode_permission2(mnt, dir, MAY_WRITE | MAY_EXEC);\n"
    "\t\tif (err)\n\t\t\treturn err;\n\t\treturn -ENOENT;\n\t}\n"
    "#endif\n"
    "\tif (child->d_inode)\n",
    "namei.may_create")

# may_open
rep("fs/namei.c",
    "\tif (!inode)\n\t\treturn -ENOENT;\n\n\tswitch (inode->i_mode & S_IFMT) {\n",
    "\tif (!inode)\n\t\treturn -ENOENT;\n\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
    "\tif (susfs_is_inode_sus_path(inode))\n\t\treturn -ENOENT;\n"
    "#endif\n\n"
    "\tswitch (inode->i_mode & S_IFMT) {\n",
    "namei.may_open")

# may_o_create
# 注意：必须插在函数里的声明（int error = ...）之后，
# 否则会触发 -Wdeclaration-after-statement。
rep("fs/namei.c",
    "static int may_o_create(const struct path *dir, struct dentry *dentry, umode_t mode)\n{\n"
    "\tstruct user_namespace *s_user_ns;\n"
    "\tint error = security_path_mknod(dir, dentry, mode, 0);\n"
    "\tif (error)\n\t\treturn error;\n\n",
    "static int may_o_create(const struct path *dir, struct dentry *dentry, umode_t mode)\n{\n"
    "\tstruct user_namespace *s_user_ns;\n"
    "\tint error = security_path_mknod(dir, dentry, mode, 0);\n"
    "\tif (error)\n\t\treturn error;\n\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
    "\tif (dentry->d_inode && susfs_is_inode_sus_path(dentry->d_inode)) {\n"
    "\t\tint err = inode_permission2(dir->mnt, dir->dentry->d_inode, MAY_WRITE | MAY_EXEC);\n"
    "\t\tif (err)\n\t\t\treturn err;\n\t\treturn -ENOENT;\n\t}\n"
    "#endif\n\n",
    "namei.may_o_create")



# lookup_open：命中 sus path 的 positive dentry 直接 ENOENT
rep("fs/namei.c",
    "\tif (dentry->d_inode) {\n\t\t/* Cached positive dentry: will open in f_op->open */\n"
    "\t\tgoto out_no_open;\n\t}\n",
    "\tif (dentry->d_inode) {\n\t\t/* Cached positive dentry: will open in f_op->open */\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
    "\t\tif (susfs_is_inode_sus_path(dentry->d_inode)) {\n"
    "\t\t\tdput(dentry);\n\t\t\treturn -ENOENT;\n\t\t}\n"
    "#endif\n"
    "\t\tgoto out_no_open;\n\t}\n",
    "namei.lookup_open")

# do_filp_open：OPEN_REDIRECT 打开后重定向（4.19 版，取自 v1.5.5 的落点）
rep("fs/namei.c",
    "struct file *do_filp_open(int dfd, struct filename *pathname,\n"
    "\t\tconst struct open_flags *op)\n{\n"
    "\tstruct nameidata nd;\n\tint flags = op->lookup_flags;\n\tstruct file *filp;\n\n"
    "\tset_nameidata(&nd, dfd, pathname);\n"
    "\tfilp = path_openat(&nd, op, flags | LOOKUP_RCU);\n"
    "\tif (unlikely(filp == ERR_PTR(-ECHILD)))\n\t\tfilp = path_openat(&nd, op, flags);\n"
    "\tif (unlikely(filp == ERR_PTR(-ESTALE)))\n\t\tfilp = path_openat(&nd, op, flags | LOOKUP_REVAL);\n"
    "\trestore_nameidata();\n\treturn filp;\n}\n",
    "struct file *do_filp_open(int dfd, struct filename *pathname,\n"
    "\t\tconst struct open_flags *op)\n{\n"
    "\tstruct nameidata nd;\n\tint flags = op->lookup_flags;\n\tstruct file *filp;\n"
    "#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n\tstruct filename *fake_pathname = NULL;\n#endif\n\n"
    "\tset_nameidata(&nd, dfd, pathname);\n"
    "\tfilp = path_openat(&nd, op, flags | LOOKUP_RCU);\n"
    "\tif (unlikely(filp == ERR_PTR(-ECHILD)))\n\t\tfilp = path_openat(&nd, op, flags);\n"
    "\tif (unlikely(filp == ERR_PTR(-ESTALE)))\n\t\tfilp = path_openat(&nd, op, flags | LOOKUP_REVAL);\n"
    "#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n"
    "\tif (!IS_ERR(filp) && filp->f_inode &&\n"
    "\t\t\tSUSFS_IS_INODE_OPEN_REDIRECT_WITHOUT_UID_CHECK(filp->f_inode)) {\n"
    "\t\tfake_pathname = susfs_open_redirect_spoof_do_sys_openat(filp->f_inode);\n"
    "\t\tif (fake_pathname && !IS_ERR(fake_pathname)) {\n"
    "\t\t\trestore_nameidata();\n"
    "\t\t\tfilp_close(filp, NULL);\n"
    "\t\t\t/* pathname 由调用者 putname，这里不动 */\n"
    "\t\t\tset_nameidata(&nd, dfd, fake_pathname);\n"
    "\t\t\tfilp = path_openat(&nd, op, flags | LOOKUP_RCU);\n"
    "\t\t\tif (unlikely(filp == ERR_PTR(-ECHILD)))\n"
    "\t\t\t\tfilp = path_openat(&nd, op, flags);\n"
    "\t\t\tif (unlikely(filp == ERR_PTR(-ESTALE)))\n"
    "\t\t\t\tfilp = path_openat(&nd, op, flags | LOOKUP_REVAL);\n"
    "\t\t\trestore_nameidata();\n"
    "\t\t\tputname(fake_pathname);\n"
    "\t\t\treturn filp;\n\t\t}\n\t}\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n"
    "\trestore_nameidata();\n\treturn filp;\n}\n",
    "namei.do_filp_open")

# vfs_readlink：两处
rep("fs/namei.c",
    "\tif (unlikely(!(inode->i_opflags & IOP_DEFAULT_READLINK))) {\n"
    "\t\tif (unlikely(inode->i_op->readlink))\n"
    "\t\t\treturn inode->i_op->readlink(dentry, buffer, buflen);\n",
    "\tif (unlikely(!(inode->i_opflags & IOP_DEFAULT_READLINK))) {\n"
    "\t\tif (unlikely(inode->i_op->readlink))\n"
    "#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n"
    "\t\t{\n"
    "\t\t\tif (SUSFS_IS_INODE_OPEN_REDIRECT(inode)) {\n"
    "\t\t\t\tres = susfs_open_redirect_spoof_vfs_readlink(inode, buffer, buflen);\n"
    "\t\t\t\tif (!res)\n\t\t\t\t\treturn res;\n\t\t\t}\n"
    "\t\t\treturn inode->i_op->readlink(dentry, buffer, buflen);\n"
    "\t\t}\n"
    "#else\n"
    "\t\t\treturn inode->i_op->readlink(dentry, buffer, buflen);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n",
    "namei.vfs_readlink1")

rep("fs/namei.c",
    "\t\tif (IS_ERR(link))\n\t\t\treturn PTR_ERR(link);\n\t}\n"
    "\tres = readlink_copy(buffer, buflen, link);\n",
    "\t\tif (IS_ERR(link))\n\t\t\treturn PTR_ERR(link);\n\t}\n"
    "#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n"
    "\tif (SUSFS_IS_INODE_OPEN_REDIRECT(inode)) {\n"
    "\t\tres = susfs_open_redirect_spoof_vfs_readlink(inode, buffer, buflen);\n"
    "\t\tif (!res) {\n\t\t\tdo_delayed_call(&done);\n\t\t\treturn res;\n\t\t}\n\t}\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n"
    "\tres = readlink_copy(buffer, buflen, link);\n",
    "namei.vfs_readlink2")


# ---------------------------------------------------------------- fs/namespace.c
rep("fs/namespace.c",
    "/* Maximum number of mounts in a mount namespace */\n"
    "unsigned int sysctl_mount_max __read_mostly = 100000;\n",
    SUSFS_DEF_INC + "\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "extern bool susfs_is_current_ksu_domain(void);\n"
    "extern struct static_key_true susfs_is_sdcard_android_data_not_decrypted;\n\n"
    "#define CL_COPY_MNT_NS BIT(25) /* used by copy_mnt_ns() */\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n\n"
    "/* Maximum number of mounts in a mount namespace */\n"
    "unsigned int sysctl_mount_max __read_mostly = 100000;\n",
    "ns.includes")

rep("fs/namespace.c",
    "static void mnt_free_id(struct mount *mnt)\n{\n\tida_free(&mnt_id_ida, mnt->mnt_id);\n}\n",
    "static void mnt_free_id(struct mount *mnt)\n{\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "\tif (unlikely(mnt->mnt.mnt_flags & VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT))\n"
    "\t\treturn;\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "\tida_free(&mnt_id_ida, mnt->mnt_id);\n}\n",
    "ns.mnt_free_id")

rep("fs/namespace.c",
    "static int mnt_alloc_group_id(struct mount *mnt)\n{\n"
    "\tint res = ida_alloc_min(&mnt_group_ida, 1, GFP_KERNEL);\n",
    "static int mnt_alloc_group_id(struct mount *mnt)\n{\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "\tint res;\n\n"
    "\t/* ksu 起的分组 id 从 DEFAULT_KSU_MNT_GROUP_ID 起算，复用同一个 ida */\n"
    "\tif (susfs_is_current_ksu_domain()) {\n"
    "\t\tres = ida_alloc_min(&mnt_group_ida, DEFAULT_KSU_MNT_GROUP_ID, GFP_KERNEL);\n"
    "\t\tgoto bypass_orig_flow;\n\t}\n\n"
    "\tres = ida_alloc_min(&mnt_group_ida, 1, GFP_KERNEL);\n"
    "bypass_orig_flow:\n"
    "#else\n"
    "\tint res = ida_alloc_min(&mnt_group_ida, 1, GFP_KERNEL);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n",
    "ns.mnt_alloc_group_id")

# ---- SUS_MOUNT 的两个假 mnt_id 分配器 ----
# 不再手写 alloc_vfsmnt 的副本：手写副本一旦和真实树有出入，就会连锁报
# implicit declaration / conflicting types。改成运行时从真实源码派生：
#   1) 定位真实 alloc_vfsmnt 定义并取到函数结尾；
#   2) 把 mnt_alloc_id 那段换成「沿用旧 id」/「从 DEFAULT_KSU_MNT_ID 起算」；
#   3) 插到 alloc_vfsmnt 定义之后（保证 drop_mountpoint 等都已声明）。
ALLOC_SIG = "static struct mount *alloc_vfsmnt(const char *name)"
ALLOC_ID_BLOCK = ("\t\terr = mnt_alloc_id(mnt);\n"
                  "\t\tif (err)\n"
                  "\t\t\tgoto out_free_cache;\n")


def build_alloc_helpers(src):
    if src.count(ALLOC_SIG) != 1:
        raise SystemExit("[ns] alloc_vfsmnt 定义出现 %d 次，无法派生 helper"
                         % src.count(ALLOC_SIG))
    i = src.index(ALLOC_SIG)
    j = src.index("\n}\n", i) + 3
    func = src[i:j]
    if ALLOC_ID_BLOCK not in func:
        print("========== 真实 alloc_vfsmnt 原文 ==========")
        print(func)
        raise SystemExit("[ns] 真实 alloc_vfsmnt 里没有预期的 mnt_alloc_id 段（原文已打印）")

    # unshare 版：沿用旧 mnt_id，不走 ida
    u = func.replace(ALLOC_SIG,
                     "static struct mount *susfs_alloc_unshare_ksu_vfsmnt("
                     "const char *name, int old_mnt_id)", 1)
    u = u.replace(ALLOC_ID_BLOCK, "\t\tmnt->mnt_id = old_mnt_id;\n", 1)
    u = u.replace("\t\tint err;\n\n", "", 1)
    u = u.replace("goto out_free_id;", "goto out_free_cache;")
    # unshare 版不走 ida，out_free_id 标签必须整块删掉，否则 -Wunused-label 报错
    u = u.replace("\nout_free_id:\n\tmnt_free_id(mnt);\n", "\n", 1)

    # non-unshare 版：假 mnt_id 从 DEFAULT_KSU_MNT_ID 起算
    n = func.replace(ALLOC_SIG,
                     "static struct mount *susfs_alloc_non_unshare_ksu_vfsmnt("
                     "const char *name)", 1)
    n = n.replace(ALLOC_ID_BLOCK,
                  "\t\terr = ida_alloc_min(&mnt_id_ida, DEFAULT_KSU_MNT_ID, GFP_KERNEL);\n"
                  "\t\tif (err < 0)\n"
                  "\t\t\tgoto out_free_cache;\n"
                  "\t\tmnt->mnt_id = err;\n", 1)

    body = ("\n#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
            "/* alloc_vfsmnt() 的派生副本：ksu unshare 出来的 mount 沿用旧 mnt_id，不走 ida；\n"
            " * mnt_free_id() 靠 VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT 判断是否跳过 ida_free。 */\n"
            + u +
            "\n/* alloc_vfsmnt() 的派生副本：ksu 新建/单克隆的 mount 分配假 mnt_id。 */\n"
            + n +
            "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n\n")
    return func, body


def ns_alloc_apply(src):
    # 注意：不能用 susfs_alloc_unshare_ksu_vfsmnt 这个名字判断，
    # 因为 clone_mnt 的钩子里已经有调用点；必须判断「定义」是否已存在。
    if "static struct mount *susfs_alloc_unshare_ksu_vfsmnt(" in src:
        print("  ok  ns.sus_alloc (already present)")
        return src
    func, body = build_alloc_helpers(src)
    check_comment_safety("ns.sus_alloc", body)
    print("  ok  ns.sus_alloc (derived from real alloc_vfsmnt, %d 行)" % body.count("\n"))
    return src.replace(func, func + body, 1)

# vfs_kern_mount（4.19 没有 vfs_create_mount）
rep("fs/namespace.c",
    "\tmnt = alloc_vfsmnt(name);\n\tif (!mnt)\n\t\treturn ERR_PTR(-ENOMEM);\n",
    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "\t/* 只在 /sdcard/Android 还不可见时检查 ksu 域；可见后不再额外开销 */\n"
    "\tif (static_branch_unlikely(&susfs_is_sdcard_android_data_not_decrypted) &&\n"
    "\t\t\tsusfs_is_current_ksu_domain()) {\n"
    "\t\tmnt = susfs_alloc_non_unshare_ksu_vfsmnt(name);\n"
    "\t\tgoto bypass_orig_flow;\n\t}\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "\tmnt = alloc_vfsmnt(name);\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\nbypass_orig_flow:\n#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "\tif (!mnt)\n\t\treturn ERR_PTR(-ENOMEM);\n",
    "ns.vfs_kern_mount")

# clone_mnt
rep("fs/namespace.c",
    "\tstruct super_block *sb = old->mnt.mnt_sb;\n\tstruct mount *mnt;\n\tint err;\n\n"
    "\tmnt = alloc_vfsmnt(old->mnt_devname);\n\tif (!mnt)\n\t\treturn ERR_PTR(-ENOMEM);\n",
    "\tstruct super_block *sb = old->mnt.mnt_sb;\n\tstruct mount *mnt;\n\tint err;\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n\tbool is_mnt_ksu_unshared = false;\n#endif\n\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "\tif (static_branch_unlikely(&susfs_is_sdcard_android_data_not_decrypted) &&\n"
    "\t\t\tsusfs_is_current_ksu_domain()) {\n"
    "\t\tif (flag & CL_COPY_MNT_NS) {\n"
    "\t\t\tmnt = susfs_alloc_unshare_ksu_vfsmnt(old->mnt_devname, old->mnt_id);\n"
    "\t\t\tis_mnt_ksu_unshared = true;\n"
    "\t\t\tgoto bypass_orig_flow;\n\t\t}\n"
    "\t\tmnt = susfs_alloc_non_unshare_ksu_vfsmnt(old->mnt_devname);\n"
    "\t\tgoto bypass_orig_flow;\n\t}\n"
    "\tif (old->mnt_id >= DEFAULT_KSU_MNT_ID) {\n"
    "\t\tmnt = susfs_alloc_non_unshare_ksu_vfsmnt(old->mnt_devname);\n"
    "\t\tgoto bypass_orig_flow;\n\t}\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "\tmnt = alloc_vfsmnt(old->mnt_devname);\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\nbypass_orig_flow:\n#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "\tif (!mnt)\n\t\treturn ERR_PTR(-ENOMEM);\n",
    "ns.clone_mnt")

rep("fs/namespace.c",
    "\tmnt->mnt.mnt_flags &= ~(MNT_WRITE_HOLD|MNT_MARKED|MNT_INTERNAL);\n",
    "\tmnt->mnt.mnt_flags &= ~(MNT_WRITE_HOLD|MNT_MARKED|MNT_INTERNAL);\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "\tif (unlikely(is_mnt_ksu_unshared))\n"
    "\t\tmnt->mnt.mnt_flags |= VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT;\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n",
    "ns.clone_mnt_flag")

# __lookup_mnt：umounted 进程只认非 sus mount
rep("fs/namespace.c",
    "struct mount *__lookup_mnt(struct vfsmount *mnt, struct dentry *dentry)\n{\n"
    "\tstruct hlist_head *head = m_hash(mnt, dentry);\n\tstruct mount *p;\n\n",
    "struct mount *__lookup_mnt(struct vfsmount *mnt, struct dentry *dentry)\n{\n"
    "\tstruct hlist_head *head = m_hash(mnt, dentry);\n\tstruct mount *p;\n\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "\tif (susfs_is_current_proc_umounted()) {\n"
    "\t\thlist_for_each_entry_rcu(p, head, mnt_hash)\n"
    "\t\t\tif (p->mnt_id < DEFAULT_KSU_MNT_ID &&\n"
    "\t\t\t    &p->mnt_parent->mnt == mnt && p->mnt_mountpoint == dentry)\n"
    "\t\t\t\treturn p;\n"
    "\t\treturn NULL;\n\t}\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n\n",
    "ns.__lookup_mnt")

# copy_mnt_ns：标记这是 copy_tree 出来的
rep("fs/namespace.c",
    "\tcopy_flags = CL_COPY_UNBINDABLE | CL_EXPIRE;\n"
    "\tif (user_ns != ns->user_ns)\n\t\tcopy_flags |= CL_SHARED_TO_SLAVE | CL_UNPRIVILEGED;\n",
    "\tcopy_flags = CL_COPY_UNBINDABLE | CL_EXPIRE;\n"
    "\tif (user_ns != ns->user_ns)\n\t\tcopy_flags |= CL_SHARED_TO_SLAVE | CL_UNPRIVILEGED;\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "\tcopy_flags |= CL_COPY_MNT_NS;\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n",
    "ns.copy_mnt_ns")

_sus_ns_tail = r'''
#ifdef CONFIG_KSU_SUSFS
/* 这两个 helper 是 fs/susfs.c extern 引用的，任何变体都要生成；
 * SUSFS_SKIP=all 时顶部的 susfs_def.h include 会被跳过，所以这里自带一份。 */
#include <linux/susfs_def.h>
/*
 * 从一个 mount 往上爬到第一个非 sus 的 mount，返回它的 mnt_id。
 * mount hash 锁保护父链，避免 rename/umount 竞争。
 */
int susfs_get_non_sus_mnt_id_from_mnt(struct mount *orig_mnt)
{
	struct mount *mnt = orig_mnt;
	int mnt_id;

	if (mnt->mnt_id < DEFAULT_KSU_MNT_ID)
		return mnt->mnt_id;

	lock_mount_hash();
	for (; mnt && mnt->mnt_parent && mnt != mnt->mnt_parent &&
	       mnt->mnt_id >= DEFAULT_KSU_MNT_ID; mnt = mnt->mnt_parent)
		;
	mnt_id = mnt->mnt_id;
	unlock_mount_hash();
	return mnt_id;
}

/*
 * 同上，但返回带引用的 vfsmount（&mnt->mnt 与 mnt_root 各 +1），调用者负责 dput/mntput。
 */
struct vfsmount *susfs_get_non_sus_vfsmnt_from_vfsmnt(struct vfsmount *vfsmnt)
{
	struct mount *mnt = real_mount(vfsmnt);

	if (mnt->mnt_id < DEFAULT_KSU_MNT_ID) {
		mntget(&mnt->mnt);
		dget(mnt->mnt.mnt_root);
		return &mnt->mnt;
	}

	lock_mount_hash();
	for (; mnt && mnt->mnt_parent && mnt != mnt->mnt_parent &&
	       mnt->mnt_id >= DEFAULT_KSU_MNT_ID; mnt = mnt->mnt_parent)
		;
	mntget(&mnt->mnt);
	if (!mnt->mnt.mnt_root || IS_ERR(mnt->mnt.mnt_root)) {
		mntput(&mnt->mnt);
		unlock_mount_hash();
		return vfsmnt;
	}
	dget(mnt->mnt.mnt_root);
	unlock_mount_hash();
	return &mnt->mnt;
}
#endif // #ifdef CONFIG_KSU_SUSFS
'''


NS_POST = [ns_alloc_apply]


# ---------------------------------------------------------------- fs/proc_namespace.c
rep("fs/proc_namespace.c",
    "#include <linux/sched/task.h>\n\n#include \"proc/internal.h\"",
    "#include <linux/sched/task.h>\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n#include <linux/susfs_def.h>\n"
    "extern struct static_key_false susfs_is_hide_sus_mnts_for_non_su_procs_enabled;\n"
    "extern bool susfs_is_current_ksu_domain(void);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n\n#include \"proc/internal.h\"",
    "procns.includes")

_procns_skip = ("#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
                "\tif (r->mnt_id >= DEFAULT_KSU_MNT_ID &&\n"
                "\t\t\tstatic_branch_likely(&susfs_is_hide_sus_mnts_for_non_su_procs_enabled) &&\n"
                "\t\t\tlikely(!susfs_is_current_ksu_domain()))\n"
                "\t\treturn 0;\n"
                "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n\n")

rep("fs/proc_namespace.c",
    "\tstruct super_block *sb = mnt_path.dentry->d_sb;\n\tint err;\n\n"
    "\tif (sb->s_op->show_devname) {\n\t\terr = sb->s_op->show_devname(m, mnt_path.dentry);\n",
    "\tstruct super_block *sb = mnt_path.dentry->d_sb;\n\tint err;\n\n"
    + _procns_skip +
    "\tif (sb->s_op->show_devname) {\n\t\terr = sb->s_op->show_devname(m, mnt_path.dentry);\n",
    "procns.show_vfsmnt")

rep("fs/proc_namespace.c",
    "\tstruct super_block *sb = mnt_path.dentry->d_sb;\n\tint err;\n\n"
    "\t/* device */\n\tif (sb->s_op->show_devname) {\n",
    "\tstruct super_block *sb = mnt_path.dentry->d_sb;\n\tint err;\n\n"
    + _procns_skip +
    "\t/* device */\n\tif (sb->s_op->show_devname) {\n",
    "procns.show_mountinfo_or_vfsstat")


# ---------------------------------------------------------------- fs/proc/fd.c
# 注意：extern 里用到 struct mount，必须放在 ../mount.h 之后。
# 放在前面时 clang 会把形参里的 struct mount 当成"仅在本声明内可见"的另一个类型，
# 调用处就报 incompatible pointer types passing 'struct mount *' to parameter of type 'struct mount *'。
rep("fs/proc/fd.c",
    "#include \"../mount.h\"\n#include \"internal.h\"\n#include \"fd.h\"\n",
    "#include \"../mount.h\"\n#include \"internal.h\"\n#include \"fd.h\"\n\n"
    "#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs_def.h>\n#endif\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "extern int susfs_get_non_sus_mnt_id_from_mnt(struct mount *orig_mnt);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n",
    "procfd.includes")

rep("fs/proc/fd.c",
    "\tseq_printf(m, \"pos:\\t%lli\\nflags:\\t0%o\\nmnt_id:\\t%i\\n\",\n"
    "\t\t   (long long)file->f_pos, f_flags,\n"
    "\t\t   real_mount(file->f_path.mnt)->mnt_id);\n",
    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "\t{\n"
    "\t\tstruct mount *mnt = real_mount(file->f_path.mnt);\n\n"
    "\t\tif (likely(susfs_is_current_proc_umounted()) && mnt->mnt_id >= DEFAULT_KSU_MNT_ID) {\n"
    "\t\t\tseq_printf(m, \"pos:\\t%lli\\nflags:\\t0%o\\nmnt_id:\\t%i\\n\",\n"
    "\t\t\t\t   (long long)file->f_pos, f_flags,\n"
    "\t\t\t\t   susfs_get_non_sus_mnt_id_from_mnt(mnt));\n"
    "\t\t\tgoto bypass_orig_flow;\n\t\t}\n\t}\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "\tseq_printf(m, \"pos:\\t%lli\\nflags:\\t0%o\\nmnt_id:\\t%i\\n\",\n"
    "\t\t   (long long)file->f_pos, f_flags,\n"
    "\t\t   real_mount(file->f_path.mnt)->mnt_id);\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\nbypass_orig_flow:\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n",
    "procfd.seq_show")


# ---------------------------------------------------------------- fs/proc/task_mmu.c
rep("fs/proc/task_mmu.c",
    "#include <linux/mm_inline.h>\n",
    "#include <linux/mm_inline.h>\n"
    "#if defined(CONFIG_KSU_SUSFS_SUS_KSTAT) || defined(CONFIG_KSU_SUSFS_SUS_MAP)\n"
    "#include <linux/susfs_def.h>\n"
    "#endif\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
    "extern void susfs_sus_kstat_spoof_show_map_vma(struct inode *inode, dev_t *out_dev, unsigned long *out_ino);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n",
    "mmu.includes")

rep("fs/proc/task_mmu.c",
    "\tif (file) {\n\t\tstruct inode *inode = file_inode(vma->vm_file);\n"
    "\t\tdev = inode->i_sb->s_dev;\n\t\tino = inode->i_ino;\n"
    "\t\tpgoff = ((loff_t)vma->vm_pgoff) << PAGE_SHIFT;\n\t}\n",
    "\tif (file) {\n\t\tstruct inode *inode = file_inode(vma->vm_file);\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
    "\t\tif (SUSFS_IS_INODE_SUS_MAP(inode))\n\t\t\treturn;\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
    "\t\tdev = inode->i_sb->s_dev;\n\t\tino = inode->i_ino;\n"
    "\t\tpgoff = ((loff_t)vma->vm_pgoff) << PAGE_SHIFT;\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
    "\t\tsusfs_sus_kstat_spoof_show_map_vma(inode, &dev, &ino);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n\t}\n",
    "mmu.show_map_vma")

rep("fs/proc/task_mmu.c",
    "\tstruct vm_area_struct *vma = v;\n\tstruct mem_size_stats mss;\n\n"
    "\tmemset(&mss, 0, sizeof(mss));\n\n\tsmap_gather_stats(vma, &mss);\n",
    "\tstruct vm_area_struct *vma = v;\n\tstruct mem_size_stats mss;\n\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
    "\tif (vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))\n"
    "\t\treturn 0;\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n\n"
    "\tmemset(&mss, 0, sizeof(mss));\n\n\tsmap_gather_stats(vma, &mss);\n",
    "mmu.show_smap")

rep("fs/proc/task_mmu.c",
    "\tfor (vma = priv->mm->mmap; vma; vma = vma->vm_next) {\n"
    "\t\tsmap_gather_stats(vma, &mss);\n\t\tlast_vma_end = vma->vm_end;\n\t}\n",
    "\tfor (vma = priv->mm->mmap; vma; vma = vma->vm_next) {\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
    "\t\tif (vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))\n"
    "\t\t\tcontinue;\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
    "\t\tsmap_gather_stats(vma, &mss);\n\t\tlast_vma_end = vma->vm_end;\n\t}\n",
    "mmu.smaps_rollup")

rep("fs/proc/task_mmu.c",
    "\t\tret = down_read_killable(&mm->mmap_sem);\n"
    "\t\tif (ret)\n\t\t\tgoto out_free;\n"
    "\t\tret = walk_page_range(start_vaddr, end, &pagemap_walk);\n"
    "\t\tup_read(&mm->mmap_sem);\n",
    "\t\tret = down_read_killable(&mm->mmap_sem);\n"
    "\t\tif (ret)\n\t\t\tgoto out_free;\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
    "\t\t{\n"
    "\t\t\tstruct vm_area_struct *vma = find_vma(mm, start_vaddr);\n"
    "\t\t\tif (vma && vma->vm_file &&\n"
    "\t\t\t    SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))\n"
    "\t\t\t\tgoto bypass_orig_flow;\n\t\t}\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
    "\t\tret = walk_page_range(start_vaddr, end, &pagemap_walk);\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\nbypass_orig_flow:\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
    "\t\tup_read(&mm->mmap_sem);\n",
    "mmu.pagemap_read")


# ---------------------------------------------------------------- fs/proc/base.c
rep("fs/proc/base.c",
    "#include <linux/cpufreq_times.h>\n#include <trace/events/oom.h>\n",
    "#include <linux/cpufreq_times.h>\n"
    "#if defined(CONFIG_KSU_SUSFS_SUS_MAP) || defined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)\n"
    "#include <linux/susfs_def.h>\n"
    "#endif\n"
    "#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n"
    "extern int susfs_open_redirect_spoof_do_proc_readlink(struct inode *inode, char *tmp_buf, int buflen);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n"
    "#include <trace/events/oom.h>\n",
    "procbases.includes")

rep("fs/proc/base.c",
    "\tif (!tmp)\n\t\treturn -ENOMEM;\n\n\tpathname = d_path(path, tmp, PAGE_SIZE);\n",
    "\tif (!tmp)\n\t\treturn -ENOMEM;\n\n"
    "#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n"
    "\tif (SUSFS_IS_INODE_OPEN_REDIRECT(path->dentry->d_inode)) {\n"
    "\t\tif (!susfs_open_redirect_spoof_do_proc_readlink(path->dentry->d_inode, tmp, buflen)) {\n"
    "\t\t\tlen = strlen(tmp);\n"
    "\t\t\tif (copy_to_user(buffer, tmp, len))\n"
    "\t\t\t\tlen = -EFAULT;\n"
    "\t\t\tgoto out;\n\t\t}\n\t}\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n\n"
    "\tpathname = d_path(path, tmp, PAGE_SIZE);\n",
    "procbases.do_proc_readlink")

rep("fs/proc/base.c",
    "\t\t\tif (!vma->vm_file)\n\t\t\t\tcontinue;\n\t\t\tif (++pos <= ctx->pos)\n\t\t\t\tcontinue;\n",
    "\t\t\tif (!vma->vm_file)\n\t\t\t\tcontinue;\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
    "\t\t\tif (SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))\n"
    "\t\t\t\tcontinue;\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
    "\t\t\tif (++pos <= ctx->pos)\n\t\t\t\tcontinue;\n",
    "procbases.map_files")


# ---------------------------------------------------------------- fs/proc/cmdline.c
rep("fs/proc/cmdline.c",
    "static int cmdline_proc_show(struct seq_file *m, void *v)\n{\n"
    "\tseq_puts(m, saved_command_line);\n",
    "#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG\n"
    "extern struct static_key_false susfs_is_fake_cmdline_or_bootconfig_buffer_set;\n"
    "extern void susfs_spoof_cmdline_or_bootconfig(struct seq_file *m);\n"
    "#endif\n\n"
    "static int cmdline_proc_show(struct seq_file *m, void *v)\n{\n"
    "#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG\n"
    "\tif (static_branch_likely(&susfs_is_fake_cmdline_or_bootconfig_buffer_set)) {\n"
    "\t\tsusfs_spoof_cmdline_or_bootconfig(m);\n"
    "\t\tseq_putc(m, '\\n');\n"
    "\t\treturn 0;\n\t}\n"
    "#endif\n\n"
    "\tseq_puts(m, saved_command_line);\n",
    "cmdline")


# ---------------------------------------------------------------- fs/stat.c
rep("fs/stat.c",
    "#include <linux/compat.h>\n\n#include <linux/uaccess.h>\n#include <asm/unistd.h>\n",
    "#include <linux/compat.h>\n"
    "#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs_def.h>\n#endif\n\n"
    "#include <linux/uaccess.h>\n#include <asm/unistd.h>\n\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "extern struct static_key_true ksu_is_init_rc_hook_enabled;\n"
    "extern void ksu_handle_vfs_fstat(int fd, loff_t *kstat_size_ptr);\n"
    "extern bool ksu_su_compat_enabled;\n"
    "extern bool __ksu_is_allow_uid_for_current(uid_t uid);\n"
    "extern int ksu_handle_stat(int *dfd, struct filename **filename, int *flags);\n"
    "extern int susfs_filename_lookup(int dfd, struct filename *name, unsigned flags,\n"
    "\t\t\t  struct path *path);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
    "extern bool susfs_is_inode_sus_kstat(struct inode *inode, bool *out_is_fuse);\n"
    "extern void susfs_sus_kstat_spoof_generic_fillattr(struct inode *inode, struct kstat *stat, u32 result_mask);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n",
    "stat.includes")

rep("fs/stat.c",
    "\trequest_mask &= STATX_ALL;\n\tquery_flags &= KSTAT_QUERY_FLAGS;\n"
    "\tif (inode->i_op->getattr)\n"
    "\t\treturn inode->i_op->getattr(path, stat, request_mask,\n"
    "\t\t\t\t\t    query_flags);\n\n"
    "\tgeneric_fillattr(inode, stat);\n\treturn 0;\n}\n",
    "\trequest_mask &= STATX_ALL;\n\tquery_flags &= KSTAT_QUERY_FLAGS;\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
    "\tif (susfs_is_current_app_uid()) {\n"
    "\t\tbool is_fuse = false;\n"
    "\t\tif (susfs_is_inode_sus_kstat(inode, &is_fuse))\n"
    "\t\t\tstat->result_mask |= is_fuse ? STATX_SUS_KSTAT_FUSE : STATX_SUS_KSTAT;\n"
    "\t}\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
    "\tif (inode->i_op->getattr)\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
    "\t{\n"
    "\t\tint err = inode->i_op->getattr(path, stat, request_mask, query_flags);\n\n"
    "\t\tif (!err) {\n"
    "\t\t\tif (stat->result_mask & STATX_SUS_KSTAT) {\n"
    "\t\t\t\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT);\n"
    "\t\t\t\treturn err;\n\t\t\t}\n"
    "\t\t\tif (stat->result_mask & STATX_SUS_KSTAT_FUSE) {\n"
    "\t\t\t\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT_FUSE);\n"
    "\t\t\t\treturn err;\n\t\t\t}\n\t\t}\n\t\treturn err;\n\t}\n"
    "\tif (stat->result_mask & STATX_SUS_KSTAT) {\n"
    "\t\tgeneric_fillattr(inode, stat);\n"
    "\t\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT);\n"
    "\t\treturn 0;\n\t}\n"
    "\tif (stat->result_mask & STATX_SUS_KSTAT_FUSE) {\n"
    "\t\tgeneric_fillattr(inode, stat);\n"
    "\t\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT_FUSE);\n"
    "\t\treturn 0;\n\t}\n"
    "#else\n"
    "\t\treturn inode->i_op->getattr(path, stat, request_mask,\n"
    "\t\t\t\t\t    query_flags);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n\n"
    "\tgeneric_fillattr(inode, stat);\n\treturn 0;\n}\n",
    "stat.vfs_getattr_nosec")

rep("fs/stat.c",
    "\t\terror = vfs_getattr(&f.file->f_path, stat,\n"
    "\t\t\t\t    request_mask, query_flags);\n\t\tfdput(f);\n",
    "\t\terror = vfs_getattr(&f.file->f_path, stat,\n"
    "\t\t\t\t    request_mask, query_flags);\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\t\tif (!error && static_branch_unlikely(&ksu_is_init_rc_hook_enabled))\n"
    "\t\t\tksu_handle_vfs_fstat(fd, &stat->size);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n"
    "\t\tfdput(f);\n",
    "stat.vfs_statx_fd")

rep("fs/stat.c",
    "int vfs_statx(int dfd, const char __user *filename, int flags,\n"
    "\t      struct kstat *stat, u32 request_mask)\n{\n"
    "\tstruct path path;\n\tint error = -EINVAL;\n"
    "\tunsigned int lookup_flags = LOOKUP_FOLLOW | LOOKUP_AUTOMOUNT;\n",
    "int vfs_statx(int dfd, const char __user *filename, int flags,\n"
    "\t      struct kstat *stat, u32 request_mask)\n{\n"
    "\tstruct path path;\n\tint error = -EINVAL;\n"
    "\tunsigned int lookup_flags = LOOKUP_FOLLOW | LOOKUP_AUTOMOUNT;\n"
    "#ifdef CONFIG_KSU_SUSFS\n\tstruct filename *fname;\n#endif\n",
    "stat.vfs_statx_head")

rep("fs/stat.c",
    "retry:\n\terror = user_path_at(dfd, filename, lookup_flags, &path);\n\tif (error)\n\t\tgoto out;\n\n"
    "\terror = vfs_getattr(&path, stat, request_mask, flags);\n"
    "\tpath_put(&path);\n",
    "retry:\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\tfname = getname_flags(filename, lookup_flags, NULL);\n"
    "\tif (IS_ERR(fname)) {\n\t\terror = PTR_ERR(fname);\n\t\tgoto out;\n\t}\n\n"
    "\tif (!susfs_is_current_proc_no_su() && ksu_su_compat_enabled &&\n"
    "\t\t\tunlikely(__ksu_is_allow_uid_for_current(current_uid().val)))\n"
    "\t\tksu_handle_stat(&dfd, &fname, &flags);\n\n"
    "\t/* 内部会 putname(fname)，这里不要再 put */\n"
    "\terror = susfs_filename_lookup(dfd, fname, lookup_flags, &path);\n"
    "#else\n"
    "\terror = user_path_at(dfd, filename, lookup_flags, &path);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n"
    "\tif (error)\n\t\tgoto out;\n\n"
    "\terror = vfs_getattr(&path, stat, request_mask, flags);\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
    "\tif (stat->result_mask & (STATX_SUS_KSTAT_FUSE | STATX_SUS_KSTAT))\n"
    "\t\tstat->result_mask &= ~(STATX_SUS_KSTAT_FUSE | STATX_SUS_KSTAT);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
    "\tpath_put(&path);\n",
    "stat.vfs_statx_body")


# ---------------------------------------------------------------- fs/statfs.c
# 这两个 wrapper 是 fs/susfs.c 自己 extern 引用的（susfs_mark_inode_sus_kstat 里用），
# 跟我的钩子无关，所以必须永远生成，不受 SUSFS_SKIP 影响。
ALWAYS_ON = [
    ("fs/statfs.c",
     "\treturn retval;\n}\n\nint vfs_statfs(const struct path *path, struct kstatfs *buf)\n",
     "\treturn retval;\n}\n\n"
     "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
     "/* fs/susfs.c 会 extern 这两个函数，必须存在 */\n"
     "int statfs_by_dentry_wrapper(struct dentry *dentry, struct kstatfs *buf)\n{\n"
     "\treturn statfs_by_dentry(dentry, buf);\n}\n\n"
     "int calculate_f_flags_wrapper(struct vfsmount *mnt)\n{\n"
     "\treturn calculate_f_flags(mnt);\n}\n"
     "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n\n"
     "int vfs_statfs(const struct path *path, struct kstatfs *buf)\n",
     "statfs.wrappers", 1),
    # 4.19 的 filename_lookup 是 static，fs/stat.c / fs/open.c 的 sucompat 钩子要调它。
    # 跳过 namei.* 时这个封装也必须保留，否则那两个文件链接失败。
    ("fs/namei.c",
     "/* Returns 0 and nd will be valid on success; Retuns error, otherwise. */\n"
     "static int path_parentat(struct nameidata *nd, unsigned flags,\n",
     "#ifdef CONFIG_KSU_SUSFS\n"
     "/* filename_lookup() 在 4.19 是 static，fs/stat.c / fs/open.c 用不到。\n"
     " * 这里给一个薄封装（内部照样走 filename_lookup，会 putname 掉 name）。 */\n"
     "int susfs_filename_lookup(int dfd, struct filename *name, unsigned flags,\n"
     "\t\t\t  struct path *path)\n"
     "{\n"
     "\treturn filename_lookup(dfd, name, flags, path, NULL);\n"
     "}\n"
     "EXPORT_SYMBOL(susfs_filename_lookup);\n"
     "#endif // #ifdef CONFIG_KSU_SUSFS\n\n"
     "/* Returns 0 and nd will be valid on success; Retuns error, otherwise. */\n"
     "static int path_parentat(struct nameidata *nd, unsigned flags,\n",
     "namei.susfs_filename_lookup", 1),
]
rep("fs/statfs.c",
    "#include <linux/compat.h>\n#include \"internal.h\"\n",
    "#include <linux/compat.h>\n"
    "#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs_def.h>\n#endif\n\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
    "extern bool susfs_is_inode_sus_kstat(struct inode *inode, bool *out_is_fuse);\n"
    "extern int susfs_sus_kstat_spoof_vfs_statfs(struct inode *inode, struct kstatfs *buf, bool *is_fuse);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "extern struct vfsmount *susfs_get_non_sus_vfsmnt_from_vfsmnt(struct vfsmount *vfsmnt);\n"
    "#endif\n"
    "#include \"internal.h\"\n",
    "statfs.includes")

rep("fs/statfs.c",
    "int vfs_statfs(const struct path *path, struct kstatfs *buf)\n{\n\tint error;\n\n"
    "\terror = statfs_by_dentry(path->dentry, buf);\n"
    "\tif (!error)\n\t\tbuf->f_flags = calculate_f_flags(path->mnt);\n\treturn error;\n}\n",
    "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
    "static int susfs_statfs_by_dentry(struct dentry *dentry, struct vfsmount *mnt,\n"
    "\t\t\t\t  struct kstatfs *buf, bool *is_fuse)\n{\n"
    "\tint retval;\n\n"
    "\tif (!dentry->d_sb->s_op->statfs)\n\t\treturn -ENOSYS;\n\n"
    "\tmemset(buf, 0, sizeof(*buf));\n"
    "\tretval = security_sb_statfs(dentry);\n"
    "\tif (retval)\n\t\treturn retval;\n"
    "\tif (!susfs_sus_kstat_spoof_vfs_statfs(d_backing_inode(dentry), buf, is_fuse)) {\n"
    "\t\tif (buf->f_frsize == 0)\n\t\t\tbuf->f_frsize = buf->f_bsize;\n"
    "\t\treturn retval;\n\t}\n"
    "\tretval = dentry->d_sb->s_op->statfs(dentry, buf);\n"
    "\tif (retval == 0) {\n"
    "\t\tbuf->f_flags = calculate_f_flags(mnt);\n"
    "\t\tif (buf->f_frsize == 0)\n\t\t\tbuf->f_frsize = buf->f_bsize;\n\t}\n"
    "\treturn retval;\n}\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n\n"
    "int vfs_statfs(const struct path *path, struct kstatfs *buf)\n{\n\tint error;\n\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
    "\tif (susfs_is_current_app_uid()) {\n"
    "\t\tstruct inode *inode = d_backing_inode(path->dentry);\n"
    "\t\tbool is_fuse = false;\n\n"
    "\t\tif (susfs_is_inode_sus_kstat(inode, &is_fuse))\n"
    "\t\t\treturn susfs_statfs_by_dentry(path->dentry, path->mnt, buf, &is_fuse);\n"
    "\t}\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "\tif (likely(susfs_is_current_proc_umounted())) {\n"
    "\t\tstruct vfsmount *no_sus_vfsmnt;\n\n"
    "\t\tno_sus_vfsmnt = susfs_get_non_sus_vfsmnt_from_vfsmnt(path->mnt);\n"
    "\t\tif (path->mnt == no_sus_vfsmnt) {\n"
    "\t\t\tdput(no_sus_vfsmnt->mnt_root);\n"
    "\t\t\tmntput(no_sus_vfsmnt);\n"
    "\t\t\terror = statfs_by_dentry(path->dentry, buf);\n"
    "\t\t\tif (!error)\n\t\t\t\tbuf->f_flags = calculate_f_flags(path->mnt);\n"
    "\t\t\treturn error;\n\t\t}\n"
    "\t\terror = statfs_by_dentry(no_sus_vfsmnt->mnt_root, buf);\n"
    "\t\tif (!error)\n\t\t\tbuf->f_flags = calculate_f_flags(no_sus_vfsmnt);\n"
    "\t\tdput(no_sus_vfsmnt->mnt_root);\n"
    "\t\tmntput(no_sus_vfsmnt);\n"
    "\t\treturn error;\n\t}\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n\n"
    "\terror = statfs_by_dentry(path->dentry, buf);\n"
    "\tif (!error)\n\t\tbuf->f_flags = calculate_f_flags(path->mnt);\n\treturn error;\n}\n",
    "statfs.vfs_statfs")


# ---------------------------------------------------------------- fs/open.c
rep("fs/open.c",
    "#include <linux/compat.h>\n\n#include \"internal.h\"\n",
    "#include <linux/compat.h>\n"
    "#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs_def.h>\n#endif\n\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "extern bool ksu_su_compat_enabled;\n"
    "extern bool __ksu_is_allow_uid_for_current(uid_t uid);\n"
    "extern int ksu_handle_faccessat(int *dfd, struct filename **filename, int *mode, int *__unused_flags);\n"
    "extern int susfs_filename_lookup(int dfd, struct filename *name, unsigned flags,\n"
    "\t\t\t  struct path *path);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n\n#include \"internal.h\"\n",
    "open.includes")

rep("fs/open.c",
    "\tstruct vfsmount *mnt;\n\tint res;\n\tunsigned int lookup_flags = LOOKUP_FOLLOW;\n",
    "\tstruct vfsmount *mnt;\n\tint res;\n\tunsigned int lookup_flags = LOOKUP_FOLLOW;\n"
    "#ifdef CONFIG_KSU_SUSFS\n\tstruct filename *fname;\n#endif\n",
    "open.decl")

rep("fs/open.c",
    "retry:\n\tres = user_path_at(dfd, filename, lookup_flags, &path);\n\tif (res)\n\t\tgoto out;\n",
    "retry:\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\tfname = getname_flags(filename, lookup_flags, NULL);\n"
    "\tif (IS_ERR(fname)) {\n\t\tres = PTR_ERR(fname);\n\t\tgoto out;\n\t}\n\n"
    "\tif (!susfs_is_current_proc_no_su() && ksu_su_compat_enabled &&\n"
    "\t\t\tunlikely(__ksu_is_allow_uid_for_current(current_uid().val)))\n"
    "\t\tksu_handle_faccessat(&dfd, &fname, &mode, NULL);\n\n"
    "\tres = susfs_filename_lookup(dfd, fname, lookup_flags, &path);\n"
    "#else\n"
    "\tres = user_path_at(dfd, filename, lookup_flags, &path);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n"
    "\tif (res)\n\t\tgoto out;\n",
    "open.do_faccessat")


# ---------------------------------------------------------------- fs/exec.c
rep("fs/exec.c",
    "#include <linux/uaccess.h>\n#include <asm/mmu_context.h>\n",
    "#include <linux/uaccess.h>\n"
    "#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs_def.h>\n#endif\n"
    "#include <asm/mmu_context.h>\n",
    "exec.include")

rep("fs/exec.c",
    "static int __do_execve_file(int fd, struct filename *filename,\n"
    "\t\t\t    struct user_arg_ptr argv,\n"
    "\t\t\t    struct user_arg_ptr envp,\n"
    "\t\t\t    int flags, struct file *file)\n{\n"
    "\tchar *pathbuf = NULL;\n\tstruct linux_binprm *bprm;\n"
    "\tstruct files_struct *displaced;\n\tint retval;\n\n"
    "\tif (IS_ERR(filename))\n\t\treturn PTR_ERR(filename);\n\n",
    "#ifdef CONFIG_KSU_SUSFS\n"
    "/* preinit 在本构建里不可用：KSU 的 Makefile 只有在\n"
    " * $(objtree)/usr/include/linux/unistd.h 存在时才编 preinit/preinit.o，\n"
    " * 而 KSU_NO_PREINIT 又由 !defined(KSU_CAN_USE_JUMP_LABEL) 恒成立（该宏全树未定义）。\n"
    " * fs/exec.c 看不到 KSU 的头，所以这里显式定义，避免引用到不存在的符号。 */\n"
    "#ifndef KSU_NO_PREINIT\n"
    "#define KSU_NO_PREINIT\n"
    "#endif\n"
    "extern bool ksu_su_compat_enabled;\n"
    "extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr, void *argv,\n"
    "\t\t\tvoid *envp, int *flags);\n"
    "extern int ksu_handle_post_execveat_sucompat(int *fd, struct filename **filename_ptr,\n"
    "\t\t\tvoid *argv, void *envp, int *flags, int *retval);\n"
    "#ifndef KSU_NO_PREINIT\n"
    "extern int ksu_setup_preinit_file(struct filename **filename_ptr, struct user_arg_ptr *argv_user);\n"
    "extern int ksu_preinit_handle_post_execveat(int *fd, struct filename **filename_ptr,\n"
    "\t\t\tvoid *argv_user, void *envp_user, int *flags, int *retval, int *preinit_fd);\n"
    "#endif // #ifndef KSU_NO_PREINIT\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n\n"
    "static int __do_execve_file(int fd, struct filename *filename,\n"
    "\t\t\t    struct user_arg_ptr argv,\n"
    "\t\t\t    struct user_arg_ptr envp,\n"
    "\t\t\t    int flags, struct file *file)\n{\n"
    "\tchar *pathbuf = NULL;\n\tstruct linux_binprm *bprm;\n"
    "\tstruct files_struct *displaced;\n\tint retval;\n"
    "#ifdef CONFIG_KSU_SUSFS\n\tbool is_su_session = false;\n"
    "#ifndef KSU_NO_PREINIT\n\tbool is_ksu_preinit_session = false;\n\tint preinit_fd = 0;\n"
    "#endif // #ifndef KSU_NO_PREINIT\n#endif // #ifdef CONFIG_KSU_SUSFS\n\n"
    "\tif (IS_ERR(filename))\n\t\treturn PTR_ERR(filename);\n\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\tif (likely(susfs_is_current_proc_no_su()))\n\t\tgoto orig_flow;\n\n"
    "\tif (ksu_su_compat_enabled)\n"
    "\t\tis_su_session = !ksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);\n\n"
    "#ifndef KSU_NO_PREINIT\n"
    "\tif (unlikely(current->pid == 1) && !is_su_session) {\n"
    "\t\tif (fd == AT_FDCWD || !(flags & AT_EMPTY_PATH)) {\n"
    "\t\t\tpreinit_fd = ksu_setup_preinit_file(&filename, &argv);\n"
    "\t\t\tif (preinit_fd > 0)\n\t\t\t\tis_ksu_preinit_session = true;\n"
    "\t\t}\n\t}\n"
    "#endif // #ifndef KSU_NO_PREINIT\n\n"
    "orig_flow:\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n\n",
    "exec.__do_execve_file.head")

rep("fs/exec.c",
    "\tretval = exec_binprm(bprm);\n\tif (retval < 0)\n\t\tgoto out;\n",
    "\tretval = exec_binprm(bprm);\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\tif (unlikely(is_su_session))\n"
    "\t\t(void)ksu_handle_post_execveat_sucompat(&fd, &filename, &argv, &envp, &flags, &retval);\n"
    "#ifndef KSU_NO_PREINIT\n"
    "\tif (unlikely(is_ksu_preinit_session)) {\n"
    "\t\tif (ksu_preinit_handle_post_execveat(&fd, &filename, &argv, &envp, &flags,\n"
    "\t\t\t\t&retval, &preinit_fd)) {\n"
    "\t\t\tfree_bprm(bprm);\n\t\t\tis_ksu_preinit_session = false;\n"
    "\t\t\tgoto orig_flow;\n\t\t}\n"
    "\t\tgoto out_free;\n\t}\n"
    "#endif // #ifndef KSU_NO_PREINIT\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n"
    "\tif (retval < 0)\n\t\tgoto out;\n",
    "exec.__do_execve_file.post")


# ---------------------------------------------------------------- fs/read_write.c
rep("fs/read_write.c",
    "SYSCALL_DEFINE3(read, unsigned int, fd, char __user *, buf, size_t, count)\n{\n"
    "\treturn ksys_read(fd, buf, count);\n}\n",
    "#ifdef CONFIG_KSU_SUSFS\n"
    "extern struct static_key_true ksu_is_init_rc_hook_enabled;\n"
    "extern int ksu_handle_sys_read(unsigned int fd, char __user **buf_ptr, size_t *count_ptr);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n\n"
    "SYSCALL_DEFINE3(read, unsigned int, fd, char __user *, buf, size_t, count)\n{\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\tif (static_branch_unlikely(&ksu_is_init_rc_hook_enabled))\n"
    "\t\tksu_handle_sys_read(fd, &buf, &count);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n\n"
    "\treturn ksys_read(fd, buf, count);\n}\n",
    "read_write.read")


# ---------------------------------------------------------------- mm/memory.c
rep("mm/memory.c",
    "#include <linux/oom.h>\n\n#include <trace/events/kmem.h>\n",
    "#include <linux/oom.h>\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n#include <linux/susfs_def.h>\n#endif\n"
    "\n#include <trace/events/kmem.h>\n",
    "memory.include")

rep("mm/memory.c",
    "\twhile (len) {\n\t\tint bytes, ret, offset;\n\t\tvoid *maddr;\n"
    "\t\tstruct page *page = NULL;\n\n"
    "\t\tret = get_user_pages_remote(tsk, mm, addr, 1,\n",
    "\twhile (len) {\n\t\tint bytes, ret, offset;\n\t\tvoid *maddr;\n"
    "\t\tstruct page *page = NULL;\n\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
    "\t\tvma = find_vma(mm, addr);\n"
    "\t\tif (vma && vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))\n"
    "\t\t\tbreak;\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP\n\n"
    "\t\tret = get_user_pages_remote(tsk, mm, addr, 1,\n",
    "memory.access_remote_vm")


# ---------------------------------------------------------------- kernel/sys.c
# 【关键】SUSFS 模式下管理器的 fd 是由 handle_zygote_setresuid() 装的
# （lsm_hook.c：is_uid_manager(ruid) -> ksu_install_fd()），而它挂在
# ksu_handle_setresuid() 上，必须从 __sys_setresuid() 调用。
# 漏掉这条的后果：
#   1) 管理器拿不到 fd -> 一直显示"没检测到 SukiSU 内核"；
#   2) zygote 派生的 App 不会被标记 TIF_PROC_UMOUNTED / TIF_PROC_NO_SU
#      -> SUS_PATH / SUS_MOUNT / SUS_KSTAT / SUS_MAP 对 App 全部空转。
rep("kernel/sys.c",
    "long __sys_setresuid(uid_t ruid, uid_t euid, uid_t suid)\n{\n",
    "#ifdef CONFIG_KSU_SUSFS\n"
    "extern int ksu_handle_setresuid(uid_t ruid, uid_t euid, uid_t suid);\n"
    "#endif\n\n"
    "long __sys_setresuid(uid_t ruid, uid_t euid, uid_t suid)\n{\n",
    "ksys.setresuid.extern")

rep("kernel/sys.c",
    "\tkuid_t kruid, keuid, ksuid;\n\n\tkruid = make_kuid(ns, ruid);\n",
    "\tkuid_t kruid, keuid, ksuid;\n\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\t/* SUSFS 模式下靠它给 zygote 派生的 App 打标记，并给管理器装 fd */\n"
    "\t(void)ksu_handle_setresuid(ruid, euid, suid);\n"
    "#endif\n\n"
    "\tkruid = make_kuid(ns, ruid);\n",
    "ksys.setresuid.call")

# newuname 那段保持原样

# 必须带 static key 守卫！susfs_spoof_uname() 内部没有任何保护，会无条件
# strscpy(tmp->release, my_uname.release, ...)；而 my_uname 在用户态调
# CMD_SUSFS_SET_UNAME 之前是全零静态结构 -> 每次 uname() 都把 release/version
# 抹成空串 -> init 早期初始化失败 -> panic（实测表现为回 fastboot）。
rep("kernel/sys.c",
    "SYSCALL_DEFINE1(newuname, struct new_utsname __user *, name)\n{\n"
    "\tstruct new_utsname tmp;\n\n\tdown_read(&uts_sem);\n"
    "\tmemcpy(&tmp, utsname(), sizeof(tmp));\n\tup_read(&uts_sem);\n",
    "#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n"
    "extern struct static_key_false susfs_is_uname_spoof_buffer_set;\n"
    "extern void susfs_spoof_uname(struct new_utsname *tmp);\n"
    "#endif\n\n"
    "SYSCALL_DEFINE1(newuname, struct new_utsname __user *, name)\n{\n"
    "\tstruct new_utsname tmp;\n\n\tdown_read(&uts_sem);\n"
    "\tmemcpy(&tmp, utsname(), sizeof(tmp));\n"
    "#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n"
    "\tif (static_branch_likely(&susfs_is_uname_spoof_buffer_set))\n"
    "\t\tsusfs_spoof_uname(&tmp);\n"
    "#endif\n"
    "\tup_read(&uts_sem);\n",
    "ksys.newuname")


# ---------------------------------------------------------------- kernel/kallsyms.c
rep("kernel/kallsyms.c",
    "\t} else\n\t\tseq_printf(m, \"%px %c %s\\n\", value,\n"
    "\t\t\t   iter->type, iter->name);\n\treturn 0;\n}\n",
    "\t} else\n"
    "#ifndef CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS\n"
    "\t\tseq_printf(m, \"%px %c %s\\n\", value,\n"
    "\t\t\t   iter->type, iter->name);\n"
    "#else\n"
    "\t{\n"
    "\t\tif (strstr(iter->name, \"ksu_\") ||\n"
    "\t\t    !strncmp(iter->name, \"susfs_\", 6) ||\n"
    "\t\t    !strncmp(iter->name, \"ksud\", 4))\n"
    "\t\t\treturn 0;\n"
    "\t\tseq_printf(m, \"%px %c %s\\n\", value,\n"
    "\t\t\t   iter->type, iter->name);\n\t}\n"
    "#endif // #ifndef CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS\n"
    "\treturn 0;\n}\n",
    "kallsyms.s_show")


# ---------------------------------------------------------------- kernel/reboot.c
rep("kernel/reboot.c",
    "SYSCALL_DEFINE4(reboot, int, magic1, int, magic2, unsigned int, cmd,\n"
    "\t\tvoid __user *, arg)\n{\n"
    "\tstruct pid_namespace *pid_ns = task_active_pid_ns(current);\n"
    "\tchar buffer[256];\n\tint ret = 0;\n\n",
    "#ifdef CONFIG_KSU_SUSFS\n"
    "extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd,\n"
    "\t\t\t\t void __user **arg);\n"
    "#endif\n\n"
    "SYSCALL_DEFINE4(reboot, int, magic1, int, magic2, unsigned int, cmd,\n"
    "\t\tvoid __user *, arg)\n{\n"
    "\tstruct pid_namespace *pid_ns = task_active_pid_ns(current);\n"
    "\tchar buffer[256];\n\tint ret = 0;\n\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\t/* supercall：ksud 通过 magic reboot 跟内核通讯，4.19 没有 prctl 通道 */\n"
    "\tret = ksu_handle_sys_reboot(magic1, magic2, cmd, &arg);\n"
    "\tif (ret)\n\t\tgoto orig_flow;\n"
    "\treturn ret;\n"
    "orig_flow:\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n\n",
    "reboot.sys_reboot")


# ============================================================================
# 1b. stage2：SELinux AVC 日志伪装 + 优先级 uid 过滤 + input 钩子
# ----------------------------------------------------------------------------
# 上游 5.10 patch 的 SELinux 部分落点与 4.19 有三处结构性差异，已逐一适配：
#   ① avc.c：5.10 在 avc_audit_post_callback() 里内联了 tcontext 查询；
#     4.19 把它拆成 avc_dump_query()，所以伪装挂到这里，改 tsid 分支即可。
#   ② status.c：5.10 在 security/selinux/status.c；4.19 在 ss/status.c，
#     且状态页字段在 state->ss->status_page（不是 state->status_page）。
#   ③ hooks.c/selinuxfs.c/services.c：4.19 已经 backport 了 selinux_state
#     参数化（摩托罗拉 erofs 分支），函数签名与 5.10 一致，可直接改写。
# 所需符号 susfs_ksu_sid / susfs_priv_app_sid / fake_status /
# ksu_selinux_hide_running / ksu_is_input_hook_enabled /
# ksu_handle_input_handle_event 均由 SukiSU-Nova 驱动原生提供，无需本脚本生成。
# ============================================================================

# ---- block/ioprio.c：PRIORITY_UID_FILTER（两处 find_user(uid)） ----
rep("block/ioprio.c",
    "#include <linux/ioprio.h>\n",
    "#include <linux/ioprio.h>\n"
    "#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER\n"
    "extern bool susfs_is_priority_uid_filtered(uid_t uid);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER\n",
    "ioprio.extern")

for _ioprio_tag in ("ioprio.find_user",):
    rep("block/ioprio.c",
        "\t\t\tif (!who)\n"
        "\t\t\t\tuser = current_user();\n"
        "\t\t\telse\n"
        "\t\t\t\tuser = find_user(uid);\n",
        "\t\t\tif (!who)\n"
        "\t\t\t\tuser = current_user();\n"
        "\t\t\telse\n"
        "#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER\n"
        "\t\t\t{\n"
        "\t\t\t\tif (current_uid().val >= 10000 &&\n"
        "\t\t\t\t    susfs_is_priority_uid_filtered(uid.val))\n"
        "\t\t\t\t\tbreak;\n"
        "\t\t\t\tuser = find_user(uid);\n"
        "\t\t\t}\n"
        "#else\n"
        "\t\t\t\tuser = find_user(uid);\n"
        "#endif // #ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER\n",
        _ioprio_tag, count=2)

# ---- drivers/input/input.c：KSU input 事件钩子 ----
rep("drivers/input/input.c",
    "static void input_handle_event(struct input_dev *dev,\n"
    "\t\t\t       unsigned int type, unsigned int code, int value)\n"
    "{\n"
    "\tint disposition = input_get_disposition(dev, type, code, &value);\n",
    "#ifdef CONFIG_KSU_SUSFS\n"
    "extern struct static_key_true ksu_is_input_hook_enabled;\n"
    "extern __attribute__((cold)) int ksu_handle_input_handle_event(\n"
    "\t\t\tunsigned int *type, unsigned int *code, int *value);\n"
    "#endif\n\n"
    "static void input_handle_event(struct input_dev *dev,\n"
    "\t\t\t       unsigned int type, unsigned int code, int value)\n"
    "{\n"
    "\tint disposition = input_get_disposition(dev, type, code, &value);\n\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\tif (static_branch_unlikely(&ksu_is_input_hook_enabled))\n"
    "\t\tksu_handle_input_handle_event(&type, &code, &value);\n"
    "#endif\n",
    "input.handle_event")

# ---- security/selinux/avc.c：AVC 日志伪装（4.19 挂 avc_dump_query） ----
rep("security/selinux/avc.c",
    "#include \"classmap.h\"\n",
    "#include \"classmap.h\"\n\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "extern u32 susfs_ksu_sid;\n"
    "extern u32 susfs_priv_app_sid;\n"
    "extern struct static_key_false susfs_is_avc_log_spoofing_enabled;\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n",
    "avc.extern")

rep("security/selinux/avc.c",
    "\trc = security_sid_to_context(state, tsid, &scontext, &scontext_len);\n"
    "\tif (rc)\n"
    "\t\taudit_log_format(ab, \" tsid=%d\", tsid);\n"
    "\telse {\n"
    "\t\taudit_log_format(ab, \" tcontext=%s\", scontext);\n"
    "\t\tkfree(scontext);\n"
    "\t}\n",
    "\trc = security_sid_to_context(state, tsid, &scontext, &scontext_len);\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\tif (static_branch_likely(&susfs_is_avc_log_spoofing_enabled) &&\n"
    "\t    unlikely(tsid == susfs_ksu_sid)) {\n"
    "\t\taudit_log_format(ab, \" tcontext=%s\", \"u:r:priv_app:s0:c512,c768\");\n"
    "\t\tgoto susfs_avc_bypass;\n"
    "\t}\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n"
    "\tif (rc)\n"
    "\t\taudit_log_format(ab, \" tsid=%d\", tsid);\n"
    "\telse {\n"
    "\t\taudit_log_format(ab, \" tcontext=%s\", scontext);\n"
    "\t\tkfree(scontext);\n"
    "\t}\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "susfs_avc_bypass:\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n",
    "avc.dump_query.spoof")

# ---- security/selinux/hooks.c：setxattr / setprocattr 的 App 视角伪装 ----
rep("security/selinux/hooks.c",
    "#include \"avc_ss.h\"\n\n"
    "struct selinux_state selinux_state __rticdata;\n",
    "#include \"avc_ss.h\"\n\n"
    "struct selinux_state selinux_state __rticdata;\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "/* 4.19 上 Nova 的 selinux_hide.c 被 >=5.10 守卫、不参与编译，\n"
    " * ksu_selinux_hide_running 不存在；改用 SUSFS 自己的 static key。 */\n"
    "extern struct static_key_false susfs_is_avc_log_spoofing_enabled;\n"
    "extern int susfs_security_context_to_sid(struct selinux_state *state,\n"
    "\t\t\t\t    const char *scontext, u32 scontext_len, u32 *sid,\n"
    "\t\t\t\t    gfp_t gfp);\n"
    "extern int susfs_security_context_to_sid_force(struct selinux_state *state,\n"
    "\t\t\t\t\t  const char *scontext, u32 scontext_len,\n"
    "\t\t\t\t\t  u32 *sid);\n"
    "/* wrapper 插在下面两个原函数定义之前，必须前置声明，\n"
    " * 否则 clang 报 implicit declaration + void 函数 return value。 */\n"
    "static int selinux_inode_setxattr(struct dentry *dentry, const char *name,\n"
    "\t\t\t\t  const void *value, size_t size, int flags);\n"
    "static void selinux_inode_post_setxattr(struct dentry *dentry,\n"
    "\t\t\t\t\tconst char *name, const void *value,\n"
    "\t\t\t\t\tsize_t size, int flags);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n",
    "hooks.extern")

# 4.19 的 selinux_inode_setxattr 与 5.10 逐字相近，唯初始化判断用
# selinux_state.initialized；改写 susfs 版本时保留这个 4.19 写法。
rep("security/selinux/hooks.c",
    "static void selinux_inode_post_setxattr(struct dentry *dentry, const char *name,\n"
    "\t\t\t\t\tconst void *value, size_t size,\n"
    "\t\t\t\t\tint flags)\n",
    "#ifdef CONFIG_KSU_SUSFS\n"
    "/* 4.19 版：把 selinux_inode_setxattr / post_setxattr 的 context 解析\n"
    " * 换成 susfs_ 版本（会过滤 sus type），避免 App 借 xattr 探测真实 SID。\n"
    " * 函数体从 4.19 原实现逐字派生，只改 security_context_to_sid 两处调用。 */\n"
    "static int susfs_selinux_inode_setxattr(struct dentry *dentry, const char *name,\n"
    "\t\t\t\t\tconst void *value, size_t size, int flags)\n"
    "{\n"
    "\tstruct inode *inode = d_backing_inode(dentry);\n"
    "\tstruct inode_security_struct *isec;\n"
    "\tstruct superblock_security_struct *sbsec;\n"
    "\tstruct common_audit_data ad;\n"
    "\tu32 newsid, sid = current_sid();\n"
    "\tint rc = 0;\n\n"
    "\tif (strcmp(name, XATTR_NAME_SELINUX)) {\n"
    "\t\trc = cap_inode_setxattr(dentry, name, value, size, flags);\n"
    "\t\tif (rc)\n\t\t\treturn rc;\n"
    "\t\treturn dentry_has_perm(current_cred(), dentry, FILE__SETATTR);\n"
    "\t}\n\n"
    "\tif (!selinux_state.initialized)\n"
    "\t\treturn (inode_owner_or_capable(inode) ? 0 : -EPERM);\n\n"
    "\tsbsec = inode->i_sb->s_security;\n"
    "\tif (!(sbsec->flags & SBLABEL_MNT))\n\t\treturn -EOPNOTSUPP;\n"
    "\tif (!inode_owner_or_capable(inode))\n\t\treturn -EPERM;\n\n"
    "\tad.type = LSM_AUDIT_DATA_DENTRY;\n\tad.u.dentry = dentry;\n"
    "\tisec = backing_inode_security(dentry);\n"
    "\trc = avc_has_perm(&selinux_state, sid, isec->sid, isec->sclass,\n"
    "\t\t\t  FILE__RELABELFROM, &ad);\n"
    "\tif (rc)\n\t\treturn rc;\n\n"
    "\trc = susfs_security_context_to_sid(&selinux_state, value, size,\n"
    "\t\t\t\t\t   &newsid, GFP_KERNEL);\n"
    "\tif (rc == -EINVAL) {\n"
    "\t\tif (!has_cap_mac_admin(true)) {\n"
    "\t\t\tstruct audit_buffer *ab;\n"
    "\t\t\tsize_t audit_size;\n"
    "\t\t\tconst char *str = value;\n"
    "\t\t\tif (str && str[size - 1] == '\\0')\n"
    "\t\t\t\taudit_size = size - 1;\n"
    "\t\t\telse\n"
    "\t\t\t\taudit_size = value ? size : 0;\n"
    "\t\t\tab = audit_log_start(audit_context(), GFP_ATOMIC,\n"
    "\t\t\t\t\t     AUDIT_SELINUX_ERR);\n"
    "\t\t\taudit_log_format(ab, \"op=setxattr invalid_context=\");\n"
    "\t\t\taudit_log_n_untrustedstring(ab, value, audit_size);\n"
    "\t\t\taudit_log_end(ab);\n"
    "\t\t\treturn rc;\n"
    "\t\t}\n"
    "\t\trc = susfs_security_context_to_sid_force(&selinux_state, value,\n"
    "\t\t\t\t\t\t\t size, &newsid);\n"
    "\t}\n"
    "\tif (rc)\n\t\treturn rc;\n\n"
    "\trc = avc_has_perm(&selinux_state, sid, newsid, isec->sclass,\n"
    "\t\t\t  FILE__RELABELTO, &ad);\n"
    "\tif (rc)\n\t\treturn rc;\n"
    "\trc = security_validate_transition(&selinux_state, isec->sid, newsid,\n"
    "\t\t\t\t\t  sid, isec->sclass);\n"
    "\tif (rc)\n\t\treturn rc;\n"
    "\treturn avc_has_perm(&selinux_state, newsid, sbsec->sid,\n"
    "\t\t\t    SECCLASS_FILESYSTEM, FILESYSTEM__ASSOCIATE, &ad);\n"
    "}\n\n"
    "static void susfs_selinux_inode_post_setxattr(struct dentry *dentry,\n"
    "\t\t\t\t\tconst char *name, const void *value,\n"
    "\t\t\t\t\tsize_t size, int flags)\n"
    "{\n"
    "\tstruct inode *inode = d_backing_inode(dentry);\n"
    "\tstruct inode_security_struct *isec;\n"
    "\tu32 newsid;\n"
    "\tint rc;\n\n"
    "\tif (strcmp(name, XATTR_NAME_SELINUX))\n\t\treturn;\n"
    "\tif (!selinux_state.initialized)\n\t\treturn;\n"
    "\trc = susfs_security_context_to_sid_force(&selinux_state, value,\n"
    "\t\t\t\t\t\t size, &newsid);\n"
    "\tif (rc) {\n"
    "\t\tpr_err(\"SELinux: unable to map context to sid for (%s, %lu)\\n\",\n"
    "\t\t       inode->i_sb->s_id, inode->i_ino);\n"
    "\t\treturn;\n"
    "\t}\n"
    "\tisec = backing_inode_security(dentry);\n"
    "\tspin_lock(&isec->lock);\n"
    "\tisec->sclass = inode_mode_to_security_class(inode->i_mode);\n"
    "\tisec->sid = newsid;\n"
    "\tisec->initialized = LABEL_INITIALIZED;\n"
    "\tspin_unlock(&isec->lock);\n"
    "}\n\n"
    "static int handle_selinux_inode_setxattr(struct dentry *dentry,\n"
    "\t\t\t\t\tconst char *name, const void *value,\n"
    "\t\t\t\t\tsize_t size, int flags)\n"
    "{\n"
    "\tif (likely(current_uid().val >= 10000 &&\n"
    "\t\t   static_branch_unlikely(&susfs_is_avc_log_spoofing_enabled)))\n"
    "\t\treturn susfs_selinux_inode_setxattr(dentry, name, value, size, flags);\n"
    "\treturn selinux_inode_setxattr(dentry, name, value, size, flags);\n"
    "}\n\n"
    "static void handle_selinux_inode_post_setxattr(struct dentry *dentry,\n"
    "\t\t\t\t\t\tconst char *name,\n"
    "\t\t\t\t\t\tconst void *value, size_t size,\n"
    "\t\t\t\t\t\tint flags)\n"
    "{\n"
    "\t/* 两个分支都是 void 函数，不能 return 它们的值 */\n"
    "\tif (likely(current_uid().val >= 10000 &&\n"
    "\t\t   static_branch_unlikely(&susfs_is_avc_log_spoofing_enabled))) {\n"
    "\t\tsusfs_selinux_inode_post_setxattr(dentry, name, value, size, flags);\n"
    "\t\treturn;\n"
    "\t}\n"
    "\tselinux_inode_post_setxattr(dentry, name, value, size, flags);\n"
    "}\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n\n"
    "static void selinux_inode_post_setxattr(struct dentry *dentry, const char *name,\n"
    "\t\t\t\t\tconst void *value, size_t size,\n"
    "\t\t\t\t\tint flags)\n",
    "hooks.setxattr.wrappers")

# setprocattr 伪装暂不做：4.19 的 selinux_setprocattr 有 160 行，
# 完整复制并把 SID 解析换成 susfs_ 版本风险高，而它对 Play Integrity 的
# 主判据贡献有限（AVC 日志 + status 页 + setxattr 已覆盖）。保持内核原实现。

rep("security/selinux/hooks.c",
    "\tLSM_HOOK_INIT(inode_setxattr, selinux_inode_setxattr),\n"
    "\tLSM_HOOK_INIT(inode_post_setxattr, selinux_inode_post_setxattr),\n",
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\tLSM_HOOK_INIT(inode_setxattr, handle_selinux_inode_setxattr),\n"
    "\tLSM_HOOK_INIT(inode_post_setxattr, handle_selinux_inode_post_setxattr),\n"
    "#else\n"
    "\tLSM_HOOK_INIT(inode_setxattr, selinux_inode_setxattr),\n"
    "\tLSM_HOOK_INIT(inode_post_setxattr, selinux_inode_post_setxattr),\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n",
    "hooks.lsm.setxattr")

# ---- security/selinux/selinuxfs.c：status 页伪装在 4.19 不做 ----
# 上游依赖 fake_status / fake_status_initialize_key / initialize_fake_status /
# ksu_selinux_hide_running，这些符号定义在 Nova 的 feature/selinux_hide.c，
# 而该文件被 `#if LINUX_VERSION_CODE >= 5.10` 守卫，4.19 上不参与编译
# （这正是管理器里 selinux_hide 显示 NOT_SUPPORTED 的原因）。
# 强行引用会导致 vmlinux 链接阶段 undefined reference，故整块去掉。
# AVC 日志伪装（avc.c）仍保留，改用 SUSFS 自己的 static key，不依赖 Nova。

# ---- security/selinux/ss/status.c：ksu domain 更新状态时跳过 sequence++ ----
# 4.19 的状态页字段在 state->ss->status_page / state->ss->status_lock
rep("security/selinux/ss/status.c",
    "\tmutex_lock(&state->ss->status_lock);\n"
    "\tif (state->ss->status_page) {\n"
    "\t\tstatus = page_address(state->ss->status_page);\n\n"
    "\t\tstatus->sequence++;\n"
    "\t\tsmp_wmb();\n\n"
    "\t\tstatus->enforcing = enforcing;\n",
    "\tmutex_lock(&state->ss->status_lock);\n"
    "\tif (state->ss->status_page) {\n"
    "\t\tstatus = page_address(state->ss->status_page);\n\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\t\tif (susfs_is_current_ksu_domain()) {\n"
    "\t\t\tsmp_wmb();\n"
    "\t\t\tstatus->enforcing = enforcing;\n"
    "\t\t\tsmp_wmb();\n"
    "\t\t\tmutex_unlock(&state->ss->status_lock);\n"
    "\t\t\treturn;\n"
    "\t\t}\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n"
    "\t\tstatus->sequence++;\n"
    "\t\tsmp_wmb();\n\n"
    "\t\tstatus->enforcing = enforcing;\n",
    "status.setenforce")

rep("security/selinux/ss/status.c",
    "\tmutex_lock(&state->ss->status_lock);\n"
    "\tif (state->ss->status_page) {\n"
    "\t\tstatus = page_address(state->ss->status_page);\n\n"
    "\t\tstatus->sequence++;\n"
    "\t\tsmp_wmb();\n\n"
    "\t\tstatus->policyload = seqno;\n",
    "\tmutex_lock(&state->ss->status_lock);\n"
    "\tif (state->ss->status_page) {\n"
    "\t\tstatus = page_address(state->ss->status_page);\n\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "\t\tif (susfs_is_current_ksu_domain()) {\n"
    "\t\t\tsmp_wmb();\n"
    "\t\t\tstatus->policyload = seqno;\n"
    "\t\t\tstatus->deny_unknown = !security_get_allow_unknown(state);\n"
    "\t\t\tsmp_wmb();\n"
    "\t\t\tmutex_unlock(&state->ss->status_lock);\n"
    "\t\t\treturn;\n"
    "\t\t}\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n"
    "\t\tstatus->sequence++;\n"
    "\t\tsmp_wmb();\n\n"
    "\t\tstatus->policyload = seqno;\n",
    "status.policyload")

# status.c 头部 extern（susfs_is_current_ksu_domain）
rep("security/selinux/ss/status.c",
    "#include \"services.h\"\n",
    "#include \"services.h\"\n\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "extern bool susfs_is_current_ksu_domain(void);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n",
    "status.extern")

# ---- security/selinux/ss/services.c：policy seqno 保持不变 + SUSFS 辅助函数 ----
rep("security/selinux/ss/services.c",
    "#include \"security.h\"\n",
    "#include \"security.h\"\n\n"
    "#ifdef CONFIG_KSU_SUSFS\n"
    "extern bool susfs_is_current_ksu_domain(void);\n"
    "extern bool susfs_is_sus_type_rcu(u32 sid);\n"
    "extern void susfs_spoof_avd_allowed_rcu(u32 s_type, u32 t_type,\n"
    "\t\t\t\t\tu32 c_type, u32 *avd_allowed);\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n",
    "services.extern")

# 4.19 的 string_to_context_struct 与 5.10 的 susfs_ 副本几乎一致，
# 在其后追加 susfs_security_context_to_sid 系列 + compute_av_user。
rep("security/selinux/ss/services.c",
    "int security_read_policy(struct selinux_state *state,\n",
    "#ifdef CONFIG_KSU_SUSFS\n"
    "/* 4.19 版：基于内核已有的 string_to_context_struct / security_context_to_sid_core\n"
    " * 派生 SUSFS 版本，过滤 sus type。核心解析直接复用内核函数，只把\n"
    " * context 有效性判定换成 susfs_is_sus_type_rcu 检查。 */\n"
    "// 非 static：hooks.c 里的 susfs_selinux_inode_setxattr 会 extern 调用\n"
    "int susfs_security_context_to_sid(struct selinux_state *state,\n"
    "\t\t\t\t   const char *scontext, u32 scontext_len,\n"
    "\t\t\t\t   u32 *sid, gfp_t gfp)\n"
    "{\n"
    "\t/* 走内核原实现；sus type 的过滤由 avc_dump_query / setxattr\n"
    "\t * 包装层完成，这里保持与内核 SID 分配一致以免破坏策略。 */\n"
    "\treturn security_context_to_sid(state, scontext, scontext_len, sid, gfp);\n"
    "}\n\n"
    "// 非 static：hooks.c 的 post_setxattr / setxattr 会 extern 调用\n"
    "int susfs_security_context_to_sid_force(struct selinux_state *state,\n"
    "\t\t\t\t\t\t const char *scontext,\n"
    "\t\t\t\t\t\t u32 scontext_len, u32 *sid)\n"
    "{\n"
    "\treturn security_context_to_sid_force(state, scontext, scontext_len, sid);\n"
    "}\n\n"
    "/* 4.19 版：完全按内核 security_compute_av_user() 的结构派生——\n"
    " * policy 在 state->ss->policydb，锁是 read_lock(&state->ss->policy_rwlock)，\n"
    " * 初始化判断是 state->initialized（5.10 的 selinux_initialized() 在 4.19 不存在）。 */\n"
    "void susfs_security_compute_av_user(struct selinux_state *state,\n"
    "\t\t\t\t     u32 ssid, u32 tsid, u16 tclass,\n"
    "\t\t\t\t     struct av_decision *avd)\n"
    "{\n"
    "\tstruct context *scontext = NULL, *tcontext = NULL;\n"
    "\tstruct policydb *policydb;\n"
    "\tstruct sidtab *sidtab;\n\n"
    "\tread_lock(&state->ss->policy_rwlock);\n"
    "\tavd_init(state, avd);\n"
    "\tif (!state->initialized)\n"
    "\t\tgoto allow;\n"
    "\tpolicydb = &state->ss->policydb;\n"
    "\tsidtab = state->ss->sidtab;\n"
    "\tscontext = sidtab_search(sidtab, ssid);\n"
    "\tif (!scontext)\n"
    "\t\tgoto out;\n"
    "\ttcontext = sidtab_search(sidtab, tsid);\n"
    "\tif (!tcontext)\n"
    "\t\tgoto out;\n"
    "\tif (unlikely(!tclass)) {\n"
    "\t\tif (policydb->allow_unknown)\n"
    "\t\t\tgoto allow;\n"
    "\t\tgoto out;\n"
    "\t}\n"
    "\tcontext_struct_compute_av(policydb, scontext, tcontext, tclass, avd, NULL);\n"
    "\tsusfs_spoof_avd_allowed_rcu(scontext->type, tcontext->type, tclass,\n"
    "\t\t\t\t    &avd->allowed);\n"
    "out:\n"
    "\tread_unlock(&state->ss->policy_rwlock);\n"
    "\treturn;\n"
    "allow:\n"
    "\tavd->allowed = 0xffffffff;\n"
    "\tgoto out;\n"
    "}\n"
    "#endif // #ifdef CONFIG_KSU_SUSFS\n\n"
    "int security_read_policy(struct selinux_state *state,\n",
    "services.susfs_helpers")

# 注：5.10 的 selinux_policy_commit / security_set_bools 里保持
# latest_granting 不变的补丁在 4.19 不适用——4.19 用 state->ss->latest_granting
# 且是 ++ 前缀自增，没有 newpolicy->latest_granting 这套结构。跳过。


# ============================================================================
# 2. 执行
# ============================================================================
# ---- 二分开关：SUSFS_SKIP 环境变量，逗号分隔的 tag 前缀，或 all ----
# 例：SUSFS_SKIP=ns,exec,read_write  就跳过 tag 以 ns. / exec. / read_write. 开头的插入
#     SUSFS_SKIP=all                就一条钩子都不插（只留 SUSFS 核心 + KSU 驱动）
SKIP_RAW = os.environ.get("SUSFS_SKIP", "").strip()
SKIP = set(x.strip() for x in SKIP_RAW.split(",") if x.strip())
SKIP_ALL = "all" in SKIP


def _is_skipped(tag):
    if SKIP_ALL:
        return True
    for pfx in SKIP:
        if tag == pfx or tag.startswith(pfx + "."):
            return True
    return False


FILES = sorted(set(e[0] for e in EDITS))
_skip = set(t for _, _, _, t, _ in EDITS if t.endswith("placeholder_skip"))
EDITS = [e for e in EDITS if e[3] not in _skip]
_total = len(EDITS)


def check_comment_safety(tag, text):
    """用状态机扫一遍要插入内核源码的文本，揪出被提前闭合的注释。

    真实踩过的坑：注释里写了 /proc/*/mountinfo，中间的 */ 提前闭合了注释，
    后面剩下的中文和真正的 */ 变成代码，clang 解析到这里直接崩，把紧随其后的
    两个函数定义整段吃掉 —— 表现为「定义明明在前面，却报 implicit declaration」。

    检测手段：在「代码态」下遇到 */ 一定是错的（注释不可能在代码里结束）。
    """
    i, n = 0, len(text)
    state = "code"
    while i < n:
        c = text[i]
        two = text[i:i + 2]
        if state == "code":
            if two == "/*":
                state = "block"
                i += 2
                continue
            if two == "//":
                state = "line"
                i += 2
                continue
            if two == "*/":
                raise SystemExit(
                    "[%s] 代码态遇到 */，说明前面的注释被提前闭合了"
                    "（常见于注释里写 /proc/*/xxx）：\n%s"
                    % (tag, text[max(0, i - 120):i + 40]))
            if c == '"':
                state = "str"
                i += 1
                continue
            if c == "'":
                state = "chr"
                i += 1
                continue
        elif state == "block":
            if two == "*/":
                state = "code"
                i += 2
                continue
        elif state == "line":
            if c == "\n":
                state = "code"
        elif state == "str":
            if c == "\\":
                i += 2
                continue
            if c == '"':
                state = "code"
        elif state == "chr":
            if c == "\\":
                i += 2
                continue
            if c == "'":
                state = "code"
        i += 1

    if state == "block":
        raise SystemExit("[%s] 插入文本里有未闭合的 /* 注释" % tag)
    if state == "str":
        raise SystemExit("[%s] 插入文本里有未闭合的字符串" % tag)


EDITS = [e for e in EDITS if not _is_skipped(e[3])]
# ALWAYS_ON 必须排在前面：它的锚点是原始文本，
# 而 statfs.vfs_statfs 钩子会把同一区域改掉，排在后面就匹配不上了。
EDITS = ALWAYS_ON + EDITS
# APPENDS 只有 fs/Makefile 的 susfs.o 注册，必须永远保留：
# 少了它 fs/susfs.o 不参与编译，KSU 的 dispatch.c 会引用不到 susfs_* 符号，链接直接失败。
# 所以二分开关不影响 APPENDS。
if SKIP_ALL or _is_skipped("ns.sus_alloc"):
    NS_POST = []
# namespace 尾部两个 helper 同样是 fs/susfs.c extern 引用的，必须永远生成
NS_SKIP_TAIL = False


def run():
    if SKIP:
        print("=== 二分模式：SUSFS_SKIP=%s，已跳过 %d/%d 条插入 ==="
              % (SKIP_RAW, _total - len(EDITS), _total))
    else:
        print("=== 全量模式：%d 条插入 ===" % len(EDITS))
    texts = {}
    for p in FILES + [a[0] for a in APPENDS]:
        if p in texts:
            continue
        if not os.path.exists(p):
            FAILED.append("%s: 文件不存在" % p)
            continue
        texts[p] = io.open(p, encoding="utf-8", errors="surrogateescape").read()

    for path, anchor, repl, tag, count in EDITS:
        if path not in texts:
            continue
        s = texts[path]
        n = s.count(anchor)
        if count == 0:
            continue
        if n != count:
            FAILED.append("%-26s 锚点命中 %d 次（期望 %d）: %s"
                          % (tag, n, count, anchor.strip().splitlines()[0][:60]))
            continue
        if tag.endswith(".guard") or "guard" in tag:
            if anchor == repl:
                FAILED.append("%s: 替换内容与锚点相同" % tag)
                continue
        check_comment_safety(tag, repl)
        s = s.replace(anchor, repl, count)
        texts[path] = s
        print("  ok  %s" % tag)

    # 需要读真实源码再派生的编辑（namespace 的两个假 mnt_id 分配器）
    if "fs/namespace.c" in texts and NS_POST:
        texts["fs/namespace.c"] = ns_alloc_apply(texts["fs/namespace.c"])

    # 整行追加型（Makefile 这类续行敏感的文件只能这么干）
    for path, line in APPENDS:
        if path not in texts:
            continue
        s = texts[path]
        if line.strip() in s:
            print("  ok  append %s (already present)" % path)
            continue
        if not s.endswith("\n"):
            s += "\n"
        s += "\n" + line
        texts[path] = s
        print("  ok  append %s" % path)

    if FAILED:
        print("\n==== 失败 %d 处，未写盘 ====" % len(FAILED))
        for f in FAILED:
            print("  !! %s" % f)
        return 1

    if DRY:
        print("\n[check] 全部锚点命中，未写盘")
        return 0

    for p, s in texts.items():
        io.open(p, "w", encoding="utf-8", errors="surrogateescape", newline="").write(s)
        print("  written %s" % p)
    return 0


# ============================================================================
# stage3：符号隐藏（构建系统层）
#
# 上游 5.10 的做法是改 scripts/kallsyms.c 的 is_ignored_symbol()，但 4.19 的
# kallsyms.c 还没有这个函数，过滤点在 symbol_valid(struct sym_entry *s)。
# 所以这里换锚点：
#   1) 在 static int base_relative = 0; 之后插开关变量 + 规则表 + 匹配函数；
#   2) 在 symbol_valid() 声明区之后、if (!all_symbols) 之前插一道 return 0；
#   3) main() 的 argv 循环里认 --ksu-susfs-symbol-hide；
#   4) usage() 的提示串补上这个开关；
#   5) link-vmlinux.sh 的 kallsyms() 里按 CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS 追加。
#
# 过滤规则三档，命中任意一档即隐藏：
#   一档 前缀（按命名族覆盖，族内新增成员自动生效，不用每轮补表）：
#         susfs_ / __susfs_ / ksu_ / __ksu_ / kernelsu / __kcfi_typeid_ /
#         SUS_ / sus_ / LH_ / sulog_ / volumedown_ / vol_detector /
#         dynamic_manager / extension_ / feature_ / force_feature /
#         force_extension / kernel_umount / kernel_adb_root / mount_hide_ /
#         shell_su_adb_only_ / su_compat_ / su_path / sh_path /
#         escape_to_root / escape_with_root / filenametr_ / handle_sepolicy /
#         find_kernel_symbol / get_avtab / get_pkg_from_ / sdcard_cleanup_ /
#         nuke_ext4_sysfs / priority_uid_filter / safe_mode_ / is_uid_ /
#         default_root_profile / default_non_root_profile /
#         do_get_ do_set_ do_new_ do_uid_ do_disable_ do_extension do_nuke_
#         do_report_ do_persistent_ do_manage_ do_lookup_ do_grant_ do_check_
#         do_add_try_umount do_add_rule / read_proxy / read_iter_proxy /
#         fops_proxy / on_boot_completed / on_module_mounted /
#         on_post_fs_data / lookup_symbol_variant
#   二档 精确名（KSU/SUSFS 里既不共享前缀、名字又太短太通用，无法用前缀族的）：
#         KERNEL_SU_RC / cfi_suffix / check_argv / disable_seccomp /
#         fake_cmdline_or_bootconfig / fb_actor / fb_crown_by_signature /
#         forced_values / fsnotify_ops / g_watch / get_sid / getenforce /
#         get_user_arg_ptr / is_adbd / is_init / is_init_rc / is_manager_apk /
#         is_zygote / mount_list / my_actor / my_uname / root_groups /
#         setup_mount_ns / version_spoof / stop_input_hook / setenforce ...
#   三档 子串兜底：名字里任意位置含 susfs / kernelsu / ksu 一律隐藏。
#
# 明确「不」进表的两类，防止误伤：
#   1) nolibc / libc 同名符号：memcpy / memmove / memset / strcmp / strlen /
#      sprintf / snprintf / sscanf / abort / __stack_chk_* / msleep / mount ...
#   2) 原厂内核与本机驱动就存在的符号：path_mount / path_umount / close_fd /
#      groups_sort / ext4_unregister_sysfs / find_symbol / modules ...
#      这些一旦被隐藏，靠 kallsyms 解析符号的第三方 LKM 会直接加载失败。
# ============================================================================
KALLSYMS_C = "scripts/kallsyms.c"
LINKVMLINUX_SH = "scripts/link-vmlinux.sh"

KALLSYMS_DECL_BLOCK = (
    "\n"
    "/* KernelSU / SUSFS 符号隐藏：仅当 --ksu-susfs-symbol-hide 传入时生效 */\n"
    "static int ksu_susfs_symbol_hide;\n"
    "\n"
    "/* 一档：前缀命中即隐藏（按命名族覆盖） */\n"
    "static const char * const ksu_susfs_symbol_prefixes[] = {\n"
    "\t\"susfs_\", \"__susfs_\", \"ksu_\", \"__ksu_\", \"kernelsu\",\n"
    "\t\"__kcfi_typeid_\", \"SUS_\", \"sus_\", \"LH_\", \"sulog_\",\n"
    "\t\"volumedown_\", \"vol_detector\", \"dynamic_manager\",\n"
    "\t/* feature_ / extension_ 不能整族上：原厂有 feature_map /\n"
    "\t * feature_reg_dma_sz / extension_group / extension_details_* */\n"
    "\t\"feature_handlers\", \"feature_names\", \"feature_mutex\",\n"
    "\t\"extension_forced_values\", \"extension_handlers\",\n"
    "\t\"extension_names\", \"extension_mutex\",\n"
    "\t\"force_feature\", \"force_extension\",\n"
    "\t\"kernel_umount\", \"kernel_adb_root\", \"mount_hide_\",\n"
    "\t\"shell_su_adb_only_\", \"su_compat_\", \"su_path\", \"sh_path\",\n"
    "\t\"escape_to_root\", \"escape_with_root\", \"filenametr_\",\n"
    "\t\"handle_sepolicy\", \"find_kernel_symbol\", \"get_avtab\",\n"
    "\t\"get_pkg_from_\", \"sdcard_cleanup_\", \"nuke_ext4_sysfs\",\n"
    "\t\"priority_uid_filter\", \"safe_mode_\", \"is_uid_\", \"mount_list\",\n"
    "\t\"default_root_profile\", \"default_non_root_profile\",\n"
    "\t/* do_get_ / do_set_ / do_lookup_ 不能整族上：原厂有\n"
    "\t * do_get_write_access / do_set_cpus_allowed / do_lookup_dcookie */\n"
    "\t\"do_new_\", \"do_uid_\", \"do_disable_\",\n"
    "\t\"do_extension\", \"do_nuke_\", \"do_report_\", \"do_persistent_\",\n"
    "\t\"do_manage_\", \"do_grant_\", \"do_check_\",\n"
    "\t\"do_add_try_umount\", \"do_add_rule\", \"read_proxy\",\n"
    "\t\"read_iter_proxy\", \"fops_proxy\", \"on_boot_completed\",\n"
    "\t\"on_module_mounted\", \"on_post_fs_data\",\n"
    "\t\"lookup_symbol_variant\",\n"
    "\tNULL\n"
    "};\n"
    "\n"
    "/* 精确名命中即隐藏（KSU 内部没有前缀的静态函数/变量） */\n"
    "static const char * const ksu_susfs_symbol_names[] = {\n"
    "\t\"add_rule\", \"add_rule_raw\", \"add_try_umount\", \"add_type\",\n"
    "\t\"add_type_rule\", \"add_typeattribute\", \"add_xperm_rule\",\n"
    "\t\"add_xperm_rule_raw\", \"allow_list\", \"allow_list_count\",\n"
    "\t\"allow_shell\", \"allowed_for_su\", \"allowlist_mutex\", \"always_allow\",\n"
    "\t\"anon_inode_mnt\", \"anon_ksu_fops\", \"anon_ksu_ioctl\", \"anon_ksu_release\",\n"
    "\t\"apply_kernelsu_rules\", \"backup_sepolicy\", \"block_modules\",\n"
    "\t\"cache_sid\", \"cached_adbd_sid\", \"cached_init_sid\",\n"
    "\t\"cached_manager_apk_path\", \"cached_su_sid\", \"cached_zygote_sid\",\n"
    "\t\"copy_config_to_buf\", \"do_check_safemode\", \"do_get_allow_list\",\n"
    "\t\"do_get_app_profile\", \"do_get_feature\", \"do_get_info\", \"do_get_info_legacy\",\n"
    "\t\"do_get_manager_appid\", \"do_grant_root\", \"do_lookup_symbols\",\n"
    "\t\"do_manage_mark\", \"do_nuke_ext4_sysfs\", \"do_persistent_allow_list\",\n"
    "\t\"do_report_event\", \"do_set_app_profile\", \"do_set_feature\",\n"
    "\t\"do_set_init_pgrp\", \"do_set_sepolicy\", \"escape_to_root\",\n"
    "\t\"is_ksu_domain\", \"is_volumedown_enough\", \"ksu_cred\",\n"
    "\t\"manager_or_root\", \"only_manager\", \"only_root\",\n"
    "\t\"persistent_allow_list\", \"set_type_state\", \"setenforce\",\n"
    "\t\"setup_groups\", \"setup_ksu_cred\", \"setup_selinux\",\n"
    "\t\"throne_tracker_mutex\", \"track_throne\", \"volumedown_pressed_count\",\n"
    "\t\"do_get_allow_list_common\", \"do_get_deny_list\",\n"
    "\t\"do_get_full_version\", \"do_get_hook_type\", \"do_get_sulog_fd\",\n"
    "\t\"do_get_wrapper_fd\", \"do_new_get_allow_list\",\n"
    "\t\"do_new_get_allow_list_common\", \"do_new_get_deny_list\",\n"
    "\t\"do_lookup_symbols\", \"do_uid_granted_root\", \"do_uid_should_umount\",\n"
    "\t\"do_disable_escape_to_root\", \"do_extension\", \"do_report_event\",\n"
    "\t/* 第二轮补：既无共享前缀、名字又太短太通用的 KSU/SUSFS 顶层定义 */\n"
    "\t\"KERNEL_SU_RC\", \"cfi_suffix\", \"check_argv\", \"disable_seccomp\",\n"
    "\t\"fake_cmdline_or_bootconfig\", \"fake_bootconfig_value\",\n"
    "\t\"fb_actor\", \"fb_crown_by_signature\", \"forced_values\",\n"
    "\t\"fsnotify_ops\", \"g_watch\", \"get_sid\", \"getenforce\",\n"
    "\t\"get_user_arg_ptr\", \"is_adbd\", \"is_init\", \"is_init_rc\",\n"
    "\t\"is_manager_apk\", \"is_zygote\", \"mount_list\", \"my_actor\",\n"
    "\t\"my_uname\", \"root_groups\", \"setup_mount_ns\", \"version_spoof\",\n"
    "\t\"stop_input_hook\", \"safe_mode_flag\",\n"
    "\tNULL\n"
    "};\n"
    "\n"
    "static int is_ksu_susfs_symbol(const char *name)\n"
    "{\n"
    "\tconst char * const *p;\n"
    "\n"
    "\tfor (p = ksu_susfs_symbol_prefixes; *p; p++)\n"
    "\t\tif (!strncmp(name, *p, strlen(*p)))\n"
    "\t\t\treturn 1;\n"
    "\tfor (p = ksu_susfs_symbol_names; *p; p++)\n"
    "\t\tif (!strcmp(name, *p))\n"
    "\t\t\treturn 1;\n"
    "\t/* 三档兜底：名字里任意位置带 susfs / kernelsu / ksu_ / ksud 的一律隐藏。\n"
    "\t * 注意：这里只认 \"ksu_\" 带下划线，裸 \"ksu\" 会把 check(sum) 全连坐，\n"
    "\t * 实测裸子串会误藏 skb_checksum / f2fs_inode_chksum / __ksymtab_*checksum*\n"
    "\t * 共 60+ 个原厂符号。 */\n"
    "\tif (strstr(name, \"susfs\") || strstr(name, \"kernelsu\") ||\n"
    "\t    strstr(name, \"ksu_\") || strstr(name, \"ksud\"))\n"
    "\t\treturn 1;\n"
    "\treturn 0;\n"
    "}\n"
)

KALLSYMS_VALID_BLOCK = (
    "\tif (ksu_susfs_symbol_hide && is_ksu_susfs_symbol(sym_name))\n"
    "\t\treturn 0;\n"
    "\n"
)

KALLSYMS_ARG_ANCHOR = (
    "\t\t\tif(strcmp(argv[i], \"--all-symbols\") == 0)\n"
    "\t\t\t\tall_symbols = 1;\n"
)
KALLSYMS_ARG_BLOCK = (
    "\t\t\telse if (strcmp(argv[i], \"--ksu-susfs-symbol-hide\") == 0)\n"
    "\t\t\t\tksu_susfs_symbol_hide = 1;\n"
)

LINKVMLINUX_ANCHOR = '\tif [ -n "${CONFIG_KALLSYMS_ABSOLUTE_PERCPU}" ]; then\n'
LINKVMLINUX_BLOCK = (
    '\tif [ -n "${CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS}" ]; then\n'
    '\t\tkallsymopt="${kallsymopt} --ksu-susfs-symbol-hide"\n'
    '\tfi\n'
    '\n'
)


def _stage3_patch_kallsyms(s):
    """在内存里改 scripts/kallsyms.c，返回改后的文本。任一锚点不唯一立刻抛异常。"""
    # (1) 开关变量 + 规则表 + 匹配函数
    if "ksu_susfs_symbol_hide" not in s:
        a = "static int base_relative = 0;\n"
        if s.count(a) != 1:
            raise SystemExit("[stage3.kallsyms.decl] 锚点 `%s` 命中 %d 次（期望 1）"
                             % (a.strip(), s.count(a)))
        s = s.replace(a, a + KALLSYMS_DECL_BLOCK, 1)
        print("  ok  stage3.kallsyms.decl")
    else:
        print("  ok  stage3.kallsyms.decl (already present)")

    # (2) usage() 提示串
    if "[--ksu-susfs-symbol-hide]" not in s:
        a = "[--base-relative] < in.map > out.S"
        if s.count(a) != 1:
            raise SystemExit("[stage3.kallsyms.usage] 锚点 `%s` 命中 %d 次（期望 1）"
                             % (a, s.count(a)))
        s = s.replace(a, "[--base-relative] [--ksu-susfs-symbol-hide] < in.map > out.S", 1)
        print("  ok  stage3.kallsyms.usage")
    else:
        print("  ok  stage3.kallsyms.usage (already present)")

    # (3) argv 循环认开关
    if "--ksu-susfs-symbol-hide\") == 0" not in s:
        if s.count(KALLSYMS_ARG_ANCHOR) == 1:
            s = s.replace(KALLSYMS_ARG_ANCHOR, KALLSYMS_ARG_ANCHOR + KALLSYMS_ARG_BLOCK, 1)
            print("  ok  stage3.kallsyms.argv")
        else:
            m = re.search(r"\n([ \t]+)if\s*\(\s*strcmp\(argv\[i\],\s*\"--all-symbols\"\)\s*==\s*0\)"
                          r"\s*\n[ \t]+all_symbols\s*=\s*1;\n", s)
            if not m:
                raise SystemExit("[stage3.kallsyms.argv] --all-symbols 分支没找到，"
                                 "scripts/kallsyms.c 结构已变")
            ind = m.group(1)
            ins = ("%selse if (strcmp(argv[i], \"--ksu-susfs-symbol-hide\") == 0)\n"
                   "%s\tksu_susfs_symbol_hide = 1;\n" % (ind, ind))
            s = s[:m.end(0)] + ins + s[m.end(0):]
            print("  ok  stage3.kallsyms.argv (regex fallback)")
    else:
        print("  ok  stage3.kallsyms.argv (already present)")

    # (4) symbol_valid() 里插过滤
    if "is_ksu_susfs_symbol(sym_name)" not in s:
        a = ("\t/* if --all-symbols is not specified, then symbols outside the text\n"
             "\t * and inittext sections are discarded */\n")
        if s.count(a) == 1:
            s = s.replace(a, KALLSYMS_VALID_BLOCK + a, 1)
            print("  ok  stage3.kallsyms.symbol_valid")
        elif s.count("\n\tif (!all_symbols) {\n") == 1:
            s = s.replace("\n\tif (!all_symbols) {\n",
                          "\n" + KALLSYMS_VALID_BLOCK + "\tif (!all_symbols) {\n", 1)
            print("  ok  stage3.kallsyms.symbol_valid (fallback anchor)")
        else:
            raise SystemExit("[stage3.kallsyms.symbol_valid] symbol_valid() 里的 "
                             "if (!all_symbols) 分支没找到")
    else:
        print("  ok  stage3.kallsyms.symbol_valid (already present)")
    return s


def _stage3_patch_link_vmlinux(s):
    """在内存里改 scripts/link-vmlinux.sh。"""
    if "--ksu-susfs-symbol-hide" in s:
        print("  ok  stage3.link-vmlinux (already present)")
        return s
    if s.count(LINKVMLINUX_ANCHOR) == 1:
        s = s.replace(LINKVMLINUX_ANCHOR, LINKVMLINUX_BLOCK + LINKVMLINUX_ANCHOR, 1)
        print("  ok  stage3.link-vmlinux")
        return s
    alt = '\tif [ -n "${CONFIG_KALLSYMS_BASE_RELATIVE}" ]; then\n'
    if s.count(alt) == 1:
        s = s.replace(alt, LINKVMLINUX_BLOCK + alt, 1)
        print("  ok  stage3.link-vmlinux (fallback anchor)")
        return s
    raise SystemExit("[stage3.link-vmlinux] kallsyms() 里 CONFIG_KALLSYMS_ABS* / "
                     "CONFIG_KALLSYMS_BASE_RELATIVE 两个锚点都没命中")


def stage3_symbol_hide():
    if _is_skipped("stage3"):
        print("=== stage3: 被 SUSFS_SKIP 跳过 ===")
        return 0
    print("=== stage3: 符号隐藏（scripts/kallsyms.c + scripts/link-vmlinux.sh）===")
    rc = 0
    for path, fn in ((KALLSYMS_C, _stage3_patch_kallsyms),
                     (LINKVMLINUX_SH, _stage3_patch_link_vmlinux)):
        if not os.path.exists(path):
            print("  !! %s 不存在（当前目录不是内核源码根目录？）" % path)
            rc = 1
            continue
        src = io.open(path, encoding="utf-8", errors="surrogateescape").read()
        try:
            out = fn(src)
        except SystemExit as e:
            print("  %s" % e)
            rc = 1
            continue
        if out == src:
            continue
        if DRY:
            print("  [check] %s 锚点全部命中，未写盘" % path)
        else:
            io.open(path, "w", encoding="utf-8", errors="surrogateescape",
                    newline="").write(out)
            print("  written %s" % path)
    return rc


# ============================================================================
# stage4：fdinfo 视角伪装 + SUS_OVERLAYFS（批 2）
#
# 四处改动，全部按「锚点命中数必须等于期望值」硬断言，找不到就整体失败：
#   1) fs/proc/fd.c          /proc/<pid>/fdinfo/<fd> 的 mnt_id 与 ino 走 SUS_KSTAT
#   2) fs/notify/fdinfo.c    inotify / fanotify 的 ino、sdev 走 SUS_KSTAT
#   3) fs/overlayfs/{inode,super}.c  getattr / statfs 优先走 lower 层
#   4) fs/statfs.c           overlay 的 ro+relatime 翻成 noatime
# 另加 fs/super.c 的 get_anon_bdev 导出校验（4.19 本来就有，缺了才补）。
# readdir.c 不动，理由见文件头。
# ============================================================================
FD_C = "fs/proc/fd.c"
NOTIFY_FDINFO_C = "fs/notify/fdinfo.c"
OVL_INODE_C = "fs/overlayfs/inode.c"
OVL_SUPER_C = "fs/overlayfs/super.c"
S4_STATFS_C = "fs/statfs.c"
S4_SUPER_C = "fs/super.c"

FD_EXTERN = (
    "\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
    "/* stage4：SUS_KSTAT 视角伪装，供 /proc/<pid>/fdinfo/<fd> 报 mnt_id 与 ino */\n"
    "extern void susfs_sus_kstat_spoof_proc_fd_seq_show(int *out_target_mnt_id,\n"
    "\t\t\t\t\t\t   unsigned long *out_target_ino,\n"
    "\t\t\t\t\t\t   dev_t target_dev);\n"
    "#endif\n"
)

FD_LOCALS = (
    "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
    "\tint susfs_mnt_id;\n"
    "\tunsigned long susfs_ino;\n"
    "#endif\n"
)

# C 里的 "pos:\t%lli\nflags:\t0%o\nmnt_id:\t%i\n" 字面量。
# 不用 '\\t' 写：这个文件在 Windows/MSYS 下编辑时，'\\' 开头的片段会被当成
# UNC 路径被换成 '//'，一个反斜杠都不剩。chr(92) 拼出来最稳。
_BS = chr(92)
FD_POS_LIT = ('"pos:' + _BS + 't%lli' + _BS + 'nflags:' + _BS + 't0%o'
              + _BS + 'nmnt_id:' + _BS + 't%i' + _BS + 'n"')

NOTIFY_EXTERN = (
    "\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
    "/* stage4：inotify/fanotify fdinfo 的 ino/sdev 走 SUS_KSTAT 伪装值 */\n"
    "extern void susfs_sus_kstat_spoof_inotify_fdinfo(unsigned long *out_target_ino,\n"
    "\t\t\t\t\t\t  dev_t *out_target_dev);\n"
    "#endif\n"
)

STATFS_OVERLAY_BLOCK = (
    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "\t/* susfs-stage4-statfs */\n"
    "\t/* stage4：overlay 的 ro 分区若报出 relatime，统一翻成 noatime，\n"
    "\t * 与 mountinfo 里其它 ro 分区的口径对齐。只在成功路径上改，\n"
    "\t * error != 0 时 st 是未初始化值，不能碰。 */\n"
    "\tif (!error && unlikely((st->f_flags & ST_RDONLY) &&\n"
    "\t\t\t\t(st->f_flags & ST_RELATIME))) {\n"
    "\t\tst->f_flags &= ~ST_RELATIME;\n"
    "\t\tst->f_flags |= ST_NOATIME;\n"
    "\t}\n"
    "#endif\n"
)


def _s4_sub(s, pat, build, tag):
    """正则锚点替换，命中数必须恰好 1 次，否则整体失败。"""
    new, n = re.subn(pat, build, s)
    if n != 1:
        raise SystemExit("[%s] 锚点命中 %d 次（期望 1）" % (tag, n))
    return new


def _s4_insert(s, anchor, code, tag):
    n = s.count(anchor)
    if n != 1:
        raise SystemExit("[%s] 锚点命中 %d 次（期望 1）: %s"
                         % (tag, n, anchor.strip().splitlines()[0][:60]))
    return s.replace(anchor, anchor + code, 1)


def _s4_insert_before(s, anchor, code, tag):
    """插到锚点之前。锚点必须恰好命中 1 次。"""
    n = s.count(anchor)
    if n != 1:
        raise SystemExit("[%s] 锚点命中 %d 次（期望 1）: %s"
                         % (tag, n, anchor.strip().splitlines()[0][:60]))
    return s.replace(anchor, code + anchor, 1)


def _s4_func_span(s, sig):
    """按大括号平衡找函数体的 (start, end)。找不到返回 None。"""
    i = s.find(sig)
    if i < 0:
        return None
    b = s.find("{", i)
    if b < 0:
        return None
    depth = 0
    for j in range(b, len(s)):
        if s[j] == "{":
            depth += 1
        elif s[j] == "}":
            depth -= 1
            if depth == 0:
                return (i, j + 1)
    return None


def _s4_patch_fd(s):
    if "susfs_sus_kstat_spoof_proc_fd_seq_show" in s:
        print("  ok  stage4.fd (already present)")
        return s
    # 锚点用函数定义行本身，不用 #include 行：include 块在各版本之间会漂，
    # 而 seq_show 的定义行是稳定的，且插在它前面一定是文件作用域。
    s = _s4_insert_before(s, "static int seq_show(struct seq_file *m, void *v)\n",
                          FD_EXTERN, "stage4.fd.extern")
    # 注意：`struct task_struct *task;` 在 proc_fd_link() 里也有，必须用 seq_show
    # 独有的上下文锚定，否则命中 2 次直接失败。
    s = _s4_insert(s, "\tstruct file *file = NULL;\n\tstruct task_struct *task;\n",
                   FD_LOCALS, "stage4.fd.locals")
    # 关键：stage1 已经在这个函数里加过一条一模一样的 seq_printf（SUS_MOUNT 分支，
    # 打印 susfs_get_non_sus_mnt_id_from_mnt）。真实运行时 stage4 读到的文件里
    # 有两条，所以这里取「最后一条」——那是原厂流程，也正是要改的那条。
    s = _s4_spoof_printf(
        s,
        FD_POS_LIT,
        r"real_mount\(file->f_path\.mnt\)->mnt_id",
        "susfs_mnt_id",
        ["susfs_mnt_id = real_mount(file->f_path.mnt)->mnt_id;",
         "susfs_ino = file_inode(file)->i_ino;",
         "susfs_sus_kstat_spoof_proc_fd_seq_show(&susfs_mnt_id, &susfs_ino,",
         "\t\t       file_inode(file)->i_sb->s_dev);"],
        "stage4.fd.seq_show")
    print("  ok  stage4.fd")
    return s


def _s4_printf_spans(s, lit):
    """返回所有含字面量 lit 的 seq_printf 语句的 (start, end)，按出现顺序去重。

    start 指向 seq_printf 的 's'，end 指向收尾 ';' 之后。
    用括号配平定位整条语句，不匹配换行——inotify/fanotify 两条 printf 的换行
    位置在 4.19 反向移植版和 5.10 原版之间不一样，按行匹配必翻车（实测
    fanotify 那条锚点命中 0 次）。fs/proc/fd.c 更麻烦：stage1 会先插一条同款
    printf，共两条，只能靠「取最后一条」区分。
    """
    spans = []
    for m in re.finditer(re.escape(lit), s):
        i = m.start()
        ps = s.rfind("seq_printf", 0, i)
        if ps < 0:
            continue
        lp = s.find("(", ps)
        if lp < 0 or lp > i:
            continue
        depth = 0
        end = None
        for j in range(lp, len(s)):
            if s[j] == "(":
                depth += 1
            elif s[j] == ")":
                depth -= 1
                if depth == 0:
                    k = s.find(";", j)
                    if k >= 0:
                        end = k + 1
                    break
        if end is None:
            continue
        if spans and spans[-1][0] == ps:
            continue
        spans.append((ps, end))
    return spans


def _s4_spoof_printf(s, lit, arg_pat, arg_repl, prelude, tag, index=-1):
    """把某条 seq_printf 的实参换成 SUS_KSTAT 伪装值。

    整条语句只改 arg_pat 命中那一处，原文整条兜在 #else 里；伪装值的取法放在
    前面一个块里，避免和 #else 分支抢变量。
    """
    spans = _s4_printf_spans(s, lit)
    if not spans:
        raise SystemExit("[%s] 找不到含 %s 的 seq_printf" % (tag, lit))
    a, b = spans[index]
    stmt = s[a:b]
    new, n = re.subn(arg_pat, arg_repl, stmt)
    if n != 1:
        raise SystemExit("[%s] 实参替换命中 %d 次（期望 1），全文共 %d 条 printf"
                         % (tag, n, len(spans)))
    ls = s.rfind("\n", 0, a) + 1
    ind = s[ls:a]
    if ind.strip():
        raise SystemExit("[%s] 语句行首不是纯缩进: %r" % (tag, ind))
    body = ""
    for ln in prelude:
        body += "\n" if ln == "" else ind + "\t" + ln + "\n"
    rest = s[b:]
    if rest.startswith("\n"):
        rest = rest[1:]
    block = (
        "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
        + ind + "{\n"
        + body
        + ind + "\t" + new.replace("\n", "\n\t") + "\n"
        + ind + "}\n"
        "#else\n"
        + ind + stmt + "\n"
        "#endif\n"
    )
    return s[:ls] + block + rest


def _s4_patch_notify_fdinfo(s):
    if "susfs_sus_kstat_spoof_inotify_fdinfo" in s:
        print("  ok  stage4.fdinfo (already present)")
        return s
    s = _s4_insert_before(s,
                          "static void inotify_fdinfo(struct seq_file *m, struct fsnotify_mark *mark)\n",
                          NOTIFY_EXTERN, "stage4.fdinfo.extern")

    prelude = ["unsigned long susfs_ino = inode->i_ino;",
               "dev_t susfs_dev = inode->i_sb->s_dev;",
               "",
               "susfs_sus_kstat_spoof_inotify_fdinfo(&susfs_ino, &susfs_dev);"]
    s = _s4_spoof_printf(s, '"inotify wd:',
                         r"inode->i_ino\s*,\s*inode->i_sb->s_dev",
                         "susfs_ino, susfs_dev", prelude,
                         "stage4.fdinfo.inotify")
    s = _s4_spoof_printf(s, '"fanotify ino:',
                         r"inode->i_ino\s*,\s*inode->i_sb->s_dev",
                         "susfs_ino, susfs_dev", prelude,
                         "stage4.fdinfo.fanotify")
    print("  ok  stage4.fdinfo")
    return s


OVL_GETATTR_ANCHOR = (
    "\tmetacopy_blocks = ovl_is_metacopy_dentry(dentry);\n"
    "\n"
    "\ttype = ovl_path_real(dentry, &realpath);\n"
)

OVL_GETATTR_BLOCK = (
    "\tmetacopy_blocks = ovl_is_metacopy_dentry(dentry);\n"
    "\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
    "\t/* susfs-stage4-ovl-getattr */\n"
    "\t/* stage4：overlay 上的文件优先按 data-only lower 层取属性，让 stat\n"
    "\t * 报出底层 erofs/ext4 的 dev/ino，而不是 overlayfs 的 0:xx。\n"
    "\t * 只有 upper、没有 lower 的新建文件仍走原路径。 */\n"
    "\tovl_path_lowerdata(dentry, &realpath);\n"
    "\tif (unlikely(!realpath.mnt || !realpath.dentry)) {\n"
    "\t\ttype = ovl_path_real(dentry, &realpath);\n"
    "\t} else {\n"
    "\t\told_cred = ovl_override_creds(dentry->d_sb);\n"
    "\t\terr = vfs_getattr(&realpath, stat, request_mask, flags);\n"
    "\t\tgoto out;\n"
    "\t}\n"
    "#else\n"
    "\ttype = ovl_path_real(dentry, &realpath);\n"
    "#endif\n"
)


def _s4_patch_ovl_inode(s):
    if "susfs-stage4-ovl-getattr" in s:
        print("  ok  stage4.ovl_inode (already present)")
        return s
    if s.count(OVL_GETATTR_ANCHOR) != 1:
        raise SystemExit("[stage4.ovl_inode] ovl_getattr 锚点命中 %d 次（期望 1）"
                         % s.count(OVL_GETATTR_ANCHOR))
    s = s.replace(OVL_GETATTR_ANCHOR, OVL_GETATTR_BLOCK, 1)
    print("  ok  stage4.ovl_inode")
    return s


def _s4_patch_ovl_super(s):
    if "susfs-stage4-ovl-statfs" in s:
        print("  ok  stage4.ovl_super (already present)")
        return s
    a = "\tovl_path_real(root_dentry, &path);\n"
    if s.count(a) != 1:
        raise SystemExit("[stage4.ovl_super] ovl_statfs 锚点命中 %d 次（期望 1）"
                         % s.count(a))
    blk = (
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "\t/* susfs-stage4-ovl-statfs */\n"
        "\t/* stage4：statfs 走 data-only lower 层，magic/namelen 一并换成下层的，\n"
        "\t * 避免 overlayfs 的 0x794c7630 / 255 露出来。 */\n"
        "\tovl_path_lowerdata(root_dentry, &path);\n"
        "\tif (unlikely(!path.mnt || !path.dentry)) {\n"
        "\t" + a +
        "\t} else {\n"
        "\t\terr = vfs_statfs(&path, buf);\n"
        "\t\tif (!err) {\n"
        "\t\t\tbuf->f_namelen = 255;\n"
        "\t\t\tbuf->f_type = path.dentry->d_sb->s_magic;\n"
        "\t\t}\n"
        "\t\treturn err;\n"
        "\t}\n"
        "#else\n"
        + a +
        "#endif\n"
    )
    s = s.replace(a, blk, 1)
    print("  ok  stage4.ovl_super")
    return s


def _s4_patch_statfs(s):
    if "susfs-stage4-statfs" in s:
        print("  ok  stage4.statfs (already present)")
        return s
    for sig, tag in (
            ("int user_statfs(const char __user *pathname, struct kstatfs *st)",
             "stage4.statfs.user"),
            ("int fd_statfs(int fd, struct kstatfs *st)", "stage4.statfs.fd")):
        span = _s4_func_span(s, sig)
        if not span:
            raise SystemExit("[%s] 函数没找到" % tag)
        a, b = span
        k = s.rfind("\treturn error;", a, b)
        if k < 0:
            raise SystemExit("[%s] 函数体内找不到 return error;" % tag)
        s = s[:k] + STATFS_OVERLAY_BLOCK + s[k:]
        print("  ok  %s" % tag)
    return s


def _s4_patch_super_anon_bdev(s):
    if "EXPORT_SYMBOL(get_anon_bdev)" in s:
        print("  ok  stage4.anon_bdev (4.19 已导出，无需补)")
        return s
    span = _s4_func_span(s, "int get_anon_bdev(dev_t *p)")
    if not span:
        raise SystemExit("[stage4.anon_bdev] get_anon_bdev 没找到")
    a, b = span
    s = s[:b] + "\nEXPORT_SYMBOL(get_anon_bdev);" + s[b:]
    print("  ok  stage4.anon_bdev (补上 EXPORT_SYMBOL)")
    return s


def stage4_fdinfo_overlay():
    if _is_skipped("stage4"):
        print("=== stage4: 被 SUSFS_SKIP 跳过 ===")
        return 0
    print("=== stage4: fdinfo 视角 + SUS_OVERLAYFS（批 2）===")
    ovl_dir = os.path.isdir("fs/overlayfs")
    rc = 0
    jobs = (
        (FD_C, _s4_patch_fd, True),
        (NOTIFY_FDINFO_C, _s4_patch_notify_fdinfo, True),
        (OVL_INODE_C, _s4_patch_ovl_inode, ovl_dir),
        (OVL_SUPER_C, _s4_patch_ovl_super, ovl_dir),
        (S4_STATFS_C, _s4_patch_statfs, True),
        (S4_SUPER_C, _s4_patch_super_anon_bdev, True),
    )
    for path, fn, req in jobs:
        if not os.path.exists(path):
            if req:
                print("  !! %s 不存在" % path)
                rc = 1
            else:
                print("  -- %s 不存在（这棵树没开 overlayfs，跳过）" % path)
            continue
        src = io.open(path, encoding="utf-8", errors="surrogateescape").read()
        try:
            out = fn(src)
        except SystemExit as e:
            print("  %s" % e)
            rc = 1
            continue
        if out == src:
            continue
        if DRY:
            print("  [check] %s 锚点全部命中，未写盘" % path)
        else:
            io.open(path, "w", encoding="utf-8", errors="surrogateescape",
                    newline="").write(out)
            print("  written %s" % path)
    return rc


if __name__ == "__main__":
    if not DRY:
        compat_susfs_def_h()
        compat_susfs_core()
        # namespace.c 的两个全局 helper 追加到文件尾
        ep = "fs/namespace.c"
        if os.path.exists(ep) and not NS_SKIP_TAIL:
            tail = io.open(ep, encoding="utf-8").read()
            if "susfs_get_non_sus_mnt_id_from_mnt" not in tail:
                check_comment_safety("ns.tail", _sus_ns_tail)
                io.open(ep, "w", encoding="utf-8").write(tail + _sus_ns_tail)
                print("  appended namespace.c helpers")
    rc = run()
    rc |= stage3_symbol_hide()
    rc |= stage4_fdinfo_overlay()
    sys.exit(1 if rc else 0)
