/*
 * Copyright (c) 2026, caihong-woa project. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * caihong 合体 boot 共享常数头（R3 批 #102，2026-12-24）。
 *
 * 消费方：
 *   - Library/CaiHongPlatformBootManagerLib（菜单动作条目注册）
 *   - Applications/CaiHongSetDefault（请求页写入薄应用）
 *
 * 常量来源（同设备活体验证，非推测）：
 *   - tools/combined-boot/selector/bootselect.c（选择器 v5，消费端）
 *   - tools/combined-boot/windows/bootswitch.ps1（Windows 侧写入端先例）
 *   - docs/forensics-2026-12-24-live.md §2（部署 boot_b 布局字节级破译）
 *   - docs/combined-boot-menu-plan.md（布局口径钉死记录）
 *
 * ⚠ 本机 fork 基线更正（2026-12-26）：以下常量按**本机实际 boot** 重算，
 *   与上游文档（ABC9118 设备那颗 boot_b）不同。请求页偏移随各自内核
 *   image_size(span) 走，不是通用常数。
 *   本机基线 = boot_a (/dev/block/sde13, 活动槽 _a)，sha256 ef33fe88…，
 *   kernel_size 35,826,176 / code1 1470ADEE / span 0x23E0000。
 *   数值取自 CI 产出的 layout（build-combined-boot 的
 *   caihong-combined-*.json：request_page_sector 73480 / selector_file
 *   0x23F1000 / shim_file 0x2401000 / fd_file 0x2401070 /
 *   new_kernel_size 0x2802000），与选择器侧同源——CI 从同一 layout.json
 *   动态注入 REQ/SEL/SHIM_KREL（build-combined-boot.yml L119-133），
 *   本头必须跟着改并重跑 build-uefi，否则固件与选择器对不上。
 *
 * 布局（boot 分区相对偏移）：
 *   0x0000000  v4 boot image 头（ANDROID! magic @0）
 *   0x0001000  kernel 数据起点（Image 头；code1 @ Image+0x04）
 *   0x23E1000  请求页 4 KiB（CHSB 协议，LBA 73480）
 *   0x23F1000  选择器槽 64 KiB（v5 4272B）
 *   0x2401000  BootShim 112B
 *   0x2401070  产品 FD（4 MiB）
 *   0x2802000  kernel_size（合体尾部）
 */

#ifndef _CAIHONG_COMBINED_BOOT_H_
#define _CAIHONG_COMBINED_BOOT_H_

//
// 请求页协议（CHSB）。格式：u32 magic / u32 target / u32 ~target / u32 seq。
// 选择器消费语义：magic 不符、全零、半写、垃圾值一律回落 Android（不变砖）。
//
#define CH_COMBINED_REQ_MAGIC       0x43485342u   // 'CHSB'
#define CH_COMBINED_REQ_LBA         73480u        // 0x23E1000 / 0x200（分区相对，本机 boot_a）
#define CH_COMBINED_REQ_SIZE        0x1000u
#define CH_COMBINED_TARGET_ANDROID  0u
#define CH_COMBINED_TARGET_UEFI     1u
#define CH_COMBINED_SEQ_MASK        0x7FFFFFFFu   // bootswitch.ps1 同款 seq 递增掩码

// 合体镜像 kernel 段布局（分区相对）。
#define CH_COMBINED_KERNEL_DATA_OFF 0x1000u       // v4 头后 kernel 数据起点
#define CH_COMBINED_CODE1_OFF       0x04u         // arm64 Image 头 code1（4 字节 B/BL，@+0x04；
                                                  //  +0x00 是 code0 = "MZ"，+0x08 是 text_offset）
#define CH_COMBINED_SELECTOR_KREL   0x23F1000u    // 选择器槽（64 KiB）
#define CH_COMBINED_SHIM_KREL       0x2401000u    // BootShim（112B）
#define CH_COMBINED_FD_KREL         0x2401070u    // 产品 FD（4 MiB）
#define CH_COMBINED_KERNEL_SIZE     0x2802000u    // kernel_size（合体尾部）
#define CH_COMBINED_ZONE_BASE       0x23F0000u    // 合体布局区 [base, kernel_size)
// 本机原厂 code1 = 1470ADEE → 跳转目标 0x1C2C7C0（落合体区外——门控判别依据）；
// 合体件 code1 由 CI 改写为跳选择器槽 → 目标 0x23F1004（落区内）。

// 门控用 magic。
#define CH_COMBINED_BOOT_MAGIC      "ANDROID!"    // boot image 头 magic（分区 LBA 0）
#define CH_COMBINED_GPT_SIGNATURE   "EFI PART"

// 动作薄应用 FV 文件 GUID（与 Applications/CaiHongSetDefault/
// CaiHongSetDefault.inf FILE_GUID 逐字一致——库经此构造 FvFile
// 设备路径注册动作条目；单一来源防漂移）。
#define CH_COMBINED_SETDEFAULT_FILE_GUID \
  { 0x9F4B3C2D, 0x5E6F, 0x4A70, { 0x8B, 0x1C, 0x3D, 0x4E, 0x5F, 0x60, 0x71, 0x82 } }

#endif
