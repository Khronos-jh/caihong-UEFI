/** @file
  UFS 主机控制器适配器的入口诊断信箱。

  为什么需要它（真机 2026-12-27 实测）：CaiHongUfsHc 在 APRIORI 里最早派发，
  它的 DEBUG_ERROR 行（"CaiHongUfsHc: start %r"）确实写进了帧缓冲，但随后
  CaiHongDiag 与 BootManagerMenuApp 的滚屏把它推出了可见区——本 FD 没有串口
  日志通道，屏幕上只看得见最后几行。结果就是应用侧读到 ufs_hc=0（协议没发布），
  却拿不到"哪一步、什么错误码"。

  信箱做法：驱动入口把 (步数, 返回码) 写进一个 **非易失属性** 变量。这颗固件
  PcdEmuVariableNvModeEnable=TRUE（caihong.dsc:114），变量只活在本次启动的 RAM
  里、跨断电自动消失——正好是一次性信箱的语义，不会在盘上留垃圾。
  CaiHongSetDefault 应用读回并打印。

  步数与 ChUfsStart 的编号一一对应（0 = 进了入口但没返回，即中途异常）：
    1  GDSC/AHB 时钟            失败 → EFI_NOT_READY
    2  HCE/HCS 控制器就绪        失败 → EFI_NOT_READY   ← 与步 1 同码，故必须带步数
    3  apps_smmu SID 0x60 bypass 失败 → 见 ChUfsSetupSmmuBypass（含 EFI_UNSUPPORTED）
    4  EBS quiesce 事件注册      失败 → CreateEvent 的返回码
    5  从 ABL PowerDown(0x33) 唤醒到 Active(0x11) 失败 → EFI_TIMEOUT / EFI_DEVICE_ERROR
    6  发布 HC+平台协议+设备路径（成功即 ufs_hc>0）

  注意：EFI_STATUS 是 64 位有符号，别截成 32 位存——高位 0x80000000 是
  "错误"标志本身，截断后 %r 会把错误打印成成功。
**/

#ifndef CH_UFS_DIAG_H_
#define CH_UFS_DIAG_H_

#define CH_UFS_DIAG_VAR_NAME  L"ChUfsDiag"
#define CH_UFS_DIAG_MAGIC     0x43485546U   // 'C' 'H' 'U' 'F'

// 步数 0 的专用返回码占位：表示"入口已进、尚未返回"（中途异常）。
#define CH_UFS_DIAG_ENTERED   ((EFI_STATUS)0x8000000000000086ULL)  // EFI_NOT_STARTED

typedef struct {
  UINT32     Magic;
  UINT32     Step;      // 1..6，见文件头
  EFI_STATUS Status;    // 全宽保存，勿截断
} CH_UFS_DIAG;

#endif // CH_UFS_DIAG_H_
