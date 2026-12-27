/**
  Copyright (c) 2026, caihong-woa project. All rights reserved.

  SPDX-License-Identifier: BSD-2-Clause-Patent

  caihong 默认系统设置薄应用（R3 菜单线，批 #102，2026-12-24；
  CHSB2 协议升级，GUI 批，2026-12-26）。

  定位：FV 驻留 UEFI 应用（UEFI_APPLICATION），经 Boot#### 动作型
  条目（CATEGORY_APP）从 BDS 菜单启动——不在默认自动启动序列。
  参数化：单一 FV 应用 + 两个 Boot#### 条目，OptionalData 首字节
  ASCII '0'/'1' = 合体 boot 请求页 target（MsBootOptionsLib
  "SSD"/"USB" OptionalData 先例同款风格）。

  执行流程（含失败语义——拒绝优先，不变砖）：
    1. 自识别：遍历 BootOrder/Boot####，按 FilePath 匹配本镜像
       LoadedImage->FilePath，读 OptionalData 首字节；
       匹配失败/非法 → 拒绝（不写）；
    2. 定位：自解析 GPT（BlockIo 磁盘句柄，不依赖 PartitionDxe
       命名 API），按分区名 boot_a/boot_b 收集（双槽——拍板⑦）；
    3. 逐分区三重门控 + 写页 + 回读：
       Gate D 尺寸：分区 ≥ CH_COMBINED_KERNEL_SIZE + 页；
       Gate A 头：分区 LBA 0 == "ANDROID!"；
       Gate B 合体特征：code1（Image+0x04，arm64 头 code0=MZ @+0x00 /
         text_offset @+0x08）为 B/BL 且跳转目标
         落合体布局区 [0x23F0000, kernel_size)——本机原厂 code1 目标
         0x1C2C7C0 落区外，判别原厂/合体；
       Gate C 页：CHSB2 v2 记录全检通过 / CHSB v1 兼容记录通过 /
         全零（+ Gate B 通过，合体未初始化页）→ 可写；
         其他（垃圾/半写/原厂 ramdisk 字节）→ 拒绝该分区；
       写：CHSB2 v2 记录（magic/ver=2/size=64/target/seq++/
         generation 保留或全零/crc32/reserved 零），只写 4 KiB
         （扇区 73480 起），RMW 按 BlockIo 块粒度；
       校验：回读整页逐字节比对。
    4. 收尾：全部找到的分区都写验证通过 → Print + 3s + 暖重置
       （走原厂 ABL 路径，选择器消费新页）；任一拒绝/失败/零写入
       → Print 原因 + 10s + Shutdown（确定态）。

  依赖：M4 = UEFI 侧 UFS 写活体验证（本应用即 M4 载体）；写路径
  经我方全开源栈 CaiHongUfsHc→UfsPassThru→ScsiDisk→BlockIo。
  GPT 解析/门控纪律参照 tools/combined-boot/windows/bootswitch.ps1
  （自研，双证一致），不复制其代码。

  CHSB2 协议（定案 §2.1 R2 升级 = SunUEFI NEXTv1 语义单页形态）：
  v2 记录 64B = magic 'CHSB'/ver=2/size=64/target/seq u64/
  generation[16]（FD sha256 前 16 字节；本应用保留现有页 generation，
  未绑定页写全零）/crc32（[40,44) 归零整记录）/reserved[20] 零。
  v1 页（magic/target/~target/seq u32）读者兼容映射；任何写者写出
  即升级 v2。过渡语义：仓库现态 v6 选择器读 v2 页 = 安全回落
  Android（不变砖；GUI 批 B 读者闭合后正常消费）。

  并发注意：本应用不经 DXE 派发（Boot#### 启动），BDS 期运行；
  UFS doorbell write guard（G7）当前未启用——bring-up 需写，
  写纪律=仅请求页 4 KiB（bootswitch 同款）。
**/

#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/DevicePathLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>

#include <Protocol/BlockIo.h>
#include <Protocol/DevicePath.h>
#include <Protocol/DriverBinding.h>
#include <Protocol/LoadedImage.h>

#include <Guid/GlobalVariable.h>

// 只借 GUID 做句柄计数，不引 <Protocol/UfsHostController.h>：该头在 Mu pin
// （cfb93724）上的可达路径未核，引了可能编不过；GUID 符号由 INF [Protocols]
// 经 AutoGen 提供。声明处见 MdeModulePkg.dec:703（EDK2 master 已核）。
extern EFI_GUID  gEdkiiUfsHostControllerProtocolGuid;

#include "../../Include/CombinedBoot.h"
#include "../../Include/ChUfsDiag.h"

/**
  打印 CaiHongUfsHc 的入口诊断信箱（步数 + 返回码）。

  必须在 ChLocateBootParts 的【提前返回路径】上也调用：bio=0 时函数在
  LocateHandleBuffer(Not Found) 处就 return 了，末尾汇总行根本不执行
  ——真机 2026-12-27 的照片正是这条路径（只见 LocateHandleBuffer Not Found，
  没有 handles=/gptdisks= 汇总行）。
**/
STATIC
VOID
ChPrintUfsDiag (
  VOID
  )
{
  CH_UFS_DIAG  Diag;
  UINTN        Sz = sizeof (Diag);
  EFI_STATUS   S;

  S = gRT->GetVariable (
           CH_UFS_DIAG_VAR_NAME,
           &gEfiGlobalVariableGuid,
           NULL,
           &Sz,
           &Diag
           );
  if (!EFI_ERROR (S) && (Sz == sizeof (Diag)) && (Diag.Magic == CH_UFS_DIAG_MAGIC)) {
    // step=0 且 st=EFI_NOT_STARTED => 驱动进了入口但没返回（中途异常）；
    // 驱动句柄压根没出现（本行报 not found）=> 镜像没被派发，属 FV/APRIORI 问题。
    Print (L"CH SD: ufs entry step=%u st=%r\n", Diag.Step, Diag.Status);
  } else {
    Print (L"CH SD: ufs entry diag not found (%r)\n", S);
  }
}

#define CH_SETDEFAULT_MAX_DISKS     8
#define CH_SETDEFAULT_MAX_PARTS     16

typedef struct {
  EFI_HANDLE DiskHandle;
  UINT64     FirstLBA;
  UINT64     LastLBA;
  UINT32     BlockSize;   // 该盘 Media->BlockSize（caihong UFS LUN = 4096）。
                          // GPT 的 LBA 一律以此为单位，乘 512 会把地址算小 8 倍。
  CHAR16     Name[8];
} CH_BOOT_PART;

/**
  小端 u32/u64 读取（请求页/GPT 头字段）。
**/
STATIC UINT32 ChReadU32Le (IN CONST UINT8 *p)
{
  return (UINT32)p[0] | ((UINT32)p[1] << 8) | ((UINT32)p[2] << 16) | ((UINT32)p[3] << 24);
}

STATIC UINT64 ChReadU64Le (IN CONST UINT8 *p)
{
  return (UINT64)p[0] | ((UINT64)p[1] << 8) | ((UINT64)p[2] << 16) | ((UINT64)p[3] << 24) |
         ((UINT64)p[4] << 32) | ((UINT64)p[5] << 40) | ((UINT64)p[6] << 48) | ((UINT64)p[7] << 56);
}

/**
  IEEE CRC32（reflected，与 packer/bootswitch/选择器读者同式）。
**/
STATIC UINT32 ChCrc32 (IN CONST UINT8 *p, IN UINTN n)
{
  UINT32 Crc = 0xFFFFFFFFu;
  for (UINTN i = 0; i < n; ++i) {
    Crc ^= p[i];
    for (UINTN b = 0; b < 8; ++b) {
      Crc = (Crc >> 1) ^ (0xEDB88320u & (0u - (Crc & 1u)));
    }
  }
  return ~Crc;
}

/**
  请求页解析（CHSB2 仲裁 + v1 兼容）。
  返回 0=NONE（无效/垃圾/全零）/1=v1/2=v2；Seq/Generation 仅有效态填充
  （v1 generation 全零 = 未绑定）。Target 不输出（写者不消费当前 target）。
**/
STATIC UINT8 ChParsePage (
  IN  CONST UINT8 *Page,
  OUT UINT64    *Seq,
  OUT UINT8     Generation[CH_COMBINED_GEN_BYTES]
  )
{
  UINT32 Ver, Size, Tgt, CrcStored, CrcCalc;
  UINT64 Seq64;
  BOOLEAN V2Ok;

  *Seq = 0;
  ZeroMem (Generation, CH_COMBINED_GEN_BYTES);

  if (ChReadU32Le (Page + 0) != CH_COMBINED_REQ_MAGIC) {
    return 0;
  }

  /* v2 全检：字段界 + target 界 + reserved 零 + CRC + seq 防回退 */
  Ver  = ChReadU32Le (Page + 4);
  Size = ChReadU32Le (Page + 8);
  Tgt  = ChReadU32Le (Page + 12);
  Seq64 = ChReadU64Le (Page + 16);
  V2Ok = (Ver == CH_COMBINED_REQ_VER2) &&
         (Size == CH_COMBINED_REQ_REC_SIZE) &&
         (Tgt == CH_COMBINED_TARGET_ANDROID || Tgt == CH_COMBINED_TARGET_UEFI);
  if (V2Ok) {
    for (UINTN i = CH_COMBINED_REQ_CRC_OFF + 4; i < CH_COMBINED_REQ_REC_SIZE; ++i) {
      if (Page[i] != 0) {
        V2Ok = FALSE;
        break;
      }
    }
  }
  if (V2Ok) {
    UINT8 Rec[CH_COMBINED_REQ_REC_SIZE];
    CopyMem (Rec, Page, CH_COMBINED_REQ_REC_SIZE);
    ZeroMem (Rec + CH_COMBINED_REQ_CRC_OFF, 4);
    CrcStored = ChReadU32Le (Page + CH_COMBINED_REQ_CRC_OFF);
    CrcCalc = ChCrc32 (Rec, CH_COMBINED_REQ_REC_SIZE);
    if (CrcCalc != CrcStored) {
      V2Ok = FALSE;
    }
  }
  if (V2Ok && Seq64 == 0 && Tgt != CH_COMBINED_TARGET_ANDROID) {
    V2Ok = FALSE;   /* seq=0 仅允许 target=0（防回退） */
  }
  if (V2Ok) {
    *Seq = Seq64;
    CopyMem (Generation, Page + 24, CH_COMBINED_GEN_BYTES);
    return 2;
  }

  /* v1 兼容（magic/target/~target/seq u32） */
  Tgt = ChReadU32Le (Page + 4);
  if ((Tgt == CH_COMBINED_TARGET_ANDROID || Tgt == CH_COMBINED_TARGET_UEFI) &&
      (ChReadU32Le (Page + 8) == (Tgt ^ 0xFFFFFFFFu))) {
    *Seq = ChReadU32Le (Page + 12);
    return 1;
  }
  return 0;
}

/**
  构造 CHSB2 v2 页（64B 记录 + 零填充）。Generation=NULL = 全零（未绑定）。
**/
STATIC VOID ChBuildPageV2 (
  IN  UINT8   Target,
  IN  UINT64  Seq,
  IN  CONST UINT8 *Generation,
  OUT UINT8   Page[CH_COMBINED_REQ_SIZE]
  )
{
  UINT32 V;
  UINT8  Rec[CH_COMBINED_REQ_REC_SIZE];

  ZeroMem (Page, CH_COMBINED_REQ_SIZE);
  V = CH_COMBINED_REQ_MAGIC;      CopyMem (Page + 0, &V, 4);
  V = CH_COMBINED_REQ_VER2;       CopyMem (Page + 4, &V, 4);
  V = CH_COMBINED_REQ_REC_SIZE;   CopyMem (Page + 8, &V, 4);
  V = (UINT32)Target;             CopyMem (Page + 12, &V, 4);
  CopyMem (Page + 16, &Seq, sizeof (Seq));
  if (Generation != NULL) {
    CopyMem (Page + 24, Generation, CH_COMBINED_GEN_BYTES);
  }
  CopyMem (Rec, Page, CH_COMBINED_REQ_REC_SIZE);
  ZeroMem (Rec + CH_COMBINED_REQ_CRC_OFF, 4);   /* CRC 域按零计算 */
  V = ChCrc32 (Rec, CH_COMBINED_REQ_REC_SIZE);
  CopyMem (Page + CH_COMBINED_REQ_CRC_OFF, &V, 4);
}

/**
  块粒度字节读写（BlockIo LBA = Media->BlockSize 单位；本函数接受【字节】
  偏移，内部按 BlockSize 换算并做包含块读取 + 切片拷贝，兼容任意 BlockSize。
  ⚠ 调用方传入的字节偏移里，凡由 GPT LBA 派生者必须乘 Media->BlockSize，
  不是乘 512 —— caihong 的 UFS LUN 是 4Kn，乘 512 会把地址算小 8 倍，
  导致 GPT 头找不到、Gate D 尺寸误判、门控全拒（2026-12-26 真机实测）。
  唯一例外：CH_COMBINED_REQ_LBA 是 boot 镜像文件内的 512B 扇区号（CI layout
  导出），×512 得分区内字节偏移，与 GPT 的 LBA 单位无关，【不要】改成 BlockSize。
  写 = 读改全块 + 写回）。
**/
STATIC EFI_STATUS ChReadBytes (
  IN  EFI_BLOCK_IO_PROTOCOL *Blk,
  IN  UINT64                ByteOffset,
  IN  UINTN                 Size,
  OUT VOID                  *Buf
  )
{
  UINT32  BlockSize;
  UINT64  StartBlock;
  UINT64  EndBlock;
  UINT8   *Scratch;
  EFI_STATUS Status;

  if (Blk->Media == NULL || Size == 0) {
    return EFI_INVALID_PARAMETER;
  }
  BlockSize = Blk->Media->BlockSize;
  StartBlock = ByteOffset / BlockSize;
  EndBlock   = (ByteOffset + Size - 1) / BlockSize;

  Scratch = AllocatePool ((UINTN)(EndBlock - StartBlock + 1) * BlockSize);
  if (Scratch == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }
  Status = Blk->ReadBlocks (Blk, Blk->Media->MediaId, StartBlock,
                            (UINTN)(EndBlock - StartBlock + 1) * BlockSize, Scratch);
  if (!EFI_ERROR (Status)) {
    CopyMem (Buf, Scratch + (UINTN)(ByteOffset % BlockSize), Size);
  }
  FreePool (Scratch);
  return Status;
}

STATIC EFI_STATUS ChWriteBytes (
  IN EFI_BLOCK_IO_PROTOCOL *Blk,
  IN UINT64                ByteOffset,
  IN UINTN                 Size,
  IN CONST VOID            *Buf
  )
{
  UINT32  BlockSize;
  UINT64  StartBlock;
  UINT64  EndBlock;
  UINT8   *Scratch;
  EFI_STATUS Status;

  if (Blk->Media == NULL || Size == 0) {
    return EFI_INVALID_PARAMETER;
  }
  if (Blk->Media->ReadOnly) {
    return EFI_WRITE_PROTECTED;
  }
  BlockSize = Blk->Media->BlockSize;
  StartBlock = ByteOffset / BlockSize;
  EndBlock   = (ByteOffset + Size - 1) / BlockSize;

  Scratch = AllocatePool ((UINTN)(EndBlock - StartBlock + 1) * BlockSize);
  if (Scratch == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }
  // 读改全块（RMW）→ 只改目标切片 → 写回 → Flush
  Status = Blk->ReadBlocks (Blk, Blk->Media->MediaId, StartBlock,
                            (UINTN)(EndBlock - StartBlock + 1) * BlockSize, Scratch);
  if (!EFI_ERROR (Status)) {
    CopyMem (Scratch + (UINTN)(ByteOffset % BlockSize), Buf, Size);
    Status = Blk->WriteBlocks (Blk, Blk->Media->MediaId, StartBlock,
                               (UINTN)(EndBlock - StartBlock + 1) * BlockSize, Scratch);
    if (!EFI_ERROR (Status)) {
      Blk->FlushBlocks (Blk);
    }
  }
  FreePool (Scratch);
  return Status;
}

/**
  以下两个函数服务自识别（ChFindOwnBootOption）。
  ⚠ 旧注释曾断言"Boot#### 的 FilePath 与本镜像 LoadedImage->FilePath 同为
  FvFile 设备路径，可逐字节比对"——2026-12-26 真机证伪：菜单启动本应用后
  自识别返回 invalid，动作条目全死。现改为枚举全部 Boot#### + 按 FV FILE_GUID
  节点匹配，详见 ChFindOwnBootOption 的注释。
**/
// 设备路径节点（MdePkg Protocol/DevicePath.h）：
//   MEDIA_DEVICE_PATH = 0x04 类型；其下子类型
//     0x01 HARDDRIVE / 0x02 CDROM / 0x03 BIOS_VENDOR
//     0x04 FILE_PATH（字符串，【不是】GUID）
//     0x05 FW_VOL_DEVICE_PATH（FV 卷 GUID）
//     0x06 FW_VOL_FILEPATH_DEVICE_PATH（FV 文件 GUID）← 我们要的
//   2026-12-26 真机第一轮误用 0x04（当成 FV 文件节点）→ "no FV file node"。
// 按原始字节解析，不依赖 typedef，避免 Mu 树版本结构名差异。
#define CH_DP_TYPE_MEDIA       0x04u
#define CH_DP_SUBTYPE_FVFILE   0x06u
#define CH_DP_SUBTYPE_FVVOL    0x05u
#define CH_DP_END_TYPE         0xFFu
#define CH_DP_MIN_NODE_LEN     4u

/**
  诊断用：打印设备路径前 MaxNodes 个节点的 类型/子类型/长度。
  下次再对不上，屏幕上直接能看到真实节点形状，不用再来一轮编译。
**/
STATIC VOID ChDumpPath (IN CONST CHAR16 *Tag, IN CONST EFI_DEVICE_PATH_PROTOCOL *Path, IN UINTN MaxNodes)
{
  CONST UINT8 *p = (CONST UINT8 *)Path;
  UINTN        n = 0;
  UINT8        Type, Sub;
  UINT16       Len;

  if (Path == NULL) {
    Print (L"%s: (null path)\n", Tag);
    return;
  }
  Print (L"%s:", Tag);
  while (n < MaxNodes) {
    Type = p[0];
    Sub  = p[1];
    Len  = (UINT16)(p[2] | ((UINT16)p[3] << 8));
    if (Len < CH_DP_MIN_NODE_LEN) {
      Print (L" [bad len %02x at node %u]\n", Len, (UINT32)n);
      return;
    }
    Print (L" %02x/%02x/%04x", Type, Sub, Len);
    n++;
    if (Type == CH_DP_END_TYPE && Sub == CH_DP_END_TYPE) {
      Print (L" (END)\n");
      return;
    }
    p += Len;
  }
  Print (L" ...(truncated)\n");
}

/**
  从设备路径里取第一个 FV 文件节点（MEDIA/0x06）的 GUID。
  返回 TRUE = 找到；遇 END 或畸形长度即停（防死循环）。
**/
STATIC BOOLEAN ChPathGetFvGuid (IN CONST EFI_DEVICE_PATH_PROTOCOL *Path, OUT UINT8 *Guid)
{
  CONST UINT8 *p = (CONST UINT8 *)Path;
  UINT8        Type, Sub;
  UINT16       Len;

  if (Path == NULL) {
    return FALSE;
  }
  while (TRUE) {
    Type = p[0];
    Sub  = p[1];
    Len  = (UINT16)(p[2] | ((UINT16)p[3] << 8));
    if (Type == CH_DP_END_TYPE && Sub == CH_DP_END_TYPE) {
      return FALSE;                       // 整条走完，没有 FV 文件节点
    }
    if (Len < CH_DP_MIN_NODE_LEN) {
      return FALSE;                       // 畸形长度：立即停，绝不继续前移
    }
    if (Type == CH_DP_TYPE_MEDIA && Sub == CH_DP_SUBTYPE_FVFILE && Len >= 20) {
      CopyMem (Guid, p + 4, 16);
      return TRUE;
    }
    p += Len;
  }
}

/**
  从 EFI_LOAD_OPTION 原始缓冲取 OptionalData 首字节（'0'/'1'）作为 target。
  布局：Attributes(u32)@0 / FilePathListLength(u16)@4 / Description(UTF-16 NUL)@8
        / FilePath[FpLen] / OptionalData
**/
STATIC BOOLEAN ChTargetFromLoadOption (IN CONST UINT8 *Data, IN UINTN DataSize, OUT UINT8 *Target)
{
  UINT16  FpLen;
  UINTN   Desc;
  UINTN   Opt;

  if (Data == NULL || DataSize < 12) {
    return FALSE;
  }
  FpLen = (UINT16)(Data[4] | (Data[5] << 8));
  Desc  = 0;
  while (8 + Desc + 1 < DataSize && (Data[8 + Desc] != 0 || Data[8 + Desc + 1] != 0)) {
    Desc += 2;
  }
  Desc += 2;   // 含 NUL
  if (FpLen < 12 || 8 + Desc + FpLen > DataSize) {
    return FALSE;
  }
  Opt = 8 + Desc + FpLen;
  if (DataSize >= Opt + 1 && (Data[Opt] == '0' || Data[Opt] == '1')) {
    *Target = (UINT8)(Data[Opt] - '0');
    return TRUE;
  }
  return FALSE;
}

/**
  自识别：找出启动本镜像的 Boot#### 条目，读 OptionalData 首字节 = 请求页 target。

  2026-12-26 真机实测重写（原实现打印 "boot option or OptionalData invalid"
  后拒绝，菜单路径整体失效）。原实现两处致命假设：
    1. 只遍历 BootOrder —— 但 BootManagerMenuApp 枚举的是【所有】Boot#### 变量，
       而本应用的条目是 CATEGORY_APP 动作条目、按设计不进默认启动序列，
       于是「菜单能启动、这里找不到」是必然结果；
    2. 整条 FilePath 逐字节相等 —— BDS 加载 FV 驻留应用后回写的
       LoadedImage->FilePath 与 LoadOption 内的路径不保证字节一致
       （节点裁剪/填充差异即致 CompareMem 失败）；且原循环在长度偶然相等时
       直接 break，后续条目不再看。
  改为：枚举全部 Boot####，按 FV FILE_GUID 节点匹配（该 GUID 与
  Applications/CaiHongSetDefault/CaiHongSetDefault.inf 的 FILE_GUID 单一同源，
  见 CombinedBoot.h 的 CH_COMBINED_SETDEFAULT_FILE_GUID），
  OptionalData 首字节 '0'/'1' 判定保持不变。
**/
STATIC BOOLEAN ChFindOwnBootOption (OUT UINT8 *Target)
{
  EFI_STATUS                Status;
  EFI_LOADED_IMAGE_PROTOCOL *Img;
  EFI_DEVICE_PATH_PROTOCOL  *OwnPath;
  EFI_GUID                  OwnGuidG;   // 结构体而非 UINT8[]：保证 %g 打印时对齐
  CHAR16                    Name[256];
  UINTN                     NameSize;
  EFI_GUID                  VarGuid;
  UINTN                     VarSize;
  UINT8                     *Data;
  UINTN                     TotalVars = 0;  // 变量枚举总数（诊断：0 = 变量服务没给东西）
  UINTN                     Scanned = 0;
  UINTN                     NodeHits = 0;
  UINTN                     GuidHits = 0;
  BOOLEAN                   Found = FALSE;
  STATIC CONST EFI_GUID     mChSelfGuid = CH_COMBINED_SETDEFAULT_FILE_GUID;

  *Target = 0xFF;

  Status = gBS->HandleProtocol (gImageHandle, &gEfiLoadedImageProtocolGuid, (VOID **)&Img);
  if (EFI_ERROR (Status) || Img->FilePath == NULL) {
    Print (L"CH SetDefault: no LoadedImage FilePath (%r)\n", Status);
    return FALSE;
  }
  OwnPath = Img->FilePath;
  ChDumpPath (L"CH SetDefault: own path", OwnPath, 8);
  if (!ChPathGetFvGuid (OwnPath, (UINT8 *)&OwnGuidG)) {
    Print (L"CH SetDefault: own FilePath has no FV file node (subtype 04/06)\n");
    return FALSE;
  }
  // 明文打印自身 FV 文件 GUID：若下轮仍 guidHits=0，直接和 .inf 的 FILE_GUID 对字面
  Print (L"CH SetDefault: own FV GUID %g\n", &OwnGuidG);
  // 交叉校验：自身 FV 文件 GUID 应等于 CombinedBoot.h 里的常量
  // （该常量与 CaiHongSetDefault.inf 的 FILE_GUID 单一同源）。
  // 不等只告警不拒——匹配仍按自身实际 GUID 走，避免常量漂移把功能整体打死。
  if (CompareMem (&OwnGuidG, &mChSelfGuid, 16) != 0) {
    Print (L"CH SetDefault: own FV GUID differs from header constant (inf drift?)\n");
  }

  // 首选：BootCurrent。UEFI 规定 BDS 经 EfiBootManagerBoot 启动某 Boot#### 时，
  // 把被启动项编号写进全局变量 BootCurrent。本应用正是被菜单条目启动起来的，
  // 所以 BootCurrent 就是"启动我的那一项"—— 不需要枚举、也不需要路径匹配。
  // （真机两轮证明枚举这条路不可靠：scanned 恒 0。）
  {
    UINT16  CurNum;
    UINTN   CurSize = sizeof (CurNum);
    UINT32  Attr = 0;
    CHAR16  CurName[16];
    UINT8   *CurData = NULL;
    UINTN   CurDataSize = 0;

    Status = gRT->GetVariable (L"BootCurrent", &gEfiGlobalVariableGuid, &Attr, &CurSize, &CurNum);
    Print (L"CH SetDefault: BootCurrent %r size=%u\n", Status, (UINT32)CurSize);
    if (!EFI_ERROR (Status) && CurSize == sizeof (CurNum)) {
      UnicodeSPrint (CurName, sizeof (CurName), L"Boot%04x", CurNum);
      Status = gRT->GetVariable (CurName, &gEfiGlobalVariableGuid, NULL, &CurDataSize, NULL);
      if (Status == EFI_BUFFER_TOO_SMALL && CurDataSize >= 12) {
        CurData = AllocatePool (CurDataSize);
        if (CurData != NULL &&
            !EFI_ERROR (gRT->GetVariable (CurName, &gEfiGlobalVariableGuid, NULL, &CurDataSize, CurData))) {
          if (ChTargetFromLoadOption (CurData, CurDataSize, Target)) {
            Print (L"CH SetDefault: matched via BootCurrent %s\n", CurName);
            Found = TRUE;
          } else {
            Print (L"CH SetDefault: %s OptionalData not '0'/'1'\n", CurName);
          }
        }
        if (CurData != NULL) {
          FreePool (CurData);
        }
      } else {
        Print (L"CH SetDefault: %s read %r size=%u\n", CurName, Status, (UINT32)CurDataSize);
      }
    }
    if (Found) {
      return TRUE;
    }
  }

  // 兜底：枚举全部 Boot####（不看 BootOrder），按 FV 文件 GUID 节点匹配
  NameSize = sizeof (Name);
  Name[0]  = 0;
  while (TRUE) {
    Status = gRT->GetNextVariableName (&NameSize, Name, &VarGuid);
    if (Status == EFI_NOT_FOUND) {
      break;
    }
    if (EFI_ERROR (Status)) {
      // 含 EFI_BUFFER_TOO_SMALL：不推进游标重试会原地死循环，宁可停并报出状态。
      Print (L"CH SetDefault: enum aborted %r after %u vars\n", Status, (UINT32)TotalVars);
      break;
    }
    TotalVars++;
    // ⚠ CompareGuid() 返回 TRUE 表示【相等】—— 上一版漏了取反，
    // 等于把所有全局变量（Boot#### 全在此命名空间下）跳过 → scanned 0。
    // Boot#### = "Boot" + 4 位十六进制 = 8 个字符（不是 10）。
    // 后 4 位必须逐个校验十六进制，否则 BootNext（同样 8 字符）会混进来。
    if (!CompareGuid (&VarGuid, &gEfiGlobalVariableGuid) || StrLen (Name) != 8 ||
        StrnCmp (Name, L"Boot", 4) != 0) {
      continue;
    }
    {
      UINTN k;
      BOOLEAN HexOnly = TRUE;
      for (k = 4; k < 8; k++) {
        CHAR16 c = Name[k];
        if (!((c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'F') || (c >= L'a' && c <= L'f'))) {
          HexOnly = FALSE;
          break;
        }
      }
      if (!HexOnly) {
        continue;   // BootNext / Boot#### 之外的非十六进制名
      }
    }

    Scanned++;
    VarSize = 0;
    Status = gRT->GetVariable (Name, &gEfiGlobalVariableGuid, NULL, &VarSize, NULL);
    if (Status != EFI_BUFFER_TOO_SMALL || VarSize < 46) {
      continue;                        // 至少容纳头+描述+一个 FV 节点+1B 可选数据
    }
    Data = AllocatePool (VarSize);
    if (Data == NULL) {
      continue;
    }
    if (EFI_ERROR (gRT->GetVariable (Name, &gEfiGlobalVariableGuid, NULL, &VarSize, Data))) {
      FreePool (Data);
      continue;
    }

    // EFI_LOAD_OPTION：Attributes(u32) @0 / FilePathListLength(u16) @4 /
    // Description(UTF-16 NUL) @8 / FilePath / OptionalData
    {
      UINT16 FilePathListLength = (UINT16)(Data[4] | (Data[5] << 8));
      UINTN  DescBytes = 0;
      UINTN  OptOffset;
      UINT8  PathGuid[16];

      while (8 + DescBytes + 1 < VarSize &&
             (Data[8 + DescBytes] != 0 || Data[8 + DescBytes + 1] != 0)) {
        DescBytes += 2;
      }
      DescBytes += 2;   // 含 NUL
      if (8 + DescBytes + FilePathListLength > VarSize || FilePathListLength < 12) {
        FreePool (Data);
        continue;
      }
      if (!ChPathGetFvGuid ((EFI_DEVICE_PATH_PROTOCOL *)(Data + 8 + DescBytes), PathGuid)) {
        FreePool (Data);
        continue;
      }
      NodeHits++;                       // 该条目有 FV 文件节点（形状对，可能 GUID 不同）
      if (CompareMem (PathGuid, &OwnGuidG, 16) != 0) {
        FreePool (Data);
        continue;
      }
      GuidHits++;

      OptOffset = 8 + DescBytes + FilePathListLength;
      if (VarSize >= OptOffset + 1 && (Data[OptOffset] == '0' || Data[OptOffset] == '1')) {
        *Target = (UINT8)(Data[OptOffset] - '0');
        Found = TRUE;
        FreePool (Data);
        break;
      }
      Print (L"CH SetDefault: matched %s but OptionalData missing/invalid\n", Name);
      FreePool (Data);
    }
  }

  if (!Found) {
    // scanned=0 → 变量枚举有问题；scanned>0 但 nodeHits=0 → Boot#### 路径里没有
    // 04/06 节点（形状不同，需再适配）；nodeHits>0 但 guidHits=0 → GUID 不一致
    // （.inf 与头常量漂移，或条目指向别的文件）。
    Print (L"CH SetDefault: vars %u, Boot#### %u, FV-file nodes %u, GUID hits %u\n",
           (UINT32)TotalVars, (UINT32)Scanned, (UINT32)NodeHits, (UINT32)GuidHits);
  }
  return Found;
}

/**
  诊断/修复辅助：统计某协议当前有多少句柄。
**/
STATIC UINTN ChCountHandles (IN EFI_GUID *Protocol)
{
  EFI_HANDLE  *H = NULL;
  UINTN       Count = 0;

  if (!EFI_ERROR (gBS->LocateHandleBuffer (ByProtocol, Protocol, NULL, &Count, &H))) {
    if (H != NULL) {
      FreePool (H);
    }
    return Count;
  }
  return 0;
}

/**
  本应用从 FV 直接加载，BDS 只会为【被启动项的设备路径】做 ConnectController；
  动作条目指向 FV 文件，不触发 UFS 栈连接 → 真机实测 LocateHandleBuffer(BlockIo)
  返回 Not Found（菜单里能看到 "Internal Storage" 只是因为那是 Boot#### 变量名）。

  ⚠ 上一版这里遍历 gEfiDriverBindingProtocolGuid 的句柄并调 ConnectController，
  是错的：那些是【驱动自身的句柄】，对它们调 ConnectController 是空操作
  （真机 bio=0 db=17 -> connect -> after connect bio=0 即证）。
  正确做法与 BdsDxe 的 ConnectAll 一致：遍历【设备路径句柄】逐个 ConnectController，
  让 DXE 核心沿设备路径自顶向下绑定驱动。
**/
STATIC UINTN ChConnectAll (VOID)
{
  EFI_HANDLE  *H = NULL;
  UINTN       Count = 0;
  UINTN       i;
  UINTN       Connected = 0;

  if (EFI_ERROR (gBS->LocateHandleBuffer (ByProtocol, &gEfiDevicePathProtocolGuid, NULL, &Count, &H))) {
    return 0;
  }
  for (i = 0; i < Count; i++) {
    if (!EFI_ERROR (gBS->ConnectController (H[i], NULL, NULL, TRUE))) {
      Connected++;
    }
  }
  FreePool (H);
  return Connected;
}

/**
  兜底连接：对系统里【每一个句柄】调一次 ConnectController。

  动机（真机 2026-12-27 实测：bio=0 dp=5 db=17 -> connect -> after connect bio=0）：
  上一版已按 BdsDxe 的 ConnectAll 正确遍历设备路径句柄，仍然零 BlockIo。dp=5 这个
  数本身就说明系统里带 DevicePath 的句柄极少——若 CaiHongUfsHc 发布的控制器句柄
  因任何原因没挂上 DevicePath（它的 .inf 声明了要挂，但运行时是否真挂上未验），
  ConnectAll 这种"只遍历 DevicePath 句柄"的写法就永远轮不到它，
  UfsPassThru → ScsiBus → ScsiDisk 整条链自然一步都不启动。
  LocateHandleBuffer (AllHandles, NULL, NULL) 不按协议过滤，专门覆盖这种漏网。

  对驱动自身句柄调 ConnectController 是空操作（已知），但无害；这里要的是
  "任何可能是控制器的句柄都被试过"，不是精确语义。
**/
STATIC
VOID
ChConnectEverythingHard (
  OUT UINTN  *Total,
  OUT UINTN  *Ok
  )
{
  EFI_HANDLE  *H = NULL;
  UINTN       Count = 0;
  UINTN       i;
  UINTN       Good = 0;

  *Total = 0;
  *Ok    = 0;

  if (EFI_ERROR (gBS->LocateHandleBuffer (AllHandles, NULL, NULL, &Count, &H))) {
    return;
  }
  for (i = 0; i < Count; i++) {
    if (!EFI_ERROR (gBS->ConnectController (H[i], NULL, NULL, TRUE))) {
      Good++;
    }
  }
  FreePool (H);
  *Total = Count;
  *Ok    = Good;
}

/**
  GPT 自解析：遍历 BlockIo 句柄，磁盘头 "EFI PART" → 解析分区表，
  按名收集 boot_a/boot_b（UTF-16LE 名，36 字符槽）。
  不依赖 PartitionDxe 子句柄（其无分区名 API），磁盘句柄 raw 读写
  与 bootswitch.ps1 同纪律。
**/
STATIC EFI_STATUS ChLocateBootParts (OUT CH_BOOT_PART *Parts, OUT UINTN *PartCount)
{
  EFI_STATUS Status;
  EFI_HANDLE *Handles = NULL;
  UINTN      HandleCount = 0;
  UINTN      i, e;
  // 诊断累计（在循环【结束后】统一打印）：本应用拒绝后只等 10 秒就关机，
  // 逐句柄打印会被刷屏滚掉，汇总行才看得见。
  UINTN      GptDisks = 0;      // 读到 "EFI PART" 的句柄数
  UINTN      BootLike = 0;      // 名字以 boot_ 开头的条目数（跨盘累计）
  UINTN      Rejected = 0;      // 有 GPT 但头字段被守卫挡掉
  UINTN      ReadFail = 0;      // LBA1 读失败（IoAlign/介质限制类）
  UINT32     FirstBs = 0, FirstN = 0, FirstEsz = 0;
  UINT64     FirstLast = 0;

  // 存储栈可能尚未连接（见 ChConnectAll 注释）：先量一遍，缺了就补连接再量。
  {
    UINTN  PreBio = ChCountHandles (&gEfiBlockIoProtocolGuid);
    UINTN  PreDb  = ChCountHandles (&gEfiDriverBindingProtocolGuid);
    UINTN  PreDp  = ChCountHandles (&gEfiDevicePathProtocolGuid);
    UINTN  UhcPre = ChCountHandles (&gEdkiiUfsHostControllerProtocolGuid);

    if (PreBio == 0) {
      UINTN  All = 0;
      UINTN  Ok  = 0;

      // ufs_hc=0 => CaiHongUfsHc 根本没发布控制器协议：断点在我们自己驱动的
      //   入口（与连接时机无关，去查它的 XPU/时钟路径）。
      // ufs_hc>0 而 bio 仍 0 => 控制器在，断在 UfsPassThru/ScsiBus/ScsiDisk 绑定。
      Print (L"CH SD: bio=0 dp=%u db=%u ufs_hc=%u -> dp-pass\n",
             (UINT32)PreDp, (UINT32)PreDb, (UINT32)UhcPre);
      if (PreDp > 0) {
        ChConnectAll ();
      }
      Print (L"CH SD: dp-pass bio=%u\n",
             (UINT32)ChCountHandles (&gEfiBlockIoProtocolGuid));
      ChConnectEverythingHard (&All, &Ok);
      Print (L"CH SD: hard-pass all=%u ok=%u bio=%u ufs_hc=%u\n",
             (UINT32)All, (UINT32)Ok,
             (UINT32)ChCountHandles (&gEfiBlockIoProtocolGuid),
             (UINT32)ChCountHandles (&gEdkiiUfsHostControllerProtocolGuid));
    }
  }

  *PartCount = 0;
  ZeroMem (Parts, CH_SETDEFAULT_MAX_PARTS * sizeof (*Parts));

  Status = gBS->LocateHandleBuffer (ByProtocol, &gEfiBlockIoProtocolGuid, NULL, &HandleCount, &Handles);
  if (EFI_ERROR (Status)) {
    Print (L"CH SD: LocateHandleBuffer %r\n", Status);
    ChPrintUfsDiag ();      // 提前返回路径上也要出这一行，否则永远看不到断点
    return Status;
  }

  for (i = 0; i < HandleCount && *PartCount < CH_SETDEFAULT_MAX_PARTS; i++) {
    EFI_BLOCK_IO_PROTOCOL *Blk;
    UINT8                 Hdr[512];
    UINT64                EntryLBA;
    UINT32                NumEntries, EntrySize, SB;
    UINT8                 *Entries;

    Status = gBS->HandleProtocol (Handles[i], &gEfiBlockIoProtocolGuid, (VOID **)&Blk);
    if (EFI_ERROR (Status) || Blk->Media == NULL) {
      continue;
    }

    SB = Blk->Media->BlockSize;
    if (SB == 0 || (SB % 512) != 0) {
      continue;   // 非扇区倍数：本应用的字节偏移算术不适用
    }

    // GPT 头签名（LBA1 = 字节偏移 Media->BlockSize）。旧实现硬编码偏移 512：
    // 在 4Kn 的 caihong UFS LUN 上，512 落在 LBA0（保护性 MBR）内部，签名永远
    // 不匹配 → 所有整盘句柄被 continue 跳过 → 零分区 → 动作条目全死。
    // audit BUG-1 的另一半（要求 LBA0 == "EFI PART"）已删，见下。
    if (EFI_ERROR (ChReadBytes (Blk, (UINT64)SB, sizeof (Hdr), Hdr))) {
      ReadFail++;      // 与"读到了但不是 GPT"区分：前者多为 IoAlign/介质限制
      continue;
    }
    if (CompareMem (Hdr, CH_COMBINED_GPT_SIGNATURE, 8) != 0) {
      continue;   // 非整盘 GPT（PartitionDxe 子句柄、无表 LUN 都归此类）
    }
    GptDisks++;
    if (FirstBs == 0) {
      FirstBs    = SB;
      FirstLast  = Blk->Media->LastBlock;
      FirstN     = ChReadU32Le (Hdr + 80);
      FirstEsz   = ChReadU32Le (Hdr + 84);
    }
    if (ChReadU32Le (Hdr + 12) < 92 || ChReadU32Le (Hdr + 12) > 512) {
      Rejected++;
      continue;   // HeaderSize
    }
    EntryLBA   = ChReadU64Le (Hdr + 72);
    NumEntries = ChReadU32Le (Hdr + 80);
    EntrySize  = ChReadU32Le (Hdr + 84);
    // 上限从 128 放宽到 512：UFS 各 LUN 的 GPT 项数由厂商定，
    // 硬卡 128 正是 gptwrite 在 32 项上拒跑的同类错误（一次教训两处防）。
    if (EntryLBA < 2 || NumEntries == 0 || NumEntries > 512 || EntrySize != 128) {
      Rejected++;
      continue;
    }

    Entries = AllocatePool ((UINTN)NumEntries * 128);
    if (Entries == NULL) {
      continue;
    }
    if (EFI_ERROR (ChReadBytes (Blk, EntryLBA * (UINT64)SB, (UINTN)NumEntries * 128, Entries))) {
      FreePool (Entries);
      continue;
    }

    for (e = 0; e < NumEntries; e++) {
      UINT8  *Ent = Entries + e * 128;
      UINTN  j;
      BOOLEAN TypeZero = TRUE;
      BOOLEAN Strict;
      CHAR16 Tmp[8];

      for (j = 0; j < 16; j++) {
        if (Ent[j] != 0) { TypeZero = FALSE; break; }
      }
      if (TypeZero) {
        continue;   // 空条目
      }
      // 诊断：宽松前缀统计。用来区分两种完全不同的失败——
      //   bootlike=0 且 gptdisks 里没有一个含 boot_ 名 → LUN 4 根本没暴露成 BlockIo
      //   bootlike>0 但 got=0 → 暴露了，是严格匹配/头字段守卫把它挡了
      {
        CHAR16 Pre[6];
        CopyMem (Pre, Ent + 56, 5 * 2);
        Pre[5] = 0;
        if (StrnCmp (Pre, L"boot_", 5) == 0) {
          BootLike++;
        }
      }
      // 分区名 UTF-16LE @+56, 72B；严格匹配：前 6 字符命中且
      // 第 7 字符起全 NUL（"boot_a"/"boot_b"，防 boot_aa 族误命中）
      CopyMem (Tmp, Ent + 56, 6 * 2);
      Tmp[6] = 0;
      Strict = (StrCmp (Tmp, L"boot_a") == 0 || StrCmp (Tmp, L"boot_b") == 0);
      if (Strict) {
        for (j = 6; j < 36; j++) {
          if (((CHAR16 *)(Ent + 56))[j] != 0) { Strict = FALSE; break; }
        }
      }
      if (!Strict) {
        continue;
      }
      if (StrCmp (Tmp, L"boot_a") == 0 || StrCmp (Tmp, L"boot_b") == 0) {
        CH_BOOT_PART *P = &Parts[*PartCount];
        P->DiskHandle = Handles[i];
        P->FirstLBA   = ChReadU64Le (Ent + 32);
        P->LastLBA    = ChReadU64Le (Ent + 40);
        P->BlockSize  = SB;   // GPT LBA 单位随盘带下去，供门控/读写换算
        CopyMem (P->Name, Tmp, 7 * 2);   // 6 字符 + NUL（Parts 已零初始化）
        (*PartCount)++;
      }
    }
    FreePool (Entries);
  }

  FreePool (Handles);
  // 汇总（循环结束后打印，避免被 10 秒关机前的滚屏吃掉）
  Print (L"CH SD: handles=%u gptdisks=%u bootlike=%u rejected=%u readfail=%u got=%u\n",
         (UINT32)HandleCount, (UINT32)GptDisks, (UINT32)BootLike,
         (UINT32)Rejected, (UINT32)ReadFail, (UINT32)*PartCount);
  if (GptDisks > 0) {
    Print (L"CH SD: first gpt bs=%u n=%u esz=%u lastblk=%Lu\n",
           FirstBs, FirstN, FirstEsz, FirstLast);
  }
  ChPrintUfsDiag ();
  return (*PartCount > 0) ? EFI_SUCCESS : EFI_NOT_FOUND;
}

/**
  单分区写页（门控 A/B/C/D + 写 + 回读）。
  返回 EFI_SUCCESS = 写验证通过；否则 Print 原因。
**/
STATIC EFI_STATUS ChWriteRequestPage (IN CH_BOOT_PART *Part, IN UINT8 Target)
{
  EFI_STATUS Status;
  EFI_BLOCK_IO_PROTOCOL *Blk = NULL;
  UINT8 Page[CH_COMBINED_REQ_SIZE];
  UINT8 Verify[CH_COMBINED_REQ_SIZE];
  BOOLEAN ValidPage, ZeroPage, Writable;
  UINT8  NewPage[CH_COMBINED_REQ_SIZE];
  UINT64 NewSeq;
  UINT8  Code1[4];
  UINT8  CurGen[CH_COMBINED_GEN_BYTES];
  UINT8  Parsed;
  UINT64 CurSeq;
  INT32  Off;
  UINT64 TargetRel;
  UINT64 Base;
  UINT8  Sig[8];

  // 分区起始【字节】偏移 = GPT FirstLBA × Media->BlockSize。
  // caihong UFS LUN 是 4Kn：旧实现用 ×512，地址被算小 8 倍 → Gate A 找不到
  // "ANDROID!"、Gate B 读到错位字节、Gate D 把 192 MiB 分区误判成 24 MiB。
  // 注意 REQ_LBA ×512 是【另一回事】：它是 boot 镜像文件内的字节偏移
  // （CI layout 的 512B 扇区号），与 GPT LBA 单位无关，保持 ×512 不动。
  if (Part->BlockSize == 0) {
    return EFI_UNSUPPORTED;
  }
  Base = Part->FirstLBA * (UINT64)Part->BlockSize;

  // Gate D 尺寸
  if ((Part->LastLBA - Part->FirstLBA + 1) * (UINT64)Part->BlockSize <
      (UINT64)CH_COMBINED_KERNEL_SIZE + CH_COMBINED_REQ_SIZE) {
    DEBUG ((DEBUG_ERROR, "CHSetDefault: gate D size fail (slot too small)\n"));
  Print (L"CH SetDefault: %s too small for combined image - skipped\n", Part->Name);
    return EFI_UNSUPPORTED;
  }

  Status = gBS->HandleProtocol (Part->DiskHandle, &gEfiBlockIoProtocolGuid, (VOID **)&Blk);
  if (EFI_ERROR (Status) || Blk->Media == NULL) {
    DEBUG ((DEBUG_ERROR, "CHSetDefault: BlockIo handle fail %r\n", Status));
    return Status;
  }

  // Gate A：boot image 头 magic
  if (EFI_ERROR (ChReadBytes (Blk, Base, 8, Sig)) ||
      CompareMem (Sig, CH_COMBINED_BOOT_MAGIC, 8) != 0) {
    DEBUG ((DEBUG_ERROR, "CHSetDefault: gate A ANDROID! magic fail\n"));
  Print (L"CH SetDefault: %s not a boot image (ANDROID! missing) - skipped\n", Part->Name);
    return EFI_UNSUPPORTED;
  }

  // Gate B：code1 = B/BL 且目标落合体布局区（原厂 code1 → stext 落区外）
  if (EFI_ERROR (ChReadBytes (Blk, Base + CH_COMBINED_KERNEL_DATA_OFF + CH_COMBINED_CODE1_OFF, 4, Code1))) {
    DEBUG ((DEBUG_ERROR, "CHSetDefault: gate B code1 read fail\n"));
    return EFI_DEVICE_ERROR;
  }
  {
    UINT32 W = ChReadU32Le (Code1);
    if ((W & 0xFC000000u) != 0x14000000u && (W & 0xFC000000u) != 0x94000000u) {
      DEBUG ((DEBUG_ERROR, "CHSetDefault: gate B code1 not B/BL (stock?)\n"));
      Print (L"CH SetDefault: %s code1 not B/BL (stock image?) - skipped\n", Part->Name);
      return EFI_UNSUPPORTED;
    }
    Off = (INT32)((W & 0x03FFFFFFu) << 2);   // imm26<<2，符号扩展经 INT32
    // PC = code1 指令自身的分区地址 + 4（= 0x1008）。经派生避免与宏漂移。
    TargetRel = (UINT64)((INT64)(CH_COMBINED_KERNEL_DATA_OFF + CH_COMBINED_CODE1_OFF + 4u) + Off);
    if (TargetRel < CH_COMBINED_ZONE_BASE || TargetRel >= CH_COMBINED_KERNEL_SIZE) {
      DEBUG ((DEBUG_ERROR, "CHSetDefault: gate B code1 target 0x%lx outside zone\n", (UINT64)TargetRel));
      Print (L"CH SetDefault: %s code1 target 0x%lx outside combined zone - skipped\n", Part->Name, (UINT64)TargetRel);
      return EFI_UNSUPPORTED;
    }
  }

  // Gate C：请求页现状（CHSB2 v2 全检 / v1 兼容 / 全零+合体特征）
  if (EFI_ERROR (ChReadBytes (Blk, Base + (UINT64)CH_COMBINED_REQ_LBA * 512,
                              CH_COMBINED_REQ_SIZE, Page))) {
    DEBUG ((DEBUG_ERROR, "CHSetDefault: gate C page read fail\n"));
    return EFI_DEVICE_ERROR;
  }
  Parsed = ChParsePage (Page, &CurSeq, CurGen);
  ValidPage = (Parsed != 0);
  {
    UINT8 ZeroProbe[16];
    UINTN zi;
    ZeroMem (ZeroProbe, sizeof (ZeroProbe));
    ZeroPage = (CompareMem (Page, ZeroProbe, 16) == 0);   // 前 16B 全零（全零页判据）
    for (zi = 16; zi < CH_COMBINED_REQ_SIZE && ZeroPage; zi++) {
      if (Page[zi] != 0) { ZeroPage = FALSE; }
    }
  }
  Writable = ValidPage || ZeroPage;   // ZeroPage + Gate B 通过 = 合体未初始化页
  if (!Writable) {
    DEBUG ((DEBUG_ERROR, "CHSetDefault: gate C page invalid/garbage - refused\n"));
    Print (L"CH SetDefault: %s request page invalid/garbage - refused (selector fallback-to-Android semantics preserved)\n", Part->Name);
    return EFI_UNSUPPORTED;
  }

  // 构造新页（CHSB2 v2：seq 递增；无效页 seq=1；generation 保留/未绑定零）
  NewSeq = ValidPage ? ((CurSeq + 1) & CH_COMBINED_SEQ2_MASK) : 1ull;
  ChBuildPageV2 (Target, NewSeq, (Parsed == 2) ? CurGen : NULL, NewPage);

  // 写（只动 4 KiB）+ 回读校验
  Status = ChWriteBytes (Blk, Base + (UINT64)CH_COMBINED_REQ_LBA * 512,
                         CH_COMBINED_REQ_SIZE, NewPage);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "CHSetDefault: write failed %r\n", Status));
    Print (L"CH SetDefault: %s write failed %r\n", Part->Name, Status);
    return Status;
  }
  if (EFI_ERROR (ChReadBytes (Blk, Base + (UINT64)CH_COMBINED_REQ_LBA * 512,
                              CH_COMBINED_REQ_SIZE, Verify))) {
    DEBUG ((DEBUG_ERROR, "CHSetDefault: readback read failed\n"));
    Print (L"CH SetDefault: %s readback failed\n", Part->Name);
    return EFI_DEVICE_ERROR;
  }
  if (CompareMem (Verify, NewPage, CH_COMBINED_REQ_SIZE) != 0) {
    DEBUG ((DEBUG_ERROR, "CHSetDefault: readback mismatch - NOT confirmed\n"));
    Print (L"CH SetDefault: %s readback mismatch - NOT confirmed\n", Part->Name);
    return EFI_DEVICE_ERROR;
  }

  DEBUG ((DEBUG_ERROR, "CHSetDefault: page written target=%d seq=%llu proto=%d\n",
          (UINTN)Target, NewSeq, (UINTN)Parsed));
  Print (L"CH SetDefault: %s page written (CHSB2 target=%d seq=%llu proto=%d)\n",
         Part->Name, (UINTN)Target, NewSeq, (UINTN)Parsed);
  return EFI_SUCCESS;
}

/**
  入口。
**/
EFI_STATUS
EFIAPI
CaiHongSetDefaultEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS    Status;
  CH_BOOT_PART  Parts[CH_SETDEFAULT_MAX_PARTS];
  UINTN         PartCount = 0;
  UINTN         i;
  UINTN         Found = 0, Ok = 0;
  UINT8         Target = 0xFF;

  (VOID)ImageHandle; (VOID)SystemTable;
  DEBUG ((DEBUG_ERROR, "CHSetDefault: entry (M4 carrier, BDS context)\n"));

  Print (L"CH SetDefault: identifying boot option...\n");
  if (!ChFindOwnBootOption (&Target)) {
    DEBUG ((DEBUG_ERROR, "CHSetDefault: identify failed (boot option/OptionalData invalid) - refuse\n"));
  Print (L"CH SetDefault: boot option or OptionalData invalid - refuse to write\n");
    goto Refuse;
  }
  Print (L"CH SetDefault: target=%d (CHSB2 request page, both slots)\n", (UINTN)Target);
  DEBUG ((DEBUG_ERROR, "CHSetDefault: identified target=%d\n", (UINTN)Target));

  Status = ChLocateBootParts (Parts, &PartCount);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "CHSetDefault: GPT locate failed %r - refuse\n", Status));
    Print (L"CH SetDefault: no boot_a/boot_b GPT partitions found (%r) - refuse\n", Status);
    goto Refuse;
  }

  for (i = 0; i < PartCount; i++) {
    Found++;
    if (!EFI_ERROR (ChWriteRequestPage (&Parts[i], Target))) {
      Ok++;
    }
  }

  DEBUG ((DEBUG_ERROR, "CHSetDefault: %d slot(s) found, %d written\n", (UINTN)Found, (UINTN)Ok));
  if (Ok == Found && Found > 0) {
    DEBUG ((DEBUG_ERROR, "CHSetDefault: all slots verified, warm reset now\n"));
    Print (L"CH SetDefault: %d slot(s) updated; warm reset (ABL path, selector consumes new page)\n", Ok);
    gBS->Stall (3000000);
    gRT->ResetSystem (EfiResetWarm, EFI_SUCCESS, 0, NULL);
    CpuDeadLoop ();
  }
  if (Ok > 0) {
    DEBUG ((DEBUG_ERROR, "CHSetDefault: partial write %d/%d - shutdown (split-brain guard)\n", (UINTN)Ok, (UINTN)Found));
    Print (L"CH SetDefault: partial write (%d/%d) - shutdown to avoid split-brain\n", Ok, Found);
  } else {
    DEBUG ((DEBUG_ERROR, "CHSetDefault: no page written - device unchanged\n"));
    Print (L"CH SetDefault: no page written - device unchanged\n");
  }

Refuse:
  DEBUG ((DEBUG_ERROR, "CHSetDefault: refuse path, shutdown in 10s\n"));
  gBS->Stall (10000000);
  gRT->ResetSystem (EfiResetShutdown, EFI_SUCCESS, 0, NULL);
  CpuDeadLoop ();
  return EFI_SUCCESS;   // 不可达
}
