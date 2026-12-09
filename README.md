# XiaoXiFSR4Swap · 三角洲行动 FSR4 工具

- **当前版本**：`v1.4.1`
- **作者**：逐梦之子-晓夕（B站主页：[https://space.bilibili.com/630440925](https://space.bilibili.com/630440925)）
- **GitHub 开源仓库**：[https://github.com/DRXiaoXi/XiaoXiFSR4Swap](https://github.com/DRXiaoXi/XiaoXiFSR4Swap)
- **开源协议**：GNU General Public License v3.0（详见 [LICENSE](LICENSE)）

面向《三角洲行动》（Delta Force）的 AMD FSR4 轻量一体化工具，提供两套独立方案与配套维护工具：

- **方案①（RX 9000 专用 · 不改系统驱动）**：在游戏启动瞬间把 `amd_fidelityfx_dx12.dll` 原子替换为 AMD 官方签名 **FSR 4.1.1**，游戏退出后自动按 SHA-256 哈希还原；落地文件名恒为 `amd_fidelityfx_dx12.dll`。
- **方案②（全系 A 卡 RX 6000 / 7000 / 9000 · 免换游戏 DLL）**：内置基于 [NovaFSR](https://github.com/Veloursfive/NovaFSR)（GPL-3.0）的驱动补丁引擎，对 `amdxcffx64.dll` 实施 **P2 公钥校验绕过 + P3 三角洲 `PPTZeroCopy` 防闪退内核修复**，完整备份/还原原版驱动与 SDDL 权限，并支持可选 `SYSTEM` 开机自愈任务。
- **配套维护工具**：一键「禁止系统自动更新驱动」、一键「清理着色器缓存」（三角洲 `PSOCache` + AMD 着色器缓存 + `D3DSCache`）。

> 方案①下拉框会实时校验 DLL 的 **Authenticode 签名**：`✅ AMD 官方签名`（绿色）或 `⚠ 非官签版本，有封号风险`（红色）。请勿同时开启方案①与方案②。

---

## 0. 安装 / 卸载

- **安装包**：在 [Releases](https://github.com/DRXiaoXi/XiaoXiFSR4Swap/releases) 下载 `XiaoXiFSR4Swap-Setup-1.4.1.exe`（约 29.2 MB），双击 → 选安装位置（默认 `D:\Tools\XiaoXiFSR4Swap`）→ 安装。
  默认创建桌面快捷方式、开始菜单项，并注册到「设置 → 应用」。
- **内置 FSR 文件**（安装后落在 `<安装目录>\fsr\`）：
  - `4.1.1 官方签名 (RX 9000 专用)`：`amd_fidelityfx_upscaler_dx12.dll`（27.4 MB，AMD 官方签名）。
  - 安装界面或主程序内也可自行添加其它本地 FSR DLL。
- **静默安装**：`XiaoXiFSR4Swap-Setup-1.4.1.exe /S /D=D:\Tools\XiaoXiFSR4Swap`
- **卸载**：开始菜单 → 「XiaoXiFSR4Swap 卸载」，或「设置 → 应用 → XiaoXiFSR4Swap → 卸载」。
  卸载前会**自动还原游戏目录里的原版 DLL**，如启用了驱动补丁也会一并触发提权恢复原版驱动，再清理快捷方式与注册表。

---

## 1. 方案①：RX 9000 专用 FSR 4.1.1 启动替换（不改系统驱动）

1. 打开 **XiaoXiFSR4Swap**，确认界面顶部两项：
   - **游戏目录**：自动探测三角洲目录（包含 `DeltaForceClient.exe` 或 `DeltaForce\Binaries\Win64\amd_fidelityfx_dx12.dll` 的路径）；不对可点「浏览…」或「自动探测」。
   - **FSR4 版本**：默认选中 `4.1.1 官方签名 (RX 9000 专用)`。
2. 点击 **「开始监视」**（打开程序默认自动进入监视），再**照常用 WeGame / 启动器点击「开始游戏」**。工具会在进程出现的瞬间完成原子替换，游戏退出后自动还原。

> 游戏**必须由 WeGame / 官方启动器拉起**，本工具不会绕过启动器直接拉起游戏。
> 如需先替换再进游戏，可点击 **「立即替换」**，游玩退出后同样会自动还原。

### 延迟设置

| 项 | 含义 | 默认 | 说明 |
|---|---|---|---|
| **启动后延迟** | 检测到游戏进程后等待 X 秒再替换 | `0.0` 秒 | 游戏在启动前几百毫秒就会加载 DLL，通常保持 `0` 即可 |
| **退出后延迟** | 游戏退出后等待 X 秒再还原 | `0.3` 秒 | 若反作弊收尾慢导致偶尔占用，可调大至 `3–5` 秒 |

勾选 **「开机自动监视」** 会写入 `HKCU\...\Run`（`XiaoXiFSR4Swap.exe --autostart`），开机驻留托盘。

---

## 2. 方案②：NovaFSR 驱动补丁与维护工具（全系 A 卡 · 免换游戏 DLL）

适用于安装了官方支持 FSR 4.1 的 **Adrenalin 26.10.1+ / 26.11.2** 驱动的 **RX 6000 / 7000 / 9000** 显卡。

### 首次启用前强烈建议

1. 先使用 **DDU（Display Driver Uninstaller）** 彻底卸载旧显卡驱动，再重新安装最新官方 AMD 驱动；
2. 点击本工具 **「禁止系统自动更新驱动」**（`ExcludeWUDriversInQualityUpdate=1`），并在 AMD Adrenalin 内关闭自动更新，防止驱动被覆盖；
3. 点击本工具 **「清理着色器缓存」** 删除三角洲 `PSOCache` 与 AMD 着色器缓存，进入游戏后等待**着色器重新预热完成**；
4. 务必确保《三角洲行动》运行在 **DX12 模式**（切勿使用 `-dx11` 启动参数）。

### 核心能力

- **P2 + P3 双重修补**：从系统注册表精准定位活动 `amdxcffx64.dll`，应用 P2 公钥校验绕过与 **P3 三角洲 `PPTZeroCopy` 防闪退内核修复**（扩展封装体至 `0x6B200` + 23 字节 `.text` 跳板 + 重算 PE CheckSum）；
- **双地防丢备份 + 多级自动救砖**：
  - 驱动原版与状态文件主存 `C:\ProgramData\XiaoXiFSR4Swap\driver-patch\`，同步镜像到程序目录并保留 `.bak` 原子冗余，挪动目录或清理下载文件夹不丢记录；
  - 若状态或备份意外丢失，点击「恢复原版驱动」或 **「驱动救砖 / 找回原版」** 可自动按顺序扫描双地备份、NovaFSR 备份目录与 **`C:\AMD\` 官方驱动安装解压缓存**，经 **版本号 + `WinVerifyTrust` 官方数字签名 + 未修改原版 PE 字节** 三重校验后安全写回并还原 SDDL 权限；
  - 支持手动指定同版本原版 `amdxcffx64.dll` / `.orig.dll` 校验救砖。
- **开机自愈**：可选注册 `SYSTEM` 计划任务（`\XiaoXiFSR4Swap_BootSelfHeal`），防止异常重启或黑屏掉驱动。

> ⚠️ 修改 DriverStore 会使 `amdxcffx64.dll` 临时失去官方数字签名（需管理员权限）。游玩结束后可随时点击「恢复原版驱动」一键复原，且**请勿与方案①同时使用**。

---

## 3. 命令行参数（CLI）

```text
XiaoXiFSR4Swap.exe --status                                     # 查看状态、基线与暂存区
XiaoXiFSR4Swap.exe --swap                                       # 立即替换（游戏未运行时）
XiaoXiFSR4Swap.exe --restore                                    # 立即还原
XiaoXiFSR4Swap.exe --watch                                      # 驻留监视
XiaoXiFSR4Swap.exe --arm                                        # 立即替换并等待游戏退出后还原
XiaoXiFSR4Swap.exe --gamedir "D:\...\DeltaForce(2001918)"       # 指定游戏目录
XiaoXiFSR4Swap.exe --source  "D:\...\amd_fidelityfx_upscaler_dx12.dll"
XiaoXiFSR4Swap.exe --stage   "D:\XiaoXiFSR4Swap\stage"          # 指定同卷暂存目录
XiaoXiFSR4Swap.exe --driver-patch status|apply|restore|recover|rescue # 查看/启用/恢复/自愈/多级救砖 NovaFSR 驱动补丁
XiaoXiFSR4Swap.exe --driver-patch rescue --rescue-file "<原版dll>"    # 手动指定同版本官方原版 amdxcffx64.dll 校验救砖
XiaoXiFSR4Swap.exe --wu-driver status|block|restore             # 查看/禁止/恢复 Windows 自动更新显卡驱动
XiaoXiFSR4Swap.exe --clear-cache                                # 清理三角洲 PSOCache 与 AMD 着色器缓存
```

退出码：`0` 成功，`2` 替换/还原失败，`3` 游戏正在运行。

---

## 4. 关键实现与安全设计

- **单次原子替换**：调用 `ReplaceFileW(目标, 新文件, 备份)` 原子完成换入与留底，不产生文件名短暂缺失窗口；
- **同卷预置**：提前将 FSR DLL 预置到游戏同卷暂存区，命中进程瞬间仅执行单次 `ReplaceFile`（约 1–5 ms）；
- **双保险备份 + SHA-256 校验**：同时保留就地 `.fsr3.orig` 与 `%ProgramData%\XiaoXiFSR4Swap\backup\<sha256>.dll` 冗余备份，启动及崩溃恢复自动核对哈希；
- **多进程精准判定**：采用 `EnumProcesses` 差集扫描 + `NtQuerySystemInformation` 兜底，避免启动器多进程交接误判退出；
- **纯本地运行**：无任何联网遥测或后台静默下载，源码公开可审计。

---

## 5. 从源码构建

仅依赖 Windows 自带的 `.NET Framework 4.x` 编译器（`csc.exe`），无需安装 Visual Studio：

```powershell
# 1) 编译并自签名主程序
powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1

# 2) 运行端到端回归自测（夹具测试，不触碰真游戏）
powershell -NoProfile -ExecutionPolicy Bypass -File tools\selftest.ps1

# 3) 打包自包含安装程序（需本地备好官方签名 4.1.1 DLL，默认自动查找或传入 -FsrSigned）
powershell -NoProfile -ExecutionPolicy Bypass -File installer\build-setup.ps1
```

---

## 6. 特别鸣谢

- **B站：哈哈大王dy** — AMD 驱动公钥签名校验补丁原思路与特征码  
  项目地址：[https://github.com/pymoni/AMD-FSR4-Patch](https://github.com/pymoni/AMD-FSR4-Patch)
- **B站：时一Five** — NovaFSR 开源方案（P3 三角洲防闪退内核修复 / SDDL 权限保真 / 开机自愈机制）  
  项目地址：[https://github.com/Veloursfive/NovaFSR](https://github.com/Veloursfive/NovaFSR)（GNU GPL-3.0）

---

## 7. 开源协议与免责声明

本项目遵循 **GNU General Public License v3.0 (GPL-3.0)** 开源协议，详见 [LICENSE](LICENSE)。  
本工具仅供图形技术与游戏兼容性学习研究使用，使用前请自行了解相关风险并合理备份。
