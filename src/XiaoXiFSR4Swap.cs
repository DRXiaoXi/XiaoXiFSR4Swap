// XiaoXiFSR4Swap —— 三角洲行动 FSR4 工具（RX 9000 专用 4.1.1 启动替换 + 全系 A 卡 NovaFSR P2/P3 驱动补丁）
// 单文件 .NET Framework 4.x WinForms；用 4.0.30319 的 csc 编译，故全部代码保持 C# 5 语法。
// 关键实现：ReplaceFileW 单次原子替换（落地文件名恒为 amd_fidelityfx_dx12.dll）；
// 驱动补丁引擎（P2 公钥校验 + P3 三角洲 PPTZeroCopy 防闪退 + SDDL/PE CheckSum/Restart Manager/开机自愈）
// 基于开源项目 Veloursfive/NovaFSR (by 时一Five, GNU GPL-3.0) 实现并适配。

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("XiaoXiFSR4Swap")]
[assembly: AssemblyDescription("三角洲行动 FSR4 工具（RX 9000 4.1.1 启动替换 / 全系 A 卡 NovaFSR 驱动补丁）")]
[assembly: AssemblyProduct("XiaoXiFSR4Swap")]
[assembly: AssemblyCompany("逐梦之子-晓夕")]
[assembly: AssemblyCopyright("Copyright (c) 逐梦之子-晓夕 · GNU GPL-3.0")]
[assembly: AssemblyVersion("1.4.1.0")]
[assembly: AssemblyFileVersion("1.4.1.0")]

namespace XiaoXiFSR4Swap
{
    internal static class Native
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "ReplaceFileW")]
        internal static extern bool ReplaceFile(string lpReplacedFileName, string lpReplacementFileName,
            string lpBackupFileName, uint dwReplaceFlags, IntPtr lpExclude, IntPtr lpReserved);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "MoveFileExW")]
        internal static extern bool MoveFileEx(string lpExistingFileName, string lpNewFileName, uint dwFlags);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool AttachConsole(int dwProcessId);

        // ── 轻量进程名扫描（比 Process.GetProcessesByName 快 20~50 倍）──
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct PROCESSENTRY32W
        {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public IntPtr th32DefaultHeapID;
            public uint th32ModuleID;
            public uint cntThreads;
            public uint th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExeFile;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "Process32FirstW")]
        internal static extern bool Process32First(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "Process32NextW")]
        internal static extern bool Process32Next(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool CloseHandle(IntPtr hObject);

        internal const uint TH32CS_SNAPPROCESS = 0x00000002;

        // 一次拿到整张进程表（比 Toolhelp/GetProcessesByName 快 20~40 倍）
        [DllImport("ntdll.dll")]
        internal static extern int NtQuerySystemInformation(int SystemInformationClass, IntPtr SystemInformation,
            int SystemInformationLength, out int ReturnLength);

        internal const int SystemProcessInformation = 5;
        internal const int STATUS_INFO_LENGTH_MISMATCH = unchecked((int)0xC0000004);

        [DllImport("psapi.dll", SetLastError = true)]
        internal static extern bool EnumProcesses(uint[] lpidProcess, uint cb, out uint lpcbNeeded);

        internal const uint REPLACEFILE_WRITE_THROUGH = 0x1;
        internal const uint REPLACEFILE_IGNORE_MERGE_ERRORS = 0x2;
        internal const uint MOVEFILE_REPLACE_EXISTING = 0x1;
        internal const uint MOVEFILE_WRITE_THROUGH = 0x8;
        internal const int ATTACH_PARENT_PROCESS = -1;
    }

    // ───────────────────────── 日志 ─────────────────────────
    internal sealed class LogEventArgs : EventArgs
    {
        public string Line;
        public bool Important;
    }

    internal static class Log
    {
        public static string Dir;
        public static event EventHandler<LogEventArgs> Written;
        private static readonly object Gate = new object();
        private static readonly Stopwatch Clock = Stopwatch.StartNew();

        public static void Write(string message) { Write(message, false); }

        public static void Write(string message, bool important)
        {
            string line = "[" + DateTime.Now.ToString("HH:mm:ss.fff") + "][+" +
                          Clock.ElapsedMilliseconds.ToString().PadLeft(6) + " ms] " + message;
            lock (Gate)
            {
                try
                {
                    if (!string.IsNullOrEmpty(Dir))
                    {
                        Directory.CreateDirectory(Dir);
                        File.AppendAllText(Path.Combine(Dir, "swap-" + DateTime.Now.ToString("yyyyMMdd") + ".log"),
                            line + Environment.NewLine, Encoding.UTF8);
                    }
                }
                catch { }
            }
            EventHandler<LogEventArgs> handler = Written;
            if (handler != null)
            {
                try { handler(null, new LogEventArgs { Line = line, Important = important }); }
                catch { }
            }
        }
    }

    // ───────────────────────── 配置 / 状态 ─────────────────────────
    internal sealed class Variant
    {
        public string Name { get; set; }
        public string Path { get; set; }
    }

    // Authenticode 签名探测：未签名的 DLL 读取证书会抛异常，签名有效的能拿到签署者
    internal static class Sign
    {
        public static bool IsAmdSigned(string path, out string signer)
        {
            signer = null;
            try
            {
                X509Certificate cert = X509Certificate.CreateFromSignedFile(path);
                if (cert == null) return false;
                signer = cert.Subject;
                return signer != null &&
                       signer.IndexOf("Advanced Micro Devices", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            catch { return false; }
        }

        public static bool IsAmdSigned(string path)
        {
            string who;
            return IsAmdSigned(path, out who);
        }

        public static bool HasSignature(string path)
        {
            try { return X509Certificate.CreateFromSignedFile(path) != null; }
            catch { return false; }
        }
    }

    // 显卡探测：Radeon RX 6000/7000（RDNA2/3）默认走官方签名 FSR 3.1
    internal static class Gpu
    {
        public static List<string> Names()
        {
            List<string> list = new List<string>();
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"))
                {
                    if (k == null) return list;
                    foreach (string sub in k.GetSubKeyNames())
                    {
                        if (sub.Length != 4) continue;
                        using (RegistryKey d = k.OpenSubKey(sub))
                        {
                            if (d == null) continue;
                            object v = d.GetValue("DriverDesc");
                            if (v != null && !string.IsNullOrEmpty(v.ToString())) list.Add(v.ToString());
                        }
                    }
                }
            }
            catch { }
            return list;
        }

        public static bool IsRadeonRx6000Or7000()
        {
            foreach (string n in Names())
            {
                if (string.IsNullOrEmpty(n)) continue;
                string s = n.ToUpperInvariant();
                if (s.IndexOf("RADEON") < 0) continue;
                if (s.IndexOf("RX 6") >= 0 || s.IndexOf("RX 7") >= 0 ||
                    s.IndexOf("RX6") >= 0 || s.IndexOf("RX7") >= 0) return true;
            }
            return false;
        }
    }

    // ───────────────────────── NovaFSR 驱动补丁引擎（P2 公钥校验 + P3 三角洲防闪退） ─────────────────────────
    // 基于 Veloursfive/NovaFSR (by 时一Five, GPL-3.0) 的 P2/P3 机制、SDDL 精确还原、PE CheckSum 与开机自愈。
    internal sealed class DriverPatchMeta
    {
        public bool PendingRecovery { get; set; }
        public string TargetPath { get; set; }
        public string FileVersion { get; set; }
        public string OriginalHash { get; set; }
        public string PatchedHash { get; set; }
        public string OriginalSddl { get; set; }
        public int PatchOffset { get; set; }
        public string Method { get; set; }
        public bool CrashFixApplied { get; set; }
        public bool BootTaskArmed { get; set; }
        public string BackupPath { get; set; }
        public string AppliedUtc { get; set; }
    }

    internal enum DriverPatchState
    {
        NotFound,
        Original,
        Patched,
        PatchedNoBackup,
        Unsupported
    }

    internal sealed class DeltaForceCrashFixSite
    {
        public bool Available;
        public bool AlreadyPatched;
        public int WrapperSizeImmRaw;
        public int HookSiteRaw;
        public int CaveRaw;
        public uint HookSiteRva;
        public uint ReturnTargetRva;
        public uint CaveRva;
        public int TextSectionHeaderOff;
        public uint TextOriginalVirtualSize;
        public uint TextNewVirtualSize;
        public string Summary;
    }

    internal sealed class DriverPatchInfo
    {
        public string TargetPath;
        public string GpuName;
        public string FileVersion;
        public string Sha256;
        public DriverPatchState State;
        public string StateText;
        public string Method;
        public int PatchOffset;
        public byte[] OriginalBytes;
        public byte[] PatchedBytes;
        public DeltaForceCrashFixSite CrashFix;
        public string BackupPath;
    }

    internal static class DriverWin32
    {
        // ── Restart Manager（精准检测占用 amdxcffx64.dll 的进程） ──
        private const int CCH_RM_MAX_APP_NAME = 255;
        private const int CCH_RM_MAX_SVC_NAME = 63;
        private const int ERROR_MORE_DATA = 234;

        [StructLayout(LayoutKind.Sequential)]
        private struct RM_UNIQUE_PROCESS
        {
            public int dwProcessId;
            public System.Runtime.InteropServices.ComTypes.FILETIME ProcessStartTime;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct RM_PROCESS_INFO
        {
            public RM_UNIQUE_PROCESS Process;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = CCH_RM_MAX_APP_NAME + 1)]
            public string strAppName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = CCH_RM_MAX_SVC_NAME + 1)]
            public string strServiceShortName;
            public int ApplicationType;
            public uint AppStatus;
            public uint TSSessionId;
            [MarshalAs(UnmanagedType.Bool)]
            public bool bRestartable;
        }

        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        private static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, string strSessionKey);

        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        private static extern int RmRegisterResources(uint pSessionHandle, uint nFiles, string[] rgsFilenames,
            uint nApplications, IntPtr rgApplications, uint nServices, string[] rgsServiceNames);

        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        private static extern int RmGetList(uint dwSessionHandle, out uint pnProcInfoNeeded, ref uint pnProcInfo,
            [In, Out] RM_PROCESS_INFO[] rgAffectedApps, ref uint lpdwRebootReasons);

        [DllImport("rstrtmgr.dll")]
        private static extern int RmEndSession(uint pSessionHandle);

        public static List<string> GetLockingProcesses(string filePath)
        {
            List<string> list = new List<string>();
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath)) return list;
            uint handle;
            if (RmStartSession(out handle, 0, Guid.NewGuid().ToString("N")) != 0) return list;
            try
            {
                string[] res = new string[] { filePath };
                if (RmRegisterResources(handle, 1, res, 0, IntPtr.Zero, 0, null) != 0) return list;
                uint needed = 0, count = 0, reasons = 0;
                int r = RmGetList(handle, out needed, ref count, null, ref reasons);
                if (r == ERROR_MORE_DATA && needed > 0)
                {
                    RM_PROCESS_INFO[] infos = new RM_PROCESS_INFO[needed];
                    count = needed;
                    if (RmGetList(handle, out needed, ref count, infos, ref reasons) == 0)
                    {
                        HashSet<int> seen = new HashSet<int>();
                        for (int i = 0; i < count; i++)
                        {
                            int pid = infos[i].Process.dwProcessId;
                            if (!seen.Add(pid)) continue;
                            string name = string.IsNullOrEmpty(infos[i].strAppName) ? ("PID " + pid) : infos[i].strAppName;
                            list.Add(name + " (PID " + pid + ")");
                        }
                    }
                }
            }
            catch { }
            finally { RmEndSession(handle); }
            return list;
        }

        // ── Win32 提权与精准 SDDL（Owner + DACL）备份/还原 ──
        private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        private const uint TOKEN_QUERY = 0x0008;
        private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
        private const int SE_FILE_OBJECT = 1;
        private const uint OWNER_SECURITY_INFORMATION = 0x00000001;
        private const uint DACL_SECURITY_INFORMATION = 0x00000004;
        private const uint PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000;
        private const uint UNPROTECTED_DACL_SECURITY_INFORMATION = 0x20000000;
        private const ushort SE_DACL_PROTECTED = 0x1000;
        private const uint SDDL_REVISION_1 = 1;

        [StructLayout(LayoutKind.Sequential)]
        private struct LUID { public uint LowPart; public int HighPart; }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_PRIVILEGES { public uint PrivilegeCount; public LUID Luid; public uint Attributes; }

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LocalFree(IntPtr hMem);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool LookupPrivilegeValueW(string lpSystemName, string lpName, out LUID lpLuid);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(IntPtr TokenHandle, bool DisableAll, ref TOKEN_PRIVILEGES NewState,
            uint BufferLength, IntPtr PrevState, IntPtr ReturnLength);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern uint GetNamedSecurityInfoW(string pObjectName, int ObjectType, uint SecurityInfo,
            out IntPtr ppsidOwner, out IntPtr ppsidGroup, out IntPtr ppDacl, out IntPtr ppSacl, out IntPtr ppSd);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern uint SetNamedSecurityInfoW(string pObjectName, int ObjectType, uint SecurityInfo,
            IntPtr psidOwner, IntPtr psidGroup, IntPtr pDacl, IntPtr pSacl);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr Sd, uint Rev, uint SecInfo,
            out IntPtr StrSd, IntPtr StrSdLen);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string StrSd, uint Rev,
            out IntPtr Sd, IntPtr SdSize);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetSecurityDescriptorOwner(IntPtr pSd, out IntPtr pOwner, out bool defaulted);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetSecurityDescriptorDacl(IntPtr pSd, out bool present, out IntPtr pDacl, out bool defaulted);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetSecurityDescriptorControl(IntPtr pSd, out ushort control, out uint rev);

        public static void EnableOwnershipPrivileges()
        {
            string[] privs = new string[]
            {
                "SeTakeOwnershipPrivilege", "SeRestorePrivilege", "SeBackupPrivilege", "SeSecurityPrivilege"
            };
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out token)) return;
            try
            {
                foreach (string name in privs)
                {
                    LUID luid;
                    if (LookupPrivilegeValueW(null, name, out luid))
                    {
                        TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
                        tp.PrivilegeCount = 1;
                        tp.Luid = luid;
                        tp.Attributes = SE_PRIVILEGE_ENABLED;
                        AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
                    }
                }
            }
            finally { CloseHandle(token); }
        }

        public static string CaptureFileSddl(string filePath)
        {
            EnableOwnershipPrivileges();
            IntPtr pOwner, pGroup, pDacl, pSacl, pSd;
            uint err = GetNamedSecurityInfoW(filePath, SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                out pOwner, out pGroup, out pDacl, out pSacl, out pSd);
            if (err != 0) throw new Win32Exception((int)err, "无法读取文件安全描述符");
            try
            {
                IntPtr strPtr;
                if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(pSd, SDDL_REVISION_1,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, out strPtr, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "无法转换 SDDL");
                try { return Marshal.PtrToStringUni(strPtr); }
                finally { LocalFree(strPtr); }
            }
            finally { LocalFree(pSd); }
        }

        public static void ApplyFileSddl(string filePath, string sddl)
        {
            if (string.IsNullOrEmpty(sddl)) return;
            EnableOwnershipPrivileges();
            try
            {
                if (string.Equals(CaptureFileSddl(filePath), sddl, StringComparison.OrdinalIgnoreCase)) return;
            }
            catch { }

            IntPtr pSd;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, out pSd, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "无法解析 SDDL");
            try
            {
                IntPtr pOwner; bool ownerDef;
                if (!GetSecurityDescriptorOwner(pSd, out pOwner, out ownerDef))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "无法解析 Owner");
                bool daclPresent, daclDef; IntPtr pDacl;
                if (!GetSecurityDescriptorDacl(pSd, out daclPresent, out pDacl, out daclDef))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "无法解析 DACL");
                ushort control; uint rev;
                bool isProtected = GetSecurityDescriptorControl(pSd, out control, out rev) && ((control & SE_DACL_PROTECTED) != 0);

                if (pOwner != IntPtr.Zero)
                {
                    uint e1 = SetNamedSecurityInfoW(filePath, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                        pOwner, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                    if (e1 != 0) throw new Win32Exception((int)e1, "无法设置文件所有者");
                }
                if (daclPresent)
                {
                    uint secInfo = DACL_SECURITY_INFORMATION |
                        (isProtected ? PROTECTED_DACL_SECURITY_INFORMATION : UNPROTECTED_DACL_SECURITY_INFORMATION);
                    uint e2 = SetNamedSecurityInfoW(filePath, SE_FILE_OBJECT, secInfo,
                        IntPtr.Zero, IntPtr.Zero, pDacl, IntPtr.Zero);
                    if (e2 != 0) throw new Win32Exception((int)e2, "无法设置文件 DACL");
                }
            }
            finally { LocalFree(pSd); }
        }

        public static void GrantTempAdminFullControl(string filePath)
        {
            ApplyFileSddl(filePath, "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;BU)");
        }

        // ── WinVerifyTrust 官方数字签名核验（救砖与恢复后校验） ──
        private const uint WTD_UI_NONE = 2;
        private const uint WTD_REVOKE_NONE = 0;
        private const uint WTD_CHOICE_FILE = 1;
        private const uint WTD_STATEACTION_VERIFY = 1;
        private const uint WTD_STATEACTION_CLOSE = 2;
        private const uint WTD_REVOCATION_CHECK_NONE = 0x00000010;
        private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00000004;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
        }

        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, ref WINTRUST_DATA pWVTData);

        public static bool VerifyAuthenticodeSignature(string filePath, out string statusText)
        {
            statusText = "未知";
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath))
            {
                statusText = "文件不存在";
                return false;
            }
            IntPtr pFileInfo = IntPtr.Zero;
            WINTRUST_DATA wtd = new WINTRUST_DATA();
            Guid actionId = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            try
            {
                WINTRUST_FILE_INFO fi = new WINTRUST_FILE_INFO();
                fi.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
                fi.pcwszFilePath = filePath;
                fi.hFile = IntPtr.Zero;
                fi.pgKnownSubject = IntPtr.Zero;

                pFileInfo = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
                Marshal.StructureToPtr(fi, pFileInfo, false);

                wtd.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
                wtd.dwUIChoice = WTD_UI_NONE;
                wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
                wtd.dwUnionChoice = WTD_CHOICE_FILE;
                wtd.pFile = pFileInfo;
                wtd.dwStateAction = WTD_STATEACTION_VERIFY;
                wtd.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;

                int hr = WinVerifyTrust(IntPtr.Zero, actionId, ref wtd);
                if (hr == 0)
                {
                    statusText = "官方数字签名有效";
                    return true;
                }
                statusText = string.Format("签名无效 (0x{0:X8})", hr);
                return false;
            }
            catch (Exception ex)
            {
                statusText = "签名校验异常：" + ex.Message;
                return false;
            }
            finally
            {
                try
                {
                    if (wtd.hWVTStateData != IntPtr.Zero)
                    {
                        wtd.dwStateAction = WTD_STATEACTION_CLOSE;
                        WinVerifyTrust(IntPtr.Zero, actionId, ref wtd);
                    }
                }
                catch { }
                if (pFileInfo != IntPtr.Zero)
                {
                    try { Marshal.DestroyStructure(pFileInfo, typeof(WINTRUST_FILE_INFO)); } catch { }
                    Marshal.FreeHGlobal(pFileInfo);
                }
            }
        }

        // ── 重算标准 PE OptionalHeader.CheckSum ──
        public static bool TryComputePeCheckSum(Stream stream, out int checkSumOff, out uint newCheckSum)
        {
            checkSumOff = -1;
            newCheckSum = 0;
            long len = stream.Length;
            if (len < 0x100 || len > uint.MaxValue) return false;

            byte[] hdr = new byte[0x40];
            stream.Seek(0, SeekOrigin.Begin);
            if (stream.Read(hdr, 0, hdr.Length) != hdr.Length) return false;
            if (hdr[0] != 'M' || hdr[1] != 'Z') return false;

            int peOff = BitConverter.ToInt32(hdr, 0x3C);
            if (peOff <= 0 || peOff + 24 + 68 > len) return false;

            byte[] peSig = new byte[4];
            stream.Seek(peOff, SeekOrigin.Begin);
            if (stream.Read(peSig, 0, 4) != 4) return false;
            if (peSig[0] != 'P' || peSig[1] != 'E' || peSig[2] != 0 || peSig[3] != 0) return false;

            checkSumOff = peOff + 24 + 64;
            stream.Seek(0, SeekOrigin.Begin);
            byte[] buf = new byte[1024 * 1024];
            ulong sum = 0;
            long pos = 0;
            int read;
            while ((read = stream.Read(buf, 0, buf.Length)) > 0)
            {
                for (int k = 0; k < 4; k++)
                {
                    long tp = checkSumOff + k;
                    if (tp >= pos && tp < pos + read) buf[tp - pos] = 0;
                }
                int i = 0;
                int evenEnd = read & ~1;
                while (i < evenEnd)
                {
                    sum += (uint)(buf[i] | (buf[i + 1] << 8));
                    i += 2;
                }
                if (i < read) sum += buf[i];
                sum = (sum & 0xFFFFUL) + (sum >> 16);
                sum = (sum & 0xFFFFUL) + (sum >> 16);
                pos += read;
            }
            sum = (sum & 0xFFFFUL) + (sum >> 16);
            sum = (sum & 0xFFFFUL) + (sum >> 16);
            newCheckSum = (uint)(sum + (ulong)len);
            return true;
        }
    }

    internal static class DriverPatch
    {
        public const string BootTaskName = @"\XiaoXiFSR4Swap_BootSelfHeal";
        private const string PrimaryPattern =
            "81 7C 24 68 1B 02 00 00 48 8B 75 80 75 ?? 41 B8 1B 02 00 00 48 8D 15 ?? ?? ?? ?? 48 8B CE E8 ?? ?? ?? ?? ?? ?? 41 0F 44 ??";
        private const string KeyLengthPattern = "41 B8 1B 02 00 00";
        private const string TestCmovePattern = "?? ?? 41 0F 44";

        private struct PeSectionRange
        {
            public string Name;
            public int HeaderOffset;
            public uint VirtualAddress;
            public uint VirtualSize;
            public int RawOffset;
            public int RawSize;
        }

        private sealed class PatternRule
        {
            public string Name;
            public string Type;
            public string Pattern;
            public int PatchDelta;
            public string AnchorPattern;
            public string SubPattern;
            public int WindowBytes;
            public byte[] OrigBytes;
            public byte[] PatchedBytes;
        }

        public static string DefaultBackupDir()
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "XiaoXiFSR4Swap", "driver-patch");
        }

        public static string LocalMirrorBackupDir()
        {
            try
            {
                string baseDir = AppDomain.CurrentDomain.BaseDirectory;
                if (!string.IsNullOrEmpty(baseDir))
                    return Path.Combine(baseDir, "driver-patch-backup");
            }
            catch { }
            return null;
        }

        public static string MetadataPath(string backupDir)
        {
            string dir = string.IsNullOrEmpty(backupDir) ? DefaultBackupDir() : backupDir;
            return Path.Combine(dir, "last-patch.json");
        }

        public static bool IsAdmin()
        {
            try
            {
                System.Security.Principal.WindowsIdentity id = System.Security.Principal.WindowsIdentity.GetCurrent();
                if (id == null) return false;
                System.Security.Principal.WindowsPrincipal p = new System.Security.Principal.WindowsPrincipal(id);
                return p.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }

        private static bool IsUnderWindowsDir(string path)
        {
            try
            {
                string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                if (string.IsNullOrEmpty(win)) return true;
                string full = Path.GetFullPath(path);
                string winFull = Path.GetFullPath(win).TrimEnd('\\') + "\\";
                return full.StartsWith(winFull, StringComparison.OrdinalIgnoreCase);
            }
            catch { return true; }
        }

        public static string ResolveTarget(out string gpuName)
        {
            gpuName = null;
            string fallbackPath = null;
            string fallbackGpu = null;

            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"))
                {
                    if (k != null)
                    {
                        foreach (string sub in k.GetSubKeyNames())
                        {
                            if (sub.Length != 4) continue;
                            using (RegistryKey d = k.OpenSubKey(sub))
                            {
                                if (d == null) continue;
                                string desc = Convert.ToString(d.GetValue("DriverDesc")) ?? "";
                                string prov = Convert.ToString(d.GetValue("ProviderName")) ?? "";
                                string devId = Convert.ToString(d.GetValue("MatchingDeviceId")) ?? "";
                                bool isAmd =
                                    devId.IndexOf("VEN_1002", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    prov.IndexOf("Advanced Micro Devices", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    desc.IndexOf("Radeon", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    desc.IndexOf("AMD", StringComparison.OrdinalIgnoreCase) >= 0;
                                if (!isAmd) continue;

                                List<string> entries = new List<string>();
                                object umd = d.GetValue("UserModeDriverName");
                                if (umd is string[])
                                {
                                    foreach (string s in (string[])umd) entries.Add(s);
                                }
                                else if (umd != null)
                                {
                                    foreach (string s in umd.ToString().Split(',')) entries.Add(s);
                                }

                                foreach (string raw in entries)
                                {
                                    string p = (raw ?? "").Trim();
                                    if (string.IsNullOrEmpty(p)) continue;
                                    string dir = null;
                                    try { dir = Path.GetDirectoryName(p); } catch { }
                                    if (string.IsNullOrEmpty(dir)) continue;
                                    string cand = Path.Combine(dir, "amdxcffx64.dll");
                                    if (!File.Exists(cand)) continue;

                                    string full = Path.GetFullPath(cand);
                                    string upper = desc.ToUpperInvariant();
                                    bool isDiscreteRx =
                                        upper.IndexOf("RX 9") >= 0 || upper.IndexOf("RX 7") >= 0 || upper.IndexOf("RX 6") >= 0 ||
                                        upper.IndexOf("RX9") >= 0 || upper.IndexOf("RX7") >= 0 || upper.IndexOf("RX6") >= 0;
                                    if (isDiscreteRx)
                                    {
                                        gpuName = desc;
                                        return full;
                                    }
                                    if (fallbackPath == null)
                                    {
                                        fallbackPath = full;
                                        fallbackGpu = desc;
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            catch { }

            if (fallbackPath != null)
            {
                gpuName = fallbackGpu;
                return fallbackPath;
            }
            return null;
        }

        private static byte[] ParseHexBytes(string text)
        {
            string[] parts = (text ?? "").Trim().Split(new char[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            byte[] res = new byte[parts.Length];
            for (int i = 0; i < parts.Length; i++) res[i] = Convert.ToByte(parts[i], 16);
            return res;
        }

        private static void ParsePattern(string text, out byte[] pattern, out byte[] mask)
        {
            string[] parts = (text ?? "").Trim().Split(new char[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            pattern = new byte[parts.Length];
            mask = new byte[parts.Length];
            for (int i = 0; i < parts.Length; i++)
            {
                if (parts[i] == "??") { pattern[i] = 0; mask[i] = 0; }
                else { pattern[i] = Convert.ToByte(parts[i], 16); mask[i] = 1; }
            }
        }

        private static List<int> SearchInRange(byte[] data, int start, int length, byte[] pattern, byte[] mask)
        {
            List<int> results = new List<int>();
            if (data == null || pattern.Length == 0 || length < pattern.Length) return results;
            int end = start + length - pattern.Length;
            if (end > data.Length - pattern.Length) end = data.Length - pattern.Length;
            for (int i = start; i <= end; i++)
            {
                if (mask[0] != 0 && data[i] != pattern[0]) continue;
                bool ok = true;
                for (int j = 1; j < pattern.Length; j++)
                {
                    if (mask[j] != 0 && data[i + j] != pattern[j]) { ok = false; break; }
                }
                if (ok) results.Add(i);
            }
            return results;
        }

        private static bool BytesMatchAt(byte[] data, int offset, byte[] expected)
        {
            if (expected == null || expected.Length == 0 || offset < 0 || offset + expected.Length > data.Length) return false;
            for (int i = 0; i < expected.Length; i++)
                if (data[offset + i] != expected[i]) return false;
            return true;
        }

        private static List<PeSectionRange> GetExecutableSections(byte[] data)
        {
            List<PeSectionRange> sections = new List<PeSectionRange>();
            if (data == null || data.Length < 0x100) return sections;
            if (data[0] != 'M' || data[1] != 'Z') return sections;

            int peOff = BitConverter.ToInt32(data, 0x3C);
            if (peOff <= 0 || peOff + 24 >= data.Length) return sections;
            if (data[peOff] != 'P' || data[peOff + 1] != 'E' || data[peOff + 2] != 0 || data[peOff + 3] != 0) return sections;

            ushort numSec = BitConverter.ToUInt16(data, peOff + 6);
            ushort optSize = BitConverter.ToUInt16(data, peOff + 20);
            int secTable = peOff + 24 + optSize;
            for (int i = 0; i < numSec; i++)
            {
                int off = secTable + i * 40;
                if (off + 40 > data.Length) break;
                uint vSize = BitConverter.ToUInt32(data, off + 8);
                uint vAddr = BitConverter.ToUInt32(data, off + 12);
                uint rSize = BitConverter.ToUInt32(data, off + 16);
                uint rPtr = BitConverter.ToUInt32(data, off + 20);
                uint chars = BitConverter.ToUInt32(data, off + 36);
                if ((chars & 0x20000000U) != 0 && rSize > 0 && rPtr < (uint)data.Length)
                {
                    PeSectionRange r = new PeSectionRange();
                    r.Name = Encoding.ASCII.GetString(data, off, 8).TrimEnd('\0');
                    r.HeaderOffset = off;
                    r.VirtualAddress = vAddr;
                    r.VirtualSize = vSize;
                    r.RawOffset = (int)rPtr;
                    r.RawSize = (int)Math.Min(rSize, (uint)data.Length - rPtr);
                    sections.Add(r);
                }
            }
            return sections;
        }

        private static List<PatternRule> LoadRules()
        {
            List<PatternRule> list = new List<PatternRule>();
            try
            {
                string rulesFile = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "rules.json");
                if (File.Exists(rulesFile))
                {
                    Dictionary<string, object> doc = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(
                        File.ReadAllText(rulesFile, Encoding.UTF8));
                    if (doc != null && doc.ContainsKey("rules") && doc["rules"] is System.Collections.IEnumerable)
                    {
                        foreach (object item in (System.Collections.IEnumerable)doc["rules"])
                        {
                            Dictionary<string, object> d = item as Dictionary<string, object>;
                            if (d == null) continue;
                            PatternRule r = new PatternRule();
                            r.Name = d.ContainsKey("name") ? Convert.ToString(d["name"]) : "外置规则";
                            r.Type = d.ContainsKey("type") ? Convert.ToString(d["type"]) : "direct";
                            r.Pattern = d.ContainsKey("pattern") ? Convert.ToString(d["pattern"]) : "";
                            r.PatchDelta = d.ContainsKey("patchDelta") ? Convert.ToInt32(d["patchDelta"]) : 0;
                            r.AnchorPattern = d.ContainsKey("anchorPattern") ? Convert.ToString(d["anchorPattern"]) : "";
                            r.SubPattern = d.ContainsKey("subPattern") ? Convert.ToString(d["subPattern"]) : "";
                            r.WindowBytes = d.ContainsKey("windowBytes") ? Convert.ToInt32(d["windowBytes"]) : 160;
                            r.OrigBytes = ParseHexBytes(d.ContainsKey("originalBytes") ? Convert.ToString(d["originalBytes"]) : "85 C0");
                            r.PatchedBytes = ParseHexBytes(d.ContainsKey("patchedBytes") ? Convert.ToString(d["patchedBytes"]) : "31 C0");
                            if (r.OrigBytes.Length > 0 && r.OrigBytes.Length == r.PatchedBytes.Length) list.Add(r);
                        }
                    }
                }
            }
            catch { }

            if (list.Count == 0)
            {
                PatternRule r1 = new PatternRule();
                r1.Name = "主特征码（AMD RSA-539 公钥比对）";
                r1.Type = "direct";
                r1.Pattern = PrimaryPattern;
                r1.PatchDelta = 35;
                r1.OrigBytes = new byte[] { 0x85, 0xC0 };
                r1.PatchedBytes = new byte[] { 0x31, 0xC0 };
                list.Add(r1);

                PatternRule r2 = new PatternRule();
                r2.Name = "备用特征码（公钥长度 0x21B + test/cmove）";
                r2.Type = "anchored";
                r2.AnchorPattern = KeyLengthPattern;
                r2.SubPattern = TestCmovePattern;
                r2.WindowBytes = 160;
                r2.OrigBytes = new byte[] { 0x85, 0xC0 };
                r2.PatchedBytes = new byte[] { 0x31, 0xC0 };
                list.Add(r2);
            }
            return list;
        }

        // ── NovaFSR P3：三角洲 PPTZeroCopy 防闪退定位与 23 字节 .text 跳板构造 ──
        private static DeltaForceCrashFixSite ScanDeltaForceCrashFix(byte[] data, List<PeSectionRange> execSections)
        {
            DeltaForceCrashFixSite site = new DeltaForceCrashFixSite();
            site.Available = false;
            site.Summary = "当前驱动未适配 P3 防闪退";
            if (execSections == null || execSections.Count == 0) return site;

            byte[] allocPat, allocMask, origPat, origMask, patchedPat, patchedMask;
            ParsePattern("BA ?? ?? ?? 00 48 85 C9 74 13 4C 8B 41 08 48 8B 09 41 FF D0 48 C7 00 00 00 00 00", out allocPat, out allocMask);
            ParsePattern("FF 50 18 8B F8 85 C0 75 05 48 89 1E EB ??", out origPat, out origMask);
            ParsePattern("FF 50 18 8B F8 85 C0 75 05 E9 ?? ?? ?? ??", out patchedPat, out patchedMask);

            byte[] origSize = new byte[] { 0x18, 0x00, 0x00, 0x00 };
            byte[] patchedSize = new byte[] { 0x00, 0xB2, 0x06, 0x00 };

            foreach (PeSectionRange sec in execSections)
            {
                List<int> hits = SearchInRange(data, sec.RawOffset, sec.RawSize, allocPat, allocMask);
                List<KeyValuePair<int, bool>> valid = new List<KeyValuePair<int, bool>>();
                foreach (int h in hits)
                {
                    if (BytesMatchAt(data, h + 1, origSize)) valid.Add(new KeyValuePair<int, bool>(h, false));
                    else if (BytesMatchAt(data, h + 1, patchedSize)) valid.Add(new KeyValuePair<int, bool>(h, true));
                }
                if (valid.Count != 1) continue;

                int allocRaw = valid[0].Key;
                bool isPatched = valid[0].Value;
                int winLen = Math.Min(0x160, (sec.RawOffset + sec.RawSize) - allocRaw);

                if (!isPatched)
                {
                    List<int> sHits = SearchInRange(data, allocRaw, winLen, origPat, origMask);
                    if (sHits.Count != 1) continue;

                    int hookRaw = sHits[0] + 9;
                    sbyte shortDisp = unchecked((sbyte)data[hookRaw + 4]);
                    uint hookRva = sec.VirtualAddress + (uint)(hookRaw - sec.RawOffset);
                    uint retTargetRva = (uint)((long)(hookRva + 5) + shortDisp);

                    int rawEndUsed = sec.RawOffset + (int)sec.VirtualSize;
                    int caveRaw = (rawEndUsed + 15) & ~15;
                    int secRawEnd = sec.RawOffset + sec.RawSize;
                    if (caveRaw + 32 > secRawEnd) continue;

                    bool allZero = true;
                    for (int k = 0; k < 32; k++) { if (data[caveRaw + k] != 0) { allZero = false; break; } }
                    if (!allZero) continue;

                    uint caveRva = sec.VirtualAddress + (uint)(caveRaw - sec.RawOffset);
                    uint newVirtSize = (uint)((caveRaw - sec.RawOffset) + 32);

                    site.Available = true;
                    site.AlreadyPatched = false;
                    site.WrapperSizeImmRaw = allocRaw + 1;
                    site.HookSiteRaw = hookRaw;
                    site.CaveRaw = caveRaw;
                    site.HookSiteRva = hookRva;
                    site.ReturnTargetRva = retTargetRva;
                    site.CaveRva = caveRva;
                    site.TextSectionHeaderOff = sec.HeaderOffset;
                    site.TextOriginalVirtualSize = sec.VirtualSize;
                    site.TextNewVirtualSize = Math.Max(sec.VirtualSize, newVirtSize);
                    site.Summary = string.Format("P3 防闪退就绪（0x6B200 · 桩点 0x{0:X}）", caveRva);
                    return site;
                }
                else
                {
                    List<int> sHits = SearchInRange(data, allocRaw, winLen, patchedPat, patchedMask);
                    if (sHits.Count != 1) continue;

                    int hookRaw = sHits[0] + 9;
                    uint hookRva = sec.VirtualAddress + (uint)(hookRaw - sec.RawOffset);
                    int rel = BitConverter.ToInt32(data, hookRaw + 1);
                    uint caveRva = (uint)((long)(hookRva + 5) + rel);
                    int caveRaw = sec.RawOffset + (int)(caveRva - sec.VirtualAddress);

                    byte[] stubHead = new byte[]
                    {
                        0x48, 0xC7, 0x43, 0x40, 0x00, 0x00, 0x00, 0x00,
                        0xC6, 0x83, 0xF4, 0xB1, 0x06, 0x00, 0x01,
                        0x48, 0x89, 0x1E, 0xE9
                    };
                    if (caveRaw >= sec.RawOffset && caveRaw + 23 <= sec.RawOffset + sec.RawSize &&
                        BytesMatchAt(data, caveRaw, stubHead))
                    {
                        int backRel = BitConverter.ToInt32(data, caveRaw + 19);
                        uint retRva = (uint)((long)(caveRva + 23) + backRel);
                        site.Available = true;
                        site.AlreadyPatched = true;
                        site.WrapperSizeImmRaw = allocRaw + 1;
                        site.HookSiteRaw = hookRaw;
                        site.CaveRaw = caveRaw;
                        site.HookSiteRva = hookRva;
                        site.ReturnTargetRva = retRva;
                        site.CaveRva = caveRva;
                        site.TextSectionHeaderOff = sec.HeaderOffset;
                        site.TextOriginalVirtualSize = sec.VirtualSize;
                        site.TextNewVirtualSize = sec.VirtualSize;
                        site.Summary = string.Format("P3 防闪退已生效（0x6B200 · 桩点 0x{0:X}）", caveRva);
                        return site;
                    }
                }
            }
            return site;
        }

        private static byte[] BuildDeltaForceCrashFixStub(uint returnTargetRva, uint caveRva)
        {
            byte[] stub = new byte[23];
            byte[] prefix = new byte[]
            {
                0x48, 0xC7, 0x43, 0x40, 0x00, 0x00, 0x00, 0x00, // mov qword ptr [rbx+0x40], 0
                0xC6, 0x83, 0xF4, 0xB1, 0x06, 0x00, 0x01,       // mov byte  ptr [rbx+0x6B1F4], 1
                0x48, 0x89, 0x1E,                               // mov [rsi], rbx
                0xE9                                            // jmp rel32
            };
            Buffer.BlockCopy(prefix, 0, stub, 0, prefix.Length);
            int relBack = (int)((long)returnTargetRva - (long)(caveRva + 23));
            Buffer.BlockCopy(BitConverter.GetBytes(relBack), 0, stub, 19, 4);
            return stub;
        }

        private static bool ScanP2(byte[] data, List<PeSectionRange> execSections,
            out int testOffset, out bool alreadyPatched, out string method, out byte[] origBytes, out byte[] patchedBytes, out string err)
        {
            testOffset = -1; alreadyPatched = false; method = null; origBytes = null; patchedBytes = null; err = null;

            List<PeSectionRange> ranges = (execSections != null && execSections.Count > 0)
                ? execSections
                : new List<PeSectionRange>(new PeSectionRange[] { new PeSectionRange { RawOffset = 0, RawSize = data.Length } });

            List<PatternRule> rules = LoadRules();
            foreach (PatternRule rule in rules)
            {
                Dictionary<int, bool> cands = new Dictionary<int, bool>();
                if (string.Equals(rule.Type, "direct", StringComparison.OrdinalIgnoreCase))
                {
                    byte[] pat, mask;
                    ParsePattern(rule.Pattern, out pat, out mask);
                    foreach (PeSectionRange sec in ranges)
                    {
                        foreach (int m in SearchInRange(data, sec.RawOffset, sec.RawSize, pat, mask))
                        {
                            int off = m + rule.PatchDelta;
                            if (BytesMatchAt(data, off, rule.OrigBytes)) cands[off] = false;
                            else if (BytesMatchAt(data, off, rule.PatchedBytes)) cands[off] = true;
                        }
                    }
                }
                else
                {
                    byte[] aPat, aMask, sPat, sMask;
                    ParsePattern(rule.AnchorPattern, out aPat, out aMask);
                    ParsePattern(rule.SubPattern, out sPat, out sMask);
                    foreach (PeSectionRange sec in ranges)
                    {
                        foreach (int anchor in SearchInRange(data, sec.RawOffset, sec.RawSize, aPat, aMask))
                        {
                            int winLen = Math.Min(rule.WindowBytes, (sec.RawOffset + sec.RawSize) - anchor);
                            foreach (int off in SearchInRange(data, anchor, winLen, sPat, sMask))
                            {
                                if (BytesMatchAt(data, off, rule.OrigBytes)) cands[off] = false;
                                else if (BytesMatchAt(data, off, rule.PatchedBytes)) cands[off] = true;
                            }
                        }
                    }
                }

                if (cands.Count == 1)
                {
                    foreach (KeyValuePair<int, bool> kv in cands)
                    {
                        testOffset = kv.Key;
                        alreadyPatched = kv.Value;
                        method = rule.Name;
                        origBytes = rule.OrigBytes;
                        patchedBytes = rule.PatchedBytes;
                        return true;
                    }
                }
                if (cands.Count > 1)
                {
                    err = "发现多个匹配特征（" + rule.Name + "），无法唯一确定补丁位置，已安全中止。";
                    return false;
                }
            }

            err = "未能在当前 amdxcffx64.dll 中定位到唯一的公钥比较指令（驱动版本可能不兼容），未做修改。";
            return false;
        }

        private static DriverPatchMeta TryReadMetaFile(string path)
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return null;
            for (int i = 0; i < 4; i++)
            {
                try
                {
                    using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    using (StreamReader sr = new StreamReader(fs, Encoding.UTF8, true))
                    {
                        string text = sr.ReadToEnd();
                        if (!string.IsNullOrEmpty(text))
                            return new JavaScriptSerializer().Deserialize<DriverPatchMeta>(text);
                    }
                }
                catch { Thread.Sleep(60); }
            }
            return null;
        }

        private static void WriteAtomicDurable(string path, string content)
        {
            string dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            string tmp = path + ".tmp." + Guid.NewGuid().ToString("N");
            try
            {
                using (FileStream fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    byte[] data = new UTF8Encoding(true).GetBytes(content);
                    fs.Write(data, 0, data.Length);
                    fs.Flush(true);
                }
                File.Copy(tmp, path, true);
                try { File.Copy(tmp, path + ".bak", true); } catch { }
            }
            finally
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        public static DriverPatchMeta ReadMeta(string backupDir)
        {
            bool useDefault = string.IsNullOrEmpty(backupDir);
            string primary = MetadataPath(backupDir);
            DriverPatchMeta m = TryReadMetaFile(primary);
            if (m != null) return m;

            m = TryReadMetaFile(primary + ".bak");
            if (m != null)
            {
                try { WriteAtomicDurable(primary, new JavaScriptSerializer().Serialize(m)); } catch { }
                return m;
            }

            if (useDefault)
            {
                string mirrorDir = LocalMirrorBackupDir();
                if (!string.IsNullOrEmpty(mirrorDir))
                {
                    string mp = Path.Combine(mirrorDir, "last-patch.json");
                    m = TryReadMetaFile(mp);
                    if (m == null) m = TryReadMetaFile(mp + ".bak");
                    if (m != null)
                    {
                        try { WriteAtomicDurable(primary, new JavaScriptSerializer().Serialize(m)); } catch { }
                        return m;
                    }
                }
            }
            return null;
        }

        private static void WriteMeta(string backupDir, DriverPatchMeta meta)
        {
            bool useDefault = string.IsNullOrEmpty(backupDir);
            string dir = useDefault ? DefaultBackupDir() : backupDir;
            string json = new JavaScriptSerializer().Serialize(meta);
            WriteAtomicDurable(MetadataPath(dir), json);

            if (useDefault)
            {
                try
                {
                    string mirrorDir = LocalMirrorBackupDir();
                    if (!string.IsNullOrEmpty(mirrorDir) &&
                        !string.Equals(Path.GetFullPath(mirrorDir), Path.GetFullPath(dir), StringComparison.OrdinalIgnoreCase))
                    {
                        WriteAtomicDurable(Path.Combine(mirrorDir, "last-patch.json"), json);
                    }
                }
                catch { }
            }
        }

        private static bool RunTool(string file, string args, out string output)
        {
            output = "";
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = file;
                psi.Arguments = args;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                using (Process p = Process.Start(psi))
                {
                    string o = p.StandardOutput.ReadToEnd();
                    string e = p.StandardError.ReadToEnd();
                    p.WaitForExit(15000);
                    output = (o + "\n" + e).Trim();
                    return p.ExitCode == 0;
                }
            }
            catch (Exception ex) { output = ex.Message; return false; }
        }

        public static bool ArmBootRecoveryTask(out string err)
        {
            err = null;
            string tempXml = Path.Combine(Path.GetTempPath(), "xfsr4-boottask-" + Guid.NewGuid().ToString("N") + ".xml");
            try
            {
                string exe = Assembly.GetExecutingAssembly().Location;
                string escaped = System.Security.SecurityElement.Escape(exe);
                string xml =
                    "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n" +
                    "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n" +
                    "  <RegistrationInfo><Author>XiaoXiFSR4Swap</Author>" +
                    "<Description>一次性开机自愈任务：异常重启后自动恢复原版 amdxcffx64.dll 并自清理。</Description></RegistrationInfo>\r\n" +
                    "  <Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>\r\n" +
                    "  <Principals><Principal id=\"Author\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n" +
                    "  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>" +
                    "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>true</StartWhenAvailable>" +
                    "<RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled>" +
                    "<Hidden>false</Hidden><ExecutionTimeLimit>PT5M</ExecutionTimeLimit><Priority>4</Priority></Settings>\r\n" +
                    "  <Actions Context=\"Author\"><Exec><Command>" + escaped + "</Command><Arguments>--driver-patch recover</Arguments></Exec></Actions>\r\n" +
                    "</Task>\r\n";
                File.WriteAllText(tempXml, xml, Encoding.Unicode);
                string output;
                if (!RunTool(Path.Combine(Environment.SystemDirectory, "schtasks.exe"),
                    "/Create /TN \"" + BootTaskName + "\" /XML \"" + tempXml + "\" /F", out output))
                {
                    err = "注册开机自愈任务失败：" + output;
                    return false;
                }
                return true;
            }
            catch (Exception ex) { err = "注册开机自愈任务异常：" + ex.Message; return false; }
            finally { try { if (File.Exists(tempXml)) File.Delete(tempXml); } catch { } }
        }

        public static void DisarmBootRecoveryTask()
        {
            try
            {
                string tmp;
                RunTool(Path.Combine(Environment.SystemDirectory, "schtasks.exe"),
                    "/Delete /TN \"" + BootTaskName + "\" /F", out tmp);
            }
            catch { }
        }

        public static DriverPatchInfo Inspect(string overrideTarget, string overrideBackupDir)
        {
            DriverPatchInfo info = new DriverPatchInfo();
            info.PatchOffset = -1;
            string gpu = null;
            string target = string.IsNullOrEmpty(overrideTarget) ? ResolveTarget(out gpu) : overrideTarget;
            info.TargetPath = target;
            info.GpuName = gpu;

            if (string.IsNullOrEmpty(target) || !File.Exists(target))
            {
                info.State = DriverPatchState.NotFound;
                info.StateText = "未检测到 amdxcffx64.dll（需 A 卡 26.10.1+ 驱动）";
                return info;
            }

            info.FileVersion = Engine.VersionOf(target);
            try { info.Sha256 = Engine.Sha256(target).ToUpperInvariant(); }
            catch (Exception ex)
            {
                info.State = DriverPatchState.Unsupported;
                info.StateText = "读取 amdxcffx64.dll 失败：" + ex.Message;
                return info;
            }

            DriverPatchMeta meta = ReadMeta(overrideBackupDir);
            bool metaMatchesTarget = meta != null && !string.IsNullOrEmpty(meta.TargetPath) &&
                                     string.Equals(meta.TargetPath, target, StringComparison.OrdinalIgnoreCase);
            if (metaMatchesTarget) info.BackupPath = meta.BackupPath;

            try
            {
                byte[] bytes = File.ReadAllBytes(target);
                List<PeSectionRange> execSections = GetExecutableSections(bytes);
                info.CrashFix = ScanDeltaForceCrashFix(bytes, execSections);

                int off; bool already; string method; byte[] origB; byte[] patchB; string err;
                if (ScanP2(bytes, execSections, out off, out already, out method, out origB, out patchB, out err))
                {
                    info.PatchOffset = off;
                    info.Method = method;
                    info.OriginalBytes = origB;
                    info.PatchedBytes = patchB;

                    if (already || (metaMatchesTarget && string.Equals(info.Sha256, meta.PatchedHash, StringComparison.OrdinalIgnoreCase)))
                    {
                        bool hasBackup = metaMatchesTarget && !string.IsNullOrEmpty(meta.BackupPath) && File.Exists(meta.BackupPath);
                        if (!hasBackup && metaMatchesTarget && !string.IsNullOrEmpty(meta.BackupPath))
                        {
                            // 检查程序目录镜像备份是否存在
                            string mirrorDir = LocalMirrorBackupDir();
                            if (!string.IsNullOrEmpty(mirrorDir))
                            {
                                string mirrorFile = Path.Combine(mirrorDir, Path.GetFileName(meta.BackupPath));
                                if (File.Exists(mirrorFile))
                                {
                                    info.BackupPath = mirrorFile;
                                    hasBackup = true;
                                }
                            }
                        }
                        info.State = hasBackup ? DriverPatchState.Patched : DriverPatchState.PatchedNoBackup;
                        string p3Tag = (info.CrashFix != null && info.CrashFix.AlreadyPatched) ? " + P3 防闪退 ✓" : "（仅 P2）";
                        info.StateText = string.Format("已启用驱动补丁{0} · v{1}{2}",
                            p3Tag, info.FileVersion, hasBackup ? "" : "（无本机记录 · 支持多级救砖恢复）");
                    }
                    else
                    {
                        info.State = DriverPatchState.Original;
                        string p3Ready = (info.CrashFix != null && info.CrashFix.Available) ? " · P3 防闪退就绪" : "";
                        info.StateText = string.Format("原版可打补丁 · v{0}（P2 0x{1:X}{2}）", info.FileVersion, off, p3Ready);
                    }
                }
                else
                {
                    info.State = DriverPatchState.Unsupported;
                    info.StateText = string.Format("不兼容当前驱动（v{0} · 未匹配唯一特征码）", info.FileVersion);
                }
            }
            catch (Exception ex)
            {
                info.State = DriverPatchState.Unsupported;
                info.StateText = "扫描驱动失败：" + ex.Message;
            }
            return info;
        }

        public static bool Apply(string overrideTarget, string overrideBackupDir, bool enableCrashFix, bool enableBootHeal, out string msg)
        {
            msg = null;
            string gpu;
            string target = string.IsNullOrEmpty(overrideTarget) ? ResolveTarget(out gpu) : overrideTarget;
            if (string.IsNullOrEmpty(target) || !File.Exists(target))
            {
                msg = "未找到当前 AMD 驱动的 amdxcffx64.dll。";
                return false;
            }

            bool isSystemFile = IsUnderWindowsDir(target);
            if (isSystemFile && !IsAdmin())
            {
                msg = "需要管理员权限才能修改系统驱动目录中的 amdxcffx64.dll。";
                return false;
            }

            // 1. Restart Manager 占用检测
            List<string> locks = DriverWin32.GetLockingProcesses(target);
            if (locks.Count > 0)
            {
                msg = "目标 amdxcffx64.dll 正被占用，请先退出游戏并关闭以下进程后重试：\r\n" + string.Join("、", locks.ToArray());
                return false;
            }

            string backupDir = string.IsNullOrEmpty(overrideBackupDir) ? DefaultBackupDir() : overrideBackupDir;
            DriverPatchInfo scan = Inspect(target, backupDir);
            if (scan.State == DriverPatchState.Patched || scan.State == DriverPatchState.PatchedNoBackup)
            {
                msg = "当前驱动已处于补丁状态，无需重复写入。";
                return true;
            }
            if (scan.State != DriverPatchState.Original || scan.PatchOffset < 0 || scan.OriginalBytes == null)
            {
                msg = "无法应用补丁：" + scan.StateText;
                return false;
            }

            string origSha = scan.Sha256;
            string ver = scan.FileVersion ?? "unknown";
            StringBuilder safeVer = new StringBuilder();
            foreach (char ch in ver)
            {
                if ((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '.' || ch == '_' || ch == '-')
                    safeVer.Append(ch);
                else safeVer.Append('_');
            }
            string verTag = safeVer.Length > 0 ? safeVer.ToString() : "unknown";
            string backupPath = Path.Combine(backupDir, "amdxcffx64." + verTag + "." + origSha.Substring(0, 16) + ".orig.dll");

            // 2. 备份原版驱动并复核 SHA256（主存 ProgramData + 镜像到程序目录防丢）
            try
            {
                Directory.CreateDirectory(backupDir);
                if (!File.Exists(backupPath)) File.Copy(target, backupPath, false);
                if (!string.Equals(Engine.Sha256(backupPath), origSha, StringComparison.OrdinalIgnoreCase))
                {
                    msg = "现有原始备份的 SHA256 与当前驱动不一致，已停止写入以防数据损坏。";
                    return false;
                }
                if (string.IsNullOrEmpty(overrideBackupDir))
                {
                    try
                    {
                        string mirrorDir = LocalMirrorBackupDir();
                        if (!string.IsNullOrEmpty(mirrorDir) &&
                            !string.Equals(Path.GetFullPath(mirrorDir), Path.GetFullPath(backupDir), StringComparison.OrdinalIgnoreCase))
                        {
                            Directory.CreateDirectory(mirrorDir);
                            string mirrorPath = Path.Combine(mirrorDir, Path.GetFileName(backupPath));
                            if (!File.Exists(mirrorPath)) File.Copy(backupPath, mirrorPath, false);
                        }
                    }
                    catch { }
                }
            }
            catch (Exception ex) { msg = "创建驱动原始备份失败：" + ex.Message; return false; }

            // 3. 捕获原始 SDDL（Owner=TrustedInstaller/SYSTEM + 原始 DACL）
            string origSddl = null;
            if (isSystemFile)
            {
                try { origSddl = DriverWin32.CaptureFileSddl(target); }
                catch (Exception ex) { msg = "备份驱动权限（SDDL）失败：" + ex.Message; return false; }
            }

            // 4. 写入前先保存恢复状态 & 挂载一次性开机自愈任务
            bool applyP3 = enableCrashFix && scan.CrashFix != null && scan.CrashFix.Available && !scan.CrashFix.AlreadyPatched;
            DriverPatchMeta meta = new DriverPatchMeta();
            meta.PendingRecovery = true;
            meta.TargetPath = Path.GetFullPath(target);
            meta.FileVersion = ver;
            meta.OriginalHash = origSha;
            meta.PatchedHash = "";
            meta.OriginalSddl = origSddl;
            meta.PatchOffset = scan.PatchOffset;
            meta.Method = applyP3 ? (scan.Method + " + 三角洲防闪退(P3)") : scan.Method;
            meta.CrashFixApplied = applyP3;
            meta.BackupPath = backupPath;
            meta.AppliedUtc = DateTime.UtcNow.ToString("o");
            meta.BootTaskArmed = false;

            if (enableBootHeal && isSystemFile)
            {
                string taskErr;
                if (!ArmBootRecoveryTask(out taskErr)) { msg = taskErr; return false; }
                meta.BootTaskArmed = true;
            }
            WriteMeta(overrideBackupDir, meta);

            // 5. 写入 P2 (+ P3 三角洲 0x6B200 封装体与 23 字节跳板) + 重算 PE CheckSum
            bool wrote = false;
            FileAttributes origAttrs = File.GetAttributes(target);
            try
            {
                if (isSystemFile) DriverWin32.GrantTempAdminFullControl(target);
                if ((origAttrs & FileAttributes.ReadOnly) != 0)
                    File.SetAttributes(target, origAttrs & ~FileAttributes.ReadOnly);

                using (FileStream fs = new FileStream(target, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    // 二次验证 P2 原字节
                    fs.Seek(scan.PatchOffset, SeekOrigin.Begin);
                    byte[] check = new byte[scan.OriginalBytes.Length];
                    if (fs.Read(check, 0, check.Length) != check.Length)
                        throw new IOException("无法读取补丁偏移处的原始字节。");
                    for (int i = 0; i < check.Length; i++)
                        if (check[i] != scan.OriginalBytes[i])
                            throw new InvalidOperationException("写入前二次校验失败，目标字节与预期不符。");

                    // 写 P2
                    fs.Seek(scan.PatchOffset, SeekOrigin.Begin);
                    fs.Write(scan.PatchedBytes, 0, scan.PatchedBytes.Length);

                    // 写 P3（NovaFSR 三角洲 PPTZeroCopy 双重防闪退）
                    if (applyP3)
                    {
                        DeltaForceCrashFixSite cf = scan.CrashFix;
                        byte[] newSize = new byte[] { 0x00, 0xB2, 0x06, 0x00 }; // 0x6B200
                        fs.Seek(cf.WrapperSizeImmRaw, SeekOrigin.Begin);
                        fs.Write(newSize, 0, 4);

                        byte[] stub = BuildDeltaForceCrashFixStub(cf.ReturnTargetRva, cf.CaveRva);
                        fs.Seek(cf.CaveRaw, SeekOrigin.Begin);
                        fs.Write(stub, 0, stub.Length);

                        byte[] jmpHook = new byte[5];
                        jmpHook[0] = 0xE9;
                        int relFwd = (int)((long)cf.CaveRva - (long)(cf.HookSiteRva + 5));
                        Buffer.BlockCopy(BitConverter.GetBytes(relFwd), 0, jmpHook, 1, 4);
                        fs.Seek(cf.HookSiteRaw, SeekOrigin.Begin);
                        fs.Write(jmpHook, 0, jmpHook.Length);

                        if (cf.TextNewVirtualSize > cf.TextOriginalVirtualSize)
                        {
                            fs.Seek(cf.TextSectionHeaderOff + 8, SeekOrigin.Begin);
                            fs.Write(BitConverter.GetBytes(cf.TextNewVirtualSize), 0, 4);
                        }
                    }

                    // 重算并写回标准 PE OptionalHeader.CheckSum
                    int csOff; uint newCs;
                    if (DriverWin32.TryComputePeCheckSum(fs, out csOff, out newCs))
                    {
                        fs.Seek(csOff, SeekOrigin.Begin);
                        fs.Write(BitConverter.GetBytes(newCs), 0, 4);
                    }

                    fs.Flush(true);
                    wrote = true;
                }
            }
            catch (Exception ex)
            {
                if (!wrote)
                {
                    meta.PendingRecovery = false;
                    meta.BootTaskArmed = false;
                    WriteMeta(overrideBackupDir, meta);
                    if (isSystemFile) DisarmBootRecoveryTask();
                }
                List<string> nowLocks = DriverWin32.GetLockingProcesses(target);
                string lockHint = nowLocks.Count > 0 ? ("\r\n占用进程：" + string.Join("、", nowLocks.ToArray())) : "";
                msg = "写入补丁失败：" + ex.Message + lockHint;
                return false;
            }
            finally
            {
                try { File.SetAttributes(target, origAttrs); } catch { }
                if (isSystemFile && !string.IsNullOrEmpty(origSddl))
                {
                    try { DriverWin32.ApplyFileSddl(target, origSddl); } catch { }
                }
            }

            // 6. 写入后复检（P2 + P3 + 新哈希）
            DriverPatchInfo post = Inspect(target, backupDir);
            bool p3Ok = !applyP3 || (post.CrashFix != null && post.CrashFix.AlreadyPatched);
            if (string.Equals(post.Sha256, origSha, StringComparison.OrdinalIgnoreCase) ||
                (post.State != DriverPatchState.Patched && post.State != DriverPatchState.PatchedNoBackup) || !p3Ok)
            {
                string rollMsg;
                Restore(target, backupDir, false, out rollMsg);
                msg = "补丁写入后校验未通过，已自动回滚原版驱动。";
                return false;
            }

            meta.PatchedHash = post.Sha256;
            WriteMeta(overrideBackupDir, meta);

            msg = string.Format("NovaFSR 驱动补丁已生效 ✓（v{0}{1}{2}）",
                ver,
                applyP3 ? " · 已注入三角洲防闪退(P3)" : "",
                meta.BootTaskArmed ? " · 开机自愈已就绪" : "");
            Log.Write(msg, true);
            return true;
        }

        // ── 多重自动救砖：收集候选备份目录 + 扫描 C:\AMD 官方缓存 + 三重校验 ──
        private static string TryReadTaskExeDir(string taskName)
        {
            try
            {
                string output;
                if (RunTool(Path.Combine(Environment.SystemDirectory, "schtasks.exe"),
                    "/Query /TN \"" + taskName + "\" /XML", out output) && !string.IsNullOrEmpty(output))
                {
                    int a = output.IndexOf("<Command>", StringComparison.OrdinalIgnoreCase);
                    int b = a >= 0 ? output.IndexOf("</Command>", a, StringComparison.OrdinalIgnoreCase) : -1;
                    if (a >= 0 && b > a)
                    {
                        string cmd = output.Substring(a + 9, b - a - 9).Trim();
                        cmd = cmd.Replace("&amp;", "&").Replace("&lt;", "<").Replace("&gt;", ">").Replace("&quot;", "\"").Trim('"');
                        string dir = Path.GetDirectoryName(cmd);
                        if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir)) return dir;
                    }
                }
            }
            catch { }
            return null;
        }

        private static List<string> CollectCandidateBackupDirs(string extraBackupDir)
        {
            List<string> list = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            Action<string> addDir = delegate(string d)
            {
                if (string.IsNullOrEmpty(d)) return;
                try
                {
                    string full = Path.GetFullPath(d).TrimEnd('\\');
                    if (seen.Add(full) && Directory.Exists(full)) list.Add(full);
                }
                catch { }
            };

            if (!string.IsNullOrEmpty(extraBackupDir)) addDir(extraBackupDir);
            addDir(DefaultBackupDir());
            addDir(LocalMirrorBackupDir());

            // 跨工具兜底：扫描 NovaFSR 持久化备份目录与开机自愈任务目录
            try
            {
                string progData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                if (!string.IsNullOrEmpty(progData))
                    addDir(Path.Combine(progData, @"NovaFSR\backups"));
            }
            catch { }

            string[] tasks = new string[] { BootTaskName, @"\NovaFSR_BootSelfHeal" };
            foreach (string tn in tasks)
            {
                string td = TryReadTaskExeDir(tn);
                if (!string.IsNullOrEmpty(td))
                {
                    addDir(Path.Combine(td, "driver-patch-backup"));
                    addDir(Path.Combine(td, "backups"));
                    addDir(Path.Combine(td, "backup"));
                }
            }

            // 扫描程序相邻目录与常见用户目录中的旧版工具备份（深度 <= 2）
            List<string> roots = new List<string>();
            try
            {
                string baseDir = AppDomain.CurrentDomain.BaseDirectory;
                if (!string.IsNullOrEmpty(baseDir))
                {
                    DirectoryInfo p1 = Directory.GetParent(baseDir.TrimEnd('\\'));
                    if (p1 != null)
                    {
                        roots.Add(p1.FullName);
                        if (p1.Parent != null) roots.Add(p1.Parent.FullName);
                    }
                }
            }
            catch { }
            try { roots.Add(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory)); } catch { }
            try { roots.Add(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments)); } catch { }
            try
            {
                string up = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                if (!string.IsNullOrEmpty(up)) roots.Add(Path.Combine(up, "Downloads"));
            }
            catch { }

            HashSet<string> visitedRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string[] subNames = new string[] { "driver-patch-backup", "driver-patch", "backups", "backup" };
            foreach (string r in roots)
            {
                if (string.IsNullOrEmpty(r) || !Directory.Exists(r)) continue;
                string fr;
                try { fr = Path.GetFullPath(r); } catch { continue; }
                if (!visitedRoots.Add(fr)) continue;
                try
                {
                    foreach (string sub in Directory.GetDirectories(fr))
                    {
                        string name = Path.GetFileName(sub) ?? "";
                        if (name.IndexOf("fsr", StringComparison.OrdinalIgnoreCase) < 0 &&
                            name.IndexOf("novafsr", StringComparison.OrdinalIgnoreCase) < 0 &&
                            name.IndexOf("xiaoxi", StringComparison.OrdinalIgnoreCase) < 0)
                            continue;
                        foreach (string sn in subNames) addDir(Path.Combine(sub, sn));
                        try
                        {
                            foreach (string sub2 in Directory.GetDirectories(sub))
                            {
                                foreach (string sn in subNames) addDir(Path.Combine(sub2, sn));
                            }
                        }
                        catch { }
                    }
                }
                catch { }
            }
            return list;
        }

        private static string SanitizeVersionTag(string ver)
        {
            if (string.IsNullOrEmpty(ver)) return "";
            StringBuilder sb = new StringBuilder();
            foreach (char ch in ver)
            {
                if ((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '.' || ch == '_' || ch == '-')
                    sb.Append(ch);
                else sb.Append('_');
            }
            return sb.ToString();
        }

        private static bool IsValidOriginalCandidate(string candidatePath, string targetVer, string safeVer, bool allowPlainName, bool requireSignature, out string rejectReason)
        {
            rejectReason = null;
            try
            {
                if (string.IsNullOrEmpty(candidatePath) || !File.Exists(candidatePath))
                {
                    rejectReason = "文件不存在";
                    return false;
                }
                string fname = Path.GetFileName(candidatePath) ?? "";
                string fVer = Engine.VersionOf(candidatePath);
                if (fVer == "-") fVer = "";

                bool verMatch = !string.IsNullOrEmpty(targetVer) &&
                    string.Equals(fVer, targetVer, StringComparison.OrdinalIgnoreCase);
                if (!verMatch && !allowPlainName && !string.IsNullOrEmpty(safeVer))
                    verMatch = fname.IndexOf("." + safeVer + ".", StringComparison.OrdinalIgnoreCase) >= 0;
                if (!verMatch && string.IsNullOrEmpty(targetVer))
                    verMatch = true;

                if (!verMatch)
                {
                    rejectReason = string.Format("版本号不匹配（当前驱动 v{0}，所选文件 v{1}）", targetVer, string.IsNullOrEmpty(fVer) ? "未知" : fVer);
                    return false;
                }

                if (requireSignature)
                {
                    string sigStatus;
                    if (!DriverWin32.VerifyAuthenticodeSignature(candidatePath, out sigStatus))
                    {
                        rejectReason = "未通过官方数字签名校验（" + sigStatus + "）";
                        return false;
                    }
                }

                byte[] bytes = File.ReadAllBytes(candidatePath);
                List<PeSectionRange> execSections = GetExecutableSections(bytes);
                int off; bool already; string method; byte[] origB; byte[] patchB; string err;
                if (!ScanP2(bytes, execSections, out off, out already, out method, out origB, out patchB, out err) || already)
                {
                    rejectReason = "所选文件并非未修改的官方原版 amdxcffx64.dll";
                    return false;
                }
                DeltaForceCrashFixSite cf = ScanDeltaForceCrashFix(bytes, execSections);
                if (cf != null && cf.AlreadyPatched)
                {
                    rejectReason = "所选文件已包含 P3 补丁，并非原版文件";
                    return false;
                }
                return true;
            }
            catch (Exception ex)
            {
                rejectReason = "校验异常：" + ex.Message;
                return false;
            }
        }

        private static void SearchAmdCacheRecursive(string dir, int depth, int maxDepth, string targetVer, string safeVer, bool requireSignature, List<string> found)
        {
            if (depth > maxDepth || found.Count > 0) return;
            try
            {
                string direct = Path.Combine(dir, "amdxcffx64.dll");
                string reason;
                if (File.Exists(direct) && IsValidOriginalCandidate(direct, targetVer, safeVer, true, requireSignature, out reason))
                {
                    found.Add(direct);
                    return;
                }
                foreach (string sub in Directory.GetDirectories(dir))
                {
                    if (found.Count > 0) return;
                    if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) != 0) continue;
                    SearchAmdCacheRecursive(sub, depth + 1, maxDepth, targetVer, safeVer, requireSignature, found);
                }
            }
            catch { }
        }

        public static string FindMatchingOriginalBackup(string targetDllPath, string extraBackupDir, bool includeAmdCache, out string sourceLabel)
        {
            sourceLabel = null;
            if (string.IsNullOrEmpty(targetDllPath) || !File.Exists(targetDllPath)) return null;

            bool requireSig = IsUnderWindowsDir(targetDllPath);
            string targetVer = Engine.VersionOf(targetDllPath);
            if (targetVer == "-") targetVer = "";
            string safeVer = SanitizeVersionTag(targetVer);

            List<string> matched = new List<string>();
            foreach (string dir in CollectCandidateBackupDirs(extraBackupDir))
            {
                string[] files;
                try { files = Directory.GetFiles(dir, "amdxcffx64.*.orig.dll"); }
                catch { continue; }
                foreach (string f in files)
                {
                    string reason;
                    if (IsValidOriginalCandidate(f, targetVer, safeVer, false, requireSig, out reason))
                        matched.Add(f);
                }
            }

            if (matched.Count > 0)
            {
                string best = matched[0];
                DateTime bestTime = File.GetLastWriteTimeUtc(best);
                for (int i = 1; i < matched.Count; i++)
                {
                    DateTime t = File.GetLastWriteTimeUtc(matched[i]);
                    if (t > bestTime) { best = matched[i]; bestTime = t; }
                }
                if (best.IndexOf("NovaFSR", StringComparison.OrdinalIgnoreCase) >= 0)
                    sourceLabel = "NovaFSR 原版备份目录";
                else if (best.IndexOf("driver-patch-backup", StringComparison.OrdinalIgnoreCase) >= 0)
                    sourceLabel = "程序目录镜像备份";
                else
                    sourceLabel = "本地原版备份";
                return best;
            }

            if (includeAmdCache)
            {
                string amdRoot = @"C:\AMD";
                if (Directory.Exists(amdRoot))
                {
                    List<string> found = new List<string>();
                    SearchAmdCacheRecursive(amdRoot, 0, 7, targetVer, safeVer, requireSig, found);
                    if (found.Count > 0)
                    {
                        sourceLabel = @"本机 C:\AMD 官方驱动安装缓存";
                        return found[0];
                    }
                }
            }
            return null;
        }

        private static bool ExecuteFallbackRestore(string target, string backupFull, string overrideBackupDir, string sourceLabel, bool isBootRecover, out string msg)
        {
            msg = null;
            bool isSystemFile = IsUnderWindowsDir(target);
            if (isSystemFile && !IsAdmin())
            {
                msg = "需要管理员权限才能恢复系统驱动目录中的 amdxcffx64.dll。";
                return false;
            }

            string origSddl = null;
            DriverPatchMeta meta = ReadMeta(overrideBackupDir);
            if (meta != null && !string.IsNullOrEmpty(meta.OriginalSddl) &&
                string.Equals(Path.GetFullPath(meta.TargetPath ?? ""), Path.GetFullPath(target), StringComparison.OrdinalIgnoreCase))
            {
                origSddl = meta.OriginalSddl;
            }
            if (isSystemFile && string.IsNullOrEmpty(origSddl))
            {
                try { origSddl = DriverWin32.CaptureFileSddl(target); } catch { }
            }

            int retrySecs = isBootRecover ? 20 : 3;
            DateTime deadline = DateTime.UtcNow.AddSeconds(retrySecs);
            List<string> locks = DriverWin32.GetLockingProcesses(target);
            while (locks.Count > 0 && DateTime.UtcNow < deadline)
            {
                Thread.Sleep(500);
                locks = DriverWin32.GetLockingProcesses(target);
            }
            if (locks.Count > 0)
            {
                msg = "驱动文件仍被以下进程占用，请先关闭后重试：\r\n" + string.Join("、", locks.ToArray());
                return false;
            }

            string expectedSha = Engine.Sha256(backupFull).ToUpperInvariant();
            FileAttributes origAttrs = File.GetAttributes(target);
            try
            {
                if (isSystemFile) DriverWin32.GrantTempAdminFullControl(target);
                if ((origAttrs & FileAttributes.ReadOnly) != 0)
                    File.SetAttributes(target, origAttrs & ~FileAttributes.ReadOnly);
                File.Copy(backupFull, target, true);
            }
            catch (Exception ex)
            {
                msg = "通过" + sourceLabel + "救砖恢复失败：" + ex.Message;
                return false;
            }
            finally
            {
                try { File.SetAttributes(target, origAttrs); } catch { }
                if (isSystemFile && !string.IsNullOrEmpty(origSddl))
                {
                    try { DriverWin32.ApplyFileSddl(target, origSddl); } catch { }
                }
            }

            if (!string.Equals(Engine.Sha256(target), expectedSha, StringComparison.OrdinalIgnoreCase))
            {
                msg = "救砖写回后 SHA256 校验失败，请检查文件状态或重装官方 AMD 驱动。";
                return false;
            }

            if (meta != null)
            {
                meta.PendingRecovery = false;
                meta.BootTaskArmed = false;
                try { WriteMeta(overrideBackupDir, meta); } catch { }
            }
            if (isSystemFile) DisarmBootRecoveryTask();

            string sigStatus = "";
            bool sigOk = isSystemFile ? DriverWin32.VerifyAuthenticodeSignature(target, out sigStatus) : true;
            msg = sigOk
                ? "已通过" + sourceLabel + "成功救砖恢复官方原版驱动 ✓（SHA256 与官方数字签名双重校验通过）。"
                : "已通过" + sourceLabel + "恢复原版字节 ✓（SHA256 校验通过；签名状态：" + sigStatus + "）。";
            Log.Write("[多级救砖] " + msg + " 来源=" + backupFull, true);
            return true;
        }

        private static bool TryRestoreFromDiscoveredBackup(string overrideTarget, string overrideBackupDir, bool isBootRecover, out string msg)
        {
            msg = null;
            string gpu;
            string target = string.IsNullOrEmpty(overrideTarget) ? ResolveTarget(out gpu) : overrideTarget;
            if (string.IsNullOrEmpty(target) || !File.Exists(target))
            {
                if (string.IsNullOrEmpty(overrideTarget)) DisarmBootRecoveryTask();
                msg = "未检测到本机 AMD 驱动文件 amdxcffx64.dll，无需恢复。";
                return true;
            }

            DriverPatchInfo scan = Inspect(target, overrideBackupDir);
            if (scan.State == DriverPatchState.Original)
            {
                bool isSys = IsUnderWindowsDir(target);
                string sigText;
                if (!isSys || DriverWin32.VerifyAuthenticodeSignature(target, out sigText))
                {
                    if (isSys) DisarmBootRecoveryTask();
                    msg = "当前 amdxcffx64.dll 已是官方原版，无需救砖恢复（已清理残留保护状态）。";
                    return true;
                }
            }

            string sourceLabel;
            string backupFull = FindMatchingOriginalBackup(target, overrideBackupDir, true, out sourceLabel);
            if (string.IsNullOrEmpty(backupFull) || !File.Exists(backupFull))
            {
                // 注意：驱动仍处于已修补状态时绝不解除开机自愈任务
                msg =
                    "未在本机备份目录及 C:\\AMD 官方缓存中找到与当前驱动（v" + (scan.FileVersion ?? "未知") + "）匹配的官方原版备份。\r\n\r\n" +
                    "解决方法：\r\n" +
                    "1. 点「驱动救砖 / 找回原版」手动选择同版本的原版 amdxcffx64.dll 或 amdxcffx64.*.orig.dll 恢复；\r\n" +
                    "2. 或重新运行一次 AMD 官方驱动安装包覆盖安装即可 100% 恢复原版。";
                return false;
            }

            return ExecuteFallbackRestore(target, backupFull, overrideBackupDir, sourceLabel, isBootRecover, out msg);
        }

        public static bool RestoreFromManualBackupFile(string overrideTarget, string overrideBackupDir, string backupFilePath, out string msg)
        {
            msg = null;
            string gpu;
            string target = string.IsNullOrEmpty(overrideTarget) ? ResolveTarget(out gpu) : overrideTarget;
            if (string.IsNullOrEmpty(target) || !File.Exists(target))
            {
                msg = "未定位到本机目标驱动 amdxcffx64.dll。";
                return false;
            }
            if (string.IsNullOrEmpty(backupFilePath) || !File.Exists(backupFilePath))
            {
                msg = "所选原版备份文件不存在。";
                return false;
            }
            bool isSystemFile = IsUnderWindowsDir(target);
            if (isSystemFile && !IsAdmin())
            {
                msg = "需要管理员权限才能恢复系统驱动目录中的 amdxcffx64.dll。";
                return false;
            }

            string targetVer = Engine.VersionOf(target);
            if (targetVer == "-") targetVer = "";
            string safeVer = SanitizeVersionTag(targetVer);
            string reject;
            if (!IsValidOriginalCandidate(backupFilePath, targetVer, safeVer, true, isSystemFile, out reject))
            {
                msg = "已拒绝写回：" + reject + "。";
                return false;
            }

            return ExecuteFallbackRestore(target, backupFilePath, overrideBackupDir, "手动指定原版文件", false, out msg);
        }

        public static bool Restore(string overrideTarget, string overrideBackupDir, bool isBootRecover, out string msg)
        {
            msg = null;
            string backupDir = string.IsNullOrEmpty(overrideBackupDir) ? DefaultBackupDir() : overrideBackupDir;
            DriverPatchMeta meta = ReadMeta(overrideBackupDir);
            if (meta == null || string.IsNullOrEmpty(meta.TargetPath))
            {
                return TryRestoreFromDiscoveredBackup(overrideTarget, overrideBackupDir, isBootRecover, out msg);
            }

            // 检查是否已升级到新版 AMD 驱动目录（绝不用旧备份覆盖新驱动！）
            if (string.IsNullOrEmpty(overrideTarget))
            {
                string gpu;
                string active = ResolveTarget(out gpu);
                if (!string.IsNullOrEmpty(active) &&
                    !string.Equals(Path.GetFullPath(active), Path.GetFullPath(meta.TargetPath), StringComparison.OrdinalIgnoreCase))
                {
                    DriverPatchInfo activeInfo = Inspect(active, overrideBackupDir);
                    if (activeInfo.State == DriverPatchState.Patched || activeInfo.State == DriverPatchState.PatchedNoBackup)
                    {
                        return TryRestoreFromDiscoveredBackup(active, overrideBackupDir, isBootRecover, out msg);
                    }
                    meta.PendingRecovery = false;
                    meta.BootTaskArmed = false;
                    WriteMeta(overrideBackupDir, meta);
                    DisarmBootRecoveryTask();
                    msg = "检测到已更新至新版 AMD 驱动（v" + activeInfo.FileVersion + "），当前新版驱动为官方原版，已安全保留新驱动并清理旧状态。";
                    Log.Write(msg, true);
                    return true;
                }
            }

            string target = string.IsNullOrEmpty(overrideTarget) ? meta.TargetPath : overrideTarget;
            bool isSystemFile = IsUnderWindowsDir(target);
            if (isSystemFile && !IsAdmin())
            {
                msg = "需要管理员权限才能恢复系统驱动目录中的 amdxcffx64.dll。";
                return false;
            }

            if (!File.Exists(target))
            {
                meta.PendingRecovery = false;
                meta.BootTaskArmed = false;
                WriteMeta(overrideBackupDir, meta);
                if (isSystemFile) DisarmBootRecoveryTask();
                msg = "旧驱动路径已不存在（可能已被驱动更新清理），已清理恢复状态。";
                return true;
            }

            string curSha = Engine.Sha256(target).ToUpperInvariant();
            if (string.Equals(curSha, meta.OriginalHash, StringComparison.OrdinalIgnoreCase))
            {
                if (isSystemFile && !string.IsNullOrEmpty(meta.OriginalSddl))
                {
                    try { DriverWin32.ApplyFileSddl(target, meta.OriginalSddl); } catch { }
                }
                meta.PendingRecovery = false;
                meta.BootTaskArmed = false;
                WriteMeta(overrideBackupDir, meta);
                if (isSystemFile) DisarmBootRecoveryTask();
                msg = "当前 amdxcffx64.dll 已是官方原版（SHA256 一致），已清理保护状态。";
                return true;
            }

            // 定位原始备份（若主备份丢失，先尝试镜像备份，再降级到多级自动救砖）
            string backupFile = meta.BackupPath;
            if (string.IsNullOrEmpty(backupFile) || !File.Exists(backupFile))
            {
                string mirrorDir = LocalMirrorBackupDir();
                if (!string.IsNullOrEmpty(mirrorDir) && !string.IsNullOrEmpty(backupFile))
                {
                    string mf = Path.Combine(mirrorDir, Path.GetFileName(backupFile));
                    if (File.Exists(mf)) backupFile = mf;
                }
            }
            if (string.IsNullOrEmpty(backupFile) || !File.Exists(backupFile) ||
                !string.Equals(Engine.Sha256(backupFile), meta.OriginalHash, StringComparison.OrdinalIgnoreCase))
            {
                Log.Write("[多级救砖] 原备份缺失或哈希不符，启动自动寻回救砖（含本地镜像 / NovaFSR / C:\\AMD）…", true);
                return TryRestoreFromDiscoveredBackup(target, overrideBackupDir, isBootRecover, out msg);
            }

            if (!string.IsNullOrEmpty(meta.PatchedHash) &&
                !string.Equals(curSha, meta.PatchedHash, StringComparison.OrdinalIgnoreCase))
            {
                DriverPatchInfo curScan = Inspect(target, overrideBackupDir);
                if (curScan.State == DriverPatchState.Patched || curScan.State == DriverPatchState.PatchedNoBackup)
                {
                    return TryRestoreFromDiscoveredBackup(target, overrideBackupDir, isBootRecover, out msg);
                }
                msg = "当前驱动文件哈希与原版及补丁记录均不符（可能已更新过驱动），已拒绝盲目覆盖。";
                return false;
            }

            int retrySecs = isBootRecover ? 20 : 3;
            DateTime deadline = DateTime.UtcNow.AddSeconds(retrySecs);
            List<string> locks = DriverWin32.GetLockingProcesses(target);
            while (locks.Count > 0 && DateTime.UtcNow < deadline)
            {
                Thread.Sleep(500);
                locks = DriverWin32.GetLockingProcesses(target);
            }
            if (locks.Count > 0)
            {
                msg = "驱动文件仍被以下进程占用，请先关闭后重试：\r\n" + string.Join("、", locks.ToArray());
                return false;
            }

            FileAttributes origAttrs = File.GetAttributes(target);
            try
            {
                if (isSystemFile) DriverWin32.GrantTempAdminFullControl(target);
                if ((origAttrs & FileAttributes.ReadOnly) != 0)
                    File.SetAttributes(target, origAttrs & ~FileAttributes.ReadOnly);
                File.Copy(backupFile, target, true);
            }
            catch (Exception ex)
            {
                msg = "恢复原版驱动失败：" + ex.Message;
                return false;
            }
            finally
            {
                try { File.SetAttributes(target, origAttrs); } catch { }
                if (isSystemFile && !string.IsNullOrEmpty(meta.OriginalSddl))
                {
                    try { DriverWin32.ApplyFileSddl(target, meta.OriginalSddl); } catch { }
                }
            }

            if (!string.Equals(Engine.Sha256(target), meta.OriginalHash, StringComparison.OrdinalIgnoreCase))
            {
                msg = "恢复后 SHA256 校验失败，请检查文件状态或重装官方驱动。";
                return false;
            }

            meta.PendingRecovery = false;
            meta.BootTaskArmed = false;
            WriteMeta(overrideBackupDir, meta);
            if (isSystemFile) DisarmBootRecoveryTask();

            string sigStatus = "";
            bool sigOk = isSystemFile ? DriverWin32.VerifyAuthenticodeSignature(target, out sigStatus) : true;
            msg = sigOk
                ? "原版 amdxcffx64.dll 与原始系统权限已完整恢复 ✓（SHA256 与官方数字签名双重校验通过）。"
                : "原版 amdxcffx64.dll 与原始系统权限已恢复 ✓（SHA256 校验通过；签名状态：" + sigStatus + "）。";
            Log.Write(msg, true);
            return true;
        }

        // ── 禁止 / 恢复 Windows Update 自动更新显卡驱动 ──
        private const string WuPolicyKey = @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
        private const string WuPolicyVal = "ExcludeWUDriversInQualityUpdate";

        public static bool IsWuDriverBlocked()
        {
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(WuPolicyKey, false))
                {
                    if (k == null) return false;
                    object v = k.GetValue(WuPolicyVal);
                    return v != null && Convert.ToInt32(v) == 1;
                }
            }
            catch { return false; }
        }

        public static bool SetWuDriverBlocked(bool block, out string msg)
        {
            msg = null;
            if (!IsAdmin())
            {
                msg = "修改 Windows Update 驱动更新策略需要管理员权限。";
                return false;
            }
            try
            {
                if (block)
                {
                    using (RegistryKey k = Registry.LocalMachine.CreateSubKey(WuPolicyKey))
                    {
                        if (k == null) { msg = "无法创建注册表策略项。"; return false; }
                        k.SetValue(WuPolicyVal, 1, RegistryValueKind.DWord);
                    }
                    msg = "已禁止 Windows 自动更新显卡驱动 ✓（请同时在 AMD Adrenalin 内关闭自动更新）。";
                }
                else
                {
                    using (RegistryKey k = Registry.LocalMachine.OpenSubKey(WuPolicyKey, true))
                    {
                        if (k != null) k.DeleteValue(WuPolicyVal, false);
                    }
                    msg = "已恢复 Windows 自动更新驱动默认策略 ✓。";
                }
                Log.Write(msg, true);
                return true;
            }
            catch (Exception ex)
            {
                msg = "设置系统驱动更新策略失败：" + ex.Message;
                return false;
            }
        }

        // ── 清理三角洲 PSOCache 与 AMD 着色器缓存 ──
        public static string ClearShaderCaches(string gameDir, out int deletedFiles, out int skippedFiles, out long freedBytes)
        {
            deletedFiles = 0;
            skippedFiles = 0;
            freedBytes = 0;

            List<string> dirs = new List<string>();
            if (!string.IsNullOrEmpty(gameDir))
                dirs.Add(Path.Combine(gameDir, @"DeltaForce\Saved\PSOCache"));

            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrEmpty(local))
            {
                dirs.Add(Path.Combine(local, @"DeltaForce\Saved\PSOCache"));
                dirs.Add(Path.Combine(local, @"AMD\DxCache"));
                dirs.Add(Path.Combine(local, @"AMD\DxcCache"));
                dirs.Add(Path.Combine(local, @"AMD\Dx9Cache"));
                dirs.Add(Path.Combine(local, @"AMD\GLCache"));
                dirs.Add(Path.Combine(local, @"AMD\OglCache"));
                dirs.Add(Path.Combine(local, @"AMD\VkCache"));
                dirs.Add(Path.Combine(local, @"D3DSCache"));
            }

            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<string> hitNames = new List<string>();

            foreach (string raw in dirs)
            {
                if (string.IsNullOrEmpty(raw)) continue;
                string full;
                try { full = Path.GetFullPath(raw); } catch { continue; }
                if (!seen.Add(full) || !Directory.Exists(full)) continue;

                int dirDeleted = 0;
                ClearDirContents(full, ref deletedFiles, ref skippedFiles, ref freedBytes, ref dirDeleted);
                if (dirDeleted > 0)
                {
                    string label = full.IndexOf("PSOCache", StringComparison.OrdinalIgnoreCase) >= 0
                        ? "三角洲 PSOCache"
                        : Path.GetFileName(full);
                    if (!hitNames.Contains(label)) hitNames.Add(label);
                }
            }

            double mb = freedBytes / 1048576.0;
            string summary = string.Format("着色器缓存清理完成：删除 {0} 个文件（释放 {1:0.0} MB）", deletedFiles, mb);
            if (skippedFiles > 0) summary += string.Format("，跳过 {0} 个占用中文件", skippedFiles);
            if (hitNames.Count > 0) summary += "；已清理：" + string.Join("、", hitNames.ToArray());
            summary += "。下次启动游戏请等待着色器重新预热完成。";
            Log.Write(summary, true);
            return summary;
        }

        private static void ClearDirContents(string dir, ref int deleted, ref int skipped, ref long freed, ref int dirDeleted)
        {
            string[] files;
            try { files = Directory.GetFiles(dir); }
            catch { return; }
            foreach (string f in files)
            {
                try
                {
                    FileInfo fi = new FileInfo(f);
                    long len = fi.Exists ? fi.Length : 0;
                    if ((fi.Attributes & FileAttributes.ReadOnly) != 0)
                        File.SetAttributes(f, fi.Attributes & ~FileAttributes.ReadOnly);
                    File.Delete(f);
                    deleted++;
                    dirDeleted++;
                    freed += len;
                }
                catch { skipped++; }
            }
            string[] subs;
            try { subs = Directory.GetDirectories(dir); }
            catch { return; }
            foreach (string s in subs)
            {
                ClearDirContents(s, ref deleted, ref skipped, ref freed, ref dirDeleted);
                try { Directory.Delete(s, false); } catch { }
            }
        }
    }

    internal sealed class Config
    {
        public string GameDir { get; set; }
        public string TargetDll { get; set; }
        public string SourceDll { get; set; }
        public string StageDir { get; set; }
        public int PollMs { get; set; }
        public bool KeepTimestamps { get; set; }
        public bool RestoreOnExit { get; set; }
        public bool AutoStart { get; set; }
        public bool AutoWatch { get; set; }
        public int SwapDelayMs { get; set; }
        public int RestoreDelayMs { get; set; }
        public List<Variant> Variants { get; set; }

        public Config()
        {
            PollMs = 40;
            KeepTimestamps = true;
            RestoreOnExit = true;
            AutoWatch = true;
            SwapDelayMs = 0;
            RestoreDelayMs = 300;
            Variants = new List<Variant>();
        }

        [ScriptIgnore]
        public string Path_;

        public static Config Load(string path)
        {
            Config cfg = null;
            try
            {
                if (File.Exists(path))
                {
                    string json = File.ReadAllText(path, Encoding.UTF8);
                    cfg = new JavaScriptSerializer().Deserialize<Config>(json);
                }
            }
            catch { cfg = null; }

            if (cfg == null) cfg = new Config();
            if (cfg.PollMs <= 0) cfg.PollMs = 40;
            if (cfg.SwapDelayMs < 0) cfg.SwapDelayMs = 0;
            if (cfg.SwapDelayMs > 60000) cfg.SwapDelayMs = 60000;
            if (cfg.RestoreDelayMs < 0) cfg.RestoreDelayMs = 0;
            if (cfg.RestoreDelayMs > 60000) cfg.RestoreDelayMs = 60000;
            if (cfg.Variants == null) cfg.Variants = new List<Variant>();

            // 清理安装目录 fsr\ 下旧版已移除的内置条目（3.1.4 / 非官签社区版），只保留 RX 9000 专用 4.1.1 官方签名及用户手动添加文件
            string localFsr = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "fsr").TrimEnd('\\') + "\\";
            List<Variant> cleaned = new List<Variant>();
            foreach (Variant e in cfg.Variants)
            {
                if (string.IsNullOrEmpty(e.Path) || !File.Exists(e.Path)) continue;
                bool underLocalFsr = e.Path.StartsWith(localFsr, StringComparison.OrdinalIgnoreCase);
                if (underLocalFsr)
                {
                    bool is31 = e.Name != null && e.Name.IndexOf("3.1") >= 0;
                    if (is31 || !Sign.IsAmdSigned(e.Path)) continue;
                }
                cleaned.Add(e);
            }
            cfg.Variants = cleaned;

            // 合并自动发现的 RX 9000 专用 4.1.1 官方签名变体
            List<Variant> found = Discovery.DiscoverVariants();
            foreach (Variant v in found)
            {
                bool dup = false;
                foreach (Variant e in cfg.Variants)
                {
                    if (string.Equals(e.Path, v.Path, StringComparison.OrdinalIgnoreCase)) { dup = true; break; }
                }
                if (!dup) cfg.Variants.Add(v);
            }

            // 同名同大小合并成一条
            List<Variant> unique = new List<Variant>();
            foreach (Variant v in cfg.Variants)
            {
                Variant dupOf = null;
                foreach (Variant u in unique)
                {
                    if (!string.Equals(u.Name, v.Name, StringComparison.OrdinalIgnoreCase)) continue;
                    long la = Discovery.FileLength(u.Path);
                    long lb = Discovery.FileLength(v.Path);
                    if (la > 0 && la == lb) { dupOf = u; break; }
                }
                if (dupOf == null) unique.Add(v);
                else if (string.Equals(cfg.SourceDll, v.Path, StringComparison.OrdinalIgnoreCase)) cfg.SourceDll = dupOf.Path;
            }
            cfg.Variants = unique;

            // 若旧配置指向已移除的内置 3.1.4 / 非官签文件，自动切换到 RX 9000 专用 4.1.1 官方签名版
            bool sourceInList = false;
            if (!string.IsNullOrEmpty(cfg.SourceDll) && File.Exists(cfg.SourceDll))
            {
                foreach (Variant v in cfg.Variants)
                    if (string.Equals(v.Path, cfg.SourceDll, StringComparison.OrdinalIgnoreCase)) { sourceInList = true; break; }
            }
            if (!sourceInList)
            {
                cfg.SourceDll = null;
                foreach (Variant v in cfg.Variants)
                {
                    if (File.Exists(v.Path) && Sign.IsAmdSigned(v.Path)) { cfg.SourceDll = v.Path; break; }
                }
                if (cfg.SourceDll == null)
                {
                    foreach (Variant v in cfg.Variants)
                    {
                        if (File.Exists(v.Path)) { cfg.SourceDll = v.Path; break; }
                    }
                }
            }

            if (string.IsNullOrEmpty(cfg.GameDir))
            {
                List<string> dirs = Discovery.DetectGameDirs();
                if (dirs.Count > 0) cfg.GameDir = dirs[0];
            }
            cfg.Path_ = path;
            cfg.Save();
            return cfg;
        }

        private static readonly object SaveGate = new object();

        public void Save()
        {
            lock (SaveGate)
            {
                try
                {
                    JavaScriptSerializer js = new JavaScriptSerializer();
                    File.WriteAllText(Path_, js.Serialize(this), new UTF8Encoding(true));
                }
                catch (Exception ex) { Log.Write("保存配置失败: " + ex.Message); }
            }
        }
    }

    internal sealed class AppState
    {
        public string TargetPath { get; set; }
        public string OriginalSha256 { get; set; }
        public long OriginalSize { get; set; }
        public string OriginalVersion { get; set; }
        public string Fsr4Sha256 { get; set; }
        public string Fsr4Source { get; set; }
        public string StageSha256 { get; set; }
        public bool Swapped { get; set; }
        public string LastSwapUtc { get; set; }
        public string LastRestoreUtc { get; set; }
        public long LastSwapMs { get; set; }
        public int SwapCount { get; set; }
        public int RestoreCount { get; set; }

        [ScriptIgnore]
        public string Path_;

        public static AppState Load(string path)
        {
            AppState st = null;
            try
            {
                if (File.Exists(path))
                    st = new JavaScriptSerializer().Deserialize<AppState>(File.ReadAllText(path, Encoding.UTF8));
            }
            catch { st = null; }
            if (st == null) st = new AppState();
            st.Path_ = path;
            return st;
        }

        private static readonly object SaveGate = new object();

        public void Save()
        {
            lock (SaveGate)
            {
                try
                {
                    JavaScriptSerializer js = new JavaScriptSerializer();
                    File.WriteAllText(Path_, js.Serialize(this), new UTF8Encoding(true));
                }
                catch (Exception ex) { Log.Write("保存状态失败: " + ex.Message); }
            }
        }
    }

    internal static class Discovery
    {
        public static List<string> DetectGameDirs()
        {
            List<string> list = new List<string>();
            string[] roots = new[]
            {
                @"D:\WeGameApps\rail_apps", @"E:\WeGameApps\rail_apps", @"F:\WeGameApps\rail_apps",
                @"C:\WeGameApps\rail_apps", @"C:\Program Files\WeGameApps\rail_apps",
                @"D:\Games\WeGameApps\rail_apps"
            };
            foreach (string root in roots)
            {
                try
                {
                    if (!Directory.Exists(root)) continue;
                    foreach (string dir in Directory.GetDirectories(root))
                    {
                        if (Path.GetFileName(dir).IndexOf("DeltaForce", StringComparison.OrdinalIgnoreCase) < 0) continue;
                        if (File.Exists(Path.Combine(dir, @"DeltaForce\Binaries\Win64\amd_fidelityfx_dx12.dll")))
                            if (!list.Contains(dir)) list.Add(dir);
                    }
                }
                catch { }
            }
            return list;
        }

        public static long FileLength(string path)
        {
            try
            {
                FileInfo fi = new FileInfo(path);
                return fi.Exists ? fi.Length : -1;
            }
            catch { return -1; }
        }

        public static List<Variant> DiscoverVariants()
        {
            List<Variant> list = new List<Variant>();
            // 仅自动发现安装目录 fsr\ 下 AMD 官方签名的 FSR 4.1.1（RX 9000 专用），不再自动拉取 3.1.4 与非官签社区版
            try
            {
                string local = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "fsr");
                if (Directory.Exists(local))
                {
                    foreach (string dir in Directory.GetDirectories(local))
                    {
                        string name = Path.GetFileName(dir);
                        if (name != null && name.IndexOf("3.1") >= 0) continue;
                        string file = Path.Combine(dir, "amd_fidelityfx_upscaler_dx12.dll");
                        if (!File.Exists(file)) continue;
                        if (!Sign.IsAmdSigned(file)) continue;
                        list.Add(new Variant { Name = name, Path = file });
                    }
                }
            }
            catch { }
            return list;
        }
    }

    // ───────────────────────── 引擎 ─────────────────────────
    internal sealed class Engine
    {
        public const string DllName = "amd_fidelityfx_dx12.dll";
        public const string BackupSuffix = ".fsr3.orig";
        public static readonly string[] GameProcessNames = { "DeltaForceClient", "DeltaForceClient-Win64-Shipping" };
        public static readonly string[] LauncherProcessNames = { "wegame", "wegame_launcher", "rail" };
        public static bool LauncherRunning;

        public readonly Config Cfg;
        public readonly AppState St;
        public readonly string ExeDir;

        private string _cachedTarget;
        private string _cachedTargetKey;
        private string _stageDir;
        private string _stageDirKey;
        private readonly object _opGate = new object();

        public Engine(Config cfg, AppState st, string exeDir)
        {
            Cfg = cfg; St = st; ExeDir = exeDir;
        }

        public string StatePath { get { return Path.Combine(ExeDir, "state.json"); } }

        public string TargetPath
        {
            get
            {
                string key = (Cfg.GameDir ?? "") + "|" + (Cfg.TargetDll ?? "");
                if (_cachedTarget != null && _cachedTargetKey == key && File.Exists(_cachedTarget)) return _cachedTarget;
                _cachedTargetKey = key;
                _cachedTarget = ResolveTarget();
                return _cachedTarget;
            }
        }

        private string ResolveTarget()
        {
            if (!string.IsNullOrEmpty(Cfg.TargetDll) && File.Exists(Cfg.TargetDll)) return Cfg.TargetDll;
            if (string.IsNullOrEmpty(Cfg.GameDir) || !Directory.Exists(Cfg.GameDir)) return null;

            string known = Path.Combine(Cfg.GameDir, @"DeltaForce\Binaries\Win64\" + DllName);
            if (File.Exists(known)) return known;

            try
            {
                Queue<KeyValuePair<string, int>> queue = new Queue<KeyValuePair<string, int>>();
                queue.Enqueue(new KeyValuePair<string, int>(Cfg.GameDir, 0));
                while (queue.Count > 0)
                {
                    KeyValuePair<string, int> kv = queue.Dequeue();
                    if (kv.Value > 4) continue;
                    string candidate = Path.Combine(kv.Key, DllName);
                    if (File.Exists(candidate)) return candidate;
                    string[] subs;
                    try { subs = Directory.GetDirectories(kv.Key); }
                    catch { continue; }
                    foreach (string sub in subs)
                    {
                        string name = Path.GetFileName(sub).ToLowerInvariant();
                        if (name == "paks" || name == "saved") continue;
                        queue.Enqueue(new KeyValuePair<string, int>(sub, kv.Value + 1));
                    }
                }
            }
            catch { }
            return null;
        }

        public string ResolveTargetForRestore()
        {
            string t = TargetPath;
            if (!string.IsNullOrEmpty(t)) return t;
            if (!string.IsNullOrEmpty(St.TargetPath))
            {
                string dir = Path.GetDirectoryName(St.TargetPath);
                if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir)) return St.TargetPath;
            }
            if (!string.IsNullOrEmpty(Cfg.TargetDll))
            {
                string dir = Path.GetDirectoryName(Cfg.TargetDll);
                if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir)) return Cfg.TargetDll;
            }
            if (!string.IsNullOrEmpty(Cfg.GameDir))
            {
                string known = Path.Combine(Cfg.GameDir, @"DeltaForce\Binaries\Win64\" + DllName);
                string dir = Path.GetDirectoryName(known);
                if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir)) return known;
            }
            return null;
        }

        private static void ClearReadOnly(string path)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || !File.Exists(path)) return;
                FileAttributes attr = File.GetAttributes(path);
                if ((attr & FileAttributes.ReadOnly) != 0)
                    File.SetAttributes(path, attr & ~FileAttributes.ReadOnly);
            }
            catch { }
        }

        private static void CleanupTrashFiles(string target)
        {
            if (string.IsNullOrEmpty(target)) return;
            try
            {
                string dir = Path.GetDirectoryName(target);
                string name = Path.GetFileName(target);
                if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return;
                string[] patterns = new[]
                {
                    name + ".fsr4.old.*",
                    name + ".fsr3.restore.tmp",
                    name + ".fsr4.swap.tmp"
                };
                foreach (string pat in patterns)
                {
                    string[] files;
                    try { files = Directory.GetFiles(dir, pat); }
                    catch { continue; }
                    foreach (string f in files)
                    {
                        try { ClearReadOnly(f); File.Delete(f); }
                        catch { }
                    }
                }
            }
            catch { }
        }

        public string StubPath
        {
            get
            {
                if (string.IsNullOrEmpty(Cfg.GameDir)) return null;
                return Path.Combine(Cfg.GameDir, "DeltaForceClient.exe");
            }
        }

        public string StageDir
        {
            get
            {
                string key = (Cfg.StageDir ?? "") + "|" + (TargetPath ?? "");
                if (_stageDir != null && _stageDirKey == key && Directory.Exists(_stageDir)) return _stageDir;
                _stageDirKey = key;

                if (!string.IsNullOrEmpty(Cfg.StageDir))
                {
                    if (TryCreateDir(Cfg.StageDir)) { _stageDir = Cfg.StageDir; return _stageDir; }
                    Log.Write("配置的暂存目录不可写，改自动选址: " + Cfg.StageDir);
                }

                string target = TargetPath;
                if (target != null)
                {
                    string root = Path.GetPathRoot(target);
                    if (!string.IsNullOrEmpty(root))
                    {
                        string cand = Path.Combine(root, "XiaoXiFSR4Swap", "stage");
                        if (TryCreateDir(cand)) { _stageDir = cand; return _stageDir; }
                    }
                    string beside = Path.Combine(Path.GetDirectoryName(target), ".fsr4stage");
                    if (TryCreateDir(beside)) { _stageDir = beside; return _stageDir; }
                }

                string local = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "XiaoXiFSR4Swap", "stage");
                TryCreateDir(local);
                _stageDir = local;
                return _stageDir;
            }
        }

        public string StagedPath { get { return Path.Combine(StageDir, DllName); } }
        public string BackupPath { get { string t = TargetPath; return t == null ? null : t + BackupSuffix; } }

        private static bool TryCreateDir(string path)
        {
            try
            {
                if (!Directory.Exists(path)) Directory.CreateDirectory(path);
                string probe = Path.Combine(path, ".write-test");
                File.WriteAllText(probe, "x");
                File.Delete(probe);
                return true;
            }
            catch (Exception ex)
            {
                string where = "";
                try { where = (ex.StackTrace ?? "").Split('\n')[0].Trim(); } catch { }
                Log.Write("目录不可用 " + path + " -> " + ex.GetType().Name + " 0x" + ex.HResult.ToString("X8") + ": " + ex.Message + " | " + where);
                return false;
            }
        }

        public static string Sha256(string path)
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                       FileShare.ReadWrite | FileShare.Delete, 1024 * 1024, FileOptions.SequentialScan))
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(fs);
                StringBuilder sb = new StringBuilder(64);
                foreach (byte b in hash) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
        }

        public static string VersionOf(string path)
        {
            try { return FileVersionInfo.GetVersionInfo(path).FileVersion; }
            catch { return "?"; }
        }

        public string ProgramDataBackupPath(string sha)
        {
            if (string.IsNullOrEmpty(sha)) return null;
            return Path.Combine(BackupRoot, sha + ".dll");
        }

        private string _backupRoot;

        // 优先 ProgramData；没有写权限时退回 %LOCALAPPDATA%（普通用户总能写）
        public string BackupRoot
        {
            get
            {
                if (_backupRoot != null) return _backupRoot;
                string common = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "XiaoXiFSR4Swap", "backup");
                if (TryCreateDir(common)) { _backupRoot = common; return _backupRoot; }
                string local = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XiaoXiFSR4Swap", "backup");
                TryCreateDir(local);
                _backupRoot = local;
                return _backupRoot;
            }
        }

        public void EnsureProgramDataBackup(string target, string sha)
        {
            try
            {
                string dst = ProgramDataBackupPath(sha);
                if (dst == null) return;
                Directory.CreateDirectory(Path.GetDirectoryName(dst));
                if (File.Exists(dst) && new FileInfo(dst).Length == new FileInfo(target).Length) return;
                File.Copy(target, dst, true);
                Log.Write("已写冗余备份: " + dst);
            }
            catch (Exception ex) { Log.Write("冗余备份失败（不致命）: " + ex.GetType().Name + ": " + ex.Message); }
        }

        public static string ScanMode = "?";

        private static readonly object _scanGate = new object();
        private static readonly HashSet<uint> _knownPids = new HashSet<uint>();
        private static uint[] _pidBuf = new uint[4096];
        private static int _fullScanTick;
        private static uint _gamePid;
        private static string _gameName;

        // 稳态走「PID 差集」：EnumProcesses 只要 ~0.05 ms；已识别的游戏 PID 每轮直接比对 PID 列表，
        // 只有新出现的 PID 才去取名字；每 2 秒一次全表兜底，且已知游戏 PID 退出时立刻全表复核，
        // 避免外壳进程（DeltaForceClient.exe）先退出时把仍在跑的游戏本体误判为已退出。
        public bool IsGameRunning(out string who)
        {
            return IsGameRunning(out who, false);
        }

        public bool IsGameRunning(out string who, bool forceFull)
        {
            lock (_scanGate)
            {
                who = null;

                if (forceFull || _knownPids.Count == 0 || ++_fullScanTick >= 50)
                {
                    return FullScanLocked(out who);
                }

                uint[] pids = EnumPids();
                if (pids.Length == 0) return false;

                // 已知游戏 PID 还活着 → 直接命中
                if (_gamePid != 0)
                {
                    for (int i = 0; i < pids.Length; i++)
                    {
                        if (pids[i] == _gamePid) { who = _gameName; return true; }
                    }
                    // 缓存的游戏 PID 消失：立刻做一次全表复核，防止另一个同名/兄弟进程已在 _knownPids 里被跳过
                    _gamePid = 0;
                    _gameName = null;
                    return FullScanLocked(out who);
                }

                for (int i = 0; i < pids.Length; i++)
                {
                    uint pid = pids[i];
                    if (!_knownPids.Add(pid)) continue;
                    string name = ProcessNameOf(pid);
                    if (name == null) continue;
                    if (IsGameName(name)) { _gamePid = pid; _gameName = name; who = name; return true; }
                    if (IsLauncherName(name)) LauncherRunning = true;
                }

                if (_knownPids.Count > pids.Length * 2) RefreshPidSet();
                return false;
            }
        }

        private static bool FullScanLocked(out string who)
        {
            who = null;
            _fullScanTick = 0;
            RefreshPidSet();
            int state = ScanByNtQuery(out who);
            if (state == 1) return true;
            if (state == 0) { _gamePid = 0; _gameName = null; return false; }
            if (ScanByToolhelp(out who)) { _gamePid = 0; _gameName = who; return true; }
            _gamePid = 0;
            _gameName = null;
            return false;
        }

        private static bool IsGameName(string name)
        {
            foreach (string g in GameProcessNames)
                if (string.Equals(name, g + ".exe", StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        private static bool IsLauncherName(string name)
        {
            foreach (string l in LauncherProcessNames)
                if (string.Equals(name, l + ".exe", StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        private static void RefreshPidSet()
        {
            _knownPids.Clear();
            uint[] pids = EnumPids();
            foreach (uint pid in pids) _knownPids.Add(pid);
        }

        private static uint[] EnumPids()
        {
            int cap = _pidBuf.Length;
            for (int attempt = 0; attempt < 4; attempt++)
            {
                if (_pidBuf.Length < cap) _pidBuf = new uint[cap];
                uint needed;
                if (!Native.EnumProcesses(_pidBuf, (uint)(cap * 4), out needed)) return new uint[0];
                int count = (int)(needed / 4);
                if (count < cap)
                {
                    if (count == 0) return new uint[0];
                    uint[] exact = new uint[count];
                    Array.Copy(_pidBuf, exact, count);
                    return exact;
                }
                cap *= 2;
            }
            return new uint[0];
        }

        private static string ProcessNameOf(uint pid)
        {
            try
            {
                using (Process p = Process.GetProcessById((int)pid))
                    return p.ProcessName + ".exe";
            }
            catch { return null; }
        }

        // 走 NtQuerySystemInformation(SystemProcessInformation)：一次系统调用取回整张表，
        // 单次 ~0.1 ms（40 ms 轮询时 CPU 占用 <1%，老写法要 4~6 ms / 次）。
        // 返回 1=发现游戏，0=确认没有，-1=接口不可用。
        private static int ScanByNtQuery(out string who)
        {
            who = null;
            int size = 1 << 20;
            IntPtr buf = IntPtr.Zero;
            try
            {
                for (int attempt = 0; attempt < 4; attempt++)
                {
                    if (buf != IntPtr.Zero) { Marshal.FreeHGlobal(buf); buf = IntPtr.Zero; }
                    buf = Marshal.AllocHGlobal(size);
                    int needed;
                    int status = Native.NtQuerySystemInformation(Native.SystemProcessInformation, buf, size, out needed);
                    if (status == Native.STATUS_INFO_LENGTH_MISMATCH)
                    {
                        size = Math.Max(needed + 65536, size * 2);
                        continue;
                    }
                    if (status != 0) { ScanMode = "unavailable"; return -1; }

                    LauncherRunning = false;
                    long offset = 0;
                    while (true)
                    {
                        IntPtr entry = new IntPtr(buf.ToInt64() + offset);
                        int next = Marshal.ReadInt32(entry, 0);
                        int nameBytes = (ushort)Marshal.ReadInt16(entry, 56);
                        IntPtr namePtr = Marshal.ReadIntPtr(entry, 64);
                        if (nameBytes > 0 && namePtr != IntPtr.Zero)
                        {
                            int chars = nameBytes / 2;
                            foreach (string name in GameProcessNames)
                            {
                                if (chars != name.Length + 4) continue;   // + ".exe"
                                string s = Marshal.PtrToStringUni(namePtr, chars);
                                if (string.Equals(s, name + ".exe", StringComparison.OrdinalIgnoreCase))
                                {
                                    who = s;
                                    _gameName = s;
                                    try { _gamePid = (uint)Marshal.ReadInt32(entry, 80); }   // UniqueProcessId
                                    catch { _gamePid = 0; }
                                    return 1;
                                }
                            }
                            if (!LauncherRunning)
                            {
                                foreach (string name in LauncherProcessNames)
                                {
                                    if (chars != name.Length + 4) continue;
                                    string s2 = Marshal.PtrToStringUni(namePtr, chars);
                                    if (string.Equals(s2, name + ".exe", StringComparison.OrdinalIgnoreCase)) { LauncherRunning = true; break; }
                                }
                            }
                        }
                        if (next == 0) break;
                        offset += next;
                    }
                    ScanMode = "ntquery";
                    return 0;
                }
                return -1;
            }
            catch { return -1; }
            finally
            {
                if (buf != IntPtr.Zero) { try { Marshal.FreeHGlobal(buf); } catch { } }
            }
        }

        // 兜底：快照枚举（NtQuery 不可用时才走这里）
        private static bool ScanByToolhelp(out string who)
        {
            who = null;
            IntPtr snap = IntPtr.Zero;
            try { snap = Native.CreateToolhelp32Snapshot(Native.TH32CS_SNAPPROCESS, 0); }
            catch { snap = IntPtr.Zero; }

            if (snap != IntPtr.Zero && snap != new IntPtr(-1))
            {
                try
                {
                    Native.PROCESSENTRY32W pe = new Native.PROCESSENTRY32W();
                    pe.dwSize = (uint)Marshal.SizeOf(typeof(Native.PROCESSENTRY32W));
                    if (Native.Process32First(snap, ref pe))
                    {
                        do
                        {
                            string exe = pe.szExeFile ?? "";
                            foreach (string name in GameProcessNames)
                            {
                                if (string.Equals(exe, name + ".exe", StringComparison.OrdinalIgnoreCase))
                                {
                                    who = exe;
                                    return true;
                                }
                            }
                        }
                        while (Native.Process32Next(snap, ref pe));
                    }
                }
                finally { Native.CloseHandle(snap); }
                return false;
            }

            foreach (string name in GameProcessNames)
            {
                Process[] ps = null;
                try { ps = Process.GetProcessesByName(name); }
                catch { continue; }
                if (ps == null) continue;
                bool hit = ps.Length > 0;
                foreach (Process p in ps) { try { p.Dispose(); } catch { } }
                if (hit) { who = name + ".exe"; return true; }
            }
            return false;
        }

        // ── 预置 ──
        public bool EnsureStage(out string err)
        {
            lock (_opGate)
            {
                err = null;
                string src = Cfg.SourceDll;
                if (string.IsNullOrEmpty(src) || !File.Exists(src)) { err = "FSR4 源文件不存在：" + src; return false; }

                string sourceHash;
                try { sourceHash = Sha256(src); }
                catch (Exception ex) { err = "读取源文件失败：" + ex.Message; return false; }

                string staged = StagedPath;
                try
                {
                    if (File.Exists(staged) && string.Equals(Sha256(staged), sourceHash, StringComparison.OrdinalIgnoreCase))
                    {
                        St.StageSha256 = sourceHash;
                        return true;
                    }
                }
                catch { }

                Stopwatch sw = Stopwatch.StartNew();
                try
                {
                    string tmp = staged + ".tmp";
                    if (File.Exists(tmp)) { ClearReadOnly(tmp); File.Delete(tmp); }
                    File.Copy(src, tmp, true);
                    ClearReadOnly(tmp);
                    if (File.Exists(staged)) { ClearReadOnly(staged); File.Delete(staged); }
                    File.Move(tmp, staged);
                }
                catch (UnauthorizedAccessException ex)
                {
                    err = "预置到暂存区失败：目录不可写（" + ex.Message + "）。\r\n" +
                          "如果本程序放在受沙箱/安全软件保护的目录里，请把整个 XiaoXiFSR4Swap 文件夹移到普通目录（例如 D:\\Tools\\XiaoXiFSR4Swap）后再运行。";
                    return false;
                }
                catch (Exception ex) { err = "预置到暂存区失败：" + ex.Message; return false; }

                string stagedHash;
                try { stagedHash = Sha256(staged); }
                catch (Exception ex) { err = "校验暂存文件失败：" + ex.Message; return false; }

                if (!string.Equals(stagedHash, sourceHash, StringComparison.OrdinalIgnoreCase))
                {
                    err = "暂存文件哈希与源文件不一致";
                    return false;
                }
                St.StageSha256 = stagedHash;
                Log.Write(string.Format("已预置 FSR4 → 暂存区（{0:N1} MB，{1} ms）：{2}",
                    new FileInfo(staged).Length / 1048576.0, sw.ElapsedMilliseconds, staged));
                return true;
            }
        }

        public void EnsureStageAsync()
        {
            Thread t = new Thread(delegate()
            {
                string err;
                try { EnsureStage(out err); if (err != null) Log.Write("后台预置失败: " + err); }
                catch { }
            });
            t.IsBackground = true;
            t.Start();
        }

        // ── 基线 ──
        public bool Prepare(out string err)
        {
            lock (_opGate)
            {
                err = null;
                string target = TargetPath;
                if (target == null || !File.Exists(target))
                {
                    err = "找不到目标 DLL：请确认游戏目录指向 DeltaForce 安装目录";
                    return false;
                }

                string cur;
                try { cur = Sha256(target); }
                catch (Exception ex) { err = "读取目标 DLL 失败：" + ex.Message; return false; }

                if (!string.Equals(St.TargetPath, target, StringComparison.OrdinalIgnoreCase))
                {
                    if (St.Swapped)
                    {
                        err = "状态文件指向另一份 DLL（" + St.TargetPath + "），请先还原再切换目录";
                        return false;
                    }
                    St.TargetPath = target;
                    St.OriginalSha256 = null;
                    St.Swapped = false;
                }

                if (St.Swapped && string.Equals(cur, St.Fsr4Sha256, StringComparison.OrdinalIgnoreCase)) return true;

                if (string.IsNullOrEmpty(St.OriginalSha256) ||
                    !string.Equals(cur, St.OriginalSha256, StringComparison.OrdinalIgnoreCase))
                {
                    FileInfo fi = new FileInfo(target);
                    if (!string.IsNullOrEmpty(St.OriginalSha256)) Log.Write("目标文件与记录基线不符，按当前文件重建基线");
                    Log.Write(string.Format("建立原始文件基线：v{0}，{1:N0} B，sha256 {2}…",
                        VersionOf(target), fi.Length, cur.Substring(0, 12)), true);
                    St.OriginalSha256 = cur;
                    St.OriginalSize = fi.Length;
                    St.OriginalVersion = VersionOf(target);
                    St.Swapped = false;
                    EnsureProgramDataBackup(target, cur);
                    St.Save();
                }
                else
                {
                    // 基线没变，但冗余备份可能被清理过，补一份
                    string pd = ProgramDataBackupPath(St.OriginalSha256);
                    if (pd != null && !File.Exists(pd)) EnsureProgramDataBackup(target, St.OriginalSha256);
                }
                return true;
            }
        }

        // ── 替换 ──
        public bool SwapIn(out string err)
        {
            lock (_opGate)
            {
                err = null;
                Stopwatch sw = Stopwatch.StartNew();

                if (!Prepare(out err)) return false;
                if (!EnsureStage(out err)) return false;

                string target = TargetPath;
                string staged = StagedPath;
                string backup = target + BackupSuffix;

                string cur;
                try { cur = Sha256(target); }
                catch (Exception ex) { err = "读取目标 DLL 失败：" + ex.Message; return false; }

                if (St.Swapped && string.Equals(cur, St.Fsr4Sha256, StringComparison.OrdinalIgnoreCase))
                {
                    err = "已经处于替换状态";
                    return false;
                }

                CleanupTrashFiles(target);

                if (Cfg.KeepTimestamps)
                {
                    try
                    {
                        DateTime created = File.GetCreationTime(target);
                        DateTime written = File.GetLastWriteTime(target);
                        File.SetCreationTime(staged, created);
                        File.SetLastWriteTime(staged, written);
                    }
                    catch { }
                }

                if (!ReplaceWithRetry(target, staged, backup, 20, 50, false, out err)) return false;

                string after;
                try { after = Sha256(target); }
                catch (Exception ex)
                {
                    St.Swapped = true;
                    St.Fsr4Sha256 = St.StageSha256;
                    St.Fsr4Source = Cfg.SourceDll;
                    St.Save();
                    err = "替换后读取失败：" + ex.Message;
                    Log.Write(err, true);
                    return false;
                }

                if (!string.Equals(after, St.StageSha256, StringComparison.OrdinalIgnoreCase))
                {
                    err = "替换后校验失败（目标哈希与 FSR4 源不一致）";
                    Log.Write(err, true);
                    return false;
                }

                St.Swapped = true;
                St.Fsr4Sha256 = after;
                St.Fsr4Source = Cfg.SourceDll;
                St.LastSwapUtc = DateTime.UtcNow.ToString("o");
                St.LastSwapMs = sw.ElapsedMilliseconds;
                St.SwapCount++;
                St.Save();

                Log.Write(string.Format("替换完成 ✓ {0} ← {1}（{2} ms）",
                    DllName, Path.GetFileName(Cfg.SourceDll), sw.ElapsedMilliseconds), true);
                return true;
            }
        }

        // ── 还原 ──
        public bool SwapOut(out string err)
        {
            lock (_opGate)
            {
                err = null;
                Stopwatch sw = Stopwatch.StartNew();

                string target = ResolveTargetForRestore();
                if (target == null) { err = "找不到目标 DLL"; return false; }

                string who;
                if (IsGameRunning(out who, true)) { err = "游戏仍在运行（" + who + "），暂不还原"; return false; }

                string backup = target + BackupSuffix;

                // 无论 St.Swapped 标记为何，若磁盘上已是原始文件，直接清理残留备份并同步状态
                if (File.Exists(target) && !string.IsNullOrEmpty(St.OriginalSha256))
                {
                    try
                    {
                        if (string.Equals(Sha256(target), St.OriginalSha256, StringComparison.OrdinalIgnoreCase))
                        {
                            if (File.Exists(backup)) { try { ClearReadOnly(backup); File.Delete(backup); } catch { } }
                            CleanupTrashFiles(target);
                            if (St.Swapped)
                            {
                                St.Swapped = false;
                                St.LastRestoreUtc = DateTime.UtcNow.ToString("o");
                                St.Save();
                                Log.Write("当前已是原始文件，已同步还原状态", true);
                            }
                            else
                            {
                                Log.Write("当前已是原始文件，无需还原");
                            }
                            return true;
                        }
                    }
                    catch { }
                }

                string source = backup;
                bool usedInPlaceBackup = true;
                if (!File.Exists(source))
                {
                    usedInPlaceBackup = false;
                    string pd = ProgramDataBackupPath(St.OriginalSha256);
                    if (pd != null && File.Exists(pd)) { source = pd; Log.Write("主备份缺失，改用冗余备份还原", true); }
                    else
                    {
                        err = "备份文件缺失，无法自动还原；请用游戏修复/校验恢复 " + DllName;
                        Log.Write(err, true);
                        return false;
                    }
                }

                if (!ReplaceWithRetry(target, source, null, 30, 250, true, out err)) return false;

                // 若兜底通过副本完成了还原，确保就地主备份不再残留
                if (usedInPlaceBackup && File.Exists(backup))
                {
                    try { ClearReadOnly(backup); File.Delete(backup); } catch { }
                }
                CleanupTrashFiles(target);

                string after;
                try { after = Sha256(target); }
                catch (Exception ex) { err = "还原后读取失败：" + ex.Message; return false; }

                if (!string.IsNullOrEmpty(St.OriginalSha256) &&
                    !string.Equals(after, St.OriginalSha256, StringComparison.OrdinalIgnoreCase))
                {
                    // 已脱离 FSR4 替换态时清掉 Swapped 标记，避免后续因主备份已消耗而死循环报错
                    if (!string.Equals(after, St.Fsr4Sha256, StringComparison.OrdinalIgnoreCase))
                    {
                        St.Swapped = false;
                        St.Save();
                    }
                    err = "还原后哈希与基线不一致（可能是游戏刚更新过，请重新建立基线）";
                    Log.Write(err, true);
                    return false;
                }

                St.Swapped = false;
                St.LastRestoreUtc = DateTime.UtcNow.ToString("o");
                St.RestoreCount++;
                St.Save();

                Log.Write(string.Format("已还原原始文件 ✓（{0} ms，累计 {1} 次）", sw.ElapsedMilliseconds, St.RestoreCount), true);
                EnsureStageAsync();
                return true;
            }
        }

        private bool ReplaceWithRetry(string target, string replacement, string backup,
            int attempts, int delayMs, bool isRestore, out string err)
        {
            err = null;
            int lastErr = 0;
            string near = target + (isRestore ? ".fsr3.restore.tmp" : ".fsr4.swap.tmp");
            string workSrc = replacement;
            bool copiedToNear = false;

            ClearReadOnly(target);
            ClearReadOnly(replacement);
            if (!string.IsNullOrEmpty(backup)) ClearReadOnly(backup);

            // 目标文件本身丢失（例如上次 ReplaceFile 异常中断）：直接落盘补回
            if (isRestore && !File.Exists(target))
            {
                try
                {
                    string srcToMove = replacement;
                    bool sameVol = string.Equals(Path.GetPathRoot(target), Path.GetPathRoot(replacement), StringComparison.OrdinalIgnoreCase);
                    if (!sameVol)
                    {
                        File.Copy(replacement, near, true);
                        ClearReadOnly(near);
                        srcToMove = near;
                        copiedToNear = true;
                    }
                    for (int i = 0; i < attempts; i++)
                    {
                        if (Native.MoveFileEx(srcToMove, target, Native.MOVEFILE_REPLACE_EXISTING | Native.MOVEFILE_WRITE_THROUGH))
                        {
                            Log.Write("目标 DLL 缺失，已直接从备份补回", true);
                            return true;
                        }
                        lastErr = Marshal.GetLastWin32Error();
                        Thread.Sleep(delayMs);
                    }
                    if (copiedToNear) { try { File.Delete(near); } catch { } }
                }
                catch (Exception ex)
                {
                    if (copiedToNear) { try { File.Delete(near); } catch { } }
                    err = "补回目标文件失败：" + ex.Message;
                    return false;
                }
                return FormatReplaceError(lastErr, out err);
            }

            // 跨卷（如 C:\ProgramData 冗余备份 → D:\ 游戏目录）：先复制到同目录，确保后续享受完整重试次数
            if (!string.Equals(Path.GetPathRoot(target), Path.GetPathRoot(replacement), StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    if (File.Exists(near)) { ClearReadOnly(near); File.Delete(near); }
                    File.Copy(replacement, near, true);
                    ClearReadOnly(near);
                    workSrc = near;
                    copiedToNear = true;
                }
                catch (Exception ex)
                {
                    err = "替换失败（复制跨卷副本）：" + ex.Message;
                    return false;
                }
            }

            for (int i = 0; i < attempts; i++)
            {
                ClearReadOnly(target);
                if (Native.ReplaceFile(target, workSrc, backup,
                        Native.REPLACEFILE_WRITE_THROUGH | Native.REPLACEFILE_IGNORE_MERGE_ERRORS,
                        IntPtr.Zero, IntPtr.Zero))
                {
                    if (copiedToNear) Log.Write("跨卷兜底：已在游戏目录内完成原子替换", true);
                    return true;
                }

                lastErr = Marshal.GetLastWin32Error();

                // 符号链接/挂载点导致的隐性跨卷：切到同目录副本继续重试
                if ((lastErr == 17 || lastErr == 50) && !copiedToNear)
                {
                    try
                    {
                        if (File.Exists(near)) { ClearReadOnly(near); File.Delete(near); }
                        File.Copy(replacement, near, true);
                        ClearReadOnly(near);
                        workSrc = near;
                        copiedToNear = true;
                        continue;
                    }
                    catch (Exception ex)
                    {
                        err = "替换失败（跨卷准备）：" + ex.Message;
                        return false;
                    }
                }

                // 还原时若目标因短暂映射/删除锁触发 5/32/33/1175，改用「把旧文件改名移走」替代直接删除
                if (isRestore && string.IsNullOrEmpty(backup) && i >= 3 &&
                    (lastErr == 5 || lastErr == 32 || lastErr == 33 || lastErr == 1175))
                {
                    string trash = target + ".fsr4.old." + (Environment.TickCount & 0x7FFFFFFF);
                    if (Native.ReplaceFile(target, workSrc, trash,
                            Native.REPLACEFILE_WRITE_THROUGH | Native.REPLACEFILE_IGNORE_MERGE_ERRORS,
                            IntPtr.Zero, IntPtr.Zero))
                    {
                        Log.Write("目标存在短暂删除锁，已通过重命名移走旧文件完成还原", true);
                        try { ClearReadOnly(trash); File.Delete(trash); } catch { }
                        return true;
                    }
                    lastErr = Marshal.GetLastWin32Error();
                }

                Thread.Sleep(delayMs);
            }

            // 还原最后兜底：部分目录 ACL 限制 ReplaceFile 的安全描述符权限（Win32 5），用 MoveFileEx 兜底
            if (isRestore && string.IsNullOrEmpty(backup))
            {
                string trash = target + ".fsr4.old." + (Environment.TickCount & 0x7FFFFFFF);
                if (Native.MoveFileEx(target, trash, Native.MOVEFILE_REPLACE_EXISTING | Native.MOVEFILE_WRITE_THROUGH))
                {
                    if (Native.MoveFileEx(workSrc, target, Native.MOVEFILE_REPLACE_EXISTING | Native.MOVEFILE_WRITE_THROUGH))
                    {
                        Log.Write("已通过 MoveFileEx 兜底完成还原", true);
                        try { ClearReadOnly(trash); File.Delete(trash); } catch { }
                        return true;
                    }
                    lastErr = Marshal.GetLastWin32Error();
                    // 移入失败时立刻把原目标移回，避免目录缺 DLL
                    Native.MoveFileEx(trash, target, Native.MOVEFILE_REPLACE_EXISTING | Native.MOVEFILE_WRITE_THROUGH);
                }
                else
                {
                    lastErr = Marshal.GetLastWin32Error();
                }
            }

            if (copiedToNear)
            {
                try { if (File.Exists(near)) File.Delete(near); } catch { }
            }

            return FormatReplaceError(lastErr, out err);
        }

        private static bool FormatReplaceError(int lastErr, out string err)
        {
            string detail = "Win32 " + lastErr + "：" + new Win32Exception(lastErr).Message;
            err = "替换失败（" + detail + "）";
            if (lastErr == 5)
                err += "；目录写权限被拒或文件仍被占用（若程序放在受保护目录，请移到 D:\\Tools 之类普通目录；若刚退出游戏，请稍等几秒重试）";
            else if (lastErr == 32 || lastErr == 33 || lastErr == 1175)
                err += "；文件被游戏或反作弊占用，可适当调大「退出后延迟」或稍后重试";
            return false;
        }

        // ── 自检恢复 ──
        public void Recover()
        {
            lock (_opGate)
            {
                string target = ResolveTargetForRestore();
                if (target == null)
                {
                    Log.Write("尚未定位到目标 DLL，等待设置游戏目录");
                    return;
                }

                string who;
                if (IsGameRunning(out who, true))
                {
                    Log.Write("游戏正在运行（" + who + "），本轮不做自检恢复");
                    return;
                }

                if (St.Swapped && !string.IsNullOrEmpty(St.TargetPath) &&
                    !string.Equals(St.TargetPath, target, StringComparison.OrdinalIgnoreCase))
                {
                    Log.Write("状态文件记录的是另一份 DLL（" + St.TargetPath + "），本目标不做自动还原");
                    return;
                }

                CleanupTrashFiles(target);

                string backup = target + BackupSuffix;
                bool backupExists = File.Exists(backup);

                if (!File.Exists(target))
                {
                    string pd = ProgramDataBackupPath(St.OriginalSha256);
                    if (St.Swapped || backupExists || (pd != null && File.Exists(pd)))
                    {
                        Log.Write("检测到目标 DLL 缺失但存在备份，正在自动补回…", true);
                        string e;
                        if (!SwapOut(out e)) Log.Write("自动补回失败：" + e, true);
                    }
                    else
                    {
                        Log.Write("尚未定位到目标 DLL，等待设置游戏目录");
                    }
                    return;
                }

                string cur;
                try { cur = Sha256(target); }
                catch (Exception ex) { Log.Write("自检读取失败: " + ex.Message); return; }

                if (St.Swapped)
                {
                    if (string.Equals(cur, St.Fsr4Sha256, StringComparison.OrdinalIgnoreCase))
                    {
                        Log.Write("发现上次会话未还原，正在自动还原…", true);
                        string e;
                        if (!SwapOut(out e)) Log.Write("自动还原失败：" + e, true);
                        return;
                    }
                    St.Swapped = false;
                    St.Save();
                    Log.Write("状态标记已清理（当前文件不是 FSR4）");
                }

                if (backupExists)
                {
                    if (!string.IsNullOrEmpty(St.OriginalSha256) &&
                        string.Equals(cur, St.OriginalSha256, StringComparison.OrdinalIgnoreCase))
                    {
                        try { ClearReadOnly(backup); File.Delete(backup); Log.Write("清理过期备份文件"); }
                        catch { }
                    }
                    else
                    {
                        Log.Write("发现遗留备份且当前 DLL 与基线不符，尝试用备份还原…", true);
                        string e;
                        if (!SwapOut(out e)) Log.Write("还原失败：" + e, true);
                    }
                }

                string err;
                Prepare(out err);
            }
        }

        public string Describe()
        {
            string target = TargetPath;
            if (target == null) return "目标 DLL：未找到（请选择游戏目录）";
            StringBuilder sb = new StringBuilder();
            string sha;
            try { sha = Sha256(target); }
            catch { sha = "?"; }

            sb.AppendLine("目标：" + target);
            sb.AppendLine(string.Format("当前：v{0}  {1:N0} 字节  sha256 {2}…",
                VersionOf(target), new FileInfo(target).Length, sha.Length > 12 ? sha.Substring(0, 12) : sha));
            sb.AppendLine("基线：v" + (St.OriginalVersion ?? "?") + "  状态：" + (St.Swapped ? "★ 已替换为 FSR4" : "原始文件"));
            sb.Append("暂存区：" + StageDir);
            return sb.ToString();
        }
    }

    // ───────────────────────── 监视协调器 ─────────────────────────
    internal sealed class Coordinator : IDisposable
    {
        private readonly Engine _engine;
        private Thread _thread;
        private volatile bool _stop;
        private readonly AutoResetEvent _wake = new AutoResetEvent(false);
        private FileSystemWatcher _fsw;
        private bool _skipSession;
        private DateTime _graceUntil = DateTime.MinValue;

        public event EventHandler<string> StateChanged;

        public Coordinator(Engine engine) { _engine = engine; }

        public bool Running { get { return _thread != null; } }

        public void Start(bool launchedByUs)
        {
            Start(launchedByUs ? TimeSpan.FromSeconds(90) : TimeSpan.Zero);
        }

        public void Start(TimeSpan grace)
        {
            if (grace > TimeSpan.Zero) _graceUntil = DateTime.UtcNow + grace;
            if (_thread != null) return;
            _stop = false;
            _skipSession = false;

            string already;
            if (grace == TimeSpan.Zero && _engine.IsGameRunning(out already))
            {
                _skipSession = true;
                Log.Write("启动时游戏已在运行（" + already + "），本轮监视不替换，等下一次启动", true);
            }
            _thread = new Thread(Loop);
            _thread.IsBackground = true;
            _thread.Name = "fsr4swap-watch";
            _thread.Start();
            SetupWatcher();
            Log.Write("开始监视游戏启动（轮询 " + _engine.Cfg.PollMs + " ms，扫描方式 " + Engine.ScanMode + "）", true);
            Raise("监视中");
        }

        public void Stop()
        {
            if (_thread == null) return;
            _stop = true;
            try { _wake.Set(); } catch { }
            try { _thread.Join(3000); } catch { }
            _thread = null;
            if (_fsw != null)
            {
                try { _fsw.EnableRaisingEvents = false; _fsw.Dispose(); } catch { }
                _fsw = null;
            }
            Log.Write("已停止监视");
            Raise("待命");
        }

        private void SetupWatcher()
        {
            try
            {
                string logs = Path.Combine(_engine.Cfg.GameDir ?? "", @"DeltaForce\Saved\Logs");
                if (!Directory.Exists(logs)) return;
                _fsw = new FileSystemWatcher(logs, "*.log");
                _fsw.NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size |
                                    NotifyFilters.FileName | NotifyFilters.CreationTime;
                _fsw.Changed += OnFsEvent;
                _fsw.Created += OnFsEvent;
                _fsw.EnableRaisingEvents = true;
            }
            catch (Exception ex) { Log.Write("日志监听不可用（不影响轮询）：" + ex.Message); }
        }

        private void OnFsEvent(object sender, FileSystemEventArgs e)
        {
            try { _wake.Set(); } catch { }
        }

        private void Raise(string text)
        {
            EventHandler<string> handler = StateChanged;
            if (handler != null) { try { handler(this, text); } catch { } }
        }

        private void Loop()
        {
            int poll = Math.Max(10, _engine.Cfg.PollMs);
            while (!_stop)
            {
                string who;
                bool running = _engine.IsGameRunning(out who);

                if (running)
                {
                    _graceUntil = DateTime.MinValue;
                    if (!_engine.St.Swapped && !_skipSession)
                    {
                        int delay = Math.Max(0, _engine.Cfg.SwapDelayMs);
                        if (delay > 0)
                        {
                            Log.Write(string.Format("检测到 {0}，按设置延迟 {1} 秒后替换…", who, delay / 1000.0), true);
                            Raise(string.Format("检测到游戏，{0} 秒后替换", delay / 1000.0));
                            int waited = 0;
                            bool aborted = false;
                            while (waited < delay && !_stop)
                            {
                                Thread.Sleep(50);
                                waited += 50;
                                string probe;
                                if (!_engine.IsGameRunning(out probe)) { aborted = true; break; }
                            }
                            if (aborted)
                            {
                                Log.Write("延迟期间游戏已退出，本轮不替换");
                                continue;
                            }
                        }
                        Log.Write("检测到 " + who + "，立即替换…", true);
                        string err;
                        if (_engine.SwapIn(out err)) Raise("已替换（等待游戏退出）");
                        else
                        {
                            Log.Write("本轮回退：" + err, true);
                            _skipSession = true;
                            Raise("监视中（本轮跳过）");
                        }
                    }
                    _wake.WaitOne(120);
                }
                else
                {
                    if (_engine.St.Swapped)
                    {
                        if (DateTime.UtcNow < _graceUntil)
                        {
                            _wake.WaitOne(40);   // 刚由工具启动，等进程真正出现
                            continue;
                        }
                        int restoreDelay = Math.Max(120, _engine.Cfg.RestoreDelayMs);
                        int waited = 0;
                        while (waited < restoreDelay && !_stop)
                        {
                            int step = Math.Min(100, restoreDelay - waited);
                            Thread.Sleep(step);
                            waited += step;
                        }
                        if (_stop) break;
                        if (!_engine.IsGameRunning(out who, true))
                        {
                            Log.Write("游戏已退出，开始还原…（延迟 " + restoreDelay + " ms）", true);
                            string err;
                            if (_engine.SwapOut(out err)) { Raise("已还原"); _skipSession = false; }
                            else
                            {
                                Log.Write("还原失败，稍后重试：" + err, true);
                                Raise("还原重试中…");
                                int retryWait = 0;
                                while (retryWait < 1500 && !_stop)
                                {
                                    Thread.Sleep(100);
                                    retryWait += 100;
                                }
                            }
                        }
                    }
                    else
                    {
                        _skipSession = false;
                        // 启动器不在跑时用 200 ms 低频，省 CPU；WeGame/rail 一起来就切回 poll（默认 40 ms）
                        int wait = Engine.LauncherRunning ? poll : Math.Max(200, poll);
                        _wake.WaitOne(wait);
                    }
                }
            }
        }

        public void Dispose()
        {
            Stop();
            try { _wake.Close(); } catch { }
        }
    }

    // ───────────────────────── 主界面 ─────────────────────────
    internal sealed class MainForm : Form
    {
        private readonly Engine _engine;
        private readonly Coordinator _coordinator;

        private TextBox _txtGame;
        private ComboBox _cboVariant;
        private Label _lblRisk;
        private Label _lblInfo;
        private RichTextBox _rtb;
        private ToolStripStatusLabel _lblState;
        private ToolStripStatusLabel _lblStats;
        private CheckBox _chkAutoStart;
        private NumericUpDown _numSwapDelay;
        private NumericUpDown _numRestoreDelay;
        private Label _lblDriverStatus;
        private Button _btnDriverApply;
        private Button _btnDriverRestore;
        private Button _btnWuBlock;
        private CheckBox _chkDriverP3;
        private CheckBox _chkDriverBootHeal;
        private DriverPatchInfo _driverInfo;
        private bool _loading;
        private NotifyIcon _tray;
        private System.Windows.Forms.Timer _timer;
        private bool _exiting;
        private bool _closingRestore;

        public MainForm(Engine engine)
        {
            _engine = engine;
            _coordinator = new Coordinator(engine);
            _coordinator.StateChanged += delegate(object s, string text) { UpdateStateText(text); };
            BuildUi();
            Log.Written += OnLog;
            _engine.Recover();
            RefreshInfo();
            UpdateStateText("待命");
        }

        private static Icon LoadAppIcon(int size)
        {
            try
            {
                Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("AppIcon");
                if (s != null) return size > 0 ? new Icon(s, size, size) : new Icon(s);
            }
            catch { }
            return SystemIcons.Application;
        }

        private const string AppVersion = "1.4.1";
        private const string AuthorName = "逐梦之子-晓夕";
        private const string AuthorBilibiliUrl = "https://space.bilibili.com/630440925";
        private const string ProjectGitHubUrl = "https://github.com/DRXiaoXi/XiaoXiFSR4Swap";
        private float _dpi = 1.0F;

        private static float DetectDpiScale(Font baseFont)
        {
            float s = 1.0F;
            try
            {
                using (Graphics g = Graphics.FromHwnd(IntPtr.Zero))
                {
                    if (g.DpiX > 0) s = g.DpiX / 96.0F;
                }
            }
            catch { }
            if (baseFont != null)
            {
                float fs = baseFont.Height / 16.0F;
                if (fs > s) s = fs;
            }
            if (s < 1.0F) s = 1.0F;
            return s;
        }

        private int S(int px) { return (int)Math.Round(px * _dpi); }

        private void BuildUi()
        {
            SuspendLayout();
            AutoScaleMode = AutoScaleMode.None;
            Font = new Font("Microsoft YaHei UI", 9F);
            _dpi = DetectDpiScale(Font);

            Text = "XiaoXiFSR4Swap v" + AppVersion + " · 三角洲 FSR4 工具（by " + AuthorName + "）";
            ClientSize = new Size(S(800), S(736));
            MinimumSize = new Size(S(740), S(660));
            StartPosition = FormStartPosition.CenterScreen;
            Icon = LoadAppIcon(0);
            BackColor = Color.FromArgb(248, 249, 251);

            // 头部
            Panel header = new Panel();
            header.Location = new Point(S(12), S(10));
            header.Size = new Size(S(776), S(56));
            header.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(header);

            int iconPx = Math.Min(256, Math.Max(48, S(48)));
            PictureBox logo = new PictureBox();
            logo.Location = new Point(0, S(2));
            logo.Size = new Size(S(48), S(48));
            logo.SizeMode = PictureBoxSizeMode.Zoom;
            logo.Image = new Bitmap(iconPx, iconPx);
            using (Graphics g = Graphics.FromImage(logo.Image)) { g.DrawIcon(LoadAppIcon(iconPx), new Rectangle(0, 0, iconPx, iconPx)); }
            header.Controls.Add(logo);

            Label title = new Label();
            title.Text = "XiaoXiFSR4Swap v" + AppVersion;
            title.Font = new Font("Microsoft YaHei UI", 14F, FontStyle.Bold);
            title.Location = new Point(S(58), 0);
            title.AutoSize = true;
            header.Controls.Add(title);

            LinkLabel lnkAuthor = new LinkLabel();
            lnkAuthor.Text = "作者：" + AuthorName + "（B站）";
            lnkAuthor.Location = new Point(S(304), S(8));
            lnkAuthor.AutoSize = true;
            lnkAuthor.LinkBehavior = LinkBehavior.HoverUnderline;
            lnkAuthor.LinkClicked += delegate { OpenUrl(AuthorBilibiliUrl); };
            header.Controls.Add(lnkAuthor);

            LinkLabel lnkRepo = new LinkLabel();
            lnkRepo.Text = "GitHub 仓库";
            lnkRepo.Location = new Point(S(500), S(8));
            lnkRepo.AutoSize = true;
            lnkRepo.LinkBehavior = LinkBehavior.HoverUnderline;
            lnkRepo.LinkClicked += delegate { OpenUrl(ProjectGitHubUrl); };
            header.Controls.Add(lnkRepo);

            Button btnHeaderCredits = MakeButton("鸣谢与使用须知", 648, 4, 126, 28, Color.FromArgb(240, 244, 250), Color.FromArgb(0, 84, 148));
            btnHeaderCredits.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnHeaderCredits.Click += delegate { ShowCreditsDialog(); };
            header.Controls.Add(btnHeaderCredits);

            Label subtitle = new Label();
            subtitle.Text = "方案① RX 9000 专用 4.1.1 官签启动替换（退即还原） ｜ 方案② 全系 A 卡 NovaFSR 驱动补丁（P2+P3 防闪退）";
            subtitle.ForeColor = Color.FromArgb(110, 116, 126);
            subtitle.Location = new Point(S(60), S(34));
            subtitle.AutoSize = true;
            header.Controls.Add(subtitle);

            // 文件区
            GroupBox boxFile = new GroupBox();
            boxFile.Text = "方案①：RX 9000 专用 FSR 4.1.1 文件替换（不改系统驱动）";
            boxFile.Location = new Point(S(12), S(72));
            boxFile.Size = new Size(S(776), S(178));
            boxFile.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(boxFile);

            Label l1 = new Label();
            l1.Text = "游戏目录";
            l1.Location = new Point(S(14), S(29));
            l1.AutoSize = true;
            boxFile.Controls.Add(l1);

            _txtGame = new TextBox();
            _txtGame.Location = new Point(S(92), S(25));
            _txtGame.Size = new Size(S(508), S(25));
            _txtGame.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            boxFile.Controls.Add(_txtGame);

            Button btnBrowseGame = new Button();
            btnBrowseGame.Text = "浏览…";
            btnBrowseGame.Location = new Point(S(606), S(24));
            btnBrowseGame.Size = new Size(S(72), S(27));
            btnBrowseGame.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnBrowseGame.Click += delegate { BrowseGame(); };
            boxFile.Controls.Add(btnBrowseGame);

            Button btnDetect = new Button();
            btnDetect.Text = "自动探测";
            btnDetect.Location = new Point(S(684), S(24));
            btnDetect.Size = new Size(S(78), S(27));
            btnDetect.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnDetect.Click += delegate { DetectGame(); };
            boxFile.Controls.Add(btnDetect);

            Label l2 = new Label();
            l2.Text = "FSR4 版本";
            l2.Location = new Point(S(14), S(62));
            l2.AutoSize = true;
            boxFile.Controls.Add(l2);

            _cboVariant = new ComboBox();
            _cboVariant.DropDownStyle = ComboBoxStyle.DropDownList;
            _cboVariant.Location = new Point(S(92), S(58));
            _cboVariant.Size = new Size(S(508), S(25));
            _cboVariant.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _cboVariant.DrawMode = DrawMode.OwnerDrawFixed;
            _cboVariant.ItemHeight = S(22);
            _cboVariant.DrawItem += delegate(object s, DrawItemEventArgs e)
            {
                if (e.Index < 0) return;
                e.DrawBackground();
                string text = Convert.ToString(_cboVariant.Items[e.Index]);
                bool risk = text != null && text.IndexOf("封号风险", StringComparison.Ordinal) >= 0;
                Color fg = risk ? Color.FromArgb(196, 32, 32) : Color.FromArgb(28, 32, 38);
                using (SolidBrush brush = new SolidBrush(fg))
                    e.Graphics.DrawString(text, e.Font, brush, e.Bounds);
                e.DrawFocusRectangle();
            };
            _cboVariant.SelectedIndexChanged += delegate { OnVariantChanged(); };
            boxFile.Controls.Add(_cboVariant);

            Button btnBrowseSource = new Button();
            btnBrowseSource.Text = "选文件…";
            btnBrowseSource.Location = new Point(S(606), S(57));
            btnBrowseSource.Size = new Size(S(156), S(27));
            btnBrowseSource.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnBrowseSource.Click += delegate { BrowseSource(); };
            boxFile.Controls.Add(btnBrowseSource);

            _lblRisk = new Label();
            _lblRisk.Location = new Point(S(92), S(88));
            _lblRisk.Size = new Size(S(668), S(20));
            _lblRisk.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _lblRisk.Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Bold);
            boxFile.Controls.Add(_lblRisk);

            _lblInfo = new Label();
            _lblInfo.Location = new Point(S(14), S(110));
            _lblInfo.Size = new Size(S(748), S(60));
            _lblInfo.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _lblInfo.ForeColor = Color.FromArgb(70, 76, 86);
            boxFile.Controls.Add(_lblInfo);

            // 操作区
            GroupBox boxAction = new GroupBox();
            boxAction.Text = "方案① 操作";
            boxAction.Location = new Point(S(12), S(256));
            boxAction.Size = new Size(S(776), S(114));
            boxAction.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(boxAction);

            Button btnWatch = MakeButton("开始监视（从 WeGame 启动游戏）", 14, 26, 248, 34, Color.FromArgb(0, 120, 212), Color.White);
            btnWatch.Click += delegate { StartWatch(); };
            boxAction.Controls.Add(btnWatch);

            Button btnArm = MakeButton("立即替换", 270, 26, 94, 34, Color.FromArgb(232, 244, 255), Color.FromArgb(0, 80, 160));
            btnArm.Click += delegate { ArmNow(); };
            boxAction.Controls.Add(btnArm);

            Button btnStop = MakeButton("停止监视", 372, 26, 94, 34, Color.FromArgb(238, 240, 244), Color.FromArgb(30, 34, 40));
            btnStop.Click += delegate { StopWatch(); };
            boxAction.Controls.Add(btnStop);

            Button btnRestore = MakeButton("立即还原", 474, 26, 94, 34, Color.FromArgb(255, 244, 229), Color.FromArgb(140, 80, 0));
            btnRestore.Click += delegate { RestoreNow(); };
            boxAction.Controls.Add(btnRestore);

            _chkAutoStart = new CheckBox();
            _chkAutoStart.Text = "开机自动监视";
            _chkAutoStart.Location = new Point(S(586), S(33));
            _chkAutoStart.AutoSize = true;
            _chkAutoStart.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _chkAutoStart.CheckedChanged += delegate { OnAutoStartChanged(); };
            boxAction.Controls.Add(_chkAutoStart);

            // 延迟设置行
            Label lDelay1 = new Label();
            lDelay1.Text = "启动后延迟";
            lDelay1.Location = new Point(S(14), S(76));
            lDelay1.AutoSize = true;
            boxAction.Controls.Add(lDelay1);

            _numSwapDelay = new NumericUpDown();
            _numSwapDelay.Location = new Point(S(94), S(72));
            _numSwapDelay.Size = new Size(S(64), S(25));
            _numSwapDelay.DecimalPlaces = 1;
            _numSwapDelay.Increment = 0.5M;
            _numSwapDelay.Minimum = 0M;
            _numSwapDelay.Maximum = 60M;
            _numSwapDelay.ValueChanged += delegate { OnDelayChanged(); };
            boxAction.Controls.Add(_numSwapDelay);

            Label lDelay2 = new Label();
            lDelay2.Text = "秒    退出后延迟";
            lDelay2.Location = new Point(S(164), S(76));
            lDelay2.AutoSize = true;
            boxAction.Controls.Add(lDelay2);

            _numRestoreDelay = new NumericUpDown();
            _numRestoreDelay.Location = new Point(S(274), S(72));
            _numRestoreDelay.Size = new Size(S(64), S(25));
            _numRestoreDelay.DecimalPlaces = 1;
            _numRestoreDelay.Increment = 0.5M;
            _numRestoreDelay.Minimum = 0M;
            _numRestoreDelay.Maximum = 60M;
            _numRestoreDelay.ValueChanged += delegate { OnDelayChanged(); };
            boxAction.Controls.Add(_numRestoreDelay);

            Label lDelayHint = new Label();
            lDelayHint.Text = "秒（仅作用于「开始监视」模式；启动延迟过大可能错过 DLL 加载）";
            lDelayHint.Location = new Point(S(346), S(76));
            lDelayHint.AutoSize = true;
            lDelayHint.ForeColor = Color.FromArgb(120, 126, 134);
            boxAction.Controls.Add(lDelayHint);

            // NovaFSR 驱动补丁与系统维护区
            GroupBox boxDriver = new GroupBox();
            boxDriver.Text = "方案②：NovaFSR 驱动补丁与维护工具（全系 A 卡 RX 6000/7000/9000 · 免换游戏 DLL）";
            boxDriver.Location = new Point(S(12), S(376));
            boxDriver.Size = new Size(S(776), S(150));
            boxDriver.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(boxDriver);

            _lblDriverStatus = new Label();
            _lblDriverStatus.Text = "正在检测 amdxcffx64.dll…";
            _lblDriverStatus.Location = new Point(S(14), S(26));
            _lblDriverStatus.Size = new Size(S(462), S(22));
            _lblDriverStatus.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _lblDriverStatus.Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Bold);
            boxDriver.Controls.Add(_lblDriverStatus);

            _btnDriverApply = MakeButton("启用驱动补丁", 482, 20, 104, 28, Color.FromArgb(232, 244, 255), Color.FromArgb(0, 80, 160));
            _btnDriverApply.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnDriverApply.Click += delegate { RunDriverPatchAction(true); };
            boxDriver.Controls.Add(_btnDriverApply);

            _btnDriverRestore = MakeButton("恢复原版驱动", 592, 20, 104, 28, Color.FromArgb(255, 244, 229), Color.FromArgb(140, 80, 0));
            _btnDriverRestore.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnDriverRestore.Click += delegate { RunDriverPatchAction(false); };
            boxDriver.Controls.Add(_btnDriverRestore);

            Button btnDriverRefresh = MakeButton("刷新", 702, 20, 60, 28, Color.FromArgb(238, 240, 244), Color.FromArgb(30, 34, 40));
            btnDriverRefresh.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnDriverRefresh.Click += delegate { RefreshDriverStatus(); };
            boxDriver.Controls.Add(btnDriverRefresh);

            _chkDriverP3 = new CheckBox();
            _chkDriverP3.Text = "注入三角洲防闪退内核修复（P3 · 修复进图/改分辨率/切屏闪退）";
            _chkDriverP3.Checked = true;
            _chkDriverP3.Location = new Point(S(14), S(55));
            _chkDriverP3.AutoSize = true;
            boxDriver.Controls.Add(_chkDriverP3);

            _chkDriverBootHeal = new CheckBox();
            _chkDriverBootHeal.Text = "重启自动恢复原版驱动（黑屏掉驱动自愈）";
            _chkDriverBootHeal.Checked = true;
            _chkDriverBootHeal.Location = new Point(S(460), S(55));
            _chkDriverBootHeal.AutoSize = true;
            boxDriver.Controls.Add(_chkDriverBootHeal);

            _btnWuBlock = MakeButton("禁止系统自动更新驱动", 14, 84, 198, 28, Color.FromArgb(240, 244, 250), Color.FromArgb(30, 34, 40));
            _btnWuBlock.Click += delegate { ToggleWuDriverBlock(); };
            boxDriver.Controls.Add(_btnWuBlock);

            Button btnClearCache = MakeButton("清理着色器缓存（PSOCache+AMD）", 220, 84, 214, 28, Color.FromArgb(240, 248, 244), Color.FromArgb(16, 104, 56));
            btnClearCache.Click += delegate { ClearShaderCachesUi(); };
            boxDriver.Controls.Add(btnClearCache);

            Button btnRescue = MakeButton("驱动救砖 / 找回原版", 442, 84, 152, 28, Color.FromArgb(255, 242, 240), Color.FromArgb(172, 32, 24));
            btnRescue.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnRescue.Click += delegate { RunDriverRescueUi(); };
            boxDriver.Controls.Add(btnRescue);

            Button btnGuide = MakeButton("DDU 教程与鸣谢", 602, 84, 160, 28, Color.FromArgb(250, 245, 255), Color.FromArgb(92, 45, 145));
            btnGuide.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnGuide.Click += delegate { ShowCreditsDialog(); };
            boxDriver.Controls.Add(btnGuide);

            Label lDriverWarn = new Label();
            lDriverWarn.Text = "⚠ 首次启用前建议：先 DDU 卸载重装驱动 → 清理着色器缓存并重预热 → 确保 DX12 模式（改驱动将临时失去官签）。";
            lDriverWarn.Location = new Point(S(14), S(120));
            lDriverWarn.Size = new Size(S(748), S(22));
            lDriverWarn.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            lDriverWarn.ForeColor = Color.FromArgb(165, 80, 20);
            boxDriver.Controls.Add(lDriverWarn);

            // 日志
            GroupBox boxLog = new GroupBox();
            boxLog.Text = "运行日志";
            boxLog.Location = new Point(S(12), S(532));
            boxLog.Size = new Size(S(776), S(166));
            boxLog.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom;
            Controls.Add(boxLog);

            _rtb = new RichTextBox();
            _rtb.Location = new Point(S(12), S(24));
            _rtb.Size = new Size(S(752), S(130));
            _rtb.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom;
            _rtb.ReadOnly = true;
            _rtb.BackColor = Color.White;
            _rtb.Font = new Font("Consolas", 8.5F);
            _rtb.BorderStyle = BorderStyle.FixedSingle;
            _rtb.WordWrap = false;
            boxLog.Controls.Add(_rtb);

            // 状态栏
            StatusStrip strip = new StatusStrip();
            _lblState = new ToolStripStatusLabel();
            _lblState.Text = "待命";
            _lblStats = new ToolStripStatusLabel();
            _lblStats.Spring = true;
            _lblStats.TextAlign = ContentAlignment.MiddleLeft;
            strip.Items.Add(_lblState);
            strip.Items.Add(new ToolStripSeparator());
            strip.Items.Add(_lblStats);
            Controls.Add(strip);

            // 托盘
            _tray = new NotifyIcon();
            _tray.Icon = LoadAppIcon(32);
            _tray.Text = "XiaoXiFSR4Swap";
            _tray.Visible = true;
            ContextMenuStrip menu = new ContextMenuStrip();
            menu.Items.Add("显示主窗口", null, delegate { ShowFromTray(); });
            menu.Items.Add("开始监视", null, delegate { StartWatch(); });
            menu.Items.Add("立即替换", null, delegate { ArmNow(); });
            menu.Items.Add("停止监视", null, delegate { StopWatch(); });
            menu.Items.Add("立即还原", null, delegate { RestoreNow(); });
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("退出", null, delegate { Close(); });
            _tray.ContextMenuStrip = menu;
            _tray.DoubleClick += delegate { ShowFromTray(); };

            _timer = new System.Windows.Forms.Timer();
            _timer.Interval = 1000;
            _timer.Tick += delegate { RefreshStats(); };
            _timer.Start();

            ResumeLayout(false);
            PerformLayout();

            // 避免高 DPI + 较小分辨率屏幕时主窗口超出工作区
            try
            {
                Rectangle wa = Screen.FromPoint(Cursor.Position).WorkingArea;
                int maxW = Math.Max(400, wa.Width - 24);
                int maxH = Math.Max(400, wa.Height - 24);
                if (MinimumSize.Width > maxW || MinimumSize.Height > maxH)
                    MinimumSize = new Size(Math.Min(MinimumSize.Width, maxW), Math.Min(MinimumSize.Height, maxH));
                if (Width > maxW) Width = maxW;
                if (Height > maxH) Height = maxH;
            }
            catch { }

            FormClosing += OnFormClosing;
            Load += delegate
            {
                _loading = true;
                _txtGame.Text = _engine.Cfg.GameDir ?? "";
                LoadVariants();
                _chkAutoStart.Checked = _engine.Cfg.AutoStart;
                SetDelayBox(_numSwapDelay, _engine.Cfg.SwapDelayMs);
                SetDelayBox(_numRestoreDelay, _engine.Cfg.RestoreDelayMs);
                _loading = false;
                RefreshDriverStatus();
                if (StartHidden)
                {
                    ShowInTaskbar = false;
                    WindowState = FormWindowState.Minimized;
                    Hide();
                    StartWatch();
                    return;
                }
                if (_engine.Cfg.AutoWatch || _engine.Cfg.AutoStart) StartWatch();
            };
        }

        public bool StartHidden;

        private Button MakeButton(string text, int x, int y, int w, int h, Color back, Color fore)
        {
            Button b = new Button();
            b.Text = text;
            b.Location = new Point(S(x), S(y));
            b.Size = new Size(S(w), S(h));
            b.FlatStyle = FlatStyle.Flat;
            b.FlatAppearance.BorderSize = 1;
            b.FlatAppearance.BorderColor = Color.FromArgb(210, 214, 220);
            b.BackColor = back;
            b.ForeColor = fore;
            b.Cursor = Cursors.Hand;
            return b;
        }

        // ── UI 事件 ──
        private void BrowseGame()
        {
            using (FolderBrowserDialog dlg = new FolderBrowserDialog())
            {
                dlg.Description = "选择三角洲游戏目录（含 DeltaForceClient.exe 的那一层）";
                if (Directory.Exists(_engine.Cfg.GameDir)) dlg.SelectedPath = _engine.Cfg.GameDir;
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                ApplyGameDir(dlg.SelectedPath);
            }
        }

        private void DetectGame()
        {
            List<string> dirs = Discovery.DetectGameDirs();
            if (dirs.Count == 0)
            {
                MessageBox.Show(this, "没在常见 WeGame 路径下找到三角洲，请手动选择目录。", "自动探测");
                return;
            }
            ApplyGameDir(dirs[0]);
            Log.Write("自动探测到游戏目录: " + dirs[0], true);
            if (dirs.Count > 1) Log.Write("另有候选: " + string.Join(" | ", dirs.ToArray()));
        }

        private void ApplyGameDir(string dir)
        {
            if (!Directory.Exists(dir)) { MessageBox.Show(this, "目录不存在：" + dir); return; }
            _engine.Cfg.GameDir = dir;
            _engine.Cfg.TargetDll = null;
            _engine.Cfg.Save();
            _txtGame.Text = dir;

            string target = _engine.TargetPath;
            if (target == null)
            {
                MessageBox.Show(this, "该目录里没找到 DeltaForce\\Binaries\\Win64\\amd_fidelityfx_dx12.dll，请确认选的是游戏根目录。", "目录无效");
                return;
            }
            if (_engine.St.Swapped)
            {
                Log.Write("注意：当前处于替换状态，切换目录前请先还原", true);
            }
            else
            {
                _engine.St.TargetPath = null;
                _engine.St.OriginalSha256 = null;
                _engine.St.Save();
            }
            RefreshInfo();
        }

        private void LoadVariants()
        {
            _cboVariant.Items.Clear();
            List<Variant> list = _engine.Cfg.Variants;
            if (list == null) { list = new List<Variant>(); _engine.Cfg.Variants = list; }

            // 排序：官签 FSR4 → 官签 FSR3.1 → 其余；保持 cfg.Variants 与下拉框顺序一致
            List<Variant> signed4 = new List<Variant>();
            List<Variant> signed31 = new List<Variant>();
            List<Variant> rest = new List<Variant>();
            foreach (Variant v in list)
            {
                bool s = Sign.IsAmdSigned(v.Path);
                bool is31 = v.Name != null && v.Name.IndexOf("3.1") >= 0;
                if (s && !is31) signed4.Add(v);
                else if (s && is31) signed31.Add(v);
                else rest.Add(v);
            }
            list.Clear();
            list.AddRange(signed4);
            list.AddRange(signed31);
            list.AddRange(rest);

            int selected = -1;
            for (int i = 0; i < list.Count; i++)
            {
                Variant v = list[i];
                string size = "?";
                try { size = (new FileInfo(v.Path).Length / 1048576.0).ToString("0.0") + " MB"; }
                catch { }
                string tag = Sign.IsAmdSigned(v.Path) ? "  ✅ AMD 官方签名" : "  ⚠ 非官签版本，有封号风险";
                _cboVariant.Items.Add(v.Name + "   (" + size + ")" + tag);
                if (string.Equals(v.Path, _engine.Cfg.SourceDll, StringComparison.OrdinalIgnoreCase)) selected = i;
            }
            if (_cboVariant.Items.Count == 0)
            {
                _cboVariant.Items.Add("（未找到，请点「选文件…」）");
                _cboVariant.SelectedIndex = 0;
                UpdateRiskLabel();
                return;
            }
            _cboVariant.SelectedIndex = selected >= 0 ? selected : 0;
            UpdateRiskLabel();
        }

        private void UpdateRiskLabel()
        {
            if (_lblRisk == null) return;
            string path = _engine.Cfg.SourceDll;
            if (string.IsNullOrEmpty(path) || !File.Exists(path))
            {
                _lblRisk.Text = "未选择 FSR4 文件";
                _lblRisk.ForeColor = Color.FromArgb(120, 120, 120);
                return;
            }
            if (Sign.IsAmdSigned(path))
            {
                _lblRisk.Text = "✅ 官方签名版本（AMD 数字签名）";
                _lblRisk.ForeColor = Color.FromArgb(16, 124, 16);
            }
            else if (Sign.HasSignature(path))
            {
                _lblRisk.Text = "⚠ 非 AMD 签名（其它机构签名），风险自负";
                _lblRisk.ForeColor = Color.FromArgb(196, 120, 0);
            }
            else
            {
                _lblRisk.Text = "⚠ 非官签版本，有封号风险";
                _lblRisk.ForeColor = Color.FromArgb(196, 32, 32);
            }
        }

        private void OnVariantChanged()
        {
            int i = _cboVariant.SelectedIndex;
            List<Variant> list = _engine.Cfg.Variants;
            if (list == null || i < 0 || i >= list.Count) return;
            _engine.Cfg.SourceDll = list[i].Path;
            _engine.Cfg.Save();
            UpdateRiskLabel();
            RefreshInfo();
        }

        private void BrowseSource()
        {
            using (OpenFileDialog dlg = new OpenFileDialog())
            {
                dlg.Title = "选择 FSR4 的 amd_fidelityfx_upscaler_dx12.dll";
                dlg.Filter = "FidelityFX DLL|*.dll|所有文件|*.*";
                if (dlg.ShowDialog(this) != DialogResult.OK) return;

                Variant v = new Variant();
                v.Name = Path.GetFileName(Path.GetDirectoryName(dlg.FileName));
                if (string.IsNullOrEmpty(v.Name)) v.Name = "自定义";
                v.Path = dlg.FileName;
                if (_engine.Cfg.Variants == null) _engine.Cfg.Variants = new List<Variant>();

                bool exists = false;
                for (int i = 0; i < _engine.Cfg.Variants.Count; i++)
                {
                    if (string.Equals(_engine.Cfg.Variants[i].Path, v.Path, StringComparison.OrdinalIgnoreCase))
                    {
                        _engine.Cfg.SourceDll = v.Path;
                        _engine.Cfg.Save();
                        LoadVariants();
                        _cboVariant.SelectedIndex = i;
                        exists = true;
                        break;
                    }
                }
                if (exists) return;

                _engine.Cfg.Variants.Add(v);
                _engine.Cfg.SourceDll = v.Path;
                _engine.Cfg.Save();
                LoadVariants();
                _cboVariant.SelectedIndex = _cboVariant.Items.Count - 1;
                Log.Write("已选自定义 FSR4 文件: " + v.Path, true);
            }
        }

        private static void SetDelayBox(NumericUpDown box, int ms)
        {
            decimal sec = ms / 1000M;
            if (sec < box.Minimum) sec = box.Minimum;
            if (sec > box.Maximum) sec = box.Maximum;
            box.Value = decimal.Round(sec, 1);
        }

        private void OnDelayChanged()
        {
            if (_loading) return;
            _engine.Cfg.SwapDelayMs = (int)decimal.Round(_numSwapDelay.Value * 1000M);
            _engine.Cfg.RestoreDelayMs = (int)decimal.Round(_numRestoreDelay.Value * 1000M);
            _engine.Cfg.Save();
            Log.Write(string.Format("延迟设置已更新：启动后 {0:0.0} 秒，退出后 {1:0.0} 秒",
                _numSwapDelay.Value, _numRestoreDelay.Value));
        }

        private void OnAutoStartChanged()
        {
            _engine.Cfg.AutoStart = _chkAutoStart.Checked;
            _engine.Cfg.Save();
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(
                           @"Software\Microsoft\Windows\CurrentVersion\Run", true))
                {
                    if (key == null) return;
                    if (_chkAutoStart.Checked)
                        key.SetValue("XiaoXiFSR4Swap", "\"" + Application.ExecutablePath + "\" --autostart");
                    else
                        key.DeleteValue("XiaoXiFSR4Swap", false);
                }
                Log.Write(_chkAutoStart.Checked ? "已设为开机自动监视" : "已取消开机自启");
            }
            catch (Exception ex) { Log.Write("写入自启项失败: " + ex.Message); }
        }

        private bool ValidateInputs()
        {
            if (string.IsNullOrEmpty(_engine.Cfg.GameDir) || !Directory.Exists(_engine.Cfg.GameDir))
            {
                MessageBox.Show(this, "请先选择三角洲游戏目录。", "XiaoXiFSR4Swap");
                return false;
            }
            if (string.IsNullOrEmpty(_engine.Cfg.SourceDll) || !File.Exists(_engine.Cfg.SourceDll))
            {
                MessageBox.Show(this, "请先选择 FSR4 的 amd_fidelityfx_upscaler_dx12.dll。", "XiaoXiFSR4Swap");
                return false;
            }
            string target = _engine.TargetPath;
            if (target == null)
            {
                MessageBox.Show(this, "游戏目录里没找到 amd_fidelityfx_dx12.dll。", "XiaoXiFSR4Swap");
                return false;
            }
            return true;
        }

        private void RefreshDriverStatus()
        {
            if (_lblDriverStatus == null) return;
            try
            {
                _driverInfo = DriverPatch.Inspect(null, null);
                _lblDriverStatus.Text = "状态：" + _driverInfo.StateText;
                if (_driverInfo.State == DriverPatchState.Patched || _driverInfo.State == DriverPatchState.PatchedNoBackup)
                    _lblDriverStatus.ForeColor = Color.FromArgb(16, 124, 16);
                else if (_driverInfo.State == DriverPatchState.Original)
                    _lblDriverStatus.ForeColor = Color.FromArgb(0, 84, 148);
                else
                    _lblDriverStatus.ForeColor = Color.FromArgb(110, 116, 126);

                _btnDriverApply.Enabled = (_driverInfo.State == DriverPatchState.Original);
                _btnDriverRestore.Enabled = (_driverInfo.State == DriverPatchState.Patched ||
                                             _driverInfo.State == DriverPatchState.PatchedNoBackup);
            }
            catch (Exception ex)
            {
                _lblDriverStatus.Text = "状态：检测失败（" + ex.Message + "）";
                _lblDriverStatus.ForeColor = Color.FromArgb(196, 32, 32);
                _btnDriverApply.Enabled = false;
                _btnDriverRestore.Enabled = false;
            }
            RefreshWuButton();
        }

        private void RefreshWuButton()
        {
            if (_btnWuBlock == null) return;
            bool blocked = DriverPatch.IsWuDriverBlocked();
            if (blocked)
            {
                _btnWuBlock.Text = "已禁更新驱动 ✓（点击恢复）";
                _btnWuBlock.BackColor = Color.FromArgb(232, 246, 236);
                _btnWuBlock.ForeColor = Color.FromArgb(16, 110, 32);
            }
            else
            {
                _btnWuBlock.Text = "禁止系统自动更新驱动";
                _btnWuBlock.BackColor = Color.FromArgb(240, 244, 250);
                _btnWuBlock.ForeColor = Color.FromArgb(30, 34, 40);
            }
        }

        private void ToggleWuDriverBlock()
        {
            bool currentlyBlocked = DriverPatch.IsWuDriverBlocked();
            bool wantBlock = !currentlyBlocked;
            string prompt = wantBlock
                ? "将通过系统组策略注册表（ExcludeWUDriversInQualityUpdate=1）禁止 Windows Update 自动推送覆盖显卡驱动。\r\n\r\n建议同时在 AMD Adrenalin 内关闭驱动自动更新。需要管理员权限，是否继续？"
                : "将删除 ExcludeWUDriversInQualityUpdate 策略项，恢复 Windows Update 自动更新驱动默认行为。\r\n\r\n需要管理员权限，是否继续？";
            if (MessageBox.Show(this, prompt, "系统驱动自动更新策略",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                return;

            string msg;
            bool ok;
            if (DriverPatch.IsAdmin())
            {
                ok = DriverPatch.SetWuDriverBlocked(wantBlock, out msg);
            }
            else
            {
                string resFile = Path.Combine(Path.GetTempPath(), "xfsr4-wu-" + Guid.NewGuid().ToString("N") + ".txt");
                try
                {
                    ProcessStartInfo psi = new ProcessStartInfo();
                    psi.FileName = Application.ExecutablePath;
                    psi.Arguments = "--wu-driver " + (wantBlock ? "block" : "restore") + " --driver-result \"" + resFile + "\"";
                    psi.UseShellExecute = true;
                    psi.Verb = "runas";
                    psi.WindowStyle = ProcessWindowStyle.Hidden;
                    using (Process p = Process.Start(psi)) { if (p != null) p.WaitForExit(20000); }
                    if (File.Exists(resFile))
                    {
                        string text = File.ReadAllText(resFile, Encoding.UTF8).Trim();
                        ok = text.StartsWith("OK|", StringComparison.Ordinal);
                        msg = (text.StartsWith("OK|") || text.StartsWith("ERR|")) ? text.Substring(text.IndexOf('|') + 1) : text;
                    }
                    else { ok = false; msg = "提权执行未返回结果。"; }
                }
                catch (Win32Exception wex)
                {
                    ok = false;
                    msg = wex.NativeErrorCode == 1223 ? "已取消管理员权限授权。" : "提权失败：" + wex.Message;
                }
                catch (Exception ex) { ok = false; msg = "执行失败：" + ex.Message; }
                finally { try { if (File.Exists(resFile)) File.Delete(resFile); } catch { } }
            }

            Log.Write("[系统驱动更新策略] " + msg, true);
            RefreshWuButton();
            MessageBox.Show(this, msg, "系统驱动自动更新策略", MessageBoxButtons.OK,
                ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }

        private void ClearShaderCachesUi()
        {
            string who;
            if (_engine.IsGameRunning(out who, true))
            {
                MessageBox.Show(this, "游戏正在运行（" + who + "），请先退出游戏再清理着色器缓存。",
                    "清理着色器缓存", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            string confirm =
                "即将清理以下着色器缓存目录：\r\n" +
                "• 三角洲行动 PSOCache（DeltaForce\\Saved\\PSOCache）\r\n" +
                "• AMD 着色器缓存（DxCache / DxcCache / Dx9Cache / GLCache / OglCache / VkCache）\r\n" +
                "• Windows Direct3D 着色器缓存（D3DSCache）\r\n\r\n" +
                "清理后首次进入游戏会自动重新预热着色器，并请确保游戏运行在 DX12 模式。\r\n确定立即清理吗？";
            if (MessageBox.Show(this, confirm, "清理着色器缓存",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                return;

            int del, skip; long freed;
            string summary = DriverPatch.ClearShaderCaches(_engine.Cfg.GameDir, out del, out skip, out freed);
            MessageBox.Show(this, summary, "清理着色器缓存", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private void ShowCreditsDialog()
        {
            using (Form dlg = new Form())
            {
                dlg.SuspendLayout();
                dlg.AutoScaleMode = AutoScaleMode.None;
                dlg.Font = new Font("Microsoft YaHei UI", 9F);
                dlg.Text = "关于、使用须知与鸣谢 · XiaoXiFSR4Swap v" + AppVersion;
                dlg.ClientSize = new Size(S(600), S(524));
                dlg.FormBorderStyle = FormBorderStyle.FixedDialog;
                dlg.MaximizeBox = false;
                dlg.MinimizeBox = false;
                dlg.StartPosition = FormStartPosition.CenterParent;
                dlg.BackColor = Color.FromArgb(248, 249, 251);
                dlg.Icon = Icon;

                GroupBox gAuthor = new GroupBox();
                gAuthor.Text = "作者与开源仓库";
                gAuthor.Location = new Point(S(14), S(12));
                gAuthor.Size = new Size(S(572), S(100));
                dlg.Controls.Add(gAuthor);

                Label lAuthor = new Label();
                lAuthor.Text = "作者：" + AuthorName + "    ｜    版本：v" + AppVersion + "    ｜    开源协议：GNU GPL-3.0";
                lAuthor.Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Bold);
                lAuthor.Location = new Point(S(14), S(24));
                lAuthor.AutoSize = true;
                gAuthor.Controls.Add(lAuthor);

                Label lBili = new Label();
                lBili.Text = "B站主页：";
                lBili.Location = new Point(S(14), S(50));
                lBili.AutoSize = true;
                gAuthor.Controls.Add(lBili);

                LinkLabel lnkBili = new LinkLabel();
                lnkBili.Text = AuthorBilibiliUrl;
                lnkBili.Location = new Point(S(88), S(50));
                lnkBili.AutoSize = true;
                lnkBili.LinkClicked += delegate { OpenUrl(AuthorBilibiliUrl); };
                gAuthor.Controls.Add(lnkBili);

                Label lGit = new Label();
                lGit.Text = "GitHub：";
                lGit.Location = new Point(S(14), S(74));
                lGit.AutoSize = true;
                gAuthor.Controls.Add(lGit);

                LinkLabel lnkGit = new LinkLabel();
                lnkGit.Text = ProjectGitHubUrl;
                lnkGit.Location = new Point(S(88), S(74));
                lnkGit.AutoSize = true;
                lnkGit.LinkClicked += delegate { OpenUrl(ProjectGitHubUrl); };
                gAuthor.Controls.Add(lnkGit);

                GroupBox gGuide = new GroupBox();
                gGuide.Text = "驱动补丁首次启用前必看建议";
                gGuide.Location = new Point(S(14), S(122));
                gGuide.Size = new Size(S(572), S(160));
                dlg.Controls.Add(gGuide);

                Label lGuide = new Label();
                lGuide.Location = new Point(S(14), S(24));
                lGuide.Size = new Size(S(544), S(126));
                lGuide.ForeColor = Color.FromArgb(40, 44, 52);
                lGuide.Text =
                    "1. 强烈建议先使用 DDU（Display Driver Uninstaller）彻底卸载旧显卡驱动，再重新安装\r\n" +
                    "   最新官方 AMD 驱动（RX 6000/7000/9000 建议 Adrenalin 26.10.1+ / 26.11.2）。\r\n\r\n" +
                    "2. 点击本工具「禁止系统自动更新驱动」并关闭 AMD Adrenalin 自动更新，防止驱动被覆盖。\r\n\r\n" +
                    "3. 点击「清理着色器缓存」删除三角洲 PSOCache 与 AMD 着色器缓存，进入游戏后等待\r\n" +
                    "   着色器重新预热完成。\r\n\r\n" +
                    "4. 务必确保《三角洲行动》运行在 DX12 模式（切勿使用 -dx11 启动参数）。";
                gGuide.Controls.Add(lGuide);

                GroupBox gThanks = new GroupBox();
                gThanks.Text = "特别鸣谢（点击链接可打开开源项目主页）";
                gThanks.Location = new Point(S(14), S(292));
                gThanks.Size = new Size(S(572), S(168));
                dlg.Controls.Add(gThanks);

                Label lT1 = new Label();
                lT1.Text = "• B站：哈哈大王dy  （AMD 驱动公钥签名校验补丁原思路与特征码）";
                lT1.Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Bold);
                lT1.Location = new Point(S(14), S(26));
                lT1.AutoSize = true;
                gThanks.Controls.Add(lT1);

                LinkLabel lnk1 = new LinkLabel();
                lnk1.Text = "https://github.com/pymoni/AMD-FSR4-Patch";
                lnk1.Location = new Point(S(26), S(50));
                lnk1.AutoSize = true;
                lnk1.LinkClicked += delegate { OpenUrl("https://github.com/pymoni/AMD-FSR4-Patch"); };
                gThanks.Controls.Add(lnk1);

                Label lT2 = new Label();
                lT2.Text = "• B站：时一Five  （NovaFSR 开源方案：P3 三角洲防闪退内核修复 / SDDL / 自愈机制，GPL-3.0）";
                lT2.Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Bold);
                lT2.Location = new Point(S(14), S(84));
                lT2.AutoSize = true;
                gThanks.Controls.Add(lT2);

                LinkLabel lnk2 = new LinkLabel();
                lnk2.Text = "https://github.com/Veloursfive/NovaFSR";
                lnk2.Location = new Point(S(26), S(108));
                lnk2.AutoSize = true;
                lnk2.LinkClicked += delegate { OpenUrl("https://github.com/Veloursfive/NovaFSR"); };
                gThanks.Controls.Add(lnk2);

                Label lLic = new Label();
                lLic.Text = "本项目遵循 GNU GPL-3.0 开源协议，仅供兼容性研究与学习使用。";
                lLic.ForeColor = Color.FromArgb(110, 116, 126);
                lLic.Location = new Point(S(14), S(138));
                lLic.AutoSize = true;
                gThanks.Controls.Add(lLic);

                Button btnOk = MakeButton("我知道了", 488, 474, 98, 34, Color.FromArgb(0, 120, 212), Color.White);
                btnOk.DialogResult = DialogResult.OK;
                dlg.Controls.Add(btnOk);
                dlg.AcceptButton = btnOk;
                dlg.CancelButton = btnOk;

                dlg.ResumeLayout(false);
                dlg.PerformLayout();
                dlg.ShowDialog(this);
            }
        }

        private static void OpenUrl(string url)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(url);
                psi.UseShellExecute = true;
                Process.Start(psi);
            }
            catch { }
        }

        private void RunDriverRescueUi()
        {
            string who;
            if (_engine.IsGameRunning(out who, true))
            {
                MessageBox.Show(this, "游戏正在运行（" + who + "），请先退出游戏后再执行驱动救砖恢复。",
                    "驱动救砖 / 找回原版", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            RefreshDriverStatus();
            if (_driverInfo == null || string.IsNullOrEmpty(_driverInfo.TargetPath))
            {
                MessageBox.Show(this, "未在当前系统检测到 AMD 驱动组件 amdxcffx64.dll。",
                    "驱动救砖 / 找回原版", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            string curSigText;
            bool curSigOk = DriverWin32.VerifyAuthenticodeSignature(_driverInfo.TargetPath, out curSigText);
            if (_driverInfo.State == DriverPatchState.Original && curSigOk)
            {
                MessageBox.Show(this,
                    "当前本机驱动 amdxcffx64.dll（v" + _driverInfo.FileVersion + "）已是未修改的官方原版，且官方数字签名有效，无需救砖！",
                    "驱动状态正常", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            // 第 1 步：自动扫描双地备份 + NovaFSR 备份 + C:\AMD 官方缓存
            string srcLabel;
            string autoFound = DriverPatch.FindMatchingOriginalBackup(_driverInfo.TargetPath, null, true, out srcLabel);
            string chosenManual = null;
            string action = "rescue";

            if (!string.IsNullOrEmpty(autoFound))
            {
                DialogResult dr = MessageBox.Show(this,
                    "已自动找到与当前驱动版本（v" + _driverInfo.FileVersion + "）完全匹配且通过官方签名校验的原版文件：\r\n\r\n" +
                    "• 来源：" + srcLabel + "\r\n" +
                    "• 路径：" + autoFound + "\r\n\r\n" +
                    "点击「是」立即自动写回并恢复原始系统权限（SDDL）；\r\n" +
                    "点击「否」改为手动选择其它原版文件；\r\n" +
                    "点击「取消」退出。",
                    "驱动救砖 · 已自动找到原版",
                    MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
                if (dr == DialogResult.Cancel) return;
                if (dr == DialogResult.No)
                {
                    chosenManual = PickManualRescueFile();
                    if (string.IsNullOrEmpty(chosenManual)) return;
                }
            }
            else
            {
                DialogResult dr = MessageBox.Show(this,
                    "未在本机备份目录、NovaFSR 备份及 C:\\AMD 官方安装缓存中找到与当前驱动（v" + _driverInfo.FileVersion + "）匹配的官方原版备份。\r\n\r\n" +
                    "是否手动选择一个同版本的官方原版 amdxcffx64.dll（或 amdxcffx64.*.orig.dll）进行校验救砖？\r\n" +
                    "（若没有原版文件，也可以直接重新运行一次 AMD 官方驱动安装包覆盖安装恢复。）",
                    "驱动救砖 · 手动选择原版",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                if (dr != DialogResult.Yes) return;
                chosenManual = PickManualRescueFile();
                if (string.IsNullOrEmpty(chosenManual)) return;
            }

            string msg;
            bool ok;
            if (DriverPatch.IsAdmin())
            {
                ok = string.IsNullOrEmpty(chosenManual)
                    ? DriverPatch.Restore(null, null, false, out msg)
                    : DriverPatch.RestoreFromManualBackupFile(null, null, chosenManual, out msg);
            }
            else
            {
                string resFile = Path.Combine(Path.GetTempPath(), "xfsr4-rescue-" + Guid.NewGuid().ToString("N") + ".txt");
                try
                {
                    string extra = string.IsNullOrEmpty(chosenManual) ? "" : (" --rescue-file \"" + chosenManual + "\"");
                    ProcessStartInfo psi = new ProcessStartInfo();
                    psi.FileName = Application.ExecutablePath;
                    psi.Arguments = "--driver-patch " + action + extra + " --driver-result \"" + resFile + "\"";
                    psi.UseShellExecute = true;
                    psi.Verb = "runas";
                    psi.WindowStyle = ProcessWindowStyle.Hidden;
                    using (Process p = Process.Start(psi))
                    {
                        if (p != null) p.WaitForExit(35000);
                    }
                    if (File.Exists(resFile))
                    {
                        string text = File.ReadAllText(resFile, Encoding.UTF8).Trim();
                        ok = text.StartsWith("OK|", StringComparison.Ordinal);
                        msg = text.Length > 3 && (text.StartsWith("OK|") || text.StartsWith("ERR|"))
                            ? text.Substring(text.IndexOf('|') + 1)
                            : text;
                    }
                    else
                    {
                        ok = false;
                        msg = "提权执行未返回结果，请查看运行日志。";
                    }
                }
                catch (Win32Exception wex)
                {
                    ok = false;
                    msg = wex.NativeErrorCode == 1223 ? "已取消管理员权限授权。" : "提权启动失败：" + wex.Message;
                }
                catch (Exception ex)
                {
                    ok = false;
                    msg = "执行失败：" + ex.Message;
                }
                finally
                {
                    try { if (File.Exists(resFile)) File.Delete(resFile); } catch { }
                }
            }

            Log.Write("[驱动多级救砖] " + msg, true);
            RefreshDriverStatus();
            MessageBox.Show(this, msg, "驱动救砖 / 找回原版", MessageBoxButtons.OK,
                ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }

        private string PickManualRescueFile()
        {
            using (OpenFileDialog dlg = new OpenFileDialog())
            {
                dlg.Title = "选择与当前驱动同版本的官方原版 amdxcffx64.dll（或 .orig.dll 备份）";
                dlg.Filter = "AMD 驱动原版文件 (amdxcffx64*.dll)|amdxcffx64*.dll|所有 DLL (*.dll)|*.dll|所有文件 (*.*)|*.*";
                if (Directory.Exists(@"C:\AMD")) dlg.InitialDirectory = @"C:\AMD";
                if (dlg.ShowDialog(this) == DialogResult.OK) return dlg.FileName;
                return null;
            }
        }

        private void RunDriverPatchAction(bool apply)
        {
            string who;
            if (_engine.IsGameRunning(out who, true))
            {
                MessageBox.Show(this, "游戏正在运行（" + who + "），请先退出游戏后再操作驱动补丁。",
                    "AMD 驱动签名补丁", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            RefreshDriverStatus();
            if (_driverInfo == null || string.IsNullOrEmpty(_driverInfo.TargetPath))
            {
                MessageBox.Show(this, "未在当前系统检测到 AMD 驱动组件 amdxcffx64.dll。",
                    "AMD 驱动签名补丁", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            bool enableP3 = (_chkDriverP3 == null || _chkDriverP3.Checked);
            bool enableBootHeal = (_chkDriverBootHeal == null || _chkDriverBootHeal.Checked);

            if (apply)
            {
                if (_engine.St.Swapped)
                {
                    MessageBox.Show(this, "当前游戏 DLL 处于替换状态，请先点「立即还原」恢复原版游戏文件，再启用驱动补丁。",
                        "NovaFSR 驱动补丁", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                string p3Desc = (enableP3 && _driverInfo.CrashFix != null && _driverInfo.CrashFix.Available)
                    ? _driverInfo.CrashFix.Summary
                    : (enableP3 ? "当前驱动未匹配 P3，将仅应用 P2" : "已手动关闭");
                string confirm =
                    "即将使用 NovaFSR 方案修补本机 AMD 驱动组件（不动游戏目录）：\r\n\r\n" +
                    "• 目标文件：" + _driverInfo.TargetPath + "\r\n" +
                    "• 驱动版本：v" + _driverInfo.FileVersion + "（P2 偏移 0x" + _driverInfo.PatchOffset.ToString("X") + "）\r\n" +
                    "• 三角洲防闪退(P3)：" + p3Desc + "\r\n" +
                    "• 重启自动恢复：" + (enableBootHeal ? "开启（挂载 SYSTEM 开机自愈任务）" : "关闭") + "\r\n" +
                    "• 备份与 SDDL 位置：" + DriverPatch.DefaultBackupDir() + "\r\n\r\n" +
                    "首次启用前强烈建议：\r\n" +
                    "1. 先使用 DDU 彻底卸载旧驱动并重新安装最新 AMD 官方驱动；\r\n" +
                    "2. 先点「清理着色器缓存」删除三角洲 PSOCache 与 AMD 缓存，进游戏后重新预热；\r\n" +
                    "3. 确保游戏运行在 DX12 模式（勿使用 -dx11），并关闭系统/Adrenalin 自动更新驱动；\r\n" +
                    "4. 启用前退出游戏与 AMD Adrenalin；修改后 amdxcffx64.dll 将临时失去官方签名，游玩后请及时恢复。\r\n\r\n" +
                    "确定继续并弹出管理员权限（UAC）确认吗？";
                if (MessageBox.Show(this, confirm, "启用 NovaFSR 驱动补丁",
                        MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                    return;
            }
            else
            {
                string bHint = string.IsNullOrEmpty(_driverInfo.BackupPath)
                    ? "将自动检索本机双地备份、NovaFSR 备份及 C:\\AMD 官方缓存"
                    : _driverInfo.BackupPath;
                string confirm =
                    "即将从备份恢复原版 AMD 驱动文件与原始系统权限（SDDL）：\r\n\r\n" +
                    "• 目标文件：" + _driverInfo.TargetPath + "\r\n" +
                    "• 恢复来源：" + bHint + "\r\n\r\n" +
                    "请先关闭游戏和 AMD Adrenalin。确定继续吗？";
                if (MessageBox.Show(this, confirm, "恢复原版 AMD 驱动",
                        MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                    return;
            }

            string action = apply ? "apply" : "restore";
            string msg;
            bool ok;

            if (DriverPatch.IsAdmin())
            {
                ok = apply
                    ? DriverPatch.Apply(null, null, enableP3, enableBootHeal, out msg)
                    : DriverPatch.Restore(null, null, false, out msg);
            }
            else
            {
                string resFile = Path.Combine(Path.GetTempPath(), "xfsr4-drv-" + Guid.NewGuid().ToString("N") + ".txt");
                try
                {
                    string extra = "";
                    if (apply && !enableP3) extra += " --no-p3";
                    if (apply && !enableBootHeal) extra += " --no-boot-heal";
                    ProcessStartInfo psi = new ProcessStartInfo();
                    psi.FileName = Application.ExecutablePath;
                    psi.Arguments = "--driver-patch " + action + extra + " --driver-result \"" + resFile + "\"";
                    psi.UseShellExecute = true;
                    psi.Verb = "runas";
                    psi.WindowStyle = ProcessWindowStyle.Hidden;
                    using (Process p = Process.Start(psi))
                    {
                        if (p != null) p.WaitForExit(35000);
                    }
                    if (File.Exists(resFile))
                    {
                        string text = File.ReadAllText(resFile, Encoding.UTF8).Trim();
                        ok = text.StartsWith("OK|", StringComparison.Ordinal);
                        msg = text.Length > 3 && (text.StartsWith("OK|") || text.StartsWith("ERR|"))
                            ? text.Substring(text.IndexOf('|') + 1)
                            : text;
                    }
                    else
                    {
                        ok = false;
                        msg = "提权执行未返回结果，请查看运行日志。";
                    }
                }
                catch (Win32Exception wex)
                {
                    ok = false;
                    msg = wex.NativeErrorCode == 1223 ? "已取消管理员权限授权。" : "提权启动失败：" + wex.Message;
                }
                catch (Exception ex)
                {
                    ok = false;
                    msg = "执行失败：" + ex.Message;
                }
                finally
                {
                    try { if (File.Exists(resFile)) File.Delete(resFile); } catch { }
                }
            }

            Log.Write((apply ? "[NovaFSR 驱动补丁启用] " : "[NovaFSR 原版驱动恢复] ") + msg, true);
            RefreshDriverStatus();
            if (ok && apply && _coordinator.Running)
            {
                _coordinator.Stop();
                UpdateStateText("待命（已启用 NovaFSR 驱动补丁）");
                Log.Write("已自动停止方案①的 DLL 替换监视（驱动补丁生效期间无需再替换游戏文件）", true);
            }
            MessageBox.Show(this, msg, "NovaFSR 驱动补丁", MessageBoxButtons.OK,
                ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }

        // 只监视、不自己启动游戏：游戏必须由 WeGame / 启动器拉起
        private void StartWatch()
        {
            if (!ValidateInputs()) return;
            if (_driverInfo != null && (_driverInfo.State == DriverPatchState.Patched || _driverInfo.State == DriverPatchState.PatchedNoBackup))
                Log.Write("提示：当前已安装 AMD 驱动补丁，一般无需再同时使用 DLL 替换监视", true);
            string err;
            if (!_engine.EnsureStage(out err)) Log.Write("预置提醒：" + err);
            _coordinator.Start(TimeSpan.Zero);
            Log.Write("监视中：现在去 WeGame 点「开始游戏」，检测到进程就替换", true);
            UpdateStateText("监视中（请从 WeGame 启动游戏）");
            RefreshInfo();
        }

        // 提前把 FSR4 放进去，然后等玩家自己从启动器启动；退出后照常还原
        private void ArmNow()
        {
            if (!ValidateInputs()) return;
            string who;
            if (_engine.IsGameRunning(out who))
            {
                MessageBox.Show(this, "游戏已经在运行（" + who + "）。\r\n请先退出游戏，再进行替换。", "XiaoXiFSR4Swap");
                return;
            }
            string err;
            if (!_engine.SwapIn(out err))
            {
                MessageBox.Show(this, "替换失败：\r\n" + err, "XiaoXiFSR4Swap", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                RefreshInfo();
                return;
            }
            Log.Write("已提前替换，现在去 WeGame 启动游戏即可；游戏退出后自动还原", true);
            _coordinator.Start(TimeSpan.FromMinutes(30));
            UpdateStateText("已替换（等待游戏启动）");
            RefreshInfo();
        }

        private void StopWatch()
        {
            string who;
            bool running = _engine.IsGameRunning(out who, true);
            if (_engine.St.Swapped && running)
            {
                MessageBox.Show(this, "游戏仍在运行（" + who + "）。\r\n若现在停止监视，退出游戏后不会自动还原。\r\n建议等游戏退出后再停止。",
                    "XiaoXiFSR4Swap", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            _coordinator.Stop();
            if (_engine.St.Swapped && !_engine.IsGameRunning(out who, true))
            {
                string err;
                if (_engine.SwapOut(out err)) Log.Write("已顺带还原", true);
            }
            RefreshInfo();
            UpdateStateText("待命");
        }

        private void RestoreNow()
        {
            string who;
            if (_engine.IsGameRunning(out who, true))
            {
                MessageBox.Show(this, "游戏正在运行（" + who + "），运行中不还原。\r\n退出游戏后会自动还原，或退出后再点这个按钮。",
                    "XiaoXiFSR4Swap", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            string err;
            if (_engine.SwapOut(out err)) UpdateStateText("已还原");
            else MessageBox.Show(this, "还原失败：\r\n" + err, "XiaoXiFSR4Swap", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            RefreshInfo();
        }

        private void OnLog(object sender, LogEventArgs e)
        {
            AppendLog(e.Line, e.Important);
        }

        private void AppendLog(string line, bool important)
        {
            if (_rtb == null || _rtb.IsDisposed) return;
            if (_rtb.InvokeRequired)
            {
                try { _rtb.BeginInvoke(new Action<string, bool>(AppendLog), new object[] { line, important }); }
                catch { }
                return;
            }
            if (_rtb.Lines.Length > 800)
            {
                string[] lines = _rtb.Lines;
                StringBuilder sb = new StringBuilder();
                for (int i = lines.Length - 400; i < lines.Length; i++) sb.AppendLine(lines[i]);
                _rtb.Text = sb.ToString();
            }
            _rtb.SelectionStart = _rtb.TextLength;
            _rtb.SelectionColor = important ? Color.FromArgb(0, 84, 148) : Color.FromArgb(64, 68, 74);
            _rtb.AppendText(line + Environment.NewLine);
            _rtb.SelectionStart = _rtb.TextLength;
            _rtb.ScrollToCaret();
        }

        private void RefreshInfo()
        {
            try { _lblInfo.Text = _engine.Describe(); }
            catch (Exception ex) { _lblInfo.Text = "读取失败：" + ex.Message; }
            RefreshStats();
        }

        private void RefreshStats()
        {
            _lblStats.Text = string.Format("替换 {0} 次 · 还原 {1} 次 · 上次替换 {2} ms · 暂存 {3}",
                _engine.St.SwapCount, _engine.St.RestoreCount, _engine.St.LastSwapMs,
                string.IsNullOrEmpty(_engine.Cfg.SourceDll) ? "-" : Path.GetFileName(Path.GetDirectoryName(_engine.Cfg.SourceDll)));
            string who;
            if (_engine.IsGameRunning(out who)) _lblState.Text = "游戏中 · " + (_engine.St.Swapped ? "FSR4 已生效" : "原始文件");
        }

        private void UpdateStateText(string text)
        {
            if (InvokeRequired)
            {
                try { BeginInvoke(new Action<string>(UpdateStateText), new object[] { text }); }
                catch { }
                return;
            }
            _lblState.Text = text;
            if (_tray != null)
            {
                string tip = "XiaoXiFSR4Swap · " + text;
                if (tip.Length > 62) tip = tip.Substring(0, 62);
                _tray.Text = tip;
            }
        }

        private void ShowFromTray()
        {
            Show();
            WindowState = FormWindowState.Normal;
            Activate();
            RefreshInfo();
        }

        private void CleanupOnExit()
        {
            _coordinator.Dispose();
            if (_tray != null) { _tray.Visible = false; _tray.Dispose(); _tray = null; }
            if (_timer != null) { _timer.Stop(); _timer.Dispose(); _timer = null; }
        }

        private void OnFormClosing(object sender, FormClosingEventArgs e)
        {
            if (_exiting) { CleanupOnExit(); return; }
            if (_closingRestore) { e.Cancel = true; return; }

            string who;
            bool running = _engine.IsGameRunning(out who, true);

            if (_engine.St.Swapped)
            {
                if (running)
                {
                    e.Cancel = true;
                    Hide();
                    _tray.ShowBalloonTip(3000, "XiaoXiFSR4Swap",
                        "游戏仍在运行，已最小化到托盘；游戏退出后会自动还原。", ToolTipIcon.Info);
                    return;
                }
                bool systemShutdown = (e.CloseReason == CloseReason.WindowsShutDown ||
                                       e.CloseReason == CloseReason.TaskManagerClosing);
                e.Cancel = true;
                _closingRestore = true;
                UpdateStateText("退出前还原中…");
                Log.Write("退出前停止监视并还原…", true);
                Thread t = new Thread(delegate()
                {
                    _coordinator.Stop();
                    string err;
                    bool ok = _engine.SwapOut(out err);
                    try
                    {
                        BeginInvoke(new Action(delegate()
                        {
                            _closingRestore = false;
                            if (ok || systemShutdown)
                            {
                                if (!ok) Log.Write("系统关闭前还原未完成：" + err, true);
                                _exiting = true;
                                Close();
                                return;
                            }
                            Log.Write("退出前还原失败：" + err, true);
                            RefreshInfo();
                            UpdateStateText("还原失败");
                            DialogResult dr = MessageBox.Show(this,
                                "退出前自动还原失败：\r\n" + err + "\r\n\r\n仍要强制退出吗？（下次启动软件时会自动恢复）",
                                "XiaoXiFSR4Swap", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                            if (dr == DialogResult.Yes)
                            {
                                _exiting = true;
                                Close();
                            }
                        }));
                    }
                    catch { _closingRestore = false; }
                });
                t.IsBackground = true;
                t.Start();
                return;
            }

            CleanupOnExit();
        }
    }

    // ───────────────────────── CLI ─────────────────────────
    internal static class Cli
    {
        public static void Attach()
        {
            try
            {
                if (Native.AttachConsole(Native.ATTACH_PARENT_PROCESS))
                {
                    // 用系统 ANSI 编码（简中为 GBK）写，控制台与管道都能正确显示中文
                    StreamWriter o = new StreamWriter(Console.OpenStandardOutput(), Encoding.Default);
                    o.AutoFlush = true;
                    Console.SetOut(o);
                }
            }
            catch { }
        }

        public static int Run(Engine engine, string[] args)
        {
            Attach();
            bool swap = false, restore = false, watch = false, arm = false, status = false, help = false;
            bool driverEnableP3 = true, driverEnableBootHeal = true, clearCache = false;
            string driverPatchAction = null, wuDriverAction = null, driverTarget = null, driverBackup = null, driverResult = null, rescueFile = null;

            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i].ToLowerInvariant();
                if (a == "--swap") swap = true;
                else if (a == "--restore") restore = true;
                else if (a == "--watch") watch = true;
                else if (a == "--launch")
                {
                    arm = true;
                    Console.WriteLine("提示：本工具不再启动游戏，游戏必须由 WeGame 启动；--launch 现在等价于 --arm");
                }
                else if (a == "--status") status = true;
                else if (a == "--help" || a == "-h" || a == "/?") help = true;
                else if (a == "--no-p3") driverEnableP3 = false;
                else if (a == "--no-boot-heal") driverEnableBootHeal = false;
                else if (a == "--clear-cache") clearCache = true;
                else if (a == "--wu-driver" && i + 1 < args.Length) wuDriverAction = args[++i].ToLowerInvariant();
                else if (a == "--driver-patch" && i + 1 < args.Length) driverPatchAction = args[++i].ToLowerInvariant();
                else if (a == "--driver-target" && i + 1 < args.Length) driverTarget = args[++i];
                else if (a == "--driver-backup" && i + 1 < args.Length) driverBackup = args[++i];
                else if (a == "--driver-result" && i + 1 < args.Length) driverResult = args[++i];
                else if (a == "--rescue-file" && i + 1 < args.Length) rescueFile = args[++i];
                else if (a == "--gamedir" && i + 1 < args.Length) engine.Cfg.GameDir = args[++i];
                else if (a == "--source" && i + 1 < args.Length) engine.Cfg.SourceDll = args[++i];
                else if (a == "--variant" && i + 1 < args.Length)
                {
                    string want = args[++i];
                    foreach (Variant v in engine.Cfg.Variants)
                        if (string.Equals(v.Name, want, StringComparison.OrdinalIgnoreCase)) engine.Cfg.SourceDll = v.Path;
                }
                else if (a == "--stage" && i + 1 < args.Length) engine.Cfg.StageDir = args[++i];
            }

            if (help || args.Length == 0)
            {
                Console.WriteLine("XiaoXiFSR4Swap —— 三角洲 FSR4 工具（RX 9000 4.1.1 替换 + NovaFSR 驱动补丁）");
                Console.WriteLine("  --status                                    显示当前状态");
                Console.WriteLine("  --swap                                      立即替换（游戏未运行时）");
                Console.WriteLine("  --restore                                   立即还原");
                Console.WriteLine("  --watch                                     监视模式：WeGame 启动游戏自动替换、退出自动还原");
                Console.WriteLine("  --arm                                       提前替换，游戏退出后自动还原");
                Console.WriteLine("  --driver-patch status|apply|restore|recover|rescue 查看/启用/恢复/自愈/多级救砖 NovaFSR 驱动补丁");
                Console.WriteLine("  --rescue-file <文件>                        配合 --driver-patch rescue 指定官方原版 amdxcffx64.dll");
                Console.WriteLine("  --no-p3 / --no-boot-heal                    启用驱动补丁时跳过 P3 防闪退或开机自愈任务");
                Console.WriteLine("  --wu-driver status|block|restore            查看 / 禁止 / 恢复 Windows 自动更新显卡驱动");
                Console.WriteLine("  --clear-cache                               清理三角洲 PSOCache 与 AMD 着色器缓存");
                Console.WriteLine("  --gamedir <目录>                            指定三角洲游戏目录");
                Console.WriteLine("  --source <文件>                             指定 FSR 4.1.1 的 amd_fidelityfx_upscaler_dx12.dll");
                Console.WriteLine("  --variant <名称>                            按配置里的变体名选择");
                Console.WriteLine("  --stage <目录>                              指定同卷暂存目录");
                return 0;
            }

            if (!string.IsNullOrEmpty(wuDriverAction))
            {
                bool ok; string msg;
                if (wuDriverAction == "status")
                {
                    bool blocked = DriverPatch.IsWuDriverBlocked();
                    ok = true;
                    msg = blocked ? "已禁止 Windows 自动更新显卡驱动" : "当前允许 Windows 自动更新显卡驱动";
                }
                else if (wuDriverAction == "block") ok = DriverPatch.SetWuDriverBlocked(true, out msg);
                else if (wuDriverAction == "restore") ok = DriverPatch.SetWuDriverBlocked(false, out msg);
                else { ok = false; msg = "未知参数：" + wuDriverAction + "（支持 status / block / restore）"; }
                Console.WriteLine(msg);
                if (!string.IsNullOrEmpty(driverResult))
                {
                    try { File.WriteAllText(driverResult, (ok ? "OK|" : "ERR|") + msg, new UTF8Encoding(true)); }
                    catch { }
                }
                return ok ? 0 : 2;
            }

            if (clearCache)
            {
                int del, skip; long freed;
                Console.WriteLine(DriverPatch.ClearShaderCaches(engine.Cfg.GameDir, out del, out skip, out freed));
                return 0;
            }

            if (!string.IsNullOrEmpty(driverPatchAction))
            {
                bool ok;
                string msg;
                if (driverPatchAction == "status")
                {
                    DriverPatchInfo di = DriverPatch.Inspect(driverTarget, driverBackup);
                    msg = (di.TargetPath ?? "(未找到)") + " | " + di.StateText;
                    ok = (di.State != DriverPatchState.NotFound && di.State != DriverPatchState.Unsupported);
                }
                else if (driverPatchAction == "apply")
                {
                    ok = DriverPatch.Apply(driverTarget, driverBackup, driverEnableP3, driverEnableBootHeal, out msg);
                }
                else if (driverPatchAction == "restore")
                {
                    ok = DriverPatch.Restore(driverTarget, driverBackup, false, out msg);
                }
                else if (driverPatchAction == "recover")
                {
                    ok = DriverPatch.Restore(driverTarget, driverBackup, true, out msg);
                }
                else if (driverPatchAction == "rescue")
                {
                    ok = string.IsNullOrEmpty(rescueFile)
                        ? DriverPatch.Restore(driverTarget, driverBackup, false, out msg)
                        : DriverPatch.RestoreFromManualBackupFile(driverTarget, driverBackup, rescueFile, out msg);
                }
                else
                {
                    ok = false;
                    msg = "未知驱动补丁动作：" + driverPatchAction + "（支持 status / apply / restore / recover / rescue）";
                }
                Console.WriteLine(msg);
                if (!string.IsNullOrEmpty(driverResult))
                {
                    try { File.WriteAllText(driverResult, (ok ? "OK|" : "ERR|") + msg, new UTF8Encoding(true)); }
                    catch { }
                }
                return ok ? 0 : 2;
            }

            engine.Recover();

            if (status)
            {
                Console.WriteLine(engine.Describe());
                Console.WriteLine("shipped: " + (engine.St.Swapped ? "yes" : "no") + "  baseline=" + (engine.St.OriginalSha256 ?? "-"));
                return 0;
            }

            if (restore)
            {
                string err;
                bool ok = engine.SwapOut(out err);
                Console.WriteLine(ok ? "已还原" : "还原失败：" + err);
                return ok ? 0 : 2;
            }

            if (swap)
            {
                string err;
                bool ok = engine.SwapIn(out err);
                Console.WriteLine(ok ? "已替换（用时 " + engine.St.LastSwapMs + " ms）" : "替换失败：" + err);
                return ok ? 0 : 2;
            }

            if (arm)
            {
                string who;
                if (engine.IsGameRunning(out who)) { Console.WriteLine("游戏已在运行：" + who); return 3; }
                string err;
                if (!engine.SwapIn(out err)) { Console.WriteLine("替换失败：" + err); return 2; }
                Console.WriteLine("已替换，现在从 WeGame 启动游戏；游戏退出后自动还原（Ctrl+C 结束）");
                Coordinator c = new Coordinator(engine);
                c.Start(TimeSpan.FromMinutes(30));
                while (true)
                {
                    Thread.Sleep(1000);
                    if (!engine.St.Swapped && !engine.IsGameRunning(out who)) break;
                }
                return 0;
            }

            if (watch)
            {
                Console.WriteLine("监视中…（现在去 WeGame 启动游戏；Ctrl+C 结束）");
                Coordinator c = new Coordinator(engine);
                c.Start(TimeSpan.Zero);
                while (true) Thread.Sleep(1000);
            }

            return 0;
        }
    }

    // ───────────────────────── 入口 ─────────────────────────
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            string exeDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
            Log.Dir = Path.Combine(exeDir, "logs");
            Log.Write("启动 pid=" + Process.GetCurrentProcess().Id + " user=" + System.Security.Principal.WindowsIdentity.GetCurrent().Name + " cwd=" + Environment.CurrentDirectory);

            Config cfg = Config.Load(Path.Combine(exeDir, "config.json"));
            AppState st = AppState.Load(Path.Combine(exeDir, "state.json"));
            Engine engine = new Engine(cfg, st, exeDir);

            if (args.Length > 0)
            {
                bool autoStart = false;
                foreach (string a in args)
                    if (string.Equals(a, "--autostart", StringComparison.OrdinalIgnoreCase)) autoStart = true;

                if (autoStart)
                {
                    MainForm hidden = new MainForm(engine);
                    hidden.StartHidden = true;
                    Application.Run(hidden);
                    return 0;
                }
                return Cli.Run(engine, args);
            }

            Application.Run(new MainForm(engine));
            return 0;
        }
    }
}
