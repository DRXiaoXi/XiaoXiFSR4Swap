// XiaoXiFSR4Swap 安装程序（自带卸载器）
// 单文件 C#（.NET Framework 4.x / WinForms），用 4.0.30319 的 csc 编译，保持 C# 5 语法。
// 内嵌资源：AppPayload = XiaoXiFSR4Swap.exe，Readme = README.md
// 支持：图形安装 / 静默安装 (/S 或 /quiet) / 卸载 (/uninstall, 静默 /quiet) / 自定义目录 (/D=路径)

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("XiaoXiFSR4Swap 安装程序")]
[assembly: AssemblyDescription("三角洲行动 FSR4 工具 安装/卸载程序")]
[assembly: AssemblyProduct("XiaoXiFSR4Swap")]
[assembly: AssemblyCompany("逐梦之子-晓夕")]
[assembly: AssemblyVersion("1.4.0.0")]
[assembly: AssemblyFileVersion("1.4.0.0")]

namespace XiaoXiFSR4SwapSetup
{
    internal static class Consts
    {
        public const string AppName = "XiaoXiFSR4Swap";
        public const string Version = "1.4.0";
        public const string Publisher = "逐梦之子-晓夕";
        public const string AuthorBilibiliUrl = "https://space.bilibili.com/630440925";
        public const string ProjectGitHubUrl = "https://github.com/DRXiaoXi/XiaoXiFSR4Swap";
        public const string AppExe = "XiaoXiFSR4Swap.exe";
        public const string UninstallExe = "uninstall.exe";
        public const string UninstallKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\XiaoXiFSR4Swap";
        public const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        public const string RunValue = "XiaoXiFSR4Swap";
        public const string FsrFile = "amd_fidelityfx_upscaler_dx12.dll";
        public const string FsrSignedName = "4.1.1 官方签名 (RX 9000 专用)";
    }

    internal static class Paths
    {
        public static string DefaultDir()
        {
            if (Directory.Exists(@"D:\"))
                return @"D:\Tools\XiaoXiFSR4Swap";
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                @"Programs\XiaoXiFSR4Swap");
        }

        public static string DesktopLnk()
        {
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Consts.AppName + ".lnk");
        }

        public static string StartMenuLnk()
        {
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs),
                Consts.AppName + ".lnk");
        }
    }

    internal static class Shortcuts
    {
        public static void Create(string lnkPath, string target, string workDir, string desc)
        {
            object shell = null;
            object lnk = null;
            try
            {
                shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
                lnk = shell.GetType().InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell,
                    new object[] { lnkPath });
                Type t = lnk.GetType();
                t.InvokeMember("TargetPath", BindingFlags.SetProperty, null, lnk, new object[] { target });
                t.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, lnk, new object[] { workDir });
                t.InvokeMember("Description", BindingFlags.SetProperty, null, lnk, new object[] { desc });
                t.InvokeMember("IconLocation", BindingFlags.SetProperty, null, lnk, new object[] { target + ",0" });
                t.InvokeMember("Save", BindingFlags.InvokeMethod, null, lnk, new object[0]);
            }
            finally
            {
                if (lnk != null) { try { System.Runtime.InteropServices.Marshal.ReleaseComObject(lnk); } catch { } }
                if (shell != null) { try { System.Runtime.InteropServices.Marshal.ReleaseComObject(shell); } catch { } }
            }
        }

        public static void Delete(string lnkPath)
        {
            try { if (File.Exists(lnkPath)) File.Delete(lnkPath); } catch { }
        }
    }

    internal static class Installer
    {
        public static byte[] Payload(string name)
        {
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
            {
                if (s == null) throw new Exception("安装包损坏：缺少内嵌资源 " + name);
                using (MemoryStream ms = new MemoryStream())
                {
                    byte[] buf = new byte[81920];
                    int n;
                    while ((n = s.Read(buf, 0, buf.Length)) > 0) ms.Write(buf, 0, n);
                    return ms.ToArray();
                }
            }
        }

        private static void StopRunningApp()
        {
            int selfId = Process.GetCurrentProcess().Id;
            foreach (Process p in Process.GetProcessesByName(Consts.AppName))
            {
                try
                {
                    if (p.Id == selfId) continue;
                    try { p.CloseMainWindow(); } catch { }
                    if (!p.WaitForExit(1500))
                    {
                        p.Kill();
                        p.WaitForExit(4000);
                    }
                }
                catch { }
                finally { try { p.Dispose(); } catch { } }
            }
            System.Threading.Thread.Sleep(200);
        }

        private static void WriteFileSafe(string path, byte[] data)
        {
            Exception last = null;
            for (int i = 0; i < 10; i++)
            {
                try
                {
                    if (File.Exists(path))
                    {
                        FileAttributes attr = File.GetAttributes(path);
                        if ((attr & FileAttributes.ReadOnly) != 0)
                            File.SetAttributes(path, attr & ~FileAttributes.ReadOnly);
                    }
                    File.WriteAllBytes(path, data);
                    return;
                }
                catch (Exception ex)
                {
                    last = ex;
                    System.Threading.Thread.Sleep(200);
                }
            }
            // 若旧 exe 仍短暂被占用，尝试先改名移走再写入
            try
            {
                if (File.Exists(path))
                {
                    string old = path + ".old";
                    try { if (File.Exists(old)) File.Delete(old); } catch { }
                    File.Move(path, old);
                    File.WriteAllBytes(path, data);
                    try { File.Delete(old); } catch { }
                    return;
                }
            }
            catch { }
            throw last;
        }

        public static void DoInstall(string dir, bool desktopLnk, bool startMenuLnk, bool autoStart,
            bool fsrSigned, System.Collections.Generic.List<string> customFsr,
            Action<string> progress, out string error)
        {
            error = null;
            try
            {
                progress("检查并停止运行中的旧版本…");
                StopRunningApp();

                progress("创建安装目录…");
                Directory.CreateDirectory(dir);

                progress("写入 XiaoXiFSR4Swap.exe…");
                byte[] app = Payload("AppPayload");
                WriteFileSafe(Path.Combine(dir, Consts.AppExe), app);

                progress("写入说明文档…");
                try
                {
                    byte[] readme = Payload("Readme");
                    File.WriteAllBytes(Path.Combine(dir, "README.md"), readme);
                }
                catch { }

                long fsrBytes = 0;
                string fsrRoot = Path.Combine(dir, "fsr");
                Directory.CreateDirectory(fsrRoot);

                // 仅释放 RX 9000 专用的 AMD 官方签名 FSR 4.1.1
                if (fsrSigned)
                {
                    progress("释放 FSR 4.1.1 官方签名版（RX 9000 专用，27 MB）…");
                    string d = Path.Combine(fsrRoot, Consts.FsrSignedName);
                    Directory.CreateDirectory(d);
                    byte[] data = Payload("FsrSigned");
                    File.WriteAllBytes(Path.Combine(d, Consts.FsrFile), data);
                    fsrBytes += data.Length;
                }

                if (customFsr != null && customFsr.Count > 0)
                {
                    for (int i = 0; i < customFsr.Count; i++)
                    {
                        string src = customFsr[i];
                        if (!File.Exists(src)) continue;
                        progress("复制自定义 FSR 文件：" + Path.GetFileName(Path.GetDirectoryName(src)) + "…");
                        string name = Path.GetFileName(Path.GetDirectoryName(src));
                        if (string.IsNullOrEmpty(name)) name = "自定义 " + (i + 1);
                        if (name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) name = "自定义 " + (i + 1);
                        string d = Path.Combine(fsrRoot, name);
                        if (Directory.Exists(d) && File.Exists(Path.Combine(d, Consts.FsrFile))) d = d + " (" + (i + 1) + ")";
                        Directory.CreateDirectory(d);
                        File.Copy(src, Path.Combine(d, Consts.FsrFile), true);
                        fsrBytes += new FileInfo(src).Length;
                    }
                }

                progress("安装卸载程序…");
                string self = Application.ExecutablePath;
                string target = Path.Combine(dir, Consts.UninstallExe);
                if (!string.Equals(self, target, StringComparison.OrdinalIgnoreCase))
                    File.Copy(self, target, true);

                progress("注册卸载信息…");
                using (RegistryKey k = Registry.CurrentUser.CreateSubKey(Consts.UninstallKey))
                {
                    if (k != null)
                    {
                        string appPath = Path.Combine(dir, Consts.AppExe);
                        k.SetValue("DisplayName", Consts.AppName);
                        k.SetValue("DisplayIcon", appPath);
                        k.SetValue("DisplayVersion", Consts.Version);
                        k.SetValue("Publisher", Consts.Publisher);
                        k.SetValue("URLInfoAbout", Consts.ProjectGitHubUrl);
                        k.SetValue("InstallLocation", dir);
                        k.SetValue("UninstallString", "\"" + target + "\"");
                        k.SetValue("QuietUninstallString", "\"" + target + "\" /quiet");
                        k.SetValue("NoModify", 1, RegistryValueKind.DWord);
                        k.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                        k.SetValue("EstimatedSize", (int)((app.Length + fsrBytes) / 1024) + 2, RegistryValueKind.DWord);
                    }
                }

                if (desktopLnk)
                {
                    progress("创建桌面快捷方式…");
                    Shortcuts.Create(Paths.DesktopLnk(), Path.Combine(dir, Consts.AppExe), dir, "三角洲行动 FSR4 INT8 替换器");
                }
                if (startMenuLnk)
                {
                    progress("创建开始菜单项…");
                    Shortcuts.Create(Paths.StartMenuLnk(), Path.Combine(dir, Consts.AppExe), dir, "三角洲行动 FSR4 INT8 替换器");
                    Shortcuts.Create(Path.Combine(Path.GetDirectoryName(Paths.StartMenuLnk()), Consts.AppName + " 卸载.lnk"),
                        target, dir, "卸载 " + Consts.AppName);
                }

                using (RegistryKey run = Registry.CurrentUser.OpenSubKey(Consts.RunKey, true))
                {
                    if (run != null)
                    {
                        if (autoStart)
                            run.SetValue(Consts.RunValue, "\"" + Path.Combine(dir, Consts.AppExe) + "\" --autostart");
                        else
                            run.DeleteValue(Consts.RunValue, false);
                    }
                }

                progress("完成");
                return;
            }
            catch (UnauthorizedAccessException ex)
            {
                error = ex.Message + "\r\n\r\n常见原因：\r\n" +
                        "1) 安装包位于受沙箱/安全软件保护的目录（如 deepseek-harness\\default-workspace），请先复制到桌面或 D 盘普通目录再运行；\r\n" +
                        "2) 旧版 XiaoXiFSR4Swap.exe 正以更高权限运行，请先手动退出后再安装。";
            }
            catch (Exception ex)
            {
                error = ex.Message;
            }
        }

        public static void DoUninstall(string dir, Action<string> progress, out string error)
        {
            error = null;
            try
            {
                string appPath = Path.Combine(dir, Consts.AppExe);

                progress("停止正在运行的程序…");
                foreach (Process p in Process.GetProcessesByName(Consts.AppName))
                {
                    try { p.Kill(); p.WaitForExit(3000); } catch { }
                }

                if (File.Exists(appPath))
                {
                    progress("还原游戏原始文件（如果有替换）…");
                    try
                    {
                        ProcessStartInfo psi = new ProcessStartInfo();
                        psi.FileName = appPath;
                        psi.Arguments = "--restore";
                        psi.WorkingDirectory = dir;
                        psi.UseShellExecute = false;
                        psi.CreateNoWindow = true;
                        Process rp = Process.Start(psi);
                        if (rp != null) rp.WaitForExit(20000);
                    }
                    catch { }

                    // 若曾安装过 AMD 驱动签名补丁，卸载前尝试按需提权还原（用户取消 UAC 时保留备份目录不删）
                    string drvMeta = Path.Combine(
                        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                        "XiaoXiFSR4Swap", "driver-patch", "last-patch.json");
                    if (File.Exists(drvMeta))
                    {
                        progress("恢复 AMD 驱动补丁（需管理员确认）…");
                        try
                        {
                            ProcessStartInfo dpsi = new ProcessStartInfo();
                            dpsi.FileName = appPath;
                            dpsi.Arguments = "--driver-patch restore";
                            dpsi.WorkingDirectory = dir;
                            dpsi.UseShellExecute = true;
                            dpsi.Verb = "runas";
                            dpsi.WindowStyle = ProcessWindowStyle.Hidden;
                            Process dp = Process.Start(dpsi);
                            if (dp != null) dp.WaitForExit(30000);
                        }
                        catch { }
                    }
                }

                progress("删除快捷方式与注册表…");
                Shortcuts.Delete(Paths.DesktopLnk());
                Shortcuts.Delete(Paths.StartMenuLnk());
                Shortcuts.Delete(Path.Combine(Path.GetDirectoryName(Paths.StartMenuLnk()), Consts.AppName + " 卸载.lnk"));
                try { Registry.CurrentUser.DeleteSubKeyTree(Consts.UninstallKey, false); } catch { }
                try
                {
                    using (RegistryKey run = Registry.CurrentUser.OpenSubKey(Consts.RunKey, true))
                        if (run != null) run.DeleteValue(Consts.RunValue, false);
                }
                catch { }

                progress("删除程序文件…");
                string[] keep = { Consts.UninstallExe };
                foreach (string f in Directory.GetFiles(dir))
                {
                    string name = Path.GetFileName(f);
                    bool skip = false;
                    foreach (string k in keep) if (string.Equals(name, k, StringComparison.OrdinalIgnoreCase)) skip = true;
                    if (skip) continue;
                    try { File.SetAttributes(f, FileAttributes.Normal); File.Delete(f); } catch { }
                }
                foreach (string d in Directory.GetDirectories(dir))
                {
                    try { Directory.Delete(d, true); } catch { }
                }

                progress("完成");
                ScheduleSelfDelete(dir);
            }
            catch (UnauthorizedAccessException ex)
            {
                error = ex.Message + "\r\n\r\n常见原因：\r\n" +
                        "1) 安装包位于受沙箱/安全软件保护的目录（如 deepseek-harness\\default-workspace），请先复制到桌面或 D 盘普通目录再运行；\r\n" +
                        "2) 旧版 XiaoXiFSR4Swap.exe 正以更高权限运行，请先手动退出后再安装。";
            }
            catch (Exception ex)
            {
                error = ex.Message;
            }
        }

        private static void ScheduleSelfDelete(string dir)
        {
            try
            {
                string cmd = Path.Combine(Path.GetTempPath(), "xfsr4-uninstall-" + Guid.NewGuid().ToString("N") + ".cmd");
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("@echo off");
                sb.AppendLine("timeout /t 2 /nobreak >nul");
                sb.AppendLine("del /f /q \"" + Path.Combine(dir, Consts.UninstallExe) + "\" >nul 2>nul");
                sb.AppendLine("rmdir /s /q \"" + dir + "\" >nul 2>nul");
                sb.AppendLine("del /f /q \"%~f0\" >nul 2>nul");
                File.WriteAllText(cmd, sb.ToString(), Encoding.Default);
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = "cmd.exe";
                psi.Arguments = "/c \"" + cmd + "\"";
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                Process.Start(psi);
            }
            catch { }
        }
    }

    internal sealed class SetupForm : Form
    {
        private TextBox _txtDir;
        private CheckBox _chkDesktop;
        private CheckBox _chkStartMenu;
        private CheckBox _chkAutoStart;
        private CheckBox _chkRun;
        private CheckBox _chkSigned411;
        private Label _lblCustom;
        private readonly List<string> _customFsr = new List<string>();
        private Label _lblStatus;
        private ProgressBar _bar;
        private Button _btnInstall;
        private Button _btnClose;
        private bool _done;
        private string _installDir;
        private float _dpi = 1.0F;

        public SetupForm()
        {
            BuildUi();
        }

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

        private static Icon LoadIcon(int size)
        {
            try
            {
                Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("SetupIcon");
                if (s != null) return size > 0 ? new Icon(s, size, size) : new Icon(s);
            }
            catch { }
            return SystemIcons.Application;
        }

        private void BuildUi()
        {
            SuspendLayout();
            AutoScaleMode = AutoScaleMode.None;
            Font = new Font("Microsoft YaHei UI", 9F);
            _dpi = DetectDpiScale(Font);

            Text = Consts.AppName + " 安装程序";
            ClientSize = new Size(S(610), S(430));
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.FromArgb(248, 249, 251);
            Icon = LoadIcon(0);

            Panel header = new Panel();
            header.Location = new Point(0, 0);
            header.Size = new Size(S(610), S(78));
            header.BackColor = Color.White;
            Controls.Add(header);

            int iconPx = Math.Min(256, Math.Max(48, S(48)));
            PictureBox logo = new PictureBox();
            logo.Location = new Point(S(16), S(15));
            logo.Size = new Size(S(48), S(48));
            logo.SizeMode = PictureBoxSizeMode.Zoom;
            logo.Image = new Bitmap(iconPx, iconPx);
            using (Graphics g = Graphics.FromImage(logo.Image)) { g.DrawIcon(LoadIcon(iconPx), new Rectangle(0, 0, iconPx, iconPx)); }
            header.Controls.Add(logo);

            Label title = new Label();
            title.Text = Consts.AppName + " 安装程序";
            title.Font = new Font("Microsoft YaHei UI", 13F, FontStyle.Bold);
            title.Location = new Point(S(76), S(12));
            title.AutoSize = true;
            header.Controls.Add(title);

            Label sub = new Label();
            sub.Text = "三角洲 FSR4 工具 · v" + Consts.Version + " · 作者：" + Consts.Publisher;
            sub.ForeColor = Color.FromArgb(110, 116, 126);
            sub.Location = new Point(S(78), S(44));
            sub.AutoSize = true;
            header.Controls.Add(sub);

            Label lDir = new Label();
            lDir.Text = "安装位置";
            lDir.Location = new Point(S(16), S(96));
            lDir.AutoSize = true;
            Controls.Add(lDir);

            _txtDir = new TextBox();
            _txtDir.Location = new Point(S(92), S(92));
            _txtDir.Size = new Size(S(416), S(25));
            _txtDir.Text = Paths.DefaultDir();
            Controls.Add(_txtDir);

            Button browse = new Button();
            browse.Text = "浏览…";
            browse.Location = new Point(S(514), S(91));
            browse.Size = new Size(S(80), S(27));
            browse.Click += delegate { Browse(); };
            Controls.Add(browse);

            GroupBox boxFsr = new GroupBox();
            boxFsr.Text = "FSR 文件（方案① · RX 9000 专用 4.1.1 官签）";
            boxFsr.Location = new Point(S(14), S(128));
            boxFsr.Size = new Size(S(582), S(96));
            Controls.Add(boxFsr);

            _chkSigned411 = new CheckBox();
            _chkSigned411.Text = "FSR 4.1.1 官方签名（27.4 MB · RX 9000 专用）";
            _chkSigned411.Location = new Point(S(14), S(28));
            _chkSigned411.AutoSize = true;
            _chkSigned411.Checked = true;
            boxFsr.Controls.Add(_chkSigned411);

            Label lDrvNote = new Label();
            lDrvNote.Text = "全系 A 卡（RX 6000/7000/9000）亦可在软件内启用 NovaFSR 驱动补丁（含 P3 防闪退）";
            lDrvNote.Location = new Point(S(14), S(62));
            lDrvNote.Size = new Size(S(554), S(22));
            lDrvNote.ForeColor = Color.FromArgb(90, 96, 104);
            boxFsr.Controls.Add(lDrvNote);

            Button btnAddFsr = new Button();
            btnAddFsr.Text = "添加自定义 FSR…";
            btnAddFsr.Location = new Point(S(418), S(23));
            btnAddFsr.Size = new Size(S(150), S(28));
            btnAddFsr.Click += delegate { AddCustomFsr(); };
            boxFsr.Controls.Add(btnAddFsr);

            _lblCustom = new Label();
            _lblCustom.Text = "";
            _lblCustom.Location = new Point(S(334), S(29));
            _lblCustom.Size = new Size(S(80), S(20));
            _lblCustom.ForeColor = Color.FromArgb(110, 116, 126);
            boxFsr.Controls.Add(_lblCustom);

            _chkDesktop = MakeCheck("创建桌面快捷方式", 16, 236, true);
            _chkStartMenu = MakeCheck("创建开始菜单项", 300, 236, true);
            _chkAutoStart = MakeCheck("开机自动监视", 16, 262, false);
            _chkRun = MakeCheck("安装完成后立即运行", 300, 262, true);

            Label tip = new Label();
            tip.Text = "使用提示：安装后打开程序（自动进入监视），再从 WeGame 点「开始游戏」即可。\r\n" +
                       "FSR 文件放在安装目录 fsr\\ 下，程序启动时自动识别并在下拉框里供你选择。";
            tip.ForeColor = Color.FromArgb(90, 96, 104);
            tip.Location = new Point(S(16), S(292));
            tip.Size = new Size(S(578), S(42));
            Controls.Add(tip);

            _bar = new ProgressBar();
            _bar.Location = new Point(S(16), S(340));
            _bar.Size = new Size(S(578), S(14));
            _bar.Style = ProgressBarStyle.Continuous;
            Controls.Add(_bar);

            _lblStatus = new Label();
            _lblStatus.Text = "准备就绪";
            _lblStatus.ForeColor = Color.FromArgb(70, 76, 86);
            _lblStatus.Location = new Point(S(16), S(359));
            _lblStatus.Size = new Size(S(420), S(22));
            Controls.Add(_lblStatus);

            LinkLabel lnkRepo = new LinkLabel();
            lnkRepo.Text = "GitHub 开源仓库";
            lnkRepo.Location = new Point(S(16), S(391));
            lnkRepo.AutoSize = true;
            lnkRepo.LinkClicked += delegate { OpenUrl(Consts.ProjectGitHubUrl); };
            Controls.Add(lnkRepo);

            LinkLabel lnkBili = new LinkLabel();
            lnkBili.Text = "作者 B站主页（" + Consts.Publisher + "）";
            lnkBili.Location = new Point(S(136), S(391));
            lnkBili.AutoSize = true;
            lnkBili.LinkClicked += delegate { OpenUrl(Consts.AuthorBilibiliUrl); };
            Controls.Add(lnkBili);

            _btnInstall = new Button();
            _btnInstall.Text = "安装";
            _btnInstall.Location = new Point(S(434), S(385));
            _btnInstall.Size = new Size(S(76), S(30));
            _btnInstall.BackColor = Color.FromArgb(0, 120, 212);
            _btnInstall.ForeColor = Color.White;
            _btnInstall.FlatStyle = FlatStyle.Flat;
            _btnInstall.FlatAppearance.BorderSize = 0;
            _btnInstall.Click += delegate { DoInstall(); };
            Controls.Add(_btnInstall);

            _btnClose = new Button();
            _btnClose.Text = _done ? "完成" : "取消";
            _btnClose.Location = new Point(S(518), S(385));
            _btnClose.Size = new Size(S(76), S(30));
            _btnClose.DialogResult = DialogResult.Cancel;
            _btnClose.Click += delegate { Close(); };
            Controls.Add(_btnClose);
            AcceptButton = _btnInstall;
            CancelButton = _btnClose;
            ResumeLayout(false);
            PerformLayout();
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

        private CheckBox MakeCheck(string text, int x, int y, bool value)
        {
            CheckBox c = new CheckBox();
            c.Text = text;
            c.Location = new Point(S(x), S(y));
            c.AutoSize = true;
            c.Checked = value;
            Controls.Add(c);
            return c;
        }

        private void Browse()
        {
            using (FolderBrowserDialog dlg = new FolderBrowserDialog())
            {
                dlg.Description = "选择安装位置";
                if (Directory.Exists(_txtDir.Text)) dlg.SelectedPath = _txtDir.Text;
                if (dlg.ShowDialog(this) == DialogResult.OK)
                    _txtDir.Text = Path.Combine(dlg.SelectedPath, Consts.AppName);
            }
        }

        private void SetStatus(string text, int percent)
        {
            _lblStatus.Text = text;
            _bar.Value = Math.Max(0, Math.Min(100, percent));
            Refresh();
            Application.DoEvents();
        }

        private void AddCustomFsr()
        {
            using (OpenFileDialog dlg = new OpenFileDialog())
            {
                dlg.Title = "选择 FSR 的 amd_fidelityfx_upscaler_dx12.dll（可多选）";
                dlg.Filter = "FSR 动态库 (*.dll)|*.dll|所有文件 (*.*)|*.*";
                dlg.Multiselect = true;
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                foreach (string f in dlg.FileNames)
                {
                    bool dup = false;
                    foreach (string e in _customFsr)
                        if (string.Equals(e, f, StringComparison.OrdinalIgnoreCase)) dup = true;
                    if (!dup) _customFsr.Add(f);
                }
                _lblCustom.Text = "已添加 " + _customFsr.Count + " 个自定义文件";
            }
        }

        private void DoInstall()
        {
            string dir = _txtDir.Text.Trim();
            if (dir.Length < 3 || dir.IndexOf(':') != 1)
            {
                MessageBox.Show(this, "安装路径无效：" + dir, Consts.AppName);
                return;
            }
            try { Directory.CreateDirectory(dir); }
            catch (Exception ex)
            {
                MessageBox.Show(this, "无法创建安装目录：" + ex.Message, Consts.AppName);
                return;
            }

            _btnInstall.Enabled = false;
            SetStatus("开始安装…", 10);

            string error;
            Installer.DoInstall(dir, _chkDesktop.Checked, _chkStartMenu.Checked, _chkAutoStart.Checked,
                _chkSigned411.Checked, _customFsr,
                delegate(string step) { SetStatus(step, 45); }, out error);

            if (error != null)
            {
                MessageBox.Show(this, "安装失败：\r\n" + error, Consts.AppName, MessageBoxButtons.OK, MessageBoxIcon.Error);
                _btnInstall.Enabled = true;
                SetStatus("安装失败", 0);
                return;
            }

            _installDir = dir;
            SetStatus("安装完成：" + dir, 100);
            _done = true;
            _btnInstall.Enabled = false;
            _btnInstall.Text = "已安装";
            _btnClose.Text = "完成";

            if (_chkRun.Checked) RunApp();

            MessageBox.Show(this,
                "安装完成！\r\n\r\n安装位置：" + dir +
                "\r\n桌面快捷方式" + (_chkDesktop.Checked ? "已创建" : "未创建") +
                "\r\n卸载：开始菜单 → " + Consts.AppName + " 卸载，或「设置 → 应用」里找 " + Consts.AppName,
                Consts.AppName, MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private void RunApp()
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = Path.Combine(_installDir, Consts.AppExe);
                psi.WorkingDirectory = _installDir;
                psi.UseShellExecute = false;
                Process.Start(psi);
            }
            catch { }
        }
    }

    internal sealed class UninstallForm : Form
    {
        private Label _lblStatus;
        private ProgressBar _bar;
        private Button _btn;
        private readonly string _dir;
        private float _dpi = 1.0F;

        public UninstallForm(string dir)
        {
            _dir = dir;
            BuildUi();
        }

        private int S(int px) { return (int)Math.Round(px * _dpi); }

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

        private void BuildUi()
        {
            SuspendLayout();
            AutoScaleMode = AutoScaleMode.None;
            Font = new Font("Microsoft YaHei UI", 9F);
            _dpi = DetectDpiScale(Font);

            Text = "卸载 " + Consts.AppName;
            ClientSize = new Size(S(480), S(246));
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;

            Label title = new Label();
            title.Text = "卸载 " + Consts.AppName;
            title.Font = new Font("Microsoft YaHei UI", 12F, FontStyle.Bold);
            title.Location = new Point(S(16), S(14));
            title.AutoSize = true;
            Controls.Add(title);

            Label info = new Label();
            info.Text = "安装位置：" + _dir + "\r\n\r\n卸载前会自动还原游戏目录原版 DLL（若处于替换状态），\r\n" +
                        "并检查恢复 NovaFSR 驱动补丁，随后清理快捷方式、注册表与程序文件。";
            info.Location = new Point(S(18), S(50));
            info.Size = new Size(S(444), S(78));
            info.ForeColor = Color.FromArgb(80, 86, 94);
            Controls.Add(info);

            _bar = new ProgressBar();
            _bar.Location = new Point(S(18), S(138));
            _bar.Size = new Size(S(444), S(14));
            Controls.Add(_bar);

            _lblStatus = new Label();
            _lblStatus.Text = "准备卸载";
            _lblStatus.Location = new Point(S(18), S(158));
            _lblStatus.Size = new Size(S(320), S(22));
            Controls.Add(_lblStatus);

            _btn = new Button();
            _btn.Text = "卸载";
            _btn.Location = new Point(S(386), S(194));
            _btn.Size = new Size(S(76), S(30));
            _btn.BackColor = Color.FromArgb(196, 43, 28);
            _btn.ForeColor = Color.White;
            _btn.FlatStyle = FlatStyle.Flat;
            _btn.FlatAppearance.BorderSize = 0;
            _btn.Click += delegate { DoUninstall(); };
            Controls.Add(_btn);

            Button cancel = new Button();
            cancel.Text = "取消";
            cancel.Location = new Point(S(302), S(194));
            cancel.Size = new Size(S(76), S(30));
            cancel.DialogResult = DialogResult.Cancel;
            Controls.Add(cancel);

            AcceptButton = _btn;
            CancelButton = cancel;
            ResumeLayout(false);
            PerformLayout();
        }

        private void DoUninstall()
        {
            _btn.Enabled = false;
            _lblStatus.Text = "开始卸载…";
            Refresh();
            Application.DoEvents();

            string error;
            Installer.DoUninstall(_dir, delegate(string step)
            {
                _lblStatus.Text = step;
                _bar.Value = Math.Min(95, _bar.Value + 20);
                Refresh();
                Application.DoEvents();
            }, out error);

            if (error != null)
                MessageBox.Show(this, "卸载过程中出现问题：\r\n" + error, Consts.AppName, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            else
                MessageBox.Show(this, "已卸载。", Consts.AppName, MessageBoxButtons.OK, MessageBoxIcon.Information);

            Close();
        }
    }

    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            bool uninstall = false;
            bool quiet = false;
            string dirOverride = null;

            foreach (string raw in args)
            {
                string a = raw.ToLowerInvariant();
                if (a == "/uninstall" || a == "-uninstall" || a == "--uninstall") uninstall = true;
                else if (a == "/s" || a == "/quiet" || a == "/silent" || a == "-quiet") quiet = true;
                else if (a.StartsWith("/d=")) dirOverride = raw.Substring(3).Trim('"');
            }

            string selfName = Path.GetFileName(Application.ExecutablePath);
            if (string.Equals(selfName, Consts.UninstallExe, StringComparison.OrdinalIgnoreCase)) uninstall = true;
            else if (selfName.StartsWith("unins", StringComparison.OrdinalIgnoreCase)) uninstall = true;

            string installDir = dirOverride;
            if (installDir == null)
            {
                if (uninstall) installDir = Path.GetDirectoryName(Application.ExecutablePath);
                else installDir = Paths.DefaultDir();
            }

            if (uninstall)
            {
                if (quiet)
                {
                    string err;
                    Installer.DoUninstall(installDir, delegate(string s) { }, out err);
                    return err == null ? 0 : 2;
                }
                Application.Run(new UninstallForm(installDir));
                return 0;
            }

            if (quiet)
            {
                string err;
                Installer.DoInstall(installDir, true, true, false, true, null, delegate(string s) { }, out err);
                if (err == null) return 0;
                return 2;
            }

            Application.Run(new SetupForm());
            return 0;
        }
    }
}
