/*
 * GitHub Booster Launcher v1.0
 * Windows 原生 EXE 启动器 - 兼容 .NET Framework 4.0+
 *
 * 功能:
 * - 自动查找 Python 解释器 (venv > 注册表 > PATH)
 * - 启动 GUI 主程序 main.py
 * - 保持控制台窗口用于调试输出
 * - 自动安装缺失依赖
 */

using System;
using System.IO;
using System.Diagnostics;
using System.Text;

namespace GitHubBoosterLauncher
{
    class Launcher
    {
        static string MAIN_SCRIPT = "main.py";

        static int Main(string[] args)
        {
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine(" ========================================");
            Console.WriteLine("   GitHub Booster v2.0 Launcher");
            Console.WriteLine("   全功能 DNS 防污染 & 网络安全工具");
            Console.WriteLine(" ========================================");
            Console.ResetColor();
            Console.WriteLine();

            string appDir = AppDomain.CurrentDomain.BaseDirectory;
            string projectRoot = FindProjectRoot(appDir);

            if (projectRoot == null)
            {
                PrintError("无法找到项目根目录!");
                Console.WriteLine("  当前路径: " + appDir);
                Pause();
                return 1;
            }

            Console.WriteLine(" 项目目录: " + projectRoot);

            string pythonExe = FindPython(projectRoot);
            string mainScript = Path.Combine(projectRoot, MAIN_SCRIPT);

            if (pythonExe == null)
            {
                PrintError("未找到 Python 解释器!");
                Console.WriteLine(" 请安装 Python 3.8+");
                Pause();
                return 1;
            }

            Console.WriteLine(" Python:   " + pythonExe);
            Console.WriteLine(" 脚本:     " + mainScript);

            // 检查依赖
            if (!CheckAiohttp(pythonExe))
            {
                Console.WriteLine(" 正在安装依赖...");
                InstallDeps(pythonExe, projectRoot);
            }

            // 启动
            Console.WriteLine();
            Console.WriteLine(" 启动 GitHub Booster...");
            Console.WriteLine(new string('-', 50));

            int code = RunPython(pythonExe, mainScript, args);

            Console.WriteLine(new string('-', 50));
            if (code == 0)
            {
                PrintOK("程序正常退出");
            }
            else
            {
                PrintError("程序异常退出, 代码: " + code);
                Pause();
            }
            return code;
        }

        static string FindProjectRoot(string start)
        {
            string dir = start;
            for (int i = 0; i < 5; i++)
            {
                if (File.Exists(Path.Combine(dir, MAIN_SCRIPT)))
                    return dir;
                DirectoryInfo parent = Directory.GetParent(dir);
                if (parent == null) break;
                dir = parent.FullName;
            }
            return null;
        }

        static string FindPython(string root)
        {
            // 1. 虚拟环境优先
            string[] checks = new string[] {
                Path.Combine(root, ".venv", "Scripts", "python.exe"),
                Path.Combine(root, "venv", "Scripts", "python.exe"),
            };
            foreach (string p in checks)
            {
                if (File.Exists(p))
                {
                    Console.WriteLine(" [启动器] 使用虚拟环境 Python");
                    return p;
                }
            }

            // 2. 系统注册表
            try
            {
                using (var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Python\PythonCore"))
                {
                    if (key != null)
                    {
                        foreach (string ver in key.GetSubKeyNames())
                        {
                            if (ver.StartsWith("3."))
                            {
                                using (var ip = key.OpenSubKey(ver + @"\InstallPath"))
                                {
                                    if (ip != null)
                                    {
                                        string py = Path.Combine(
                                            ip.GetValue("") as string ?? "", "python.exe");
                                        if (File.Exists(py)) return py;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            catch { }

            // 3. PATH 环境变量
            string path = Environment.GetEnvironmentVariable("PATH") ?? "";
            foreach (string d in path.Split(';'))
            {
                try
                {
                    string py = Path.Combine(d.Trim(), "python.exe");
                    if (File.Exists(py) && IsRealPython(py))
                        return py;
                }
                catch { }
            }
            return null;
        }

        static bool IsRealPython(string exe)
        {
            try
            {
                Process p = new Process();
                p.StartInfo.FileName = exe;
                p.StartInfo.Arguments = "--version";
                p.StartInfo.UseShellExecute = false;
                p.StartInfo.RedirectStandardOutput = true;
                p.StartInfo.CreateNoWindow = true;
                p.Start();
                string ver = p.StandardOutput.ReadToEnd();
                p.WaitForExit(3000);
                return ver.Contains("Python 3");
            }
            catch { return false; }
        }

        static bool CheckAiohttp(string python)
        {
            try
            {
                Process p = new Process();
                p.StartInfo.FileName = python;
                p.StartInfo.Arguments = "-c \"import aiohttp\"";
                p.StartInfo.UseShellExecute = false;
                p.StartInfo.CreateNoWindow = true;
                p.Start();
                p.WaitForExit(5000);
                return p.ExitCode == 0;
            }
            catch { return false; }
        }

        static void InstallDeps(string python, string root)
        {
            string req = Path.Combine(root, "requirements.txt");
            if (!File.Exists(req)) return;

            try
            {
                Process p = new Process();
                p.StartInfo.FileName = python;
                p.StartInfo.Arguments = "-m pip install -r \"" + req + "\"";
                p.StartInfo.UseShellExecute = false;
                p.StartInfo.CreateNoWindow = true;
                p.Start();
                p.WaitForExit(120000);

                if (p.ExitCode == 0)
                    PrintOK("依赖安装完成");
                else
                    Console.WriteLine(" 依赖安装可能有误, 程序仍可尝试运行");
            }
            catch (Exception ex)
            {
                Console.WriteLine(" 依赖安装失败: " + ex.Message);
            }
        }

        static int RunPython(string python, string script, string[] args)
        {
            try
            {
                Process p = new Process();
                p.StartInfo.FileName = python;

                StringBuilder sb = new StringBuilder();
                sb.Append('"').Append(script).Append('"');
                if (args != null)
                {
                    foreach (string a in args)
                        sb.Append(" \"").Append(a).Append('"');
                }
                p.StartInfo.Arguments = sb.ToString();
                p.StartInfo.UseShellExecute = false;
                p.StartInfo.CreateNoWindow = false;
                p.StartInfo.WorkingDirectory = Path.GetDirectoryName(script);

                p.Start();
                p.WaitForExit();
                return p.ExitCode;
            }
            catch (Exception ex)
            {
                PrintError("启动失败: " + ex.Message);
                return -1;
            }
        }

        static void PrintOK(string msg)
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine(" " + msg);
            Console.ResetColor();
        }

        static void PrintError(string msg)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine(" 错误: " + msg);
            Console.ResetColor();
        }

        static void Pause()
        {
            Console.WriteLine();
            Console.Write("按 Enter 键退出...");
            try { Console.ReadLine(); } catch { }
        }
    }
}
