# 多机 SSH 连接监控

## Windows 软件

从仓库 Releases 下载 `MachineMonitor.exe`，双击打开，直接在窗口里输入机器信息并操作。该版本自带运行环境。

开发者可运行 `build.cmd` 打包，生成文件位于 `dist/MachineMonitor.exe`。

Windows 桌面工具。安装带 Tk 的 Python 3.10 或更高版本，在仓库目录运行 `python -m pip install -r requirements.txt`，然后双击「启动监控.cmd」。也可运行 `python monitor.pyw`。

输入 IP、SSH 端口、用户名和密码，点击「添加并连接」。首次连接会显示服务器的 SHA256 主机指纹，核对并确认后才发送密码。可连续添加多台机器。

每台机器独立检测，每轮完成后等待 10 秒。连接成功表示该次 SSH 登录验证通过。网络故障会自动重试。认证失败或主机指纹改变会暂停该行，核实原因后可移除并重新添加。机器列表、密码和信任的指纹仅在本次运行期间保留。
