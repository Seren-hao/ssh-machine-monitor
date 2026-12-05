# 多机 SSH 连接监控

## Windows 软件

从仓库 Releases 下载 `MachineMonitor.exe`，双击打开，直接在窗口里输入机器信息并操作。该版本自带运行环境。

开发者可运行 `build.cmd` 打包，生成文件位于 `dist/MachineMonitor.exe`。

Windows 桌面工具。安装带 Tk 的 Python 3.10 或更高版本，在仓库目录运行 `python -m pip install -r requirements.txt`，然后双击「启动监控.cmd」。也可运行 `python monitor.pyw`。

输入 IP、SSH 端口、用户名和密码，点击「添加并连接」。首次连接会显示服务器的 SHA256 主机指纹，核对并确认后才发送密码。可连续添加多台机器。

每台机器独立检测，每轮完成后等待 10 秒。连接成功表示该次 SSH 登录验证通过。网络故障会自动重试。认证失败或主机指纹改变会暂停该行，核实原因后可移除并重新添加。机器列表和信任的指纹自动保存，密码通过 Windows DPAPI 加密后保存，仅当前 Windows 账户可解密。重启软件后恢复并自动检测。配置位于 %LOCALAPPDATA%/MachineMonitor/machines.json。第一版未保存的信息需要在第二版首次运行时重新输入。

## 第二版 v0.2.0

下载 MachineMonitor-v0.2.0.exe 后双击运行。选中机器后点击「编辑选中机器」修改信息，再点击「添加 / 更新并连接」保存并重试。移除机器会同步删除保存的记录。点击「查看详细原因」查看完整连接结果。

认证拒绝可能由用户名、密码或服务器账户权限引起，SSH 服务通常不提供更细的原因。界面分别提示密码认证不受支持、网络错误、超时、端口拒绝和 SSH 握手错误。
