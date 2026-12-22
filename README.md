# Ascend 机器监控 · macOS ARM64 监控版

基于主仓库 main 提交 b5ee039（v0.11.1）移植。下载发布页的 macOS-arm64.zip，解压后将 AscendMonitor.app 拖到“应用程序”。适用于 Apple Silicon，已做本地签名，未经 Apple 公证，系统安全策略可能限制首次运行。

点击“添加机器”，填写 SSH 地址、端口、用户和密码，按需选择已授权私钥。核实主机指纹后开始采集。支持多分组、排序、单次重连、NPU 概览、进程归属及工作目录诊断。右键操作选中机器，Command+A 全选。仅监控当前分组。

连接信息保存在 ~/Library/Application Support/AscendMonitor，密码加密密钥由登录钥匙串管理。首次使用需重新添加机器。该版本不提供远程凭据管理、独占锁定、批量进程控制、缓存清理、广播或 PowerShell 入口。

构建和测试步骤见 .github/workflows/mac.yml。
