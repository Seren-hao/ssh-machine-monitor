# Ascend 机器监控 · macOS 源码版 v0.11.3

基于 main 的 733738c，适用于 Apple Silicon。此分支沿用 v0.11.1 的配置目录和 macOS 钥匙串。旧版已发布的 ZIP 不包含本次改动。

## 启动

使用带 Tk 的 Python 3.13，在项目目录运行：

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements.txt
    python monitor.pyw

## 功能

- 多组机器、列排序、单次重连和持久 SSH 连接。当前分组定期刷新，支持查看 NPU 状态、进程归属、工作目录和可调整高度的详情面板。
- 右键可打开 macOS 终端，查看连接诊断、管理公钥和执行批量操作。只允许移除与本机可用私钥匹配的公钥。
- 批量操作支持 wall 通知、释放 host 文件页缓存、停止选中的机器上的 NPU 任务。停止任务可能一并停止关联启动器和子进程，确认前请核对任务归属。
- 本分支不提供独占锁定、会话驱逐、解锁及定时恢复。

## 验证

执行 python -m unittest discover -v 和 python monitor.pyw --smoke-test。推送仅运行 macOS 测试，不自动打包或发布。
