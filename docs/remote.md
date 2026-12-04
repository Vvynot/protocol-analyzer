# 使用 Linux 采集代理

代理用于自己管理、获准抓包的 Linux 主机。工作台通过 SSH 连接已启动的代理。录制保存在服务器上，采集服务的权限、网卡与磁盘额度由服务器操作者配置。

## 在服务器启动代理

从仓库根目录构建。SSH 桥接优先从远端 PATH 查找代理，也支持 Cargo 安装后的默认位置 `~/.cargo/bin`。

```sh
cargo install --locked --path crates/agent
install -d -m 700 "$HOME/.local/state/protocol-analyzer"
protocol-analyzer-agent serve \
  --state-dir "$HOME/.local/state/protocol-analyzer" \
  --capture-interface lo
```

`lo` 是回环接口，适合验证自有流量。实际采集应明确指定获准接口。应用切到远端时只会连接。点击「开始监听」才创建录制；需由服务器给运行代理的进程授予所选网卡的采集权限。代理服务与 SSH 桥接使用同一个用户和同一个状态目录。

## 从工作台连接

先核对 SSH 别名和代理路径，再在工作台选择「远端」，填入主机名或别名。应用使用本机 SSH 配置及认证。

```sh
ssh -o BatchMode=yes capture-box 'command -v protocol-analyzer-agent || test -x "$HOME/.cargo/bin/protocol-analyzer-agent"'
```

可选择已有会话，或选定网卡后开始监听。关闭工作台与停止录制是两个操作。需要留存时先停止录制，让代理封存已采集段，再从工作台保存或导出。

代理在用户私有目录里创建 Unix socket。能够以该账号访问 socket 的进程也能操作录制，适合由账号持有人独立管理的环境。抓包文件可能包含敏感内容，发布或转交前请单独核查。
