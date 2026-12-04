# Protocol Analyzer

一个以时间轴为主的 Rust 报文分析工作台。可以打开 PCAP／PCAPNG，框选时间范围，按协议、地址和端口筛选，并从报文列表查看协议字段及对应的原始字节。录制文件可在界面中回放。回放只改变浏览位置。

- **macOS** 桌面使用 egui，支持离线分析和按次授权的本机采集。进程轨道使用抓包中实际出现的归属信息。开放录制文件和使用合成样例无需抓包权限。
- **Ubuntu／Linux** 同一套核心支持命令行检查和查询文件。Linux 代理可在用户指定的网卡上监听，通过 SSH 把会话提供给 macOS 工作台。

## 从样例开始

需要 Rust 和 Cargo。macOS 从源码编译还需要 Apple Command Line Tools。

```sh
git clone https://github.com/Vvynot/protocol-analyzer.git
cd protocol-analyzer
cargo run --locked -p protocol-analyzer-cli -- inspect fixtures/demo_traffic.pcap
```

在 macOS 启动桌面并打开同一个样例。

```sh
cargo run --locked -p protocol-analyzer-desktop -- fixtures/demo_traffic.pcap
```

试着在时间轴上框出一段范围，再从右侧筛选或查看报文。点击一帧可打开详情，点中字段可定位到对应的 Hex 和 ASCII。

## 本机与远端

本机实时采集仅在点击「开始采集」后请求系统授权。连接远端时，在工作台顶部切换到「远端」，输入已配置的 SSH 主机名或别名，再选择录制或网卡。代理的启动和权限由服务器操作者管理。见[远端使用说明](docs/remote.md)。

两边共用工作台。远端普通工作流会把会话帧按批读取到桌面；服务端范围查询的全部筛选与轨道语义仍在验证。代理可提供本机录制已提交的证据。抓包中缺失的进程归属和丢包计数保留为未知。

## 代码和测试

| Crate | 用途 |
| --- | --- |
| `protocol-analyzer-core` | 载入抓包、解析协议、保存原始时间戳及链路元数据 |
| `protocol-analyzer-cli` | 检查、查询、导出和本机采集 |
| `protocol-analyzer-desktop` | macOS 桌面时间轴、筛选、连接和报文详情 |
| `protocol-analyzer-agent` | Linux 录制、时间查询和 SSH 桥接 |

```sh
cargo test --locked --workspace
```

仓库里的抓包文件都由生成器合成。生成方式和哈希见[测试样例](fixtures/README.md)。

## License

Project code is released under the [MIT License](LICENSE). The bundled [Source Serif 4](crates/desktop/assets/source-serif-4/README.md) font retains the [SIL Open Font License](crates/desktop/assets/source-serif-4/OFL.txt). Cargo dependencies keep their respective licenses.
