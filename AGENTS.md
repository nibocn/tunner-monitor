# AGENTS.md — tunnel-monitor 协作规范

面向在本仓库中协作的 AI Agent。本仓库是部署在远程 Linux 服务器 `<server>` 上的 `tunnel_client` SSH 端口转发监控脚本集，**本地无构建系统、无包管理器、无第三方依赖**。

## 1. 目标环境与硬性约束

- **目标服务器环境**：EL8 / `OpenSSH 8.0p1` / `systemd 239` / **`Python 3.6.8`** / `iproute2` (`ss`) / `logrotate`
- **Python 3.6 兼容红线**：修改 `tunnel-monitor.py` 和 `tunnel-who` 时，**严禁**使用 Python 3.7+ 语法或 API：
  - 禁用 `subprocess.run(..., capture_output=True, text=True)`（改用 `stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True`）
  - 禁用 `datetime.fromisoformat()`、`dict | dict`、海象运算符 `:=`、`dataclasses`、`from __future__ import annotations`
  - 仅使用 Python 标准库
- **自包含约束**：`tunnel-monitor.py` 与 `tunnel-who` 保持各自独立，不互相 `import`，均保留 `0755` 可执行权限。
- **隐私与安全红线**：**禁止**在代码、配置、文档示例、测试数据或提交信息中写入真实姓名、邮箱、公网 IP、SSH 私钥/公钥内容、指纹或真实主机别名；示例统一使用占位符（如 `张三`、`zhangsan`、`zhangsan@example.com`、`<server>`）。

## 2. 仓库文件与服务器路径映射

| 本地文件 | 服务器部署路径 | 职责 |
| :--- | :--- | :--- |
| `tunnel-monitor.py` | `/usr/local/bin/tunnel-monitor.py` | 守护进程：订阅 `journalctl`、`/proc` 对账、3s 端口采样、维护状态与历史 |
| `tunnel-who` | `/usr/local/bin/tunnel-who` | CLI 查询工具：实时在线、`--sessions`、`--history`、条件筛选、倒序输出 |
| `tunnel-monitor.service` | `/etc/systemd/system/tunnel-monitor.service` | `systemd` 服务单元（开机自启、`Restart=always`） |
| `tunnel-monitor.logrotate` | `/etc/logrotate.d/tunnel-monitor` | `events.log` 轮转规则（`copytruncate`） |
| `journald-persistent.conf` | `/etc/systemd/journald.conf.d/persistent.conf` | `journald` 持久化配置 |
| `sshd_config.snippet` | `/etc/ssh/sshd_config`（片段参考） | `remote_proxy` / `tunnel_client` 保活与限制参考，**非完整配置** |

运行时数据（仅存在于服务器）：
- `/var/lib/tunnel-monitor/active.json`：当前在线会话状态（含 `seen_ports`）
- `/var/lib/tunnel-monitor/events.log`：上下线事件审计日志（TSV `key=value` 格式）

## 3. 核心设计约定（易踩坑点）

1. **以 `[priv]` PID 作为会话关联主键**
   - `Accepted publickey for tunnel_client ...` 和 `pam_unix(sshd:session): session closed for user tunnel_client` 均由 `sshd: tunnel_client [priv]` 的 PID 打印；`Disconnected from user` 由无特权子进程打印，不要混用。
2. **转发方向与 `ss -tnp` 解析**
   - `tunnel_client` 配置为 `AllowTcpForwarding local`（连接 `remote_proxy` 映射出的本机 `127.0.0.1:9xxx` / `[::1]:9xxx`），因此转发目标端口位于 `ss -tnp` 的 **Peer Address** 列（`parts[4]`），不是 Local Address。
3. **`authorized_keys` 备注映射规则**
   - 读取公钥行**上方紧邻**的 `#` 注释行（遇到空行清空缓冲）；无 `#` 注释时回退到公钥尾部注释。
   - `tunnel-monitor.py` 按 `(mtime, size)` 自动热加载；`tunnel-who` 每次查询实时读取。
4. **状态落盘与历史日志**
   - `active.json` 必须通过同目录临时文件 + `os.replace` 原子写入，权限 `0640`。
   - `events.log` 每行以 `\t` 分隔：`<时间>\t<CONNECT|DISCONNECT>\t<key=value>...`。解析时必须兼容缺少 `ports=` 字段的历史行。
   - `--rebuild-history` 会从 `journald` **全量覆盖** `events.log`（会丢失已积累的 `ports=`），日常维护严禁随意执行。
5. **端口采样节流**
   - 仅当 `active` 非空时每 `PORT_SAMPLE_INTERVAL = 3.0` 秒运行一次 `ss -tnp`；仅在 `seen_ports` 或 `child_pid` 实际变化时写入 `active.json`。
6. **查询视图约定（`tunnel-who`）**
   - 所有视图（在线列表、`--sessions`、`--history`）默认**按时间倒序排列**（最新在最前）。
   - 历史筛选顺序：先按 `--since` / `--until` / `--user` 过滤，再按 `N` 截断最新 `N` 条，最后 `reverse()`。
   - `--sessions` 时间过滤按**会话时间段重叠**判断（在线会话只要开始时间 `<= until` 即视为重叠）。
   - 终端表格对齐必须使用 `disp_width` / `pad_right`（基于 `unicodedata.east_asian_width`），不要使用 `str.ljust`。

## 4. 验证与部署清单

- **本地语法校验**（每次修改脚本后必跑）：
  ```bash
  python3 -m py_compile tunnel-monitor.py tunnel-who
  ```
- **服务器端改动检查**：
  - 部署脚本前先确认目标主机别名；`tunnel-monitor.py` 变更后需 `systemctl restart tunnel-monitor.service`（不会丢失 `active.json` 中的 `seen_ports`）。
  - `tunnel-who` 为无状态查询命令，覆盖后即生效。
  - 涉及 `sshd_config` 的修改必须先备份、通过 `sshd -t` 校验、再用 `systemctl reload sshd` 平滑重载（严禁盲目 `restart` 中断现有隧道）。
  - 涉及 `logrotate` 配置时用 `logrotate -d /etc/logrotate.d/tunnel-monitor` 验证。
- **文档同步**：修改 CLI 参数、状态/日志字段、采样周期或部署路径时，同步更新 `README.md`。

## 5. Git 协作规范

- 提交信息使用中文，遵循 Conventional Commits 格式（英文类型前缀 + 中文简短描述，如 `feat(tunnel-who): ...`、`fix(tunnel-monitor): ...`、`docs: ...`）。
- 仅在用户明确要求时执行 `git add` / `git commit`；**永远不执行 `git push`**。
- 若 GPG 签名失败，先报告原因并询问用户，**禁止**自动追加 `--no-gpg-sign` 重试。
