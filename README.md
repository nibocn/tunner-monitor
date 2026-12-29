# tunnel-monitor

用于监控 `<server>` 上共享账号 `tunnel_client` 的 SSH 端口转发连接：通过实时跟踪 `sshd` 认证日志与进程状态，将每个连接 PID 精确关联到对应的 **SSH 公钥身份（备注/指纹）**、**来源 IP:端口**、**上下线时间**、**在线时长** 以及 **使用过的本地转发端口**。

---

## 目录文件说明

| 文件 | 服务器部署路径 | 用途 |
| :--- | :--- | :--- |
| `tunnel-monitor.py` | `/usr/local/bin/tunnel-monitor.py` | 后台监控守护进程（Python 3.6+ 标准库，无第三方依赖） |
| `tunnel-who` | `/usr/local/bin/tunnel-who` | 命令行查询工具（实时在线、会话汇总、历史流水与筛选） |
| `tunnel-monitor.service` | `/etc/systemd/system/tunnel-monitor.service` | `systemd` 服务单元文件 |
| `tunnel-monitor.logrotate` | `/etc/logrotate.d/tunnel-monitor` | `events.log` 日志轮转配置（按月/20MB，保留 12 份） |
| `journald-persistent.conf` | `/etc/systemd/journald.conf.d/persistent.conf` | `systemd-journald` 持久化配置（上限 `2G`、保留 30 天） |
| `sshd_config.snippet` | `/etc/ssh/sshd_config`（片段参考） | `remote_proxy` 与 `tunnel_client` 的 SSH 保活与转发限制配置 |

### 运行时数据文件（服务器端）

| 路径 | 说明 |
| :--- | :--- |
| `/var/lib/tunnel-monitor/active.json` | 当前在线会话状态（原子写入，含 `seen_ports`，不受 `journald` 轮转和服务重启影响） |
| `/var/lib/tunnel-monitor/events.log` | 历史上线/下线事件日志（TSV 格式，断开时记录累计使用过的转发端口） |
| `/etc/ssh/sshd_config.bak.20261228` | 修改保活配置前的 `sshd_config` 备份 |

---

## 工作原理

1. **解决 `ps -ef` 看不到身份的问题**
   - `sshd` 不会把公钥备注或指纹写入进程标题，`ps -ef | grep tunnel_client` 只能看到 `sshd: tunnel_client [priv]`。
   - `tunnel-monitor.py` 实时订阅 `journalctl -f -n 0 -o json -t sshd`，捕获 `Accepted publickey` 与 `session closed` 事件（二者共享同一个 `[priv]` PID），再通过 `ssh-keygen -lf` 将 SHA256 指纹映射到 `/home/tunnel_client/.ssh/authorized_keys` 中对应公钥上方紧邻的 `# 姓名` 备注（或公钥尾部注释）。
2. **启动回填与进程对账**
   - 服务启动时自动扫描 `/proc` 中存活的 `sshd: tunnel_client [priv]` 进程，并从 `journalctl` 回填真实登录时间与身份。
   - 每 30 秒执行一次 `/proc` 对账兜底，即使个别异常退出漏掉了日志事件也能自动清理并补记 `DISCONNECT`。
3. **转发端口采样**
   - 仅在存在活跃连接时，每 3 秒通过 `ss -tnp` 采样每个 `tunnel_client` 子进程访问的本地回环目标端口（`127.0.0.1:*` / `[::1]:*`），累加写入 `active.json` 的 `seen_ports`；会话下线时将本次累计用过的端口写入 `events.log`。
4. **备注热更新**
   - 监控服务按 `authorized_keys` 的 `(mtime, size)` 自动重新加载，`tunnel-who` 每次查询也会实时读取映射；新增或修改 `# 备注` 后无需重启服务。
5. **SSH 僵尸连接防护**
   - 已在 `sshd_config` 的 `Match User remote_proxy` 和 `Match User tunnel_client` 下配置 `ClientAliveInterval 60` + `ClientAliveCountMax 3`，异常断网/切换 IP 留下的半开连接会在约 3 分钟内自动清理，避免 `remote_proxy` 端口被占导致重连风暴刷爆日志。

> **已知限制**
> - **3 秒端口采样粒度**：适合绝大多数长期/正常转发连接（Web、DB、SSH、代理等）；在 3 秒内瞬间建立并关闭的短连接可能漏采。
> - **历史不可回溯端口**：监控服务升级前已断开的会话在 `events.log` 中端口显示为 `-`（`sshd` 在 `LogLevel INFO` 下不记录转发目标端口）。

---

## `tunnel-who` 使用指南

所有视图默认均**按时间倒序排列**（最新时间排在最前面）。

### 常用命令

```bash
# 1. 查看当前在线连接（含实时端口与本次累计用过端口）
tunnel-who

# 2. 按会话合并查看（一行一个会话：上线时间 -> 下线时间，最推荐）
tunnel-who --sessions          # 支持简写 --session
tunnel-who --sessions --history 20

# 3. 查看上线/下线事件流水
tunnel-who --history           # 默认最近 20 条
tunnel-who --history 50        # 指定条数

# 4. 组合筛选（可省略 --history，默认显示全部匹配结果）
tunnel-who --user 张           # 按身份/备注模糊筛选（同时匹配 # 备注和公钥注释，忽略大小写）
tunnel-who --user zhangsan     # 即使备注改成了中文名，仍可通过原始公钥注释匹配
tunnel-who --since '17:00' --until '21:00'
tunnel-who --sessions --since '2026-12-28 09:00' --until '2026-12-29 12:00' --user 张

# 5. 详细 / 机器可读输出
tunnel-who -v                  # 额外显示密钥类型、完整 SHA256 指纹、公钥注释/原因
tunnel-who --sessions -v
tunnel-who --json              # JSON 输出（可搭配 --sessions / --history）
tunnel-who --history --raw     # 原始 TSV 日志输出，方便 grep / awk
```

### 参数说明

| 参数 | 说明 |
| :--- | :--- |
| `--sessions` | 按会话合并显示（同一 PID 的上线/下线合并为一行；时间筛选按**时间段重叠**匹配） |
| `--history [N]` | 查看上线/下线流水（无筛选默认最近 20 条；有筛选默认全部匹配；搭配 `--sessions` 时限制返回会话数） |
| `--since TIME` | 开始时间（含），支持 `'YYYY-MM-DD HH:MM:SS'`、`'YYYY-MM-DD HH:MM'`（补 `:00`）、`'YYYY-MM-DD'`（补 `00:00:00`）、`'HH:MM:SS'`、`'HH:MM'`（默认当天） |
| `--until TIME` | 结束时间（含），同上（`'HH:MM'` / `'YYYY-MM-DD HH:MM'` 补 `:59`，`'YYYY-MM-DD'` 补 `23:59:59`） |
| `--user NAME` | 按身份/备注模糊匹配（忽略大小写，同时匹配 `# 备注` 和原始公钥注释） |
| `-v`, `--verbose` | 显示完整指纹、密钥类型、原始公钥注释/事件原因 |
| `--json` | 输出 JSON 数组 |
| `--raw` | 搭配 `--history` 使用，输出原始 TSV 行 |

---

## 日常运维与部署

### `authorized_keys` 维护规范

在 `/home/tunnel_client/.ssh/authorized_keys` 中，为每把公钥的上一行添加 `# 备注`（不要留空行），例如：

```text
# 张三
restrict,port-forwarding,permitopen="127.0.0.1:*",permitopen="[::1]:*" ssh-ed25519 AAAA... zhangsan@example.com
```

保存后监控服务与 `tunnel-who` 会自动识别新备注（包括历史记录中的展示名称）。

### 常用服务管理命令

```bash
systemctl status tunnel-monitor.service      # 查看服务状态
systemctl restart tunnel-monitor.service     # 重启监控服务（不丢失 active.json 中的 seen_ports）
journalctl -u tunnel-monitor.service -n 50   # 查看监控服务自身日志
logrotate -d /etc/logrotate.d/tunnel-monitor # 校验日志轮转规则
```

### 更新脚本到服务器

在当前目录执行：

```bash
scp tunnel-monitor.py <server>:/usr/local/bin/tunnel-monitor.py
scp tunnel-who <server>:/usr/local/bin/tunnel-who
ssh <server> "chmod 0755 /usr/local/bin/tunnel-monitor.py /usr/local/bin/tunnel-who && systemctl restart tunnel-monitor.service"
```

### 全量部署（新环境参考）

要求：Linux + `systemd` + `python3`（>= 3.6）+ `ssh-keygen` + `ss`（`iproute2`）+ `logrotate`。

```bash
# 1. 上传文件
scp tunnel-monitor.py <server>:/usr/local/bin/tunnel-monitor.py
scp tunnel-who <server>:/usr/local/bin/tunnel-who
scp tunnel-monitor.service <server>:/etc/systemd/system/tunnel-monitor.service
scp tunnel-monitor.logrotate <server>:/etc/logrotate.d/tunnel-monitor
scp journald-persistent.conf <server>:/etc/systemd/journald.conf.d/persistent.conf

# 2. 开启 journald 持久化
ssh <server> "mkdir -p /var/log/journal && systemd-tmpfiles --create --prefix /var/log/journal && systemctl restart systemd-journald && journalctl --flush"

# 3. 授权、导入现有历史、启动服务
ssh <server> "chmod 0755 /usr/local/bin/tunnel-monitor.py /usr/local/bin/tunnel-who && chmod 0644 /etc/systemd/system/tunnel-monitor.service /etc/logrotate.d/tunnel-monitor /etc/systemd/journald.conf.d/persistent.conf && /usr/local/bin/tunnel-monitor.py --rebuild-history && systemctl daemon-reload && systemctl enable --now tunnel-monitor.service"
```

> **提示**：`--rebuild-history` 会从当前 `journald` 中重建 `/var/lib/tunnel-monitor/events.log`（仅应在首次部署或确实需要重建历史时执行，**不要**在日常运行时执行，否则会覆盖已积累的 `ports=` 记录）。

### `sshd_config` 回滚

```bash
cp -a /etc/ssh/sshd_config.bak.20261228 /etc/ssh/sshd_config
sshd -t && systemctl reload sshd
```
