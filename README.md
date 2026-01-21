### 安装

```bash
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
```

### 运行

使用 CPU 核心数减 1 个进程运行，找到第一个匹配地址后停止：

```bash
python vanity_tron.py --min-run 9 --chars 89 --stop-after 1
```

使用更多进程（通常更快），持续运行：

```bash
python vanity_tron.py -p 12
```

显示运行状态（每秒打印一次心跳，包含尝试次数、速度、当前最佳后缀长度）：

```bash
python vanity_tron.py -p 12 --heartbeat-secs 1
```

### 输出

当找到匹配地址时，会打印：

- `地址`: TRON 地址（以 `T` 开头）
- `私钥(十六进制)`: 32 字节密钥的十六进制表示（控制该地址）

### 参数说明

- `--min-run 9`: 最小连续后缀长度（默认: 9）
- `--chars 89`: 允许的末尾字符（默认: "89"，即只接受 8 或 9）
- `--stop-after 1`: 找到 N 个匹配地址后停止（0 = 持续运行）
- `-p 12` / `--processes 12`: 工作进程数量（默认: CPU核心数-1）
- `--heartbeat-secs 1`: 每 N 秒打印一次心跳信息（0 表示禁用）
- `--stats-every 5000`: 每个工作进程每生成 N 个地址后发送一次统计更新
- `--quiet-stats`: 禁用定期速度统计/心跳输出（找到的地址仍会打印）

### 注意事项

- 此工具会打印**私钥**；请妥善保管，不要分享日志/截图。
- 超过 9 个字符的后缀长度也会自然出现，但概率更低。


