# LFBIBI-TG

灵风 TG 代理清单：每 30 分钟自动抓取多个公开 MTProto 代理源，
逐个做**真握手验证**（FakeTLS 验 ServerHello HMAC、dd/plain 发
req_pq 验 resPQ），只保留握手成功的节点，亚洲优先 + 延迟排序。

- `proxies.json` — 面板名单（最多 12 个，每国最多 4 个）
- `all_verified.json` — 全部握手成功的节点
- `collect.py` — 采集 + 验证脚本（标准库 + cryptography）

面板：https://tg.linglu.kdns.fr/
