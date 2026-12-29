# Kết quả Đo Hiệu năng 30 Mẫu (Phụ lục M4)

- **Hệ điều hành:** Windows-11-10.0.26300-SP0
- **Python:** 3.14.8
- **Số mẫu mỗi chỉ số (N):** 30

| Chỉ số đo | Đơn vị | N | Min | Mean | p50 | p95 | Max |
|---|---|---:|---:|---:|---:|---:|---:|
| OGK-Agent CPU (Idle) | % | 30 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| OGK-Agent RAM (Idle) | MB | 30 | 98.105 | 98.105 | 98.105 | 98.105 | 98.105 |
| OGK-Agent CPU (Peak: scan + 50 DNS) | % | 30 | 47.2 | 95.453 | 111.15 | 125.84 | 128.0 |
| OGK-Agent RAM (Peak: scan + 50 DNS) | MB | 30 | 98.516 | 98.809 | 98.812 | 98.954 | 98.988 |
| DNS Latency (Direct Upstream Baseline) | ms | 30 | 2.239 | 2.58 | 2.637 | 2.945 | 2.971 |
| DNS Latency (OGK Proxy — Cache Miss) | ms | 30 | 2.536 | 2.973 | 2.837 | 3.884 | 4.354 |
| DNS Latency (OGK Proxy — Cache Hit) | ms | 30 | 0.246 | 0.536 | 0.539 | 0.778 | 0.827 |
| WebSocket Urgent Command + ACK Latency | ms | 30 | 9.059 | 10.519 | 10.031 | 13.621 | 16.448 |
