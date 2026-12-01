# Test case 13
> Thống kê transport/application protocol và thống kê số alert theo thời gian.

Em tạo dữ liệu mẫu gồm hai Detection Event đã được Alert Manager lưu vào
repository:

```text
Event 1: TCP, application HTTP, timestamp 2026-12-01T16:32:00Z
Event 2: UDP, application DNS,  timestamp 2026-12-01T17:01:00Z
```



Sau đó em chạy Report Generator với time bucket theo giờ:

```bash
python3 MyIDPS/report_main.py \
  --storage MyIDPS/TEST/BT4/TC13/alerts.sqlite \
  --from "2026-12-01T00:00:00Z" \
  --to "2026-12-02T00:00:00Z" \
  --time-bucket hour \
  --top-n 10 \
  --output-text MyIDPS/TEST/BT4/TC13/report.txt \
  --output-json MyIDPS/TEST/BT4/TC13/report.json
```

Kết quả phần thống kê protocol:

```text
Transport protocol
  TCP: 1
  UDP: 1
Application protocol
  DNS: 1
  HTTP: 1
```

Kết quả thống kê theo thời gian:

```text
Alerts by time
  2026-12-01T16:00:00Z: 1
  2026-12-01T17:00:00Z: 1
```

Nếu muốn thống kê theo phút thì đổi tham số:

```bash
--time-bucket minute
```

Nhận xét:

- `transport_protocols` thống kê TCP/UDP từ các occurrence đã lưu.
- `application_protocols` thống kê HTTP/DNS hoặc giá trị `UNKNOWN` nếu parser
  không xác định được application protocol.
- `time_series` gom occurrence theo giờ hoặc phút dựa trên `event_timestamp`.
- Các timestamp được chuẩn hóa về UTC.
