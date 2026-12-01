# Test case 14
> Sinh được report human-readable và JSON; hai format có số liệu nhất quán.

Em sử dụng database `../alerts.sqlite` có hai alert mẫu và chạy. Rule input
tương ứng được lưu tại `../test14.rules`.

Các file output của test:

- `../alerts.sqlite`: dữ liệu Alert Group và Alert Occurrence;
- `../alerts.log`: alert dạng text;
- `../report.txt`: report human-readable;
- `../report.json`: report dạng JSON.

Lệnh chạy từ thư mục repository root:

```bash
python3 MyIDPS/report_main.py \
  --storage MyIDPS/TEST/BT4/TC14/alerts.sqlite \
  --from "2026-12-01T00:00:00Z" \
  --to "2026-12-02T00:00:00Z" \
  --top-n 10 \
  --time-bucket hour \
  --output-text MyIDPS/TEST/BT4/TC14/report.txt \
  --output-json MyIDPS/TEST/BT4/TC14/report.json
```

File `report.txt` có dạng:

```text
IDS SECURITY REPORT
Period: 2026-12-01T00:00:00Z -> 2026-12-02T00:00:00Z
Total alert groups: 2
Total count: 2
Severity: Critical=1 | High=1 | Medium=0 | Low=0
Top SID
  1000001: 1
  1000002: 1
Top classtype
  UNKNOWN: 2
Top source IP
  10.0.0.1: 2
Top destination IP
  10.0.0.2: 2
Transport protocol
  TCP: 1
  UDP: 1
Application protocol
  DNS: 1
  HTTP: 1
Alerts by time
  2026-12-01T16:00:00Z: 1
  2026-12-01T17:00:00Z: 1
```

File `report.json` có dạng:

```json
{
  "period": {
    "from": "2026-12-01T00:00:00Z",
    "to": "2026-12-02T00:00:00Z"
  },
  "summary": {
    "total_alerts": 2,
    "total_count": 2
  },
  "severity_distribution": {
    "CRITICAL": 1,
    "HIGH": 1,
    "MEDIUM": 0,
    "LOW": 0
  },
  "top_sids": [
    {"sid": 1000001, "count": 1},
    {"sid": 1000002, "count": 1}
  ],
  "top_classtypes": [
    {"classtype": "UNKNOWN", "count": 2}
  ],
  "top_source_ips": [
    {"src_ip": "10.0.0.1", "count": 2}
  ],
  "top_destination_ips": [
    {"dst_ip": "10.0.0.2", "count": 2}
  ],
  "transport_protocols": [
    {"protocol": "TCP", "count": 1},
    {"protocol": "UDP", "count": 1}
  ],
  "application_protocols": [
    {"application_protocol": "DNS", "count": 1},
    {"application_protocol": "HTTP", "count": 1}
  ],
  "time_series": [
    {"timestamp": "2026-12-01T16:00:00Z", "count": 1},
    {"timestamp": "2026-12-01T17:00:00Z", "count": 1}
  ]
}
```

Nhận xét:

- File text và JSON đều lấy từ cùng một `ReportResult`.
- `total_alerts` là số alert group.
- `total_count` là tổng số occurrence.
- Các số liệu protocol, severity và time series trong hai format giống nhau.
- Report không cần đọc lại packet hoặc `application_result.json`.
