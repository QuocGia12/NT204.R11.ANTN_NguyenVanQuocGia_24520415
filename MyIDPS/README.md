# MyIDPS

## Mô tả

MyIDPS là một hệ thống IDS/IDPS nhỏ, gồm các chức năng:

- bắt packet từ network interface hoặc đọc packet từ file PCAP;
- theo dõi TCP flow và UDP pseudo-session;
- parse packet và application protocol;
- đọc và match Snort-like rule;
- tạo Detection Event khi packet match rule;
- chuẩn hóa, lọc, gom nhóm và lưu Alert;
- sinh report dạng text hoặc JSON.

Pipeline chính:

```text
PCAP/interface
  -> FlowTracker
  -> PacketParser
  -> RuleRepository + RuleMatcher
  -> Detection Event
  -> AlertManager
  -> alerts.sqlite / alerts.log
  -> ReportGenerator
```

Cấu trúc module:

```text
Capturer_and_Parser/  bắt packet, theo dõi flow và parse dữ liệu
Core_Engine/          model, loader, parser, validator và rule matcher
Alert/                normalize, filter, severity, aggregation và SQLite
Report/               thống kê và định dạng report
```

## Usage

Các lệnh dưới đây được chạy từ thư mục repository root.

### Đọc file PCAP

```bash
python3 MyIDPS/main.py \
  --pcap input.pcap \
  --rules rules.rules
```

### Bắt packet trực tiếp từ interface

```bash
python3 MyIDPS/main.py \
  --interface eth0 \
  --rules rules.rules
```

Chỉ được truyền một trong hai tham số `--pcap` hoặc `--interface`.

Nếu không truyền `--rules`, chương trình vẫn parse và ghi packet output nhưng
không thực hiện detection; `detection_result.json` sẽ không có Detection Event.

### Bật Alert Module

```bash
python3 MyIDPS/main.py \
  --pcap input.pcap \
  --rules rules.rules \
  --alert-storage alerts.sqlite \
  --output-alert alerts.log
```

Các tùy chọn Alert:

```text
--alert-min-severity LEVEL       CRITICAL/HIGH/MEDIUM/LOW
--alert-suppress-sid SID         có thể truyền nhiều lần
--alert-aggregation-window SEC   cửa sổ gom nhóm, mặc định 300 giây
--alert-no-aggregation            tắt gom nhóm
--output-alert PATH              ghi alert dạng text
```

Các tùy chọn Alert chỉ được sử dụng khi có `--alert-storage`.

### Sinh Report

```bash
python3 MyIDPS/report_main.py \
  --storage alerts.sqlite \
  --from "2026-12-01T00:00:00Z" \
  --to "2026-12-02T00:00:00Z" \
  --top-n 10 \
  --time-bucket hour \
  --output-text report.txt \
  --output-json report.json
```

`--to` là mốc thời gian kết thúc không bao gồm. `--time-bucket` nhận `hour`
hoặc `minute`. Nếu không truyền `--output-text`, report text sẽ được in ra
console.

Có thể lọc report bằng:

```text
--severity LEVEL
--sid SID
--src-ip IP
--dst-ip IP
--protocol TCP|UDP
--application-protocol HTTP|DNS|...
```

## Input

### Input của `main.py`

| Input | Ý nghĩa |
|---|---|
| `--pcap input.pcap` | File PCAP cần đọc. |
| `--interface eth0` | Interface dùng để bắt packet trực tiếp. |
| `--rules rules.rules` | File rule dạng Snort-like; đây là input tùy chọn. |
| `--alert-storage PATH` | Đường dẫn SQLite dùng để lưu Alert Group và Alert Occurrence. |
| Các tùy chọn `--alert-*` | Chính sách severity, suppression và aggregation. |

Rule được đọc, validate và chỉ rule hợp lệ mới được đưa vào Rule Repository.
Rule không hợp lệ không làm các rule khác trong cùng file bị dừng xử lý.

### Input của `report_main.py`

| Input | Ý nghĩa |
|---|---|
| `--storage alerts.sqlite` | SQLite Alert Repository đã có dữ liệu alert. |
| `--from` | Thời điểm bắt đầu report, theo UTC. |
| `--to` | Thời điểm kết thúc report, theo UTC và không bao gồm mốc này. |
| `--top-n` | Số lượng phần tử tối đa trong các bảng xếp hạng. |
| Bộ lọc severity/SID/IP/protocol | Giới hạn dữ liệu được dùng để sinh report. |

Report chỉ đọc `alerts.sqlite`; không đọc lại PCAP,
`packet_result.json` hoặc `application_result.json`.

## Output

Các file output mặc định của `main.py` được tạo ở thư mục hiện tại khi chạy
lệnh.

| Output | Ý nghĩa |
|---|---|
| `packet_result.json` | Log từng packet: thông tin network/transport, transport payload, `flow_id` và flow metadata nếu xác định được. |
| `application_result.json` | Kết quả parse application protocol như HTTP, DNS, SMTP/IMF hoặc data layer. |
| `flow_result.json` | Snapshot của TCP flow và UDP pseudo-session: endpoint, hướng, stage, flags và trạng thái flow. |
| `detection_result.json` | Các Detection Event do Core Engine tạo ra; mỗi dòng tương ứng một rule match. Không chứa raw payload. Không có `--rules` thì file rỗng. |
| `alerts.sqlite` | Repository bền vững của Alert Module. `alert_groups` lưu alert sau aggregation; `alert_occurrences` lưu từng Detection Event được chấp nhận. |
| `alerts.log` | Alert dạng text gồm severity, alert ID, SID, endpoint, protocol, count, last seen và message. Chỉ tạo khi truyền `--output-alert`. |
| `report.txt` | Report human-readable gồm khoảng thời gian, tổng số group, tổng occurrence, severity, top SID/classtype/IP, protocol và time series. |
| `report.json` | Report machine-readable với cùng số liệu trong cấu trúc JSON, phù hợp để xử lý tiếp bằng chương trình khác. |

Các file `packet_result.json`, `application_result.json`,
`flow_result.json` và `detection_result.json` là JSON Lines: mỗi dòng là một
object độc lập. `report.json` là một JSON object hoàn chỉnh.

### Alert Group và Alert Occurrence

- `Alert Occurrence`: một Detection Event được Alert Module chấp nhận và lưu lại.
- `Alert Group`: nhóm các occurrence có cùng SID, source IP và destination IP
  trong aggregation window. Group giữ `first_seen`, `last_seen` và `count`.

Vì vậy, `report.summary.total_alerts` là số Alert Group còn
`report.summary.total_count` là tổng số Alert Occurrence trong khoảng thời gian
được truy vấn.
