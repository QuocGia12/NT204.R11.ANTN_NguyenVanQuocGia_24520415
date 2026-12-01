# Test case 3
> Xử lý Detection Event thiếu trường: không crash; trả về trạng thái reject và lý do rõ ràng.

Ở test này em không truyền event trực tiếp qua packet capture mà gọi
`AlertManager.ingest()` với các event bị thiếu hoặc sai trường bắt buộc.

Input mẫu được lưu tại `../input.json`. Kết quả mong đợi được lưu tại
`../output.txt`.

Các trường bắt buộc của Detection Event gồm:

```text
timestamp, sid, msg, protocol, src_ip, dst_ip
```

Code test:

```python
from MyIDPS.Alert import AlertConfig, AlertManager

manager = AlertManager(AlertConfig(storage_path=":memory:"))

event_missing_protocol = {
    "timestamp": "2026-12-01T16:00:00Z",
    "rule": {"sid": 1000001, "msg": "missing protocol"},
    "packet": {
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
    },
}

event_missing_message = {
    "timestamp": "2026-12-01T16:00:01Z",
    "rule": {"sid": 1000002},
    "packet": {
        "protocol": "TCP",
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
    },
}

print(manager.ingest(event_missing_protocol).to_dict())
print(manager.ingest(event_missing_message).to_dict())
print("stored alerts:", len(manager.repository.query_alerts()))

manager.close()
```

Kết quả nhận được:

```text
{'status': 'rejected', 'alert': None, 'reason': 'protocol: protocol is required'}
{'status': 'rejected', 'alert': None, 'reason': 'msg: value is required'}
stored alerts: 0
```

Nhận xét:

- Event lỗi không làm chương trình crash.
- Event được trả về với `status = rejected`.
- `reason` cho biết field nào lỗi và nguyên nhân.
- Event bị reject không tạo `Alert Object` và không được lưu vào repository.
