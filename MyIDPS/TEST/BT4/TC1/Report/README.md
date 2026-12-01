# Test Case 1 
> Tạo Alert Object đúng các trường bắt buộc và alert_id duy nhất.

Em dùng file `test1.rules` có 2 rules để test: 
```
alert tcp any any -> any 80 (msg:"HTTP traffic detected"; sid:1000001; rev:1;)

alert tcp any any -> any 1234 (msg:"TCP traffic to port 1234 detected"; sid:1000002; rev:1;)
```

Sau đó em thực hiện `curl localhost` và `nc localhost 1234` để sinh 2 alert tương ứng 

Ta nhận được file output alert như sau: 

```log
[LOW] Aeae95e397dcd44c2981ad186e1c43f77 SID=1000001 127.0.0.1:40540 -> 127.0.0.1:80 TCP count=1 last_seen=2026-12-01T15:33:26.368976Z msg=HTTP traffic detected
[LOW] Aeae95e397dcd44c2981ad186e1c43f77 SID=1000001 127.0.0.1:40540 -> 127.0.0.1:80 TCP count=2 last_seen=2026-12-01T15:33:26.369001Z msg=HTTP traffic detected
[LOW] Aeae95e397dcd44c2981ad186e1c43f77 SID=1000001 127.0.0.1:40540 -> 127.0.0.1:80 TCP count=3 last_seen=2026-12-01T15:33:26.369021Z msg=HTTP traffic detected
[LOW] Aeae95e397dcd44c2981ad186e1c43f77 SID=1000001 127.0.0.1:40540 -> 127.0.0.1:80 TCP count=4 last_seen=2026-12-01T15:33:26.369520Z msg=HTTP traffic detected
[LOW] Aeae95e397dcd44c2981ad186e1c43f77 SID=1000001 127.0.0.1:40540 -> 127.0.0.1:80 TCP count=5 last_seen=2026-12-01T15:33:26.369606Z msg=HTTP traffic detected
[LOW] Aeae95e397dcd44c2981ad186e1c43f77 SID=1000001 127.0.0.1:40540 -> 127.0.0.1:80 TCP count=6 last_seen=2026-12-01T15:33:26.369660Z msg=HTTP traffic detected
[LOW] Ac5e9a6043aeb4a2c9737ecd7f9f1b1e2 SID=1000002 127.0.0.1:48542 -> 127.0.0.1:1234 TCP count=1 last_seen=2026-12-01T15:33:27.271485Z msg=TCP traffic to port 1234 detected
```

Nhận xét: 
- Alert object có đầy đủ các trường bắt buộc: 
    - Severity 
    - Alert ID: `Aeae95e397dcd44c2981ad186e1c43f77`/`Ac5e9a6043aeb4a2c9737ecd7f9f1b1e2`
    - Thông tin rule: SID, msg 
    - Source IP, Source port 
    - Dest IP, Dest port 
    - Last seen 
    - Count của Alert group đó 
- Alert ID là duy nhất của các alert group: 
    - `Aeae95e397dcd44c2981ad186e1c43f77`: các alert match với rule 1 
    - `Ac5e9a6043aeb4a2c9737ecd7f9f1b1e2`: các alert match với rule 2 

