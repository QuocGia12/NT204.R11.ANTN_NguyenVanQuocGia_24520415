# Test case 12 
> Report xếp hạng top SID và source/dst IP đúng 

Em dùng file `test12.rules` gồm 5 rules sau để test 
```
alert tcp any any -> any 1001 (msg:"TCP traffic to destination port 1001 detected"; sid:1000001; rev:1; priority:1;)
alert tcp any any -> any 1002 (msg:"TCP traffic to destination port 1002 detected"; sid:1000002; rev:1; priority:2;)
alert tcp any any -> any 1003 (msg:"TCP traffic to destination port 1003 detected"; sid:1000003; rev:1; priority:3;)
alert tcp any any -> any 1004 (msg:"TCP traffic to destination port 1004 detected"; sid:1000004; rev:1; priority:4;)
alert tcp any any -> any 1000 (msg:"TCP traffic to destination port 1000 detected"; sid:1000005; rev:1;)
```


Sau đó em thực hiện lần lượt các lệnh `nc localhost <port>` với port từ 1000 đến 1004 để sinh các match event tương ứng 

Kết quả file output alert như sau: 
```log
[LOW] Ae746d9fc15ac402b929bc13039931e95 SID=1000005 127.0.0.1:54094 -> 127.0.0.1:1000 TCP count=1 last_seen=2026-12-01T20:32:25.122262Z msg=TCP traffic to destination port 1000 detected
[CRITICAL] Afe972a4944514ca7af9c7e7a57dcc485 SID=1000001 127.0.0.1:41730 -> 127.0.0.1:1001 TCP count=1 last_seen=2026-12-01T20:32:26.255260Z msg=TCP traffic to destination port 1001 detected
[HIGH] A4d84914f69014fb1b5e701f680de5b49 SID=1000002 127.0.0.1:35618 -> 127.0.0.1:1002 TCP count=1 last_seen=2026-12-01T20:32:27.046091Z msg=TCP traffic to destination port 1002 detected
[MEDIUM] Ab344be52021f4d879e2e3019a9087693 SID=1000003 127.0.0.1:33620 -> 127.0.0.1:1003 TCP count=1 last_seen=2026-12-01T20:32:28.059089Z msg=TCP traffic to destination port 1003 detected
[LOW] Ab5efda0a0ad944099ce57fae7bd4f923 SID=1000004 127.0.0.1:56204 -> 127.0.0.1:1004 TCP count=1 last_seen=2026-12-01T20:32:29.569266Z msg=TCP traffic to destination port 1004 detected

```

Sau đó, em chạy `result_main.py` để sinh report tương ứng 
```
IDS SECURITY REPORT
Period: 2026-11-15T00:00:00Z -> 2026-12-16T00:00Z
Total alert groups: 5
Total count: 5
Severity: Critical=1 | High=1 | Medium=1 | Low=2
Top SID
  1000001: 1
  1000002: 1
  1000003: 1
  1000004: 1
  1000005: 1
Top classtype
  UNKNOWN: 5
Top source IP
  127.0.0.1: 5
Top destination IP
  127.0.0.1: 5
Transport protocol
  TCP: 5
Application protocol
  UNKNOWN: 5
Alerts by time
  2026-12-01T20:00:00Z: 5
```

Ta thấy được top SID, source IP, dest IP đúng với dữ liệu: 
- TOP SID: 
```
Top SID
  1000001: 1
  1000002: 1
  1000003: 1
  1000004: 1
  1000005: 1
```
- Top source IP: 
```
Top source IP
  127.0.0.1: 5
```
- Top destination IP: 
```
Top destination IP
  127.0.0.1: 5
```

