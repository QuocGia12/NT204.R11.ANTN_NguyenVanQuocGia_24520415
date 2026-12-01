# Test case 2 
> Ánh xạ đúng từ priority của rule sang severity alert theo cấu hình

Cấu hình mapping priority sang severity hiện tại của em là 

| Rule priority | Severity |
|---:|---|
| 1 | `CRITICAL` |
| 2 | `HIGH` |
| 3 | `MEDIUM` |
| 4 trở lên | `LOW` |
| thiếu priority | `LOW` |

File `test2.rules` em dùng để test như sau

```
alert tcp any any -> any 1001 (msg:"TCP traffic to destination port 1001 detected"; sid:1000001; rev:1; priority:1;)
alert tcp any any -> any 1002 (msg:"TCP traffic to destination port 1002 detected"; sid:1000002; rev:1; priority:2;)
alert tcp any any -> any 1003 (msg:"TCP traffic to destination port 1003 detected"; sid:1000003; rev:1; priority:3;)
alert tcp any any -> any 1004 (msg:"TCP traffic to destination port 1004 detected"; sid:1000004; rev:1; priority:4;)
alert tcp any any -> any 1000 (msg:"TCP traffic to destination port 1000 detected"; sid:1000005; rev:1;)
```

=> Có đầy đủ priority từ 1 đến 4 và rule cuối không có priority 

Sau đó em thực hiện lần lượt các lệnh `nc localhost <port>` với port từ 1000 đến 1004 để sinh các alert tương ứng 

Kết quả file output alert như sau: 
```log
[LOW] Aa1e6e6ab2f944f86a9d05f9332e2efc0 SID=1000005 127.0.0.1:53100 -> 127.0.0.1:1000 TCP count=1 last_seen=2026-12-01T15:45:35.718781Z msg=TCP traffic to destination port 1000 detected
[CRITICAL] Ae063c079bd24487b9084de87e3f57c60 SID=1000001 127.0.0.1:60720 -> 127.0.0.1:1001 TCP count=1 last_seen=2026-12-01T15:45:37.029306Z msg=TCP traffic to destination port 1001 detected
[HIGH] Aeb47776d49e94ea7adac68365f433839 SID=1000002 127.0.0.1:36028 -> 127.0.0.1:1002 TCP count=1 last_seen=2026-12-01T15:45:38.336528Z msg=TCP traffic to destination port 1002 detected
[MEDIUM] Aaf8840618ddd4a5986af2a60ba2037cb SID=1000003 127.0.0.1:49744 -> 127.0.0.1:1003 TCP count=1 last_seen=2026-12-01T15:45:39.333710Z msg=TCP traffic to destination port 1003 detected
[LOW] A04fb69a4e132433584d636b4d11bb18a SID=1000004 127.0.0.1:58640 -> 127.0.0.1:1004 TCP count=1 last_seen=2026-12-01T15:45:40.591511Z msg=TCP traffic to destination port 1004 detected

```

Nhận xét: kết quả severity được mapping đúng với priority của rule: 
- Rule 1(priority 1, dest port 1001) -> CRITICAL
- Rule 2(priority 2, dest port 1002) -> HIGH
- Rule 3(priority 3, dest port 1003) -> MEDIUM
- Rule 4(priority 4, dest port 1004) -> LOW
- Rule 5(priority không có, dest port 1000) -> LOW
