# Test case 4 
> Filter các Alert có Severity dưới ngưỡng mong muốn 


Em dùng file `test4.rules` gồm 5 rules sau để test 
```
alert tcp any any -> any 1001 (msg:"TCP traffic to destination port 1001 detected"; sid:1000001; rev:1; priority:1;)
alert tcp any any -> any 1002 (msg:"TCP traffic to destination port 1002 detected"; sid:1000002; rev:1; priority:2;)
alert tcp any any -> any 1003 (msg:"TCP traffic to destination port 1003 detected"; sid:1000003; rev:1; priority:3;)
alert tcp any any -> any 1004 (msg:"TCP traffic to destination port 1004 detected"; sid:1000004; rev:1; priority:4;)
alert tcp any any -> any 1000 (msg:"TCP traffic to destination port 1000 detected"; sid:1000005; rev:1;)
```

Sau đó chạy chương trình với tham số `--alert-min-severity MEDIUM` để chỉ lấy các alert có Severity từ MEDIUM trở lên 

Sau đó em thực hiện lần lượt các lệnh `nc localhost <port>` với port từ 1000 đến 1004 để sinh các match event tương ứng 

Kết quả file output alert như sau: 
```log
[CRITICAL] A46127ce5e03a4cef8a054750e39fdd8f SID=1000001 127.0.0.1:33526 -> 127.0.0.1:1001 TCP count=1 last_seen=2026-12-01T15:52:43.171717Z msg=TCP traffic to destination port 1001 detected
[HIGH] A4aabd23c0a3842b5b7081f8b55f949a8 SID=1000002 127.0.0.1:38066 -> 127.0.0.1:1002 TCP count=1 last_seen=2026-12-01T15:52:44.639920Z msg=TCP traffic to destination port 1002 detected
[MEDIUM] A0d91645f377241c9b845aa707ae454b6 SID=1000003 127.0.0.1:41096 -> 127.0.0.1:1003 TCP count=1 last_seen=2026-12-01T15:52:46.485490Z msg=TCP traffic to destination port 1003 detected

```

Nhận xét: đúng như mong muốn, các alert có priority LOW không được sinh ra(dù traffic từ lệnh `nc localhost 1000` và `nc localhost 1004` vẫn match rule 4 và 5(severity LOW))

