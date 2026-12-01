# Test case 5 
> Cho phép truyền vào SID và filter các Alert tương ứng với rule có SID đó 


Em dùng file `test5.rules` gồm 5 rules sau để test 
```
alert tcp any any -> any 1001 (msg:"TCP traffic to destination port 1001 detected"; sid:1000001; rev:1; priority:1;)
alert tcp any any -> any 1002 (msg:"TCP traffic to destination port 1002 detected"; sid:1000002; rev:1; priority:2;)
alert tcp any any -> any 1003 (msg:"TCP traffic to destination port 1003 detected"; sid:1000003; rev:1; priority:3;)
alert tcp any any -> any 1004 (msg:"TCP traffic to destination port 1004 detected"; sid:1000004; rev:1; priority:4;)
alert tcp any any -> any 1000 (msg:"TCP traffic to destination port 1000 detected"; sid:1000005; rev:1;)
```

Sau đó chạy chương trình với tham số `--alert-suppress-sid 1000001` để filter alert tương ứng với rule có SID là 1000001(tức rule 1)

Sau đó em thực hiện lần lượt các lệnh `nc localhost <port>` với port từ 1000 đến 1004 để sinh các match event tương ứng 

Kết quả file output alert như sau: 
```log
[LOW] Aa1e6e6ab2f944f86a9d05f9332e2efc0 SID=1000005 127.0.0.1:53100 -> 127.0.0.1:1000 TCP count=1 last_seen=2026-12-01T15:45:35.718781Z msg=TCP traffic to destination port 1000 detected
[HIGH] Aeb47776d49e94ea7adac68365f433839 SID=1000002 127.0.0.1:36028 -> 127.0.0.1:1002 TCP count=1 last_seen=2026-12-01T15:45:38.336528Z msg=TCP traffic to destination port 1002 detected
[MEDIUM] Aaf8840618ddd4a5986af2a60ba2037cb SID=1000003 127.0.0.1:49744 -> 127.0.0.1:1003 TCP count=1 last_seen=2026-12-01T15:45:39.333710Z msg=TCP traffic to destination port 1003 detected
[LOW] A04fb69a4e132433584d636b4d11bb18a SID=1000004 127.0.0.1:58640 -> 127.0.0.1:1004 TCP count=1 last_seen=2026-12-01T15:45:40.591511Z msg=TCP traffic to destination port 1004 detected
```

Nhận xét: đúng như mong muốn, alert tương ứng với rule có SID `1000001` không được sinh ra (dù traffic từ lệnh `nc localhost 1001` vẫn match rule 1)
