# Test case 9
> Các alert được lưu lại vào Repository 


File `test9.rules` em dùng để test như sau: 
```
alert tcp any any -> any 80 (msg:"HTTP trafffic detected"; sid:1000001; rev:1;)
alert tcp any any -> any 1234 (msg:"detected"; sid:1000002; rev:1;)
```

Sau đó em chạy `curl localhost` và `nc localhost 1234`

Kết quả nhận được 2 file `alerts.log` và `alerts.sqlite`(DB chứa các alert)

File `alerts.log`:
```log
[LOW] Ae516bbea9a8d4b219ff02cedd7cfc907 SID=1000001 127.0.0.1:40626 -> 127.0.0.1:80 TCP count=1 last_seen=2026-12-01T16:32:02.392838Z msg=HTTP trafffic detected
[LOW] Ae516bbea9a8d4b219ff02cedd7cfc907 SID=1000001 127.0.0.1:40626 -> 127.0.0.1:80 TCP count=2 last_seen=2026-12-01T16:32:02.392882Z msg=HTTP trafffic detected
[LOW] Ae516bbea9a8d4b219ff02cedd7cfc907 SID=1000001 127.0.0.1:40626 -> 127.0.0.1:80 TCP count=3 last_seen=2026-12-01T16:32:02.392905Z msg=HTTP trafffic detected
[LOW] Ae516bbea9a8d4b219ff02cedd7cfc907 SID=1000001 127.0.0.1:40626 -> 127.0.0.1:80 TCP count=4 last_seen=2026-12-01T16:32:02.394777Z msg=HTTP trafffic detected
[LOW] Ae516bbea9a8d4b219ff02cedd7cfc907 SID=1000001 127.0.0.1:40626 -> 127.0.0.1:80 TCP count=5 last_seen=2026-12-01T16:32:02.394905Z msg=HTTP trafffic detected
[LOW] Ae516bbea9a8d4b219ff02cedd7cfc907 SID=1000001 127.0.0.1:40626 -> 127.0.0.1:80 TCP count=6 last_seen=2026-12-01T16:32:02.396182Z msg=HTTP trafffic detected
[LOW] A0700acb89b6645389de5d064643a87a0 SID=1000002 127.0.0.1:37598 -> 127.0.0.1:1234 TCP count=1 last_seen=2026-12-01T16:32:04.619360Z msg=detected
```

Có 2 alert group là `Ae516bbea9a8d4b219ff02cedd7cfc907`(6 match events) và `A0700acb89b6645389de5d064643a87a0`(1 match event)


Sau đó em dùng `sqlite3` để query đến `alerts.sqlite` để kiểm tra các thông tin có được lưu lại không 

![alt text](../img/image.png)

![alt text](../img/image-1.png)


Nhận xét: các thông tin được lưu lại đầy đủ: 
- Đủ 2 alert group trong table `alert_groups`
- Đủ 7 match event table `alert_occurences`
