# Test case 10 
> Query repository và kết quả mong đợi là truy vấn đúng theo thời gian và ít nhất một tiêu chí khác.


File `test10.rules` em dùng để test như sau: 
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



Sau đó em dùng `sqlite3` để query đến `alerts.sqlite` 

Đầu tiên em kiểm tra toàn bộ table `alerts_occurence`
![alt text](../img/image.png)

Tiếp theo em sẽ query sử dụng 2 điều kiện where: 
- `event_timestamp >= '2026-12-01T16:32:00Z' AND event_timestamp < '2026-12-01T16:33:00Z'`: thời gian chứa luôn cả các event khác 
- `alert_id = 'A0700acb89b6645389de5d064643a87a0'`

Kết quả mong đợi là chỉ có event thứ 7 được trả về thôi 


![alt text](../img/image-1.png)

-> kết quả đúng như yêu cầu  
