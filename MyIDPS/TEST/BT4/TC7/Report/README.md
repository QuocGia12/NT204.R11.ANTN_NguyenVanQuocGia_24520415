# Test case 7 
> Event lặp trong window time được aggregate và các trường `count`, `first_seen`, `last_seen` chính xác.

Window time mặc định của em là 300s(5ph), có thể thay đổi bằng cách truyền tham số `--alert-aggregation-window`


Em dùng file `test7.rules` có rule sau để test: 
```
alert tcp any any -> any 80 (msg:"HTTP traffic detected"; sid:1000001; rev:1;)
```

Sau đó em thực hiện `curl localhost` alert tương ứng 

Ta nhận được file output alert như sau: 

```log
[LOW] Aeae95e397dcd44c2981ad186e1c43f77 SID=1000001 127.0.0.1:40540 -> 127.0.0.1:80 TCP count=1 last_seen=2026-12-01T15:33:26.368976Z msg=HTTP traffic detected
[LOW] Aeae95e397dcd44c2981ad186e1c43f77 SID=1000001 127.0.0.1:40540 -> 127.0.0.1:80 TCP count=2 last_seen=2026-12-01T15:33:26.369001Z msg=HTTP traffic detected
[LOW] Aeae95e397dcd44c2981ad186e1c43f77 SID=1000001 127.0.0.1:40540 -> 127.0.0.1:80 TCP count=3 last_seen=2026-12-01T15:33:26.369021Z msg=HTTP traffic detected
[LOW] Aeae95e397dcd44c2981ad186e1c43f77 SID=1000001 127.0.0.1:40540 -> 127.0.0.1:80 TCP count=4 last_seen=2026-12-01T15:33:26.369520Z msg=HTTP traffic detected
[LOW] Aeae95e397dcd44c2981ad186e1c43f77 SID=1000001 127.0.0.1:40540 -> 127.0.0.1:80 TCP count=5 last_seen=2026-12-01T15:33:26.369606Z msg=HTTP traffic detected
[LOW] Aeae95e397dcd44c2981ad186e1c43f77 SID=1000001 127.0.0.1:40540 -> 127.0.0.1:80 TCP count=6 last_seen=2026-12-01T15:33:26.369660Z msg=HTTP traffic detected
```

Nhận xét: output sinh ra chỉ có 1 alert group với alert id là `Aeae95e397dcd44c2981ad186e1c43f77`, count = 6, mỗi alert có thời gian sinh ra alert 

Ta dùng `sqlite3` để query đến table `alert_groups` trong DB(lưu trong file `alerts.sqlite`) thì thấy được chỉ có một alert group với id là `Aeae95e397dcd44c2981ad186e1c43f77`, có đầy đủ các trường như yêu cầu: count, first seen, last seen 

![alt text](../img/image.png)


