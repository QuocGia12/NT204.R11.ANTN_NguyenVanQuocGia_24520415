# Test case 8 
> Với event ngoài window time thì tạo alert group mới khác 

Window time mặc định của em là 300s(5ph), có thể thay đổi bằng cách truyền tham số `--alert-aggregation-window`

Để dễ test hơn thì em sẽ truyền ``--alert-aggregation-window 10` để giảm window time xuống còn 10s 

File `test8.rules` em dùng để test như sau: 
```
alert tcp any any -> any 1234 (msg:"detected"; sid:1000001; rev:1;)
```

Sau đó em chạy 2 lần `nc localhost 1234` cách nhau 10s 

Kết quả file output alert như sau:
```log
[LOW] Ac08a560fe13945ee90e70e539da51742 SID=1000001 127.0.0.1:33662 -> 127.0.0.1:1234 TCP count=1 last_seen=2026-12-01T16:27:27.864093Z msg=detected
[LOW] Afc19e8b599334b0f8997f1246b18a202 SID=1000001 127.0.0.1:39392 -> 127.0.0.1:1234 TCP count=1 last_seen=2026-12-01T16:27:44.484370Z msg=detected

``` 
Nhận xét có 2 alert group tương ứng được sinh ra dù SID giống nhau, với alert id lần lượt là `Ac08a560fe13945ee90e70e539da51742` và `Afc19e8b599334b0f8997f1246b18a202`




