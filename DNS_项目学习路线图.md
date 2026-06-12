# DNS 项目学习路线图

## 一、定位

建议你把答辩主线放在模块化版本：`build.ps1` + `src/*.c` + `dnsrelay_clean.exe`。  
它比单文件版 `dnsrelay.c` 更完整，额外实现了缓存、请求 ID 中继表、端口参数和跨平台封装。  
`dnsrelay.c` 更像早期/教学版，适合答辩时补充说明“我后续如何重构和优化”。

---

## 二、核心数据流

### 1. 请求进入

客户端通过 UDP 向本机 53 端口，或 `-p` 指定端口，发送 DNS 查询报文。

### 2. 报文解析

`src/main.c` 收包后调用：

- `dns_parse_header`
- `dns_parse_question`

把原始字节流解析成：

- `DnsHeader`
- `DnsQuestion`

### 3. 本地域名表优先

若查询是 `A + IN`，先调用 `name_table_find` 查本地域名表：

- 命中普通记录：本地构造 A 记录响应
- 命中 `0.0.0.0`：模块化版返回 `NXDOMAIN`

### 4. 缓存命中

如果本地表未命中，则调用 `dns_cache_get`：

- 命中缓存时直接复用完整响应包
- 只把事务 ID 改回当前客户端的 ID

### 5. 转发到上游 DNS

若缓存仍未命中：

- `relay_alloc_id` 保存原始 ID、客户端地址、查询名等信息
- 将报文 ID 改成新的 relay ID
- 发往上游 DNS

### 6. 上游响应回来

收到上游响应后：

- `relay_find` 找回原始请求
- 恢复原始事务 ID
- `dns_cache_put_response` 按 TTL 写入缓存
- 将响应发回客户端

### 7. 协议与关键参数

- 传输协议：UDP
- 默认监听端口：53
- DNS 头部长度：12 字节
- 查询类型：`A=1`
- 类别：`IN=1`
- 最大 DNS 包长：4096 字节
- Relay 超时：5000 ms
- 缓存 TTL 上限：300 秒
- 本地响应 TTL：60 秒

---

## 三、推荐阅读顺序

---

## 1. `build.ps1`

### 1. 文件路径

`D:\专业课\大二下\计算机网络课设\DNS\build.ps1`

### 2. 核心职责

构建模块化主版本 `dnsrelay_clean.exe`。

### 3. 关键代码段说明

- `Get-ChildItem .\src *.c`：收集全部模块源文件。
- `gcc -std=c11 -Wall -Wextra -O2 -o dnsrelay_clean.exe ... -lws2_32`：统一编译并链接 Windows Socket 库。

### 4. 依赖关系

构建命令/老师现场编译 -> 本文件 -> `src/*.c` -> `dnsrelay_clean.exe`

### 5. 验收关联

`2 演示 / 3 加功能 / 4 定位篡改`

---

## 2. `src/main.c`

### 1. 文件路径

`D:\专业课\大二下\计算机网络课设\DNS\src\main.c`

### 2. 核心职责

程序入口，负责参数解析、套接字初始化、主循环分发、本地命中/缓存/转发/响应回写。

### 3. 关键代码段说明

- `parse_options`：解析 `-d`、`-dd`、`-p`、上游 DNS 地址和表文件路径。
- `handle_client_query`：客户端请求主处理链路，决定走本地表、缓存还是上游转发。
- `handle_upstream_response`：处理上游响应，恢复原始 ID、写缓存并发回客户端。
- `same_endpoint`：判断收到的 UDP 包是否来自配置的上游 DNS。
- 主循环中的 `select + recvfrom`：负责非阻塞轮询和周期性清理过期 relay 表项。

### 4. 依赖关系

命令行参数/UDP socket -> 本文件 -> `dns_packet` / `name_table` / `cache` / `relay` / `platform`

### 5. 验收关联

`1 提问 / 2 演示 / 3 加功能 / 4 定位篡改`

---

## 3. `src/dns_packet.h`

### 1. 文件路径

`D:\专业课\大二下\计算机网络课设\DNS\src\dns_packet.h`

### 2. 核心职责

定义 DNS 报文常量、头结构、问题结构和报文处理接口。

### 3. 关键代码段说明

- `DnsHeader`：对应 RFC 1035 的 12 字节 DNS 头。
- `DnsQuestion`：保存域名、查询类型、类以及问题段偏移。
- `DNS_DEFAULT_LOCAL_TTL`、`DNS_MAX_PACKET_SIZE`：为后续构包和缓存提供基础约束。

### 4. 依赖关系

`src/main.c` / `src/cache.c` / `src/relay.h` -> 本文件 -> `src/dns_packet.c`

### 5. 验收关联

`1 提问 / 3 加功能 / 4 定位篡改`

---

## 4. `src/dns_packet.c`

### 1. 文件路径

`D:\专业课\大二下\计算机网络课设\DNS\src\dns_packet.c`

### 2. 核心职责

完成 DNS 报文解析、压缩域名读取、错误响应/本地 A 记录响应构造、TTL 提取。

### 3. 关键代码段说明

- `dns_read_name`：支持压缩指针读取，并限制跳转次数，避免循环引用。
- `dns_parse_question`：从报文中解析出查询域名、类型和类。
- `dns_build_a_response`：在原始 Question 基础上拼接 1 条 A 记录 Answer。
- `dns_build_error_response`：构造错误响应，如格式错误、操作码不支持、服务器失败等。
- `dns_extract_min_a_ttl`：从上游应答中提取最小 A 记录 TTL，供缓存使用。

### 4. 依赖关系

`src/main.c` / `src/cache.c` -> 本文件 -> 原始 DNS 字节报文

### 5. 验收关联

`1 提问 / 2 演示 / 3 加功能 / 4 定位篡改`

---

## 5. `src/name_table.h`

### 1. 文件路径

`D:\专业课\大二下\计算机网络课设\DNS\src\name_table.h`

### 2. 核心职责

定义本地域名表的数据结构和查询接口。

### 3. 关键代码段说明

- `NameTableEntry`：保存域名和网络字节序 IPv4。
- `NameTable`：以动态数组形式保存全部本地映射项。
- `name_table_find`：对外提供域名查找接口。

### 4. 依赖关系

`src/main.c` -> 本文件 -> `src/name_table.c`

### 5. 验收关联

`1 提问 / 3 加功能 / 4 定位篡改`

---

## 6. `src/name_table.c`

### 1. 文件路径

`D:\专业课\大二下\计算机网络课设\DNS\src\name_table.c`

### 2. 核心职责

加载 `dnsrelay.txt`，统一转小写、动态扩容、排序并支持二分查找。

### 3. 关键代码段说明

- `name_table_load`：读取 `IP domain` 格式配置，完成装载和排序。
- `dup_lower`：把域名统一转成小写，保证大小写不敏感匹配。
- `reserve_entry`：当表空间不足时进行扩容。
- `name_table_find`：对已排序数组执行二分查找。

### 4. 依赖关系

`dnsrelay.txt` -> 本文件 -> `src/main.c` 的本地命中处理逻辑

### 5. 验收关联

`1 提问 / 2 演示 / 3 加功能 / 4 定位篡改`

---

## 7. `src/cache.h`

### 1. 文件路径

`D:\专业课\大二下\计算机网络课设\DNS\src\cache.h`

### 2. 核心职责

定义 DNS 缓存项、容量和缓存读写接口。

### 3. 关键代码段说明

- `DnsCacheEntry`：直接保存完整响应包、过期时间和最近使用时间。
- `DNS_CACHE_DEFAULT_CAPACITY=1024`：默认缓存容量。
- `DNS_CACHE_MAX_TTL=300`：缓存最大保留时间上限。

### 4. 依赖关系

`src/main.c` -> 本文件 -> `src/cache.c`

### 5. 验收关联

`1 提问 / 3 加功能 / 4 定位篡改`

---

## 8. `src/cache.c`

### 1. 文件路径

`D:\专业课\大二下\计算机网络课设\DNS\src\cache.c`

### 2. 核心职责

实现缓存初始化、TTL 过期判断、LRU 风格替换和命中回包。

### 3. 关键代码段说明

- `dns_cache_get`：命中缓存后复制完整响应包，并把事务 ID 改成当前客户端 ID。
- `dns_cache_put_response`：只缓存 `A + IN` 的成功应答，并按 TTL 计算过期时间。
- `copy_lower_name`：统一小写，确保查询名比较不受大小写影响。

### 4. 依赖关系

`src/main.c` -> 本文件 -> `src/dns_packet.c` 的 TTL 提取逻辑

### 5. 验收关联

`1 提问 / 2 演示 / 3 加功能 / 4 定位篡改`

---

## 9. `src/relay.h`

### 1. 文件路径

`D:\专业课\大二下\计算机网络课设\DNS\src\relay.h`

### 2. 核心职责

定义请求中继表，用于保存“客户端请求 <-> 上游响应”的映射关系。

### 3. 关键代码段说明

- `RelayEntry`：保存原始 ID、relay ID、客户端地址、查询名、类型、类和时间戳。
- `RELAY_TABLE_CAPACITY=4096`：限制同时在途请求数量。
- `RELAY_TIMEOUT_MS=5000`：定义请求在中继表中的最大保留时间。

### 4. 依赖关系

`src/main.c` -> 本文件 -> `src/relay.c`

### 5. 验收关联

`1 提问 / 3 加功能 / 4 定位篡改`

---

## 10. `src/relay.c`

### 1. 文件路径

`D:\专业课\大二下\计算机网络课设\DNS\src\relay.c`

### 2. 核心职责

分配唯一 relay ID、按 relay ID 查找请求、超时清理。

### 3. 关键代码段说明

- `relay_alloc_id`：为每个转发请求分配不冲突的中继 ID。
- `relay_find`：收到上游响应后，根据 relay ID 找回原请求上下文。
- `relay_remove_expired`：清理超时未返回的请求，避免表项泄漏。

### 4. 依赖关系

`src/main.c` -> 本文件 -> 上下游请求/响应的映射恢复

### 5. 验收关联

`1 提问 / 2 演示 / 3 加功能 / 4 定位篡改`

---

## 11. `src/platform.h`

### 1. 文件路径

`D:\专业课\大二下\计算机网络课设\DNS\src\platform.h`

### 2. 核心职责

屏蔽 Windows 与 POSIX 的 socket/时间接口差异。

### 3. 关键代码段说明

- 定义 `socket_t`、`SOCKET_INVALID`，统一不同平台的 socket 类型。
- 声明 `platform_init`、`platform_cleanup`、`platform_now_ms`、`platform_socket_error` 等接口。

### 4. 依赖关系

`src/main.c` / `src/relay.h` -> 本文件 -> `src/platform.c`

### 5. 验收关联

`1 提问 / 3 加功能`

---

## 12. `src/platform.c`

### 1. 文件路径

`D:\专业课\大二下\计算机网络课设\DNS\src\platform.c`

### 2. 核心职责

实现平台初始化、关闭 socket、时间获取和错误信息封装。

### 3. 关键代码段说明

- Windows 分支：使用 `WSAStartup`、`closesocket`、`GetTickCount64`。
- POSIX 分支：使用 `close`、`gettimeofday`。
- `platform_socket_error`：统一返回当前 socket 错误文本。

### 4. 依赖关系

`src/platform.h` -> 本文件 -> `src/main.c`

### 5. 验收关联

`1 提问 / 2 演示 / 3 加功能`

---

## 13. `dnsrelay.txt`

### 1. 文件路径

`D:\专业课\大二下\计算机网络课设\DNS\dnsrelay.txt`

### 2. 核心职责

本地域名表和屏蔽表，是项目最容易被现场篡改的资源文件。

### 3. 关键代码段说明

- 当前共有 209 行，其中 208 条非空记录。
- 其中 203 条是 `0.0.0.0` 屏蔽项，5 条是本地解析项。
- 混合大小写和重复项是刻意保留的测试数据，用于验证大小写不敏感和重复配置场景。
- 已知样例：`test1 -> 11.111.11.111`、`test2 -> 22.22.222.222`、`sina -> 202.108.33.89`。

### 4. 依赖关系

本文件 -> `name_table_load` / `load_config` -> 本地命中与屏蔽逻辑

### 5. 验收关联

`1 提问 / 2 演示 / 3 加功能 / 4 定位篡改`

---

## 14. `build.bat`

### 1. 文件路径

`D:\专业课\大二下\计算机网络课设\DNS\build.bat`

### 2. 核心职责

构建单文件教学版 `dnsrelay_student.exe`。

### 3. 关键代码段说明

- 优先尝试 MinGW 的 `gcc` 编译。
- 若 `gcc` 不可用，则尝试 MSVC 的 `cl`。
- 只编译 `dnsrelay.c`，不依赖 `src` 目录中的模块化实现。

### 4. 依赖关系

构建命令/老师现场编译 -> 本文件 -> `dnsrelay.c` -> `dnsrelay_student.exe`

### 5. 验收关联

`2 演示 / 3 加功能 / 4 定位篡改`

---

## 15. `dnsrelay.c`

### 1. 文件路径

`D:\专业课\大二下\计算机网络课设\DNS\dnsrelay.c`

### 2. 核心职责

单文件版 DNS relay，实现本地表、上游转发和日志，但没有缓存和独立 relay 表。

### 3. 关键代码段说明

- `load_config` / `find_in_table`：使用线性查表实现本地域名映射。
- `parse_dns_name`：支持 DNS 压缩域名解析。
- `build_response`：直接构造本地 A 记录响应。
- `main`：每次上游转发都临时创建一个 socket，处理方式简单但效率较低。
- 该版本命中 `0.0.0.0` 时返回的是 `0.0.0.0`，而不是 `NXDOMAIN`，与模块化版本语义不同。

### 4. 依赖关系

`build.bat` + `dnsrelay.txt` -> 本文件 -> `dnsrelay_student.exe` / `dnsrelay.exe`

### 5. 验收关联

`1 提问 / 2 演示 / 3 加功能 / 4 定位篡改`

---

## 16. `dnsrelay.log`

### 1. 文件路径

`D:\专业课\大二下\计算机网络课设\DNS\dnsrelay.log`

### 2. 核心职责

单文件版运行日志文件。

### 3. 关键代码段说明

- 无源码逻辑。
- 由 `dnsrelay.c` 中的 `log_query` 函数追加写入。
- 现场定位“请求是否收到、是本地命中还是转发失败”时很有用。

### 4. 依赖关系

`dnsrelay.c` -> 本文件 -> 运行过程记录与问题定位

### 5. 验收关联

`2 演示 / 4 定位篡改`

---

## 17. `dnsrelay_clean.out.log`

### 1. 文件路径

`D:\专业课\大二下\计算机网络课设\DNS\dnsrelay_clean.out.log`

### 2. 核心职责

模块化版本上一次标准输出记录。

### 3. 关键代码段说明

- 当前记录显示：曾成功以 `UDP 5300`、上游 `8.8.8.8` 启动。
- 同时加载了 `208` 条非空表项。
- 这是你现场解释“如何绕开 53 端口权限/占用问题”的现成证据。

### 4. 依赖关系

`dnsrelay_clean.exe` 运行 -> 本文件 -> 演示参数与历史输出回溯

### 5. 验收关联

`2 演示 / 4 定位篡改`

---

## 18. `dnsrelay_clean.err.log`

### 1. 文件路径

`D:\专业课\大二下\计算机网络课设\DNS\dnsrelay_clean.err.log`

### 2. 核心职责

模块化版本错误输出记录。

### 3. 关键代码段说明

- 当前为空。
- 说明最近一次被记录的运行过程中，没有标准错误输出。
- 如果现场运行报错，这个文件会是第一排查点之一。

### 4. 依赖关系

`dnsrelay_clean.exe` 运行 -> 本文件 -> 异常排查

### 5. 验收关联

`2 演示 / 4 定位篡改`

---

## 四、老师最可能追问的设计点

### 1. 为什么 `name_table` 用“排序动态数组 + 二分查找”而不是链表

因为该项目是“加载一次、查询很多次”的典型读多写少场景。  
排序数组实现简单、可控、容易手写，查询效率又明显优于线性链表。

### 2. 为什么所有域名都统一转小写

DNS 域名比较默认大小写不敏感。  
统一转小写可以避免 `WWW.5DSOFT.com` 这种混合大小写导致本地表匹配失败。

### 3. 为什么要设计 `relay_id`

多个客户端可能使用相同的 DNS 事务 ID。  
如果直接原样转发，收到上游响应后就无法准确知道该还给哪个客户端。

### 4. 为什么缓存保存“完整响应包”而不是只存 IP

因为这样可以最大程度保留上游返回的完整报文结构，只需修改事务 ID 即可回包。  
实现更简单，也更贴近真正的 DNS relay 行为。

### 5. 为什么只对 `A + IN` 做本地解析和缓存

因为 `dnsrelay.txt` 只描述 IPv4 地址映射。  
本地构包逻辑当前也只支持 A 记录，其他类型直接透传最稳妥。

### 6. 为什么模块化版把 `0.0.0.0` 当成 `NXDOMAIN`，单文件版却回 `0.0.0.0`

这是两套实现的设计差异。  
你可以主动说明：单文件版更偏向作业原型，模块化版在语义上更接近标准错误响应。

---

## 五、脆弱点速查表

### 1. `dnsrelay.txt` 内容被改

- 原始正确值/期望行为：
  - `test1 -> 11.111.11.111`
  - `sina -> 202.108.33.89`
  - `www.5dsoft.com` 被屏蔽
- 被篡改后的典型异常现象：
  - 本地命中失效
  - 屏蔽失效
  - `nslookup` 结果和预期不一致
- 定位步骤：
  - 先打开 `dnsrelay.txt`
  - 再看 `name_table_load` / `find_in_table`
  - 用已知样例 `nslookup` 快速复测

### 2. 监听端口被改

- 原始正确值/期望行为：
  - 模块化版默认监听 53
  - 也支持 `-p 5300`
- 被篡改后的典型异常现象：
  - `nslookup 127.0.0.1` 无响应
  - 程序启动后 `bind` 失败
- 定位步骤：
  - 先看启动输出
  - 再查 `src/main.c` 中 `DEFAULT_LISTEN_PORT`
  - 检查 `parse_options`
  - 若 53 不通，现场直接切 `5300`

### 3. 上游 DNS 地址被改

- 原始正确值/期望行为：
  - 模块化版默认 `202.106.0.20`
  - 单文件版默认 `114.114.114.114`
  - 历史成功运行参数还包括 `8.8.8.8`
- 被篡改后的典型异常现象：
  - 本地表能解析
  - 所有转发查询都超时
- 定位步骤：
  - 先看启动 banner 或命令行参数
  - 再查 `DEFAULT_DNS_SERVER` 或 `DEFAULT_UPSTREAM`
  - 用一个不在本地表中的域名做转发测试

### 4. Relay ID 恢复逻辑被改坏

- 原始正确值/期望行为：
  - 发上游前改为 relay ID
  - 回客户端前恢复 original ID
- 被篡改后的典型异常现象：
  - 上游有响应
  - 客户端仍显示超时或响应错乱
- 定位步骤：
  - 用 `-dd` 打开详细日志
  - 查看 `relay:` 与 `response:` 输出
  - 再查 `dns_set_id`、`relay_alloc_id`、`relay_find`

### 5. 上下游分流判断被改坏

- 原始正确值/期望行为：
  - 来自上游 DNS 且是响应包时，进入 `handle_upstream_response`
- 被篡改后的典型异常现象：
  - 本地命中正常
  - 转发查询始终失败
- 定位步骤：
  - 查看 `src/main.c` 主循环中的 `same_endpoint` + `dns_is_response`
  - 若这里错误，上游响应会被误当成客户端查询

### 6. Relay 超时被改得过小

- 原始正确值/期望行为：
  - `RELAY_TIMEOUT_MS = 5000`
- 被篡改后的典型异常现象：
  - 网络稍慢时响应经常被当作超时请求清理
  - 日志中出现过多 `expired relay entries`
- 定位步骤：
  - 查 `src/relay.h`
  - 再观察详细日志中的过期提示
  - 对照 `relay_remove_expired`

### 7. 缓存 TTL 逻辑被改坏

- 原始正确值/期望行为：
  - 第二次查询同一域名应可能触发 `cache hit`
  - TTL 上限为 300 秒
- 被篡改后的典型异常现象：
  - 每次都访问上游
  - 或缓存长时间不失效
- 定位步骤：
  - 查 `DNS_CACHE_MAX_TTL`
  - 再看 `dns_cache_put_response`
  - 用 `-dd` 连续查询相同域名验证

### 8. 大小写归一化逻辑被改坏

- 原始正确值/期望行为：
  - `WWW.5DSOFT.com` 应与 `www.5dsoft.com` 一样命中
- 被篡改后的典型异常现象：
  - 小写能命中
  - 大写或混合大小写不能命中
- 定位步骤：
  - 查 `dup_lower`
  - 查 `copy_lower_name`
  - 查 `dns_read_name`
  - 再看 `find_in_table` / `name_table_find`

---

## 六、现场加功能时优先改哪

### 1. 加 `AAAA` 支持

优先改：

- `src/dns_packet.h`
- `src/dns_packet.c`
- `src/main.c`

同时需要重新设计 `dnsrelay.txt` 的配置格式，因为当前只支持 IPv4 A 记录。

### 2. 加“热重载域名表”

优先改：

- `src/main.c`：增加触发重载的控制逻辑
- `src/name_table.c`：复用现有加载和释放流程

### 3. 加统计信息或详细日志

优先改：

- `src/main.c`

因为所有关键路径最终都汇合在主循环与两个核心处理函数中。

---

## 七、外围文件说明

以下文件不参与运行时主调用链，但很适合答辩准备：

- `RFC1034(1).TXT`
- `RFC1035.TXT`
- `RFC1035(1).pdf`

用途：协议理论依据，适合应对“DNS 报文格式”“压缩指针”“TTL”之类的问题。

- `用nslookup验证dnsrelay的步骤.pdf`

用途：适合演示前快速复习测试流程。

- `计算机网络课程设计-DNS(4).pdf`
- `《计算机网络课程设计》任务书.pdf`
- `Socket网络程序设计简介.pdf`
- `课程设计报告封面(1).doc`

用途：课程材料、任务背景与报告附件，不参与程序运行。

---

## 八、复习建议

答辩前建议按下面顺序复习：

1. 先背熟 `src/main.c` 的完整请求处理链。
2. 再掌握 `dns_packet.c` 的报文解析与构包。
3. 然后记住 `name_table.c`、`cache.c`、`relay.c` 三个核心支撑模块。
4. 最后把 `dnsrelay.txt` 的关键样例、常量配置和脆弱点速查表过一遍。

如果老师要求现场改功能或排错，你优先从下面三个入口切入：

- 功能入口：`src/main.c`
- 报文入口：`src/dns_packet.c`
- 配置入口：`dnsrelay.txt`

