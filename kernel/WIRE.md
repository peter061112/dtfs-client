# DTF1 原生客户端协议 v1

C 内核模块直接连接 Rust server 的 `native_listen` TCP 监听口。该口默认关闭，
不得猜测或复用 HTTP 端口。所有数值使用大端；请求和响应都必须校验 magic、
version、opcode、request_id 与长度。**控制通道**一个 socket 同时只处理一个请求，
mount 使用有界 socket pool 并行；DTF1-D 数据通道允许流水线（见「能力协商」）。
失败不会自动重放不确定是否完成的写请求。

本文件与 `kernel/dtf1_proto.h` 于 2026-11-11（UC-031 P0/T1）冻结；两者必须同步修改。

## 版本与冻结规则

- 控制通道 wire `version` **恒为 1**，不因新增 opcode 或能力而提升。
- opcode 表冻结：`31=READ_BATCH`、`32=WRITE_BATCH`、`33=DTFS_CLAIM`、`34=CAPS`；
  2026-11-11 T10 追加 `35=META_BATCH`（能力位 CAPS bit3 `DTFS_CAP_META_BATCH`，
  控制通道 version 仍为 1；权威布局注释见 `crates/server/src/dtf1_meta.rs`）。
  2026-11-11 A23 追加 `36=LOOKUP_OPEN`、`38=CLONE`（`37` 保留避让在研项；能力位
  CAPS bit4 `DTFS_CAP_LOOKUP_OPEN`、bit5 `DTFS_CAP_CLONE`；控制通道 version
  仍为 1）。
  2026-11-12 A23 追加 `39=READDIR_COOKIE`（能力位 CAPS bit6
  `DTFS_CAP_READDIR_COOKIE`；控制通道 version 仍为 1）。
  1..30 的既有值不得改变；新增能力只能使用新 opcode 或 `CAPS(34)`。
- 未知 opcode 返回 `ENOSYS`，**连接保持可用**；客户端据此回退。
- 数据面能力只经 `CAPS(34)` 协商；DTF1-D 是独立数据连接子协议，版本在 CAPS
  中协商，不改控制通道 version。
- 旧客户端（不发送 CAPS/CLAIM）继续走 v1 控制通道数据路径；旧服务端对
  CAPS/CLAIM 返回 ENOSYS，新客户端回落。

### ENOSYS 能力探测契约（静态检查基线说明）

- `ENOSYS` 在本协议中**只表示"该 opcode 不受支持"**，不是 syscall 号错误；
  服务端对未知 opcode 返回 ENOSYS 并保持连接可用（见上）。
- 客户端仅在两个能力探测点消费它：`CAPS(34)` 与 `CLAIM(33)`。
  - CAPS→ENOSYS：视为未授予任何能力，READ_BATCH/WRITE_BATCH/META_BATCH
    一律走逐 op 原路径；不得上抛，也不得因此退化出错误（见下文批处理契约）。
  - CLAIM→ENOSYS：共享挂载继续（不启用 claim 强制）；`exclusive=1` 挂载在
    挂载期以 `-EOPNOTSUPP` **显式拒绝**，不得当作 EBUSY/ESTALE。
- 其他错误（传输失败、超时、回包畸形、ESTALE、EBUSY、EACCES 等）按各自
  语义处理，**不得被当作能力缺失**；能力缺失只能来自 ENOSYS 或短回复。
- **CLAIM(33) 的 EBUSY 与 EAGAIN 分工（M8，2026-11-18）**：`EBUSY` 只表示
  **确定性冲突**——相交 root 已有活跃 claim/独占挂载（带 holder epoch 回复时
  客户端可打印占位者；`claim_done` 挂载收到 EBUSY 即被 fenced → ESTALE）。
  服务端 claim 快照在并发变动/内存压力下的**瞬态失败回 `-EAGAIN`**（无
  holder 回复），客户端按可重试错误退避重连，绝不得解释为被抢占/fenced。
- 代码位置：`kernel/dtfs.c` 的 CAPS 探测与 CLAIM 建立两处 `if (ret == -ENOSYS)`；
  静态检查 ENOSYS×2 基线即这两处，属契约内使用。

## 帧与认证

请求固定 56 字节：u32 magic=0x44544631；u16 version=1；u16 opcode；
u64 request_id、ino、fh、offset、size；u32 flags、payload_len。

响应固定 24 字节：相同 magic/version/opcode/request_id；u32 errno（0 成功，
否则正 Linux errno，内核取负）；u32 payload_len。payload 最大 1 MiB。
错误响应不携带任意字符串，不允许根据未验证长度分配无界内存。

每个连接第一条必须 AUTH(1)，ino 为每 mount 随机非零 64 位 mount_id（所有 slot
共用），payload 为不超过 4096 字节的已有用户 bearer token。成功返回 namespace
根 stat（固定 64 字节，不得扩展 AUTH 应答）。token 仅用于接入认证；内核 mount
从当前进程已打开的普通凭据文件 fd 有界读取，token 不出现在 mount 选项明文、
日志和 show_options。客户端不得借助 HTTP/FUSE daemon 转发 native I/O。

AUTH 请求头附带挂载身份（2026-11-18 增补，均为旧服务端忽略的既有槽位）：
`offset` = 挂载 owner 的 active pidns inum、`flags` = owner tgid（D9 可观测性）；
`size` = 挂载 uid（init_user_ns 数值，be64；0 = root/未知）。所有旧客户端发送
`size=0`，服务端据此把连接身份记为 root（历史语义）；新内核客户端在 fill_super
捕获挂载 uid 并在每条连接（含 kworker 重连）重放。服务端把该 uid 记为连接身份，
用于按 uid 裁剪的决策——MOUNT_PREFETCH(44) 的目录授权过滤、游标会话绑定与快照
删除属主；未携带 uid 的连接等同 root。

AUTH 成功后、首个数据 op 之前，客户端可发送 `DTFS_CLAIM(33)` 与 `CAPS(34)`；
两者都不改变控制通道 version。

stat 固定 64 字节：u64 ino、size、atime_ns、mtime_ns、ctime_ns；
u32 mode、uid、gid、nlink、kind、rdev。kind:1 regular、2 directory、3 symlink、
4 FIFO、5 socket。mode 是权限/特殊模式位；内核按 kind 补文件类型位。

READ(9)/READ_BATCH(31) 的 `NOHEAT` 标记（2026-11-18，QA-001 B13-C5）：请求头
`flags` bit0 置位表示本帧只是预取/后台 readahead 预热，服务端**不得**把它计入
热点草图（`dts_hot_note`/`HotCounts`）；bit0=0 是历史默认（正常计数）。未定义位
保持忽略；旧服务端忽略整个字段，因此新客户端 + 旧服务端退化为“照常计数”，
旧客户端 + 新服务端逐字节保持旧行为。

## 操作表

| Opcode | 请求字段/数据 | 成功结果 |
| --- | --- | --- |
| 1 AUTH | token payload | root stat |
| 2 GETATTR | ino，flags=0或1或2（2=DTFS_GETATTR_FLAG_GEN，CAPS bit15） | 0返回stat64；1追加u64 allocated_512byte_blocks（72字节）；2追加u64 content_generation（72字节） |
| 3 LOOKUP | ino=parent，payload=name | stat |
| 4 READDIR | ino，offset=entry index，size=响应字节上限 | u32 count + (u32 name_len, stat, name bytes)* |
| 5 CREATE / 6 MKDIR | ino=parent，flags=mode，payload=name，offset=(uid<<32)\|gid | stat |
| 7 OPEN | ino，flags=open flags；fh非0则复制已打开句柄的权限子集 | u64 fh |
| 8 CLOSE | fh | 空 |
| 9 READ | ino、fh、offset、size；header flags bit0=NOHEAT（预取/后台预热读，不计热度，0=计数，历史默认；见上） | 原始字节 |
| 10 WRITE | ino、fh、offset，payload=data | u64 written |
| 11 SETATTR | ino、fh；payload见下 | stat |
| 12 UNLINK / 13 RMDIR | ino=parent，payload=name | 空 |
| 14 RENAME | ino=old parent、fh=new parent、flags；payload=u32 old_len+old_name+new_name | 默认空。协商后显式请求白化编号时为 be64 |
| 15 LINK | ino=source、fh=target parent，payload=name | stat |
| 16 SYMLINK | ino=parent；payload=u32 name_len+name+target | stat |
| 17 READLINK | ino | target bytes |
| 18 FSYNC | ino、fh | 空（默认后端持久化屏障已完成） |
| 19 STATFS | 空 | 7个u64：blocks,bfree,bavail,files,ffree,bsize,namelen |
| 20 GETXATTR | ino，payload=name | value |
| 21 SETXATTR | ino、flags（bit31=EXPECT_GEN 时 offset=期望 content_generation，CAPS bit15）；payload=u32 name_len+name+value | 空（版本不符回 EAGAIN，见 DIGEST_VER） |
| 22 LISTXATTR | ino | NUL分隔name |
| 23 REMOVEXATTR | ino，payload=name | 空 |
| 24 FALLOCATE | ino、fh、offset、size=length、flags=mode | 空 |
| 25 LSEEK | ino、fh、offset、flags=whence | u64 offset |
| 26 MKNOD | 同CREATE，size=rdev | stat |
| 27 HEARTBEAT | 已AUTH连接所属mount | 空，续租120秒 |
| 28 ENDMOUNT | 已AUTH连接所属mount | 空，回收mount所有句柄 |
| 29 TMPFILE | ino=parent，flags=mode，offset编码uid/gid | stat64 + u64 pin_fh（零链接inode） |
| 30 CREATE_OPEN | ino=parent，flags=open flags，size=mode，offset编码uid/gid，payload=name | stat64 + fh8 + u32 created（76字节） |
| 31 READ_BATCH | count + count×28B 记录；header flags bit0=NOHEAT 作用于整帧（同上） | count×8B 记录，成功项后跟数据 |
| 32 WRITE_BATCH | count + count×(28B 记录+数据) | count×8B 记录 |
| 33 DTFS_CLAIM | ino=root，flags bit0=EXCLUSIVE，空 payload | 16B `{epoch,lease_secs,granted_flags}` |
| 34 CAPS | 16B `{client_caps,data_min,data_max,reserved}` | 56B `{granted_caps,data_proto,data_inflight,data_ip,data_port,reserved,data_token[32],token_ttl_secs}` |
| 35 META_BATCH | `be32 count(1..=32); be32 bodies_len;` 每项 56B `{u8 opcode,u8 flags,u16 rsv,u32 rsv2,u64 ino,fh,offset,size,u32 op_flags,body_len,body_off,rsv3}` + bodies；flags bit0 = slot 引用 `fh=(1<<63)|slot`（指向本帧更早成功的 CREATE_OPEN，op 2/8/10/11/18 可解析 ino/fh） | `be32 count` + 逐项 `{be32 errno; be32 len; 原 op 回包}`；单项失败不中止后续 |
| 36 LOOKUP_OPEN | ino=parent，payload=name，flags=open flags | stat64 + be64 fh（72字节） |
| 38 CLONE | ino/fh=源 inode+句柄，offset/size/flags 保留=0；payload 16B `{dst_ino:be64,dst_fh:be64}` | 空（整文件 reflink，COW 引用；目标必须为空，errno 契约见 CLONE 段） |
| 39 READDIR_COOKIE | ino=目录，offset=续读cookie（0=从头），size=响应上限 | be32 count + 逐项 `{be32 name_len, stat64, be64 cookie, name}` |
| 43 USAGE | ino=目录；flags bit0=REFRESH、bit1=WAIT；size=WAIT 上限 ms（≤30000） | 32B `{be64 used_bytes, be64 files, be64 age_ms, be32 state, be32 reserved}` |
| 45 SNAPSHOT | 动作在 flags（1=CREATE、2=LIST、3=DELETE、4=CLONE），见下节 | 见下节 |
| 46 DATA_BARRIER | 仅分离数据通道（CAPS bit19）：ino=目标 inode（0=全挂载）、fh=0、offset=新尺寸（TRUNCATE 时有效，其余为 0）、size=0、flags=动作（1=FLUSH、2=TRUNCATE、3=DISCARD、4=INVALIDATE）、payload 空 | 空（数据面排序屏障已完成） |

SETATTR request.flags bit0=1仅用于自动atime（valid必须16，按读授权且不改ctime）；
bit1=2仅用于VFS已批准的ATTR_OPEN截断（必须含SIZE），普通只读fh的ftruncate仍拒绝。
二者互斥，未知flags拒绝。

SETATTR payload固定40字节：u32 valid、mode、uid、gid；u64 size、atime_ns、mtime_ns。
valid位分别为mode=1、uid=2、gid=4、size=8、atime=16、mtime=32。
未识别位拒绝。先验证全部权限，再改变size/属性，避免后半拒绝而前半已修改。
create请求指定uid/gid只有认证身份root可使用，普通用户绑定已认证身份。

READDIR条目序号基于当前有序目录；`.`/`..`由内核产生，内核ctx.pos从2映射到
协议offset0。超大目录阈值在server执行，不能客户端换协议绕过。
位置游标在读目录期间目录被并发增删时会跳条目——2026-11-12 并发构建中 rustc
的 crate 定位扫描因此漏掉依赖并报 E0463；授予 CAPS bit6 后客户端改用
READDIR_COOKIE(39) 的稳定 cookie 游标（见下节），未授予时仍走本 op 的兼容路径。

## 容量与预算语义（STATFS/EBUSY，2026-11-16 定版）

- **STATFS(19) 不约束客户端容量（2026-11-16 用户裁定）**：`blocks/bfree/bavail`
  以 4 KiB 页计，默认按 `statfs_bytes`（默认 1 PiB = 1024 TiB，`df -h` 显示为
  1.0P）上报，`used` 为真实预算占用（去重后的 chunk 字节 + inode/名字/句柄等），
  因此 `df /work` 默认显示 1024T。真实准入预算仍是 `max_bytes`；预算不足以
  **有界等待/EBUSY**（`chunk_wait_ms`）表现，不以 ENOSPC 或容量拒绝表达，客户端
  应用不得把 statfs 当水位（水位用服务端指标 `mem_used/mem_cap` 与 `budget_*`）。
  `files/ffree` 是 advisory：inode 号由客户端 ino lease（基址 2^40）分配，
  `files` 报 2^48、`ffree` = 2^48 − `inodes_live`；真实上限是内存预算。
- **应用预检的后果（必须知晓）**：statfs 恒 1024T 意味着应用侧
  `f_bavail < N` 类的准入校验**永远通过**，新任务在 store 写满时不会被预拒，
  只在运行时表现为等待/EBUSY。需要“接近满时拒绝”的应用必须改用服务端指标
  （`mem_used/mem_cap`、`budget_waits/timeouts`、`chunk_bytes`）自建预算感知。
- **背压不产生 ENOSPC**：预算不足的统一错误是 `EBUSY`（可重试）。数据路径
  （chunk 存储）在 inode->lock 下按 `chunk_wait_ms`（默认 30 s，0=立即失败）
  等待预算释放；元数据/命名空间路径按 `pressure_wait_ms`（默认 500 ms）快速
  返回 EBUSY，由客户端重试。客户端对 EBUSY 保持脏页并重试，write 不被回滚；
  `ENOSPC` 只保留给 inode 号空间耗尽（lease 机制下不可达）。
- **去重与统计口径**：`chunk_bytes/chunk_count`（/proc/dtfs-srv/stats 与
  GET_STATS 追加 ID）是唯一内容字节，也是 df 口径；对单文件 `du` 得到的是
  逻辑大小（B07 起 st_blocks 按已写 extent 的分配字节计——空洞不计入，
  与 ext4 的分配口径一致），两者比值随去重/CLONE 共享与删除变化，
  属预期口径差，不是泄漏。

## 追加能力：DIGEST_VER（2026-11-20，D01-C5）

沿用「新能力位 + 既有 header 字段」的追加规则，控制通道 version 仍为 1，
帧布局不变。能力位 CAPS bit15 `DTFS_CAP_DIGEST_VER`：内容摘要 xattr
（`user.sha256`，服务端 module param `digest_xattr_name`）的 SETXATTR
带内容版本前置条件，GETATTR 可取版本。全链只在内核服务端授予（Rust/旧服务端
不授予，客户端保持旧帧）。

- **GETATTR(2) 请求 flags=`DTFS_GETATTR_FLAG_GEN`(2)**：应答为 stat64 +
  `be64 content_generation`（72 B），generation 即每 inode 的变更计数
  （J_SETATTR `expected_generation` 用的同一个 `inode->generation`，内容写、
  截断、fallocate、setattr、xattr set/remove 都会递增）。flags>2 仍为 `EINVAL`；
  未获能力位的客户端只能发 0/1。
- **SETXATTR(21) 请求 header flags bit31 `DTFS_XATTR_SET_FLAG_EXPECT_GEN`**：
  `offset`=期望的 content_generation（u32 flags 其余位仍为 XATTR_CREATE/
  XATTR_REPLACE）。服务端在 inode 锁内比较：不相等回 `EAGAIN`（可重试、
  fail-closed，不发布值；srv stats `digest_xattr_gen_rejects` 递增），相等则按
  普通 set 执行。该前置条件只对 digest_xattr_name 生效，其它名字带此位回
  `EINVAL`；能力未授予/旧服务端会忽略该位直接存储，因此客户端只在授予时发送。
  契约：客户端先 GETATTR(flags=2) 取版本 → 以该版本内容做哈希 → 再次
  GETATTR(flags=2) 校验版本未变 → 以该版本 SETXATTR；两次 GETATTR 之间或
  SETXATTR 之前的任何内容变更都会使哈希或前置条件失效（ENODATA 重算或
  EAGAIN 拒写），Bazel 拿到的 digest 永远对应服务端当前内容。

## 追加能力：WRITE_FRAME_4M 写帧几何（2026-11-20，W2/A10-C1）

沿用「新能力位 + CAPS 协商」的追加规则，控制通道 version 仍为 1，帧布局不变。
能力位 CAPS bit16 `DTFS_CAP_WRITE_FRAME_4M`：协商后写回帧的 payload 上限从
冻结的 1 MiB（`DTFS_MAX_PAYLOAD`）放大到 `DTFS_WRITE_FRAME_MAX` = 4 MiB
（客户端按挂载选项 `writeback_frame_bytes` 可取 1–4 MiB 中的值）。依据是
A10-C1 写路径判别（`reports/dtfs-dev-drive-20261118/a10-c1-write-path-analysis.md`
§3/§6）：排水速率 = 帧字节 × 在飞深度 ÷ 单帧服务时间；1 MiB 帧、约 4 帧在飞、
9.84 ms/帧 即实测 0.084×基线，而 4 MiB 帧在同 RTT/同深度下理论上限约 0.71×。

- **请求侧（客户端→服务端）**：仅 `WRITE(10)` 与 `WRITE_BATCH(32)` 帧的
  `payload_len` 允许超过 1 MiB，且仅当该连接已在 `CAPS(34)` 中**实际取得**
  该位。其它一切帧（READ 应答、READ_BATCH、META_BATCH、元数据/控制帧）双方
  都继续按 `DTFS_MAX_PAYLOAD` 1 MiB 封顶；WIRE 不变，只是既有帧的上限在写
  方向可协商放大。
- **协商与兼容**：客户端在 CAPS 请求中无条件广告该位；内核服务端
  （dtfs_srv.ko）授予，Rust 服务端与旧服务端不授予（旧服务端忽略未知请求位）。
  客户端只在观察到授予后发送 >1 MiB 的写帧；没有授予时即使挂载选项要求
  4 MiB，聚合与服务端线帧仍是 1 MiB（绝不发送未协商的大帧）。服务端对未
  协商连接收到 >1 MiB 帧（或任何非写帧 >1 MiB）按坏帧关闭连接
  （`bad_frame` 计数），语义与既有 payload_len 越界一致。
- **服务端要求**：连接接收缓冲按 `DTS_FRAME_MAX`（4 MiB）vmalloc，按需触页，
  空闲连接仍约 1 MiB 常驻；`WRITE` 的 payload 仍由树层按服务端 chunk 粒度
  （`gran`，≤1 MiB）切分存储，单 chunk 上限不变。`WRITE_BATCH` 的单项 size
  上限仍为 1 MiB，帧内多项总 payload 最多 4 MiB。
- **内存账（客户端）**：slot 缓冲从 `slots × 1 MiB` 变为 `slots ×
  writeback_frame_bytes`；32 slots × 4 MiB = 128 MiB，占 512 MiB 挂载缓存的
  1/4，且计入 `cache_bytes` 单一上限（连同 socket 缓冲、去重、读缓存一起
  参与挂载内存拟合，页预算仍保底 `page_budget_floor_pct`）。默认
  `writeback_frame_bytes` 为 1 MiB（与旧行为逐字节一致）；4 MiB 是显式选择性
  能档。客户端 stats 增加 `wb_frame_bytes`/`wb_frame_eff`/`wb_frame_max_bytes`/
  `wb_frame_big`/`wb_frame_shrink`；服务端 stats 增加 `write_frame_max`。

## 追加能力：READDIR_COOKIE(39)（2026-11-12，A23）

沿用「新 opcode + CAPS 能力位」的追加规则，控制通道 version 仍为 1。

- **READDIR_COOKIE(39)**，CAPS bit6 `DTFS_CAP_READDIR_COOKIE`：请求
  `ino=目录 ino`、`offset=续读 cookie`（0 表示从头）、`size=响应字节上限`；
  应答 `u32 count + (u32 name_len, struct dtfs_stat, u64 cookie, name bytes)*`。
  服务端按**条目创建顺序**遍历：cookie 由全局单调计数器在 dirent 创建时分配、
  条目生命周期内不变；请求跳过 `cookie <= offset` 的条目。目录并发增删时，
  续读不会跳过任何此前已存在且未被删除的条目（这正是位置游标 op 4 的缺陷）。
  客户端把 `dir_context.pos` 置为 `cookie + 2`（`.`/`..` 占 0/1），`seekdir`
  回退到旧 cookie 仍语义正确。

## 白化重命名与 inode 额度

控制通道的 CAPS bit27 为 `DTFS_CAP_WHITEOUT_INO`。只有请求和授权掩码都含有此位时，
客户端才能在 RENAME(14) 的 `RENAME_WHITEOUT` 上附加 flags bit30
（`DTFS_RENAME_WANT_WHITEOUT_INO`）。请求体保持不变。成功响应返回一个 be64，
表示源名称位置新建的白化 inode 编号。两个名称指向同一 inode 的空操作返回 0。
未获授权或缺少白化标志时单独使用 bit30，服务端在修改目录前返回 EINVAL。
未设置 bit30 的成功响应仍为空，零能力掩码不授予 bit27。

内核服务端在命名空间写锁内检查 inode 额度并准备全部必需资源，再替换目标名称。
若额度不足，返回 ENOSPC 并保留源和目标。新客户端先排空本地元数据日志，再发送
一次白化 RENAME。旧服务端返回空响应时，启用 inode 额度的客户端通过 LOOKUP 核实
白化编号。若该名称已经被另一挂载移动且无法确认，当前计费期保留一个可观测的额度。

## 追加能力：LOOKUP_OPEN(36) 与 CLONE(38)（2026-11-11，A23）

两者都沿用「新 opcode + CAPS 能力位」的追加规则，控制通道 version 仍为 1；
形状以 `kernel/dtf1_proto.h` 为准（`struct dtfs_clone_request` 16 B 有 BUILD_BUG_ON）。

- **LOOKUP_OPEN(36)**，CAPS bit4 `DTFS_CAP_LOOKUP_OPEN`：请求 `ino=父目录 ino`，
  payload=条目名，`flags`=open flags；语义为「父目录下按名查找，存在则按 flags 直接
  创建句柄」。把每路径组件 LOOKUP(3)+OPEN(7) 两次往返合并为一次。条目不存在返回
  `ENOENT`（负查找是常态），父 ino 不存在返回 `ENOENT`、非目录返回 `ENOTDIR`；
  句柄创建沿用 OPEN(7) 的权限子集与预算法则，失败返回对应 errno 且不产生句柄。
  成功回包固定 72 字节：stat 64 字节 + `be64 fh`（与 CREATE_OPEN 的 stat+fh 前缀同形）。
- **CLONE(38)**，CAPS bit5 `DTFS_CAP_CLONE`：整文件 reflink。请求头 `ino`/`fh`=源
  inode+句柄。基础格式的 `offset`、`size`、`flags` 均为 0。payload 固定 16 字节
  `{dst_ino:be64, dst_fh:be64}`（目标 inode+句柄，均由本 mount 既有 op 先行创建）。
  回包 payload 为空。服务端为目标 inode 取得源数据树的 COW 引用
  （O(1)，不做数据拷贝），并在两个 inode 锁下把目标尺寸设为克隆瞬间的源尺寸。
  目标必须为空（无数据树根），否则 `EBUSY`。当前只定义整文件克隆；范围克隆
  （源/目标 offset+len）需单独协商范围语义。

  客户端显式请求且同时获授 bit5 和 bit26（`DTFS_CAP_CLONE_EXPECT_SIZE`）后，
  可发送 `flags=DTFS_CLONE_EXPECT_SIZE`（1）。`size` 填预期源 EOF，`offset`
  填操作前预期目标 EOF，数值均可为 0。服务端以同一对 inode 锁核对这两个
  字节数并发布克隆结果。任一不符，立即返回 `EAGAIN`，保留两侧内容与缓冲。
  成功回包仍为空。空数据树的稀疏目标可以有非零 EOF，既有目标数据树检查继续生效。
  启用挂载逻辑额度时，客户端要求 bit26 并按这次已提交的 EOF 差值结算；旧对端的
  强制 reflink 返回 `EOPNOTSUPP`，普通拷贝仍可逐段计费写入。

  **CLONE errno 契约（2026-11-12 补全；wire 结构不变）**

  | errno | 触发条件 |
  | --- | --- |
  | `EBADF` | 源或目标句柄不属于本 mount、与头部/inode 不匹配；或目标句柄非可写打开（`(open_flags & O_ACCMODE) == O_RDONLY`，与 WRITE(10) 同一规则；O_WRONLY/O_RDWR 合法） |
  | `EINVAL` | 基础格式携带非零 offset/size，或标志未知、未协商；`payload_len != 16`；`src_ino` 或 `dst_ino` 为 0；自克隆（`src_ino == dst_ino`）；源或目标 inode 的 kind 非普通文件 |
  | `EAGAIN` | 已协商的源或目标 EOF 与上锁后的实际值不符，两侧状态保持原值 |
  | `EBUSY` | 目标 inode 已持有数据（非空目标）。CLONE 只克隆进空目标；FICLONE 的"源替换目标"语义由客户端以 `EBUSY` 上抛，禁止在客户端本地截断目标绕过 |
  | `ENOENT` | 两个句柄均通过校验后，服务端按 ino 取 inode 时对象已被并发 unlink/reap |
  | `EOPNOTSUPP` | **客户端侧**：CAPS(34) 未授予 bit5 时对 FICLONE 直接返回，不发送 CLONE；`cp --reflink=always` 报错、`--reflink=auto` 退回整拷。该判定**先于**空源处理，空源 FICLONE 同样受能力门控 |
  | `ENOSYS` | 旧服务端对未知 opcode（含 CLONE）返回。内核客户端在 CAPS 未授予 bit5 时本地返回 `EOPNOTSUPP`、不会发送 CLONE；非常规路径收到 `ENOSYS` 时按普通 RPC 错误上抛，**不**重新解释为能力缺失（见下） |

  - **空源语义**：FICLONE 的 `len=0` 表示"到 EOF"，空源得到 `len == size == 0`
    时仍必须发送 CLONE——空目标上成功（保持 0 字节），非空目标上 `EBUSY`。
    客户端不得把空源当作不发送 CLONE 的本地 no-op（能力门与目标语义都会丢失）。
  - **基础格式的客户端尺寸权威（2026-11-12，评审后收紧）**：CLONE 回包不带尺寸。客户端
    在成功后**总是**以 GETATTR(2)（flags=1）读取目标服务端尺寸并按该值**逐字
    采用**（不经过"保留较大本地尺寸"的陈旧回包规则）。调用前快照不再作为正常
    路径的尺寸来源，因此并发 append/truncate（含 append 后又截断、比较最终
    i_size 无法察觉的序列）都不会让本地目标尺寸失真；代价是每次 CLONE 多一个
    RTT，不在读写热路径。GETATTR 失败时回退到调用前快照（克隆已在服务端生效，
    不因此报错）。
- **回退语义（2026-11-12 按客户端代码事实对齐）**：能力只来自 CAPS(34) 授予位。
  CAPS 本身返回 `ENOSYS`（旧服务端）时客户端记录"未授予任何能力"。未授予
  bit4/bit5 时，`remap_file_range` 在**客户端本地**返回 `EOPNOTSUPP` 并**不发送
  CLONE 帧**（LOOKUP_OPEN 同理由客户端回退 LOOKUP(3)+OPEN(7)，也不发送 36）；
  `cp --reflink=auto` 据此退回整拷，`cp --reflink=always` 报错。服务端侧事实：
  未实现 38 的服务端（例如 Rust 服务端，其 CAPS 只授予 BATCH/META_BATCH）对
  **直接到达**的 38 帧按未知 opcode 返回 `ENOSYS` 并保持连接；内核客户端正常
  不会发送该帧。若非常规路径仍收到 `ENOSYS` 或畸形回包，内核客户端按普通 RPC
  错误上抛，**不**重新解释为能力缺失。能力缺失判定不得使挂载或普通 I/O 失败。

## 批量帧（opcode 31/32）

所有多字节字段为大端。`count:be32` 取值 1..32；总 payload ≤ `DTFS_MAX_PAYLOAD`
（1 MiB）；单项 `size` 1..1 MiB。

- `READ_BATCH(31)` 请求 payload：`count:be32` + count × 28 B 记录
  `{ino:be64, fh:be64, offset:be64, size:be32}`，不带数据。
  响应 payload：按请求顺序，每项 `{errno:be32, length:be32}`；`errno=0` 时
  `length` 字节数据紧跟在该项记录之后；`errno!=0` 时 `length=0`。
- `WRITE_BATCH(32)` 请求 payload：`count:be32` + count ×（28 B 记录 + `size`
  字节数据），记录与数据按项交错。
  响应 payload：按请求顺序 count × `{errno:be32, written:be32}`；`written` 可小于
  请求 size（短写），客户端不得自动重放不确定的后缀。

逐项语义：单项失败不影响其他项；客户端不得因部分失败重放已执行项。请求的
`request_id` 是整帧标识；批内项不带独立 id。未知/畸形帧返回 `EINVAL`/`EMSGSIZE`，
连接保持；只有帧头无法校验或对端半包才断开。

## 独占 claim（opcode 33）

用于 A8 独占挂载。必须在 AUTH 成功之后、首个数据 op 之前发送；`ino = root_ino`，
`flags` bit0=`DTFS_CLAIM_EXCLUSIVE`，payload 为空。

回复 payload 固定 16 字节：`{epoch:be64, lease_secs:be32, granted_flags:be32}`。
`granted_flags` bit0 表示独占已授予。失败：`EBUSY`（相交 root 已有 claim/mount）、
`EACCES`（身份不符）、`ESTALE`（mount lease 已过期）、`EINVAL`（未 AUTH/非法 flags）。

- 同一 `(uid, mount_id)` 重复 claim 幂等，返回原 epoch。
- claim 与 mount lease 同寿命：120 秒租约、30 秒 HEARTBEAT 续约；过期回收并进入
  tombstone，旧 mount_id 不得静默复活。
- 这是**单权威内存租约**，不是选举/仲裁协议：无 quorum、无持久化；server 重启后
  先到先得。
- 服务端策略 `exclusive_enforcement=off/advisory/strict`；`strict` 下未 claim 的
  旧客户端对已 claim 子树的变更 op 返回 `EACCES`。
- 旧服务端返回 `ENOSYS`：视为不支持 claim，客户端按共享挂载继续（本地显式要求
  独占时可在挂载期拒绝）；不得把 ENOSYS 当成 `EBUSY`。
- claim 状态机、tombstone 与 strict 档的实现细节由内核实现车道在本节追加；wire
  结构以上述固定布局为准。

### 内核客户端接线（2026-11-11，T8；不改上方冻结结构）

- 挂载选项 `exclusive=0|1`（`kernel/dtfs.c` 解析；`dtfs_show_options` 在开启时
  回显 `,exclusive=1`）。`exclusive=1` 时 `DTFS_CLAIM` 请求 `flags` 置
  `DTFS_CLAIM_EXCLUSIVE`；未带该选项的新模块仍发送 `EXCLUSIVE=0` 的共享 claim，
  供服务端 `strict` 档审计。
- 每条新连接在 AUTH 成功之后、该连接首个数据 op 之前发送一次 `DTFS_CLAIM`
  （`ino=root_ino`，空 payload）。服务端按 `(uid, mount_id)` 幂等，重连重发返回
  原 epoch；控制通道 `version` 仍为 1。
- `ENOSYS`：共享挂载继续（记录“服务端不支持 claim”）；`exclusive=1` 挂载以
  `EOPNOTSUPP` 失败，禁止静默降级为共享。
- `EINVAL` 且请求为共享 claim（`EXCLUSIVE=0`）：视为服务端只实现了独占 claim
  （当前服务端 `claim::grant` 对 `flags=0` 返回 `EINVAL`），共享挂载继续；
  `exclusive=1` 的 `EINVAL` 仍按参数/根错误使挂载失败。
- `EBUSY`：挂载以 `EBUSY` 失败。内核仅在日志（dmesg）回显非敏感上下文：
  `root_ino`、`mount_id`、`exclusive`，以及——仅当服务端在错误响应中带 16 字节
  `dtfs_claim_reply` payload 时——持有者的 `epoch`、`lease_secs` 与
  `granted_flags`。该错误 payload 是可选的：客户端必须先看 `payload_len`，缺省
  时只记录本地上下文；不得把错误 payload 当作成功回复。
- `EACCES`（身份不符，或请求独占但 `granted_flags` 未置
  `DTFS_CLAIM_GRANTED_EXCLUSIVE` 的降级授予）与 `ESTALE`（tombstone/租约过期）
  均使挂载失败；不做自动重 claim，客户端必须重新挂载。
- epoch 处理：首个成功回复记录 `epoch/lease_secs/granted_flags`；后续连接收到
  不同 epoch 视为服务端重启后的重新授予（先到先得，已接受的取舍），记录并接受；
  同 epoch 视为幂等。客户端不持久化 claim，也不跨重启 fence。
- 崩溃回收 ≤120 秒与 tombstone 语义由服务端实现（本车道只保证：被 `ESTALE`
  断连的挂载不会静默复活，I/O 明确失败）。

## 客户端限速、预算、回收与批量帧契约（实现备注，2026-11-11 审查后）

本节描述内核客户端的行为契约，不改变任何 wire 结构。

- **限速（GCRA）**：每挂载每方向一个时钟。`rate=0` 是内部暂停而不是 I/O 错误；
  所有等待（暂停与 TAT 排队）以本次操作的 30 秒 deadline 为上限，超限返回
  `EAGAIN`（内部背压、可重试），信号返回 `ERESTARTSYS`，卸载中返回 `ESHUTDOWN`；
  这些信号一律不得置页错误或 mapping error（C4）。`mount -o remount,read_bps=N
  [,write_bps=M]` 热更新速率，暂停中的等待者在一个 100 ms 轮询内恢复；元数据操作
  （stat/lookup/readdir/statfs/umount）不经过限速器。
- **单一内存帽（2026-11-11 用户指示）**：`cache_bytes`（别名 `mem_budget`）
  是**客户端全部内存的唯一上限**：页缓存（脏页 + 读缓存页）+ 传输缓冲
  （`rpc_slots×(1 MiB 槽缓冲 + 2×sock_buf_bytes + 64 KiB)` + 固定结构）+ 去重
  缓存，合计**永不超过**该值。取值支持绝对值字节或 `N%`（节点总内存百分比），
  缺省 **10% 总内存**。传输与去重预算在挂载时**显式预留**（计入
  `budget->used`），页预算 = 帽 − 预留；预留 + 页预算 = 帽，页/元数据分配走
  `dtfs_reserve` 的 CAS 准入，超限即 EBUSY/EAGAIN 背压，绝不超限缓存。若请求
  的 slots/sock 也装不下，挂载时自动收缩（先去重预算、再 sock、再 slots）并
  printk 记录解析后的值；`show_options` 打印解析后的字节数（`cache_bytes=`
  为总帽，另打印 `page_cache_bytes=`、`dedup_bytes=`）。debugfs `stats` 的
  `mem_cap/mem_used/mem_peak` 是可核查证据：`mem_peak ≤ mem_cap` 必须恒成立。
- **页预算准入**：预算耗尽时按页重试（回收 + 立即唤醒写回）；回收一旦释放出预算
  就**立即重试**而不先睡眠，只有回收无进展时才按 5–25 ms 退避，**硬上限 50 ms**，
  到期返回 `EBUSY`（可在系统调用起点重试）；信号/卸载可中断。等待预算期间**不持有
  页锁**（先释放页再等待），失败路径不做同步回写，预算压力不会让 `write(2)` 中途
  短写。回收对每个 inode 只扫描**一个 4 MiB 旋转窗口**（跨多次准入扫遍映射），
  多文件重写负载下不会退化成全映射扫描的页锁风暴。
- **锁序（无环）**：inode rwsem（VFS）→ 页锁（抓取/复制）→ **释放** → 预算等待；
  `wb_lock` → 槽锁 → RPC（不在页锁下取）；`reclaim_lock` 仅 `trylock`；
  dirty/close/read 三个自旋锁不跨睡眠；预算记账为无锁 cmpxchg。**任何网络发送都
  不持有页锁**：写回 actor 在满帧/断点处先 `set_page_writeback + unlock` 再发送；
  readahead 先解锁再发 READ、收包后 trylock 合并；部分页写的预取经读队列在**无页锁**
  状态下完成。写回（需要页锁）与准入（需要回写释放预算）因此不可能互相等待。
- **回收上下文**：`->writepage` 在 `wbc->for_reclaim` 下不发送任何网络 I/O、不做
  限速等待，只重新置脏并唤醒 dirty worker；inode 逐出不发 CLOSE RPC，CLOSE 进入
  有界队列由 workqueue 投递（队列溢出则丢弃，由服务端租约回收）。umount 先 drain
  在途写回帧与有界 flush 脏页、投递队列中的 CLOSE，再停止传输。
- **写回并发**：后台（WB_SYNC_NONE）每帧派发到每挂载的有界工作队列（最多
  `DTFS_WB_MAX_ACTIVE=8` 帧执行中，单 inode 可多帧在途）。**排队帧数另设硬上限
  `DTFS_WB_QUEUE_MAX=32`**：队列满时 `dtfs_wb_flush` 在同一次调用里内联提交该帧，
  把背压施加在 dirty worker/flusher 而不是让整批脏页瞬间变成不可回收的
  `PG_writeback` 页（16 inode × 1 MiB 顺序重写下的内存形态）。fsync/syncfs 同步
  内联提交并等待，作为屏障。dirty 定时器按 4 个分片 worker 轮转，单一慢 inode
  不会拖死全部回写。
- **读路径等待有界**：读 cohort 的等待方用有界完成等待（2×DTFS_TIMEOUT），超时即
  **放弃**该请求并返回 `EBUSY`（可重试背压）；请求堆化 + 引用计数（等待方与
  worker 各持一份），worker 看到 `abandoned` 后跳过写页/缓冲、不再 complete，双方
  各自 drop 引用——放弃路径无 use-after-free。readahead 中止时**只释放本轮自己
  充值的页**（预算记账不会因中止被减成负数；`dtfs_reserve` 对负值自愈并计数
  `budget_resets`），临界压力（>94% 帽）下回收一次调用对每个 inode 扫描 4 个
  连续窗口，保证前台准入总能拿到预算。统计文件同时注册在 debugfs 与
  `/proc/dtfs-<id>/stats`（procfs 恒在，debugfs 未挂载时也可采集）。
- **内容寻址写缓存（去重）**：单 run 写回帧以 `crc32_le` 链式哈希 + **逐字节
  memcmp 验证**（哈希碰撞不可能导致误省略）登记进每挂载的内容缓存：相同内容只
  存**一份**，被所有写过它的 inode/offset 共享（跨 inode 命中计
  `dedup_shared`）。每个 inode 有 256 个直接映射槽记录「该 offset 最近一次
  **成功入库**的内容哈希」，带挂载去重 epoch；当重写产生完全相同的字节时，
  整帧**省略网络发送**（服务端在该 offset 已经是这些字节；仅独占 claim 挂载
  启用）。Epoch 在这些时刻递增：claim epoch 迁移、ESTALE 刷新；另外截断
  （setattr size）、fallocate、批量帧写回都会使该 inode 的槽失效——任何可能
  在服务端改写该 offset 的路径都不会留下可误省略的槽。缓存内存计入
  `dedup_budget`（内存帽的一部分，LRU 淘汰），`dedup_used ≤ dedup_budget`。
  口径说明：Linux 页缓存页属于唯一 `mapping`，**跨 inode 共享单副本在页缓存
  层不可能**；「相同数据只存一份」在客户端由该内容缓存承担（一份副本 + 共享
  计数），在服务端由内容寻址块存储承担；跨 inode 的**写字节**不做省略（没有
  内容引用 opcode，服务端必须被告知数据属于哪个 offset），只计共享命中。
- **dirty 列表引用所有权**：`dirty_inodes` 每个条目持有且仅持有一个 inode 引用
  （`dtfs_dirty_add` 内 `igrab`），worker/flusher 持 `dirty_lock` **逐个摘取**条目，
  摘取后由该 worker 拥有这一引用；处理期间 `dirty_listed=false`，并发的
  `set_page_dirty` 会 `igrab` 自己的新引用并重新入链。同一节点任何时刻只在一个
  链表上，绝不出现“节点仍在私有链表上又被挂入全局链表”的撕链；worker 只 `iput`
  自己拥有的引用，因此不会 `iput` 到已 `clear_inode` 的 inode（2026-11-11
  `fs/inode.c:1785` BUG 的根因）。
- **多 inode 帧并发与 fsync 排水的锁序补充**：帧作业（异步或内联）只持有页引用与
  `PG_writeback`，**不持有任何锁**进入传输；`wb_lock` 仅覆盖句柄 OPEN（`wb_lock →
  槽锁 → RPC`），帧的实际发送在取到 fh 后不持 `wb_lock`。fsync 排水
  （`filemap_write_and_wait_range`）的页锁只由 VFS 在等待 `PG_writeback` 时短暂持有，
  而清除该位（`end_page_writeback`）不需要页锁，因此 16 个 inode 的帧作业、fsync
  内联帧与准入回收之间没有等待环：任何等待边都不指向“别人需要我放掉的页锁”。
- **传输与连接池**：连接建立后设置 `TCP_NODELAY`，请求头与 payload 用单次
  `sendmsg`（两个 kvec）发送；单 run 写回用 `kernel_sendpage` 直接从页缓存发送
  （头 + 页数据以 MSG_MORE 组帧，省掉一次 bounce 拷贝）。每挂载至少预建 4 条连接，
  其余按槽位懒建并保持；RPC 按轮转起始槽位分发到空闲连接（单槽同时仅一个请求），
  连接失败或 ESTALE 断连后按 50 ms → 2 s 指数退避重连（deadline 内、可中断）。
- **批量帧**：写回把同一 inode 的连续页合并为一条 `DTFS_WRITE`，非连续 4K 页
  合并为一条 `WRITE_BATCH(32)`（≤32 条记录；含记录头总 payload ≤1 MiB）；缺页读
  进入每挂载读队列，1..8 个 cohort worker（`read_workers`，默认 8，按 16 并发故障调优）
  并发组帧，
  合并为 `READ_BATCH(31)`（≤`read_batch_max` 条记录，默认 32；单条退化为普通
  `DTFS_READ`）。逐项 errno：瞬态项保持脏/重试、确定性项置 mapping error；整帧
  全部 ESTALE 时刷新句柄重发一次。AUTH 之后发送 `CAPS(34)` 广告批处理能力并记录
  服务端授予位（ENOSYS/短回复容忍；传输失败按普通连接错误处理）。
- **读路径与自适应窗口（2026-11-11 随机读修复）**：VFS 对随机 4K 缺页只请求一个
  页（`do_page_cache_ra(req_size=1)`）或很小的初始窗口，且不更新 readahead 状态；
  客户端对 ≤`ra_random_max`（默认 8 页）的 readahead 窗口**拒绝预取**，让缺页进入
  读 cohort——并发的 4K 随机缺页（可跨 inode）因此合并成一条 `READ_BATCH(32)`，
  把服务端「每缺页一次 guard 获取 + 一次 RPC」摊薄为「每批一次」。顺序流由 VFS
  `get_next_ra_size` 在两次读内升到 16→48→256 页，超过阈值后仍按整窗一次 READ
  （≤1 MiB）预取。`ra_random_max=0` 可恢复旧的「每缺页一条同步 READ」行为（服务端
  对照实验用）。归因计数器（debugfs stats）：`read_queue_ns`(入队→派发)、
  `read_dispatch_ns`(派发：取槽+组帧+RPC)、`read_rpc_ns`/`readbatch_rpc_ns`(纯
  RPC 时间与最大值)、`read_requests`/`read_batches`(每派发请求数)、
  `ra_windows`/`ra_declined`；`getattr_local`/`getattr_rpc` 证明 claim 挂载的
  stat 本地应答（不逐次 RPC）。
- **写路径最后一道同步 RPC（security.capability 探测）**：5.15 的
  `__generic_file_write_iter` 在写入前调用 `file_remove_privs()`，其
  `security_inode_need_killpriv` 钩子会经通用 xattr handler 探测
  `security.capability`；`inode_has_no_xattr()` 只有在超级块置 `SB_NOSEC` 时才给
  inode 置 `S_NOSEC`，而支持 xattr 的文件系统不得置该位。独占 claim 挂载上该
  客户端是唯一写者，因此首次真实 GETXATTR 得到缺失后按 inode 本地应答
  （`di->nocaps`），任何经本挂载的 xattr set/remove（含 VFS 的
  `ATTR_KILL_PRIV` 路径）都会使其失效；共享/compat 挂载保持每次探测。这是
  write(2) 在 RTT 下保持亚毫秒的必要条件。
- **槽选择跳过重连退避**：断连且 `retry_at` 未到的槽在 `dtfs_connect()` 内会持槽锁
  睡眠（50 ms–2 s）；分发先在两遍扫描中跳过这类槽，仅当全部槽都在退避时才回退到
  它们，避免一个坏槽给无关请求强加整段退避延迟。
- **元数据批处理（opcode 35，内核侧 2026-11-11）**：帧格式与回包见上方操作表；
  版本门控：控制通道 version 仍为 1，能力经 CAPS(34) bit3 `DTFS_CAP_META_BATCH`
  协商——客户端广告该位，仅在**服务端授予**后置 `meta_batch_ok=true` 并发 35；
  未授予（旧服务端/ENOSYS/短回复）一律走原逐 op 路径，**不得因此退化出错误**。
  帧级失败（传输错误、ENOSYS、回包畸形）同样回退逐 op 投递当前批。内核当前
  用法：**CLOSE 队列合帧**（≤32 个 CLOSE 一条帧；逐项 errno 忽略——CLOSE 一直
  fire-and-forget）与通用 `dtfs_meta_batch()` 发送器（逐项显式 ino/fh，slot 引用
  位保留未用）。挂载开关：模块解析 `meta_batch=on|off`（默认 on），CLI 以
  `--meta-batch true|false`（默认 true，内核挂载专用）暴露；`--meta-batch false`
  翻译为 mount option `meta_batch=off`，`/proc/mounts` 回显该 token。stats 的
  `meta_batch_ok/meta_batches/meta_items` 是命中证据。
  单 RTT 全周期（create→write→fsync→close 同帧）仍需**延迟建 inode**：open(2)
  的 VFS 契约要求当场返回 inode，而 ino 由服务端 CREATE_OPEN 分配，slot 引用
  只能在同一帧内回填；不引入临时 ino 重键（inode hash 不可变性）就无法安全合并
  create。当前实测全周期 2 个 RPC（CREATE_OPEN + 一次 flush 帧；close 在路径外
  异步），32KiB p50 0.232ms，已满足 ≤0.5ms 目标。
- **预算压力等待优先（C11，2026-11-11 修订）**：create/open/mkdir/mknod/
  symlink/readlink/setxattr/get_acl（`dtfs_charge_admit`）、write 的页准入
  （`dtfs_write_begin`）、read fault 的页准入（`dtfs_readpage`）与 fsync/syncfs
  的回写屏障，压力时**一律等待优先**：有界回收 + interruptible sleep，超时阈值
  取 `pressure_wait_ms`（模块参数，默认 120s，建议 60–300s，钳制 1–600s）。等待
  睡在节点池的进度等待队列上：**任何预算归还**（页淘汰、inode/link 释放、
  unmount）都 `wake_up_all`，等待者立即重试，短超时（≤25ms）只兜底空转一轮。
  超长阈值到期后才以 **EBUSY**（可重试 errno）兜底，**永不把瞬态预算压力报成
  ENOMEM**；inode 分配（`alloc_inode` 返回 NULL 在 VFS 里等价于 ENOMEM）没有
  errno 通道，到期仍不足时**强制充值**并计 `charge_forced`。锁序不变：等待前
  必释放页锁（写回需要页锁），reclaim 只 `mutex_trylock`，无环。
  诊断：等待 ≥2s 起按站点（write/read/meta/fsync）节流 **≥5s/站点** 输出一行
  `dtfs: ... pressure site=... waited_ms=... budget_used/cap pool_used/cap/avail
  live_inodes charged_pages dirty_inodes`；stats 提供 `pressure_waits`、
  `pressure_wait_ms_total/max`、`charge_forced`、`live_inodes`。
  节点复现/验收用例：`tests/kernel/node_pool_probe.py --dance-rounds 400
  --fill-mb <cache> --meta-files 20000`（dpkg 舞蹈 400 轮 + 塞满页预算后 20k
  create）——修复前第 45 个 create 返回 ENOMEM，修复后 0 失败且等待可观测。
- **claim 元数据本地化与写回硬化（2026-11-11 追加）**：独占 claim 挂载上
  create/lookup/unlink/rename/fallocate 的目录与 inode 时间戳一律本地更新
  （不再每次发 GETATTR refresh RPC；claim = 唯一写者，本地值即权威），setattr
  只保留一条 SETATTR（应答中的 stat 直接应用，无二次 refresh）。写回对服务端
  「inode 已回收」与「句柄被并发 CLOSE」两类响应做硬化：**ESTALE/EBADF/ENOENT
  是句柄级错误**，同列进入「清借用句柄 → 重开私有句柄 → 重发一次」的重试
  （2026-11-11 P0：op35/A21 服务端对已被竞态 CLOSE 的句柄在 WRITE 上返回
  ENOENT，旧代码当作确定性错误置 mapping error，最终从 close(2) 上抛
  「No such file or directory」；批量帧的 all_stale 判据同期修正——此前按项
  ESTALE 永远不会触发整帧刷新重发）。刷新 OPEN 仍返回 ENOENT 时：客户端
  `i_nlink==0` 视为服务端已 reap（不可达数据），静默丢弃该帧并计 `wb_gone`，
  绝不置 mapping error；`i_nlink>0` 的 ENOENT 才是真错误。**close(2) 不上报
  写回错误**（Linux close 错误上报本就不可靠，dpkg 将 close 失败视为构建致命）：
  错误保留在 mapping 中，由下一次 fsync/write 上抛；被吞掉的数量计 `close_wb_err`。
  该竞态的取证计数：`wb_stale_retries`（句柄刷新重试）、`wb_enoent`（句柄级
  ENOENT 次数）、`wb_open_err`（刷新 OPEN 失败数）。重试在**提交侧**，与 CLOSE
  交付路径无关：① op35 批量 CLOSE（默认）② 逐 op CLOSE 回退（`mount -o
  meta_batch=off` 强制忽略服务端 CAPS bit3，或服务端未授予）③ close 与借用句柄
  混合（release 清 live_fh 后仍在飞的帧）。回归：`tests/kernel/close_race_probe.py`
  （dpkg 风格风暴；两档 meta_batch 各跑一遍，0 应用可见错误为通过，
  `wb_stale_retries`/`wb_enoent` 记录内部重试，`close_wb_err` 必须为 0）。
- **已删除/被替换 inode 的服务端生命周期（2026-11-11 P0，overlay close ENOENT）**：
  服务器在 nlink==0 且无句柄时**立即 reap**（core fs.reap），之后 OPEN(by ino)
  返回 ENOENT。overlayfs 在 copy-up 后会经 `ovl_real_fdget → ovl_open_realfile`
  以 **inode**（非名字，5.15 file.c 无路径查找）重开 real file；旧 fd 关闭时若
  目标 inode 已被 reap，-ENOENT 沿 ovl_flush 上抛成 close(2) 失败（Docker 车道
  捕获 19 次，全部来自 ovl_real_fdget）。客户端对策——inode pin：
  ① rename 覆盖替换目标（nlink≤1、非 EXCHANGE、源目标不同 inode）在 RENAME RPC
  **之前** OPEN 一条只读句柄；② release 时 nlink==0 的 inode 把本要 CLOSE 的句柄
  **park** 为 pin；两者都在 evict_inode 关闭。本文件系统总是丢弃 inode
  （generic_delete_inode），所以 pin 的生命周期恰等于客户端 VFS 引用生命周期：
  服务器 inode 在客户端还能引用它时绝不消失，引用一断即 evict→close→reap。
  同时修正 rename 目标的本地 `drop_nlink`（目录用 `clear_nlink`）——VFS 不做，
  此前客户端 nlink 与服务端在替换后偏离。stats：pin_opened/pin_failed/pin_parked。
  残留：无任何句柄时被**纯 unlink** 的 inode（非 rename 替换）仍会立即 reap；
  若 overlay 旧引用仍需按 ino 重开，需服务端 grace/延迟 reap 兜底（t10 侧跟进）。
  锁序：`d_revalidate` 在 `d_lock` 内只取样 `d_inode`/name，**解锁后**在
  `rcu_read_lock()` 下 `d_inode_rcu()` 复验并 `igrab()`——VFS 的实例化顺序是
  `i_lock → d_lock`（d_instantiate），d_lock 内 igrab 构成 ABBA（lockdep 已捕获）。
  P0 排查期临时诊断（Docker 车道对齐用，根因关闭后移除）：`OPEN(ino) ENOENT`
  失败行带 nlink/pin/tmp/live/wb/icount；pin 打开/停车/evict 各一行；rename
  目标 dentry 缺失一行（注意：rename 到新名字也会命中该行，Docker 侧按失败
  文件名 grep）。
- **小文件快路径（2026-11-11）**：写者可写打开时把该文件句柄登记为 inode 的
  `live_fh`，写回帧**借用**它提交（不再在 open 时预建独立 wb 句柄，write+fsync+
  close 负载整条链路省去一次 OPEN RPC）；close 与帧竞态时服务端返回
  ESTALE/ENOENT，现有重试会清掉借用句柄并回退到私有 wb 句柄。close(2) 的 CLOSE 走既有有界队列
  **异步入队**（不等待服务端应答；溢出由挂载租约回收）。`fsync=memory` 挂载档
  声明服务端为内存可见语义：客户端仍同步排空写回帧（数据已随 WRITE 应答落到
  服务端内存），但**跳过 FSYNC 屏障 RPC**；默认 `fsync=durable` 保持 checkpoint
  屏障契约。stats 目录改名为 `dtfs-<mount_id>`（随机 64 位），两个并存的 DTFS
  派生模块不再在 debugfs/procfs 目录名上互相顶掉。
- **元数据缓存**：独占 claim 挂载的 dentry 重验证窗口与 `stat` 使用 claim TTL
  （30 s），属性完全本地读取、不做写回屏障；compat 挂载保持 2 s 窗口 + GETATTR
  刷新（也不再强制写回）。

## A20 节点级共享资源池与去重（实现备注，2026-11-11）

wire 不变；以下均为内核客户端内部结构。

- **池结构**：模块单例 `struct dtfs_pool`（`mutex lock` 仅护成员链表与准入，
  热路径为 `atomic64` CAS）。`cap` 在模块加载时确定：模块参数 `pool_percent`
  （默认 10% RAM，1..90）或 `pool_bytes` 绝对覆盖。每个挂载保留自己的
  `cache_bytes` 作为份额上限；所有页/inode/ACL/传输/去重/读缓存内存走
  `dtfs_reserve()` 两级记账（先本挂载、后池，池拒绝即回滚并 EBUSY/EINVAL）。
  挂载准入同时受"自己的 cap"和"池剩余"约束，装不下按 传输→去重→读缓存 顺序
  收缩，仍不足则以明确 `EINVAL` 拒绝（绝不超池、绝不 OOM）；`put_super` 归还
  全部份额并把任何残余（泄漏）报告后仍归还；最后一个挂载卸载时清空池内缓存。
- **锁序**：`pool.lock`（准入/成员）→ `pool.dedup_lock` / `pool.rcache_lock`
  （各自独立，不嵌套获取）；三者均不跨 RPC、不在页锁下获取。页记账仍是无锁
  CAS；既有页锁/槽锁/wb_lock 锁序不变。
- **节点级内容表（去重）**：内容条目（副本 + LRU + 字节预算）为池单例，预算 =
  各挂载 `dedup_bytes` 份额之和；**相同内容全节点只存一份副本**。写省略的
  provenance 从"每客户端 inode 槽"提升为节点级 `(server_ino, offset) →
  {hash,len,claim_root,dedup_epoch}`：沿用"独占 claim 单写者"前提；任何写记录、
  批量帧、截断/setattr(size)、fallocate 覆盖该 inode 即删除其 provenance 与读
  缓存块；claim epoch 变化（重挂载、ESTALE 刷新）自动使旧条目失效。**跨挂载**：
  内容副本共享与命中计数(`dedup_shared_pool`)在任意 load 下成立；网络写省略
  需要"服务端在该 (ino,offset) 确有这些字节"，只有同一 claim 生命周期内可证，
  两个并存挂载（不同子树/新 epoch）之间不做写省略——服务端内容寻址存储仍会把
  相同数据落成一份 key；若要求跨挂载网络也只发一份，需服务端"按哈希引用写"
  opcode（t10 排期）。
- **节点级读缓存**：`(ino, offset)` 页级块缓存为池单例（份额 `rcache_bytes`，
  缺省 min(挂载 cap/16, 8MiB)），仅 claim 挂载填充/命中（claim 模型是客户端
  缓存权威性的前提）；命中本地拷贝、免网络（`rcache_hits`，条目属其他挂载时
  `rcache_shared`）；写/截断/fallocate 使该 inode 的块失效；最后一个挂载卸载
  时清空。debugfs/`/proc` stats 增加 `pool_cap/pool_used/pool_peak/pool_mounts`、
  `dedup_cap/dedup_used/dedup_shared_pool`、`rcache_*`。

## 能力协商（opcode 34）与 DTF1-D## A20 节点级共享资源池与去重（实现备注，2026-11-11）

wire 不变；以下均为内核客户端内部结构。

- **池结构**：模块单例 `struct dtfs_pool`（`mutex lock` 仅护成员链表与准入，
  热路径为 `atomic64` CAS）。`cap` 在模块加载时确定：模块参数 `pool_percent`
  （默认 10% RAM，1..90）或 `pool_bytes` 绝对覆盖。每个挂载保留自己的
  `cache_bytes` 作为份额上限；所有页/inode/ACL/传输/去重/读缓存内存走
  `dtfs_reserve()` 两级记账（先本挂载、后池，池拒绝即回滚并 EBUSY/EINVAL）。
  挂载准入同时受"自己的 cap"和"池剩余"约束，装不下按 传输→去重→读缓存 顺序
  收缩，仍不足则以明确 `EINVAL` 拒绝（绝不超池、绝不 OOM）；`put_super` 归还
  全部份额并把任何残余（泄漏）报告后仍归还；最后一个挂载卸载时清空池内缓存。
- **锁序**：`pool.lock`（准入/成员）→ `pool.dedup_lock` / `pool.rcache_lock`
  （各自独立，不嵌套获取）；三者均不跨 RPC、不在页锁下获取。页记账仍是无锁
  CAS；既有页锁/槽锁/wb_lock 锁序不变。
- **节点级内容表（去重）**：内容条目（副本 + LRU + 字节预算）为池单例，预算 =
  各挂载 `dedup_bytes` 份额之和；**相同内容全节点只存一份副本**。写省略的
  provenance 从"每客户端 inode 槽"提升为节点级 `(server_ino, offset) →
  {hash,len,claim_root,dedup_epoch}`：沿用"独占 claim 单写者"前提；任何写记录、
  批量帧、截断/setattr(size)、fallocate 覆盖该 inode 即删除其 provenance 与读
  缓存块；claim epoch 变化（重挂载、ESTALE 刷新）自动使旧条目失效。**跨挂载**：
  内容副本共享与命中计数(`dedup_shared_pool`)在任意 load 下成立；网络写省略
  需要"服务端在该 (ino,offset) 确有这些字节"，只有同一 claim 生命周期内可证，
  两个并存挂载（不同子树/新 epoch）之间不做写省略——服务端内容寻址存储仍会把
  相同数据落成一份 key；若要求跨挂载网络也只发一份，需服务端"按哈希引用写"
  opcode（t10 排期）。
- **节点级读缓存**：`(ino, offset)` 页级块缓存为池单例（份额 `rcache_bytes`，
  缺省 min(挂载 cap/16, 8MiB)），仅 claim 挂载填充/命中（claim 模型是客户端
  缓存权威性的前提）；命中本地拷贝、免网络（`rcache_hits`，条目属其他挂载时
  `rcache_shared`）；写/截断/fallocate 使该 inode 的块失效；最后一个挂载卸载
  时清空。debugfs/`/proc` stats 增加 `pool_cap/pool_used/pool_peak/pool_mounts`、
  `dedup_cap/dedup_used/dedup_shared_pool`、`rcache_*`。

## 能力协商（opcode 34）与 DTF1-D

`CAPS(34)` 必须在 AUTH 成功后发送，用于协商数据面能力；控制通道 version 仍为 1。

请求 payload 固定 16 字节：
`{client_caps:be32, data_min:be32, data_max:be32, reserved:be32=0}`。
`client_caps` 位：bit0 `DTFS_CAP_DATA_CHANNEL`、bit1 `DTFS_CAP_PIPELINING`、
bit2 `DTFS_CAP_BATCH`、bit3 `DTFS_CAP_META_BATCH`、bit4 `DTFS_CAP_LOOKUP_OPEN`、
bit5 `DTFS_CAP_CLONE`；其余保留为 0。`data_min/data_max` 是客户端支持的 DTF1-D
版本范围；不请求数据通道时置 0。

回复 payload 固定 56 字节：
`{granted_caps:be32, data_proto:be32, data_inflight:be32, data_ip:be32,
data_port:be16, reserved:be16=0, data_token[32], token_ttl_secs:be32}`。

- `granted_caps` 是服务端实际授予的能力位图（可清除未支持位）。
- `data_proto=0` 表示仅控制通道数据路径；`1` 表示 DTF1-D v1。
- `data_inflight` 是数据连接允许的最大在途请求数（流水线窗口）；0 表示无数据通道。
- `data_ip` 为 IPv4 地址（网络序），`data_port` 为大端端口；`data_token` 是绑定
  mount 与有效期的短时数据票据；`token_ttl_secs` 为票据寿命。
- 请求/回复的保留位必须为 0；非 0 保留位返回 `EINVAL`。
- 旧服务端返回 `ENOSYS` 时，新客户端必须回落控制通道数据路径；不得因 CAPS 失败
  使挂载或 I/O 失败。

DTF1-D 规则：

- 独立 TCP 连接，帧格式与本协议相同（56 B 请求 / 24 B 响应、大端、request_id 匹配）。
- 允许**流水线**：一个连接可同时有多个未完成请求；请求/响应按 `request_id` 匹配，
  完成可乱序；单连接在途上限取 CAPS 的 `data_inflight`。
- 控制通道「一个 socket 同时只处理一个请求」的约束在 DTF1-D 上不适用。
- 数据连接首帧鉴权、数据 op 的票据校验与错误码细节由 `kernel/srv/WIRE-SRV.md`
  （server ko 设计）冻结；本文件只冻结 CAPS 协商字段、版本规则与帧格式。
- 数据通道版本变更只能通过 `data_proto` 递增；旧客户端协商失败时回落控制通道，
  不允许在升级瞬间让请求失败。

## 已知协议与生命周期边界

当前元数据名称仍是UTF-8，合法非UTF-8 POSIX名返回EILSEQ，不能宣称ext4全覆盖。
MKNOD目前支持普通文件/FIFO/socket，不伪造字符/块设备。未知操作返回ENOSYS且
连接保持可用（客户端可回退）。原生文件句柄是用户作用域，可由同mount的多个连接
使用；单socket断连不立即关闭共享fh，CLOSE显式释放。内核每30秒发送HEARTBEAT，
普通RPC也续租；120秒无续租则回收该mount句柄，正常卸载发送ENDMOUNT。租约过期后
的旧调用返回ESTALE，不能悄悄重放不确定写。max_handles仍为硬上限，租约/网络断连
行为必须经过Spot故障测试，不能以代码存在替代长稳证据。

所有成功断言须分别取得Rust协议测试、匹配5.15模块构建、独占Spot真实挂载与
POSIX内容校验证据。静态编译不证明协议端到端成立。

OPEN复制只允许新O_ACCMODE为旧句柄权限子集，不重查已撤销的path权限，不允许
O_PATH升级成数据句柄；同mount lease持有的fh才可复制。CREATE_OPEN原子返回创建
授权句柄，mode000也可完成首次创建打开，O_EXCL竞态不会覆盖已有条目。GETATTR
扩展的blocks为该文件extent的逻辑分配量，不与dedup后的全池物理空间混淆。

Native listener使用异步连接，连接数与TCP/future预算有界；native_workers表示同时
执行核心RPC的数量，闲置slot不占执行worker。每个frame有全局inflight准入和30秒
期限；空闲已认证连接等待首字节不主动断开。无法确定是否执行的写不自动重放。

## 追加能力：LOOKUP_BATCH(40)（2026-11-12，A23 性能）

- **LOOKUP_BATCH(40)**，CAPS bit7 `DTFS_CAP_LOOKUP_BATCH`：把多次普通
  LOOKUP(3) 合并为一帧（客户端独占 claim 时启用，由 cap 与 `lookup_batch`
  模块参数门控；旧服务端未授予时客户端逐一回退 LOOKUP(3)）。
- 请求 payload：`be32 count`（≤16）+ count×`{be64 dir_ino, be32 name_len}`
  （越界/空名/名字区长度不符整帧 EINVAL）+ 按序拼接的名字字节区。
- 回复 payload：count×`{be32 errno, stat64}`（errno=0 时 stat 有效；ENOENT/
  ENOTDIR 为单项结果，不中止整批；帧级错误才整批失败）。
- 语义等同逐条 LOOKUP(3)：只做目录项→inode 解析与 stat 回填，不建句柄、
  不做负缓存；客户端在调用方上下文完成 iget/d_splice_alias。

## 追加能力：INO_LEASE(41) 与 JOURNAL(42)（2026-11-12，A23 元数据本地优先）

- **INO_LEASE(41)**，CAPS bit8 `DTFS_CAP_LOCAL_META`：独占 claim 的单写者
  客户端按租约段本地分配 inode 号。请求无 payload；回复 `struct dtfs_ino_lease
  {be64 base; be32 count; be32 reserved}`，服务端以 atomic 游标从
  `DTFS_INO_LEASE_BASE (1<<40)` 起每段发 `DTFS_INO_LEASE_COUNT (1<<18)` 个。
  段内号由客户端顺序使用，用尽再续租；服务端 CREATE 应用时按号建 inode
  （冲突即 EEXIST 幂等）。
- **JOURNAL(42)**：把本地已生效的命名空间/属性变更按序异步应用到服务端。
  - 请求 payload：`be32 count`（≤64）+ count×`{be32 type, be32 body_len, body}`，
    总长 ≤512 KiB；记录类型见 `enum dtfs_journal_type`（J_CREATE=1、
    J_UNLINK=2、J_RENAME=3、J_LINK=4、J_SETATTR=5、J_XATTR_SET=6、
    J_XATTR_RM=7、J_SYMLINK=8）。
  - body 布局（**2026-11-12 修订：重命名/删除/链接记录携带"期望 ino"以
    实现帧重放幂等**——重发一帧时旧名可能已被本帧后续记录复用，仅凭名字
    重放会破坏服务端命名空间）：
    - J_CREATE hdr 36：`{be64 dir, be64 ino, be32 mode, be32 uid, be32 gid,
      be32 rdev, be32 name_len}` + name；重放判定：同名项已存在且 ino 相同
      → no-op，不同 → errc=-EEXIST。
    - J_SYMLINK hdr 40：同上 + `be32 target_len` @36，body 尾部追加 target。
    - J_UNLINK hdr 24：`{be64 dir, be64 ino, be32 flags, be32 name_len}` +
      name；`ino` 为期望被删目标（0=不校验）。应用前查目录项：不存在或
      ino 不符 → no-op（重放）；否则删除。
    - J_RENAME hdr 44：`{be64 old_dir, be64 new_dir, be64 old_ino,
      be64 new_ino, be32 flags, be32 old_len, be32 new_len}` + old + new；
      旧项不存在或 ino 不符 → no-op；RENAME_EXCHANGE 还要求新项 ino 与
      `new_ino` 一致，否则 no-op。
    - J_LINK hdr 20：`{be64 dir, be64 ino, be32 name_len}` + name；同名项
      存在且 ino 相同 → no-op，不同 → errc=-EEXIST，不存在 → 建链接。
    - J_SETATTR = `{be64 ino, struct dtfs_setattr, be32 jflags}`，jflags
      bit0=keep-ctime，其余位非法。
    - J_XATTR_SET = `{be64 ino, be32 name_len, be32 value_len}` + name +
      value；J_XATTR_RM = `{be64 ino, be32 name_len}` + name。
  - 回复 payload：`be32 count` + count×`be32 errno`（**内核 errno 编码：负值**；
    0=已应用或幂等重放）。逐项 EEXIST（CREATE 重放）与 ENOENT（UNLINK/RENAME
    重放）按幂等成功处理；**单项 -EBUSY 表示服务端瞬时预算不足，客户端必须
    停止应用该帧剩余记录并在稍后重试**，不得跳过（否则破坏同 inode 的顺序）。
  - 顺序契约：客户端只发严格前缀帧；服务端按帧内顺序应用；跨 inode 无全局
    序要求（单写者）。客户端数据 RPC（OPEN/READ/WRITE/GETATTR/XATTR）引用
    本地新建 ino 前，必须等待该 inode 的 CREATE 已被应用（create-gate）。
  - 屏障：umount（kill_sb）先排空 journal（有界，30s 上限）再做数据 flush
    屏障；syncfs 在 flush_on_sync 置位时同样先排空 journal。服务端不可达时
    客户端 journal 有水位背压（32 MiB），超限阻塞元数据 op 而非失败。
  - 语义：独占 claim 挂载默认启用本地 journal；常规（共享 claim）挂载在
    `local_meta=on` 且服务端授予 `LOCAL_META|JOURNAL_V2` 时启用（见下节）。
    未授予 CAP bit8 的旧服务端保持逐 op 同步语义，完全兼容。

### JOURNAL v2 帧代际（2026-11-18，G11 W1 / H28；CAPS bit12 `DTFS_CAP_JOURNAL_V2`）

沿用「追加能力位、控制通道 version 仍为 1」规则。v2 只改变 JOURNAL 请求头
上三个此前未使用的字段与 v2 帧的错误契约；**不改变 payload 布局**，老服务端
（不授 bit12）收到带 `HAS_SEQ` 的帧仍按 v1 语义处理，v2 客户端只在服务端授予
bit12 时发送该形态（服务端忽略 `req->flags/fh/offset` 的旧实现天然兼容）。

- **帧头**：请求 header 的 `fh` = 帧构建时的 claim epoch，`offset` = 帧首记录
  的客户端 journal seq（`journal_enq` 值），`flags` bit0
  `DTFS_JOURNAL_FLAG_HAS_SEQ`。`fh`/`offset` 为 0 或 flags 无 bit0 → legacy
  v1 帧（不去重、无代际校验）。
- **服务端代际校验**：`fh` 必须等于该连接 mount 当前的 claim epoch，否则整帧
  `-ESTALE`（帧级，记录不应用）。这是 H28 的发送时版本：服务器重启/重授
  claim 后，客户端在「检测到迁移」窗口内发出的旧代记录在此被拒收，绝不落入
  新代命名空间。服务端计数 `journal_fenced`。
- **重复帧水位（exactly-once）**：服务端对每个 mount 维护 `journal_next_seq`
  与最近 8 帧的 `{base_seq, count, errno[]}` 环。
  - `base_seq + count <= next_seq`：整帧重复（响应丢失后的整帧重发）→ 原样
    重放记录的 errno 向量（环已淘汰则全 0），**不重新应用**；
  - `base_seq == next_seq`（或该 mount 尚未采用任何位置）：逐条应用并记录
    errno 向量，`next_seq = base_seq + count`；
  - 其余（空洞/部分重叠）→ 帧级 `-EPROTO`：客户端只发严格前缀帧，该状态
    不可调和，客户端整帧退役。
  - 帧内 `-EBUSY`（瞬时元数据预算）：服务端只应用该记录之前的**前缀**并把
    水位推进到该记录处，客户端停在该记录、之后从它重新组帧（新帧 `base_seq`
    == 服务端 `next_seq`）。`-EBUSY` 不进入 errno 环——否则预算恢复后重放会
    永远重放该失败。
  - claim epoch 变化/挂载回收时水位与环重置。服务端计数 `journal_replays`。
- **冲突 errno 契约（仅 v2 非重放帧）**：守卫不符返回 `-ESTALE` 而非
  v1 的 0/EEXIST，客户端按冲突计数（`journal_conflict`）并丢弃该记录、
  继续应用同帧后续记录（定向失效属 W2）：
  - J_CREATE/J_SYMLINK/J_LINK：同名项存在但 ino 与本记录不同 → `-ESTALE`
    （同名同 ino 仍为幂等 0）；
  - J_UNLINK：名字已不存在 → 0（后置条件成立）；存在但 ino ≠ 期望 ino →
    `-ESTALE`（换 ino 是他人写入，绝不静默）；
  - J_RENAME：旧名不存在或 ino 不符 → `-ESTALE`；RENAME_EXCHANGE 新名 ino
    不符 → `-ESTALE`；
  - J_SETATTR：`jflags` bit1 `HAS_EXPECTED_GEN` 时 body 追加
    `be64 expected_generation`（body_len = 8+40+4+8），应用时
    `inode->generation != expected` → `-ESTALE`。bit1=0 时布局与 v1 相同。
    （当前内核客户端尚无服务端 inode generation 的读取来源，故不发送 bit1；
    该守卫对具备代次来源的 v2 对端生效，wire 契约已冻结于此。）
  - J_XATTR_SET/RM 仍是 last-writer-wins（**已文档化的非守卫项**，服务端
    以 `journal_conflict` 之外的路径计数；多写者 xattr 冲突随后续里程碑）。
  - 帧级 `-EACCES`（H12 claim gate 拒绝）对 v2 客户端解释为 fenced 冲突：
    整帧退役并计数（`journal_fenced`），不重试。
- **客户端行为**：批构建时按记录 epoch 退役旧代记录（既有）；发送前若
  claim epoch 已迁移则整帧退役（不发送）；发送后帧级 `-ESTALE`/`-EPROTO`
  （v2）或 `-EACCES`（v2）整帧退役，`journal_applied` 水位跨过被退役记录，
  屏障（umount/syncfs）不因退役而挂起；`-EBUSY` 语义不变（停在该记录重试
  整帧）。

## 追加能力：USAGE(43)（2026-11-16，K-13/K-14）

沿用「新 opcode + CAPS 能力位」的追加规则，控制通道 version 仍为 1。

- **USAGE(43)**，CAPS bit9 `DTFS_CAP_USAGE`（`dtf1_proto.h`）：查询目录子树的
  缓存用量。请求 `ino`=目录 inode、`flags` bit0 `REFRESH`（入队后台重算）、
  bit1 `WAIT`（至多 `size` 毫秒等待一个新值，上限 30000）；payload 必须为空。
  非目录 → `ENOTDIR`；未知 flags → `EINVAL`。
- 应答固定 32 字节 `struct dtfs_usage_reply`：`used_bytes`（子树常规文件逻辑字节
  之和 + 目录自身大小，硬链接按名字计次——与 du 的差异为已文档化的近似）、
  `files`（inode 数含目录）、`age_ms`（缓存值年龄）、`state`（0 normal /
  1 warming / 2 stale / 3 degraded；4 upload_lag 仅客户端口径，服务端不发出）、
  `reserved`=0。state 4（upload_lag）与 5（budget_wait，客户端页池/budget
  等待中——写路径只等待不报错）为客户端合并口径，服务端不发出。
- 语义：服务端按 inode 维护缓存，TTL 60 s（`DTFS_USAGE_TTL_MS`）；缓存命中只做
  哈希查找，**不做树遍历**；冷缓存立即返回 `state=warming` 并在 workqueue 异步
  首算；计算失败保留旧值并报 `degraded`。分钟级误差为用户裁定允许。
- 客户端：`statfs` 在授予本能力时用 USAGE(挂载根) 填 `used`（total 1024 TiB
  不变，K-08）；`warming` 时报 used=0；未授予/老服务端保持全 store 口径。
- 老服务端对 opcode 43 返回 `ENOSYS`（既有未知-opcode 契约），连接保持可用。

## 追加能力：SNAPSHOT(45)（2026-11-18，内核易失快照）

沿用「新 opcode + CAPS 能力位」的追加规则，控制通道 version 仍为 1。完整设计见
[prd/kernel-snapshot.md](../prd/kernel-snapshot.md)；这里是 wire 冻结正文。

- **SNAPSHOT(45)**，CAPS bit11 `DTFS_CAP_SNAPSHOT`：纯内核服务端（`dtfs_srv.ko`）
  的**易失**快照注册表。快照是命名的分离元数据副本（文件数据树 O(1) 共享、写时
  COW），只存在于服务端内存：模块卸载/服务重启即丢失；不做 checkpoint、没有
  上传状态机、不可跨节点。与 Rust durable snapshot（`snapshots` 表 + 检查点）
  **不互操作**，两者命名空间独立。
- 动作在请求 header `flags`（be32）；`fh` 必须为 0；其它保留字段必须 0，否则
  `EINVAL`：
  - **CREATE(1)**：`ino`=源子树根（**仅目录或普通文件**，其余 kind →
    `EOPNOTSUPP`；symlink/FIFO 等没有可捕获的子树，子项里的这类对象仍按原样
    复制）；`offset`/`size`=0；payload=name（1..255 字节，同一目录名规则：不含
    `'/'`、`NUL`，非 `.`/`..`）。成功回 24B
    `struct dtfs_snap_create_reply {be64 root_ino; be64 created_ns; be32 seq;
    be32 reserved}`。名字重复 → `EEXIST`；源不存在 → `ENOENT`；快照数达到
    `max_snapshots`（模块参数，默认 64）→ `ENOSPC`；内存预算不足 → `EBUSY`
    （可重试，失败不留半棵树）。
  - **LIST(2)**：`ino`=0、payload 空；`offset`=游标（上一帧末条 `seq`，0=从头）；
    `size`=单帧条目上限（0=默认 64，超过 256 按 256）。回 `be32 count` +
    `be32 flags`（bit0=`MORE`）+ 逐条 `struct dtfs_snap_entry {be64 seq; be64
    root_ino; be64 created_ns; be32 uid; be32 name_len}` + name。游标按单调创建
    序号推进，并发 create/delete 下不跳条目不重复。
  - **DELETE(3)**：`ino`/`offset`/`size`=0；payload=name。**幂等**：名字不存在也
    成功并回 `existed=0`；成功删除回 `existed=1`。8B
    `struct dtfs_snap_delete_reply {be32 existed; be32 reserved}`。非创建者且非
    uid 0 → `EPERM`。
  - **CLONE(4)**：`ino`=目标父目录；`offset`/`size`=0；payload =
    `struct dtfs_snap_clone_request {be32 snap_name_len; be32 target_len; be64
    reserved=0}` + 快照名 + 目标名。把快照子树复制进 live 目录 `dst/目标名`
    （文件数据树 O(1) 共享，随后双方写 COW）；目标名已存在 `EEXIST`，父目录
    不存在 `ENOENT`、非目录 `ENOTDIR`、属于快照 `EROFS`。成功回 24B
    `struct dtfs_snap_clone_reply {be64 new_ino; be64 created_ns; be32 kind;
    be32 reserved}`。
- **只读强制**：副本 inode 带服务端标记，对其执行 WRITE/TRUNCATE/SETATTR/
  XATTR_SET/XATTR_REMOVE/FALLOCATE、以写权限 OPEN、或在其父目录下
  CREATE/MKDIR/MKNOD/TMPFILE/UNLINK/RMDIR/RENAME/LINK/SYMLINK 一律 `EROFS`；
  读路径（GETATTR/READ/READDIR/LOOKUP/READLINK/XATTR_GET/LIST）正常，用于只读
  检视快照内容。
- **错误码汇总**：`EINVAL`（动作/保留字段/名字非法）、`EEXIST`、`ENOENT`、
  `ENOTDIR`、`ENOSPC`、`EBUSY`（预算，可重试）、`EPERM`、`EROFS`、
  `EOPNOTSUPP`（CREATE 根非 DIR/REG）、`ENOSYS`（老服务端）。所有错误都在既有
  `op_errors`/`err_*` 分类里计数。
- **统计与证据**：`/proc/dtfs-srv/stats` 的 `snapshots_live`、
  `snapshot_inodes`（注册表拥有的副本 inode 数，删除即归零）、
  `snapshot_creates/clones/deletes/list_ops`，以及既有 `op45` 计数。
- **客户端面（内核 `dtfs.ko`）**：`/proc/dtfs-<mount_id>/snapshots`（0600）——
  read 列举（内部 LIST 分页到末页），write 逐行执行 `create <name> <挂载内路径>`、
  `delete <name>`、`clone <name> <挂载内目标路径>`。未授予本能力时客户端返回
  `EOPNOTSUPP` 且**不发帧**。CLI（Rust `dtfs snapshot`）不走本 op。
- 老服务端对 opcode 45 返回 `ENOSYS`（既有未知-opcode 契约），连接保持可用。

## 追加能力：v0.2 分离数据通道与 DATA_BARRIER(46)（2026-12-02）

沿用「新 opcode + CAPS 能力位」的追加规则，控制通道 version 仍为 1。完整架构见
[doc/design/v0.2-client-direct-bos-bypass.md](../doc/design/v0.2-client-direct-bos-bypass.md)。

- **分离数据通道挂载选项**：`data_addr=<ipv4>,data_port=<u16>`（缺省不启用，保持既有单通道
  行为 100% 不变）。启用后，内核客户端为数据面建立独立的 TCP slot pool（连接到本机
  `dtfs-clientd`，仅发送 `AUTH(1)` + `CAPS(34)`，不发送 `CLAIM(33)`），将全部 4 类数据负载
  RPC（`READ(9)`、`READ_BATCH(31)`、`WRITE(10)`、`WRITE_BATCH(32)`）以及 `DATA_BARRIER(46)`
  路由至数据通道；控制通道（`dtfs-server`）不再承载任何文件内容字节。
- **CAPS bit18 `DTFS_CAP_STATELESS_DATA`**：数据通道支持无状态数据读写（`fh=0`），客户端在
  `READ(9)`/`READ_BATCH(31)`/`WRITE(10)`/`WRITE_BATCH(32)` 上直接携带 `fh=0`，跳过向元数据
  服务端申请/重开 `OPEN(7)` 句柄；数据通道断连重连后可立即恢复读写。写路径仍携带
  `DTFS_WRITE_FLAG_KEEP_MTIME`/`DTFS_WRITE_FLAG_SET_MTIME`（由数据通道 `CAPS` bit17 协商）
  以及最高 4 MiB 写帧（由数据通道 `CAPS` bit16 `DTFS_CAP_WRITE_FRAME_4M` 协商）。
- **CAPS bit19 `DTFS_CAP_DATA_BARRIER` 与 `DATA_BARRIER(46)`**：元数据与数据通道解耦后的
  显式顺序屏障。请求头 `ino`=目标 inode（`0` 表示全挂载）、`fh=0`、`offset`=截断目标尺寸
  （仅 `TRUNCATE` 使用，其余置 0）、`size=0`、`flags`=屏障动作、`payload_len=0`；成功回包
  payload 为空。动作定义：
  - `DTFS_BARRIER_FLUSH (1)`：把 `ino`（或全挂载 `ino=0`）的本地脏块打包上传 BOS 并提交
    `CommitDataBatch` 到 `dtfs-server`，用于 `sync_fs`、`fsync`（durable 模式）、`FICLONE`
    源 inode、`SNAPSHOT(CREATE)` 与 `umount` 屏障（须在元数据 journal flush 之后发送）。
  - `DTFS_BARRIER_TRUNCATE (2)`：把 `ino` 在数据通道缓冲中截断至 `offset`（丢弃 `>= offset`
    的未提交字节并清理对应读缓存），在 `SETATTR`/`J_SETATTR(ATTR_SIZE)` 之前发送。
  - `DTFS_BARRIER_DISCARD (3)`：尽力丢弃已 `unlink`（且无打开引用）文件的未上传本地缓冲
    字节，避免临时文件无谓上传 BOS。
  - `DTFS_BARRIER_INVALIDATE (4)`：使 `ino` 在数据通道的读计划/缓冲失效（用于 `CLONE` 目标
    inode、`FALLOCATE` 后以及 v0.3 共享模式远端内容变更失效）。
  - `DTFS_BARRIER_PENDING_SIZE (5)`（需协商 **CAPS bit20 `DTFS_CAP_DATA_BARRIER_SIZE`**）：
    无阻塞查询 `ino` 在数据通道尚未提交到 `dtfs-server` 的最大写入尺寸（遍历 `dirty`、未丢弃的
    `inflight` 与未丢弃的 `pending_enoent`），成功回包 16B `{be64 pending_size, be64 flags}`
    （`flags` bit0 `DTFS_PENDING_FLAG_RECENT_COMMIT` 表示近 30s 内刚完成一次提交），供内核在冷
    inode 实例化（`dtfs_lookup_local`/`dtfs_fh_to_dentry`/`dtfs_lookup` 等）时与服务端
    `GETATTR` 对账，避免 icache 驱逐后永久缓存未提交前的 `size=0`。
- **生命周期与断连恢复**：数据通道 slot pool 支持与控制通道一致的按需扩缩容与自动指数退避重连
  （`dtfs-clientd` 重启后自动重连并重新 `AUTH` + `CAPS`）；`lease_work` 同步发送 `HEARTBEAT(27)`
  维持数据通道租约；`umount` 时先刷脏页 → 刷元数据 journal → 发 `DATA_BARRIER(0, FLUSH)` →
  发 `ENDMOUNT(28)` 到数据通道再关闭连接并释放缓冲。

## v0.3 跨客户端一致性与 `/proc/dtfs-<mount_id>/coherence`（2026-12-03）

不改变任何 DTF1 wire opcode 或帧格式（`HEARTBEAT(27)` 保持空回包 100% 兼容）；完整设计见
[doc/design/v0.3-unified-s3-coherence.md](../doc/design/v0.3-unified-s3-coherence.md)（§5.2/§5.3/§8.2 P0-2）。

- **单写者快路径 vs. 共享一致性模式**：`dtfs_is_single_writer = claim_done && claim_exclusive && !coherence_shared`。
  - `single_writer` 模式下保持原有全速快路径（本地 dcache/stat/dir 快照、异步 writeback、`release()` 不发 `DTFS_BARRIER_FLUSH`）。
  - `shared` 模式（非独占挂载或独占挂载收到 recall 切入 `coherence_shared=true`）：
    - `d_revalidate` 按 `meta_ttl=0` 立即回源 `LOOKUP`，消除 S3 `publish_stage` 原子换 inode 后的陈旧窗口；
    - `getattr` 与 `open` 在服务端授予 `DTFS_CAP_DIGEST_VER`（CAPS bit15）时优先发 `GETATTR(flags=DTFS_GETATTR_FLAG_GEN=2)` 取 72B `stat + be64 generation`（无该能力时回退 64B `flags=0`）；
    - `dtfs_apply_stat_ext` 严格无锁、无 RPC、无页缓存操作，仅在 `!I_NEW && S_ISREG && !dirty && !writeback` 且远端 `size`/`mtime_ns`/`server_gen` 变更（绝不因单独 `ctime_ns` 触发）时置位 `content_changed`；安全外层可睡眠 VFS 路径（`d_revalidate`、`open`、`getattr`、`iget`）调用 `dtfs_invalidate_remote_content()` 执行下层缓存失效（`write_gen++`、`dedup/disk`、`ext_reset`、`digest_valid`、`DTFS_BARRIER_INVALIDATE`）并在 `invalidate_lock` 下执行 `unmap_mapping_range` + `invalidate_inode_pages2`；
    - `getattr` 仅在映射含 `DIRTY`/`WRITEBACK` 页时保留较大本地 `i_size`，干净 inode 立即观察远端截断/缩容；
    - `release` 仅在共享模式且写打开（`FMODE_WRITE`）时，在 `dtfs_writeback_sync` 完成后发 `DTFS_BARRIER_FLUSH(ino)` 实现 close-to-open 可见性（保持 `dpkg` 兼容，不在 `release` 返回写回错误；`single_writer` 模式零额外屏障 RPC）。
- **亚秒级召回与失效控制面 `/proc/dtfs-<mount_id>/coherence`（0600，卸载时随 `proc_dir` 清理）**：
  - 读输出固定 4 行：
    `mode=<single_writer|shared>`、`coherence_epoch=<u64>`、`flushed_epoch=<u64>`、`exclusive=<0|1>`。
  - 写命令（逐行）：
    - `recall <epoch>`：立即置 `coherence_shared=true`，按序刷出 `attr_sync` / `journal` / 脏页与 staging / `DTFS_BARRIER_FLUSH(0)`，收缩 dcache 并推进 `coherence_epoch` 与 `flushed_epoch`；
    - `mode shared`：切入共享模式并收缩 dcache；
    - `mode single_writer <epoch>`：仅限 `claim_done && claim_exclusive` 挂载且 `epoch >= coherence_epoch`，恢复单写者快路径；
    - `inval_ino <ino>`：尽力按 `ilookup` 失效该 inode 页缓存/目录快照与数据通道读计划；
    - `inval_all`：递增 `coherence_epoch`，发挂载级 `DTFS_BARRIER_INVALIDATE(0)`，收缩 dcache 并调度有界干净缓存失效清扫。

## 冻结记录

- 2026-11-11：UC-031 P0/T1 冻结控制通道 wire version=1、opcode 表（31 READ_BATCH、
  32 WRITE_BATCH、33 DTFS_CLAIM、34 CAPS）、claim 段结构、CAPS/DTF1-D 版本规则。
  变更必须新增 CAPS 能力或递增 DTF1-D 版本，不得提升控制通道 version。
- 同步文件：`kernel/dtf1_proto.h`（结构/常量/BUILD_BUG_ON）、
  `doc/design/network-zero-copy.md`（§5.1）。
- 2026-11-16：追加 `43 USAGE`（CAPS bit9，用户指令 K-13/K-14 du 缓存与 df 真实
  用量；语义见 `prd/du-df-usage-cache.md`）；控制通道 version 仍为 1。
- 2026-11-18：追加 `45 SNAPSHOT`（CAPS bit11，内核易失快照 create/list/delete/
  clone；语义见 `prd/kernel-snapshot.md`，wire 正文见上节）；控制通道 version
  仍为 1。Rust durable snapshot 面不实现本 op，对 45 仍答 `ENOSYS`（靠 CAPS
  bit11 区分）。
- 2026-12-02：追加 `46 DATA_BARRIER`（CAPS bit18 `DTFS_CAP_STATELESS_DATA`、bit19
  `DTFS_CAP_DATA_BARRIER`；v0.2 客户端直连 BOS 旁路与分离数据通道）；控制通道
  version 仍为 1。
- 2026-12-03：v0.3 跨客户端一致性（P0-2）复用既有 `DTFS_GETATTR_FLAG_GEN(2)` 与
  `DTFS_DATA_BARRIER(46)`，新增节点内控制面 `/proc/dtfs-<mount_id>/coherence`；
  不新增 opcode，控制通道 version 仍为 1，`HEARTBEAT(27)` 保持空回包兼容。
