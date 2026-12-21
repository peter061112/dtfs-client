# DTFS 客户端（`dtfs-client`）— 面向高强度 CI、Bazel 与百亿小文件的开源高性能客户端

> **开源客户端仓库（`dtfs-client`，`0.3.0-dev`）** · 仅包含 DTFS 开源客户端功能代码：Linux 6.8+ 内核客户端（`dtfs.ko`）、FUSE v2/v1 用户态客户端（`dtfs-fuse`）、Direct-S3/BOS 旁路引擎（`dtfs-clientd`）、命令行工具（`dtfs`）、Kubernetes CSI v1.9 驱动（`dtfs-csi`）、Git 镜像加速器，以及单点本地一体模式零拷贝 ABI 契约（`include/dtfs_local_server.h`、`kernel/dtfs_local_transport.h`、`artifacts/local-server-manifest.json`）。

**DTFS**（**Distributed Turbo Filesystem**，分布式极速文件系统）是采用 **Rust** 与 **Linux C 内核模块**（Linux 6.8+）构建的高性能分布式文件系统，面向高并发 CI/CD 构建、大规模 Monorepo、百亿级小文件冷数据以及基于 S3 兼容对象存储的弹性计算节点。

> [English README](README.md) ·
> **[多 Pod FUSE v2 长稳写入测试报告（8h+ / 1,090 万小文件零错）](docs/multi-pod-fuse-stability-report.md)** ·
> [快速上手与使用指南](docs/getting-started.md) ·
> [Lazy `user.sha256` 特性优化 Bazel 启动详解](docs/lazy-sha256-bazel-optimization.md) ·
> [系统架构说明](docs/architecture.md) ·
> [配置与参数参考](docs/configuration.md)

---

## 单节点挂载 S3 工作区

只用公开仓库即可构建 `dtfs-worker`。它通过 Linux FUSE 直连支持条件写入的 S3 桶，无需私有 DTFS 服务、元数据进程或本地服务端共享库。请准备 Rust 1.95、pkg-config、libfuse3 开发头文件和 fusermount3，并确认当前用户能访问 `/dev/fuse`。

```sh
cargo build --locked --release -p dtfs-fuse --bin dtfs-worker
worker="${CARGO_TARGET_DIR:-target}/release/dtfs-worker"
cfg="$HOME/.config/dtfs-worker/config.json"
umask 077
mkdir -p "$(dirname "$cfg")" "$HOME/workspace"
```

将以下配置保存到 `$cfg`，按实际情况填写端点、区域、桶名、独占的新前缀和凭据文件绝对路径。用密钥管理工具单独生成含 `access_key` 和 `secret_key` 两个字符串字段的 JSON 凭据文件。两个文件都应归当前用户所有，权限设为 `0600`。

```json
{
  "endpoint": "https://s3.example.org",
  "region": "us-east-1",
  "bucket": "my-workspace",
  "prefix": "work/user-one",
  "credentials_file": "/home/user/.config/dtfs-worker/credentials.json"
}
```

新前缀**只初始化一次**，然后在前台挂载。

```sh
"$worker" init "$cfg"
"$worker" mount "$cfg" "$HOME/workspace"
```

在另一终端执行 `fusermount3 -u "$HOME/workspace"` 卸载。进程退出后，在原终端执行 `"$worker" check "$cfg"` 校验远端数据。重启后重新设置 `worker` 和 `cfg`，只执行挂载命令。

此格式使用独立命名空间，仅支持一个活跃写入者。整个工作区最多容纳 8,192 个节点（含根目录）、32,768 个数据块引用，清单上限为 8 MiB。TLS、寻址方式、权限和恢复步骤见[单节点使用指南](crates/fuse/WORKER.md)。

## 多 Pod FUSE v2 长稳写入测试报告（`v0.2.1-rc1`）

DTFS `v0.2.1-rc1` 已完成 **5 节点 / 8 并发 FUSE v2 挂载**（3 个多容器 Kubernetes Pod 共 6 路并发挂载 + 2 台独立宿主机挂载）连续 **`8 小时 03 分 20 秒`（`29,000s`）** 不间断高强度小文件写入与跨节点一致性压测验收：

| 验收维度 | 实测结果 |
| --- | --- |
| **持续时长与规模** | 连续 **`8h 03m 20s`** 无中断 · **5 节点 / 8 并发 FUSE v2 挂载**（3 个 K8s Pod + 2 宿主机） |
| **小文件写入与校验** | 累计创建 **`10,908,872`** 小文件 · CRC 校验读 **`6,231,346`** 次 · `rename` **`1,556,313`** 次 · `unlink` **`1,364,244`** 次 |
| **跨 Pod `SharedCoherent` 一致性** | **`152,072`** 次跨节点读写校验（**`0`** 错误） |
| **错误与稳定性** | 总错误数 **`0`** · Pod 重启 **`0`** 次 · 服务端 Checkpoint 失败 **`0`** 次 |
| **10B 冷元数据零锁冷点读** | **`509,226,517`** 次零写锁单 inode 冷点读（`RawPageCache` 命中 `250,142,764` 次，对象存储回源 miss **`0`** 次） |
| **长稳内存收敛** | 宿主机挂载稳态 **`482.6–492.6 MiB`**（单端主动 dentry 回收 `>263 万` 次）；Pod 容器稳态 **`688–1,173 MiB`** |

完整逐 Pod 实测明细、服务端 `DTFSC003` 检查点指标与缺陷根因治理详见 **[docs/multi-pod-fuse-stability-report.md](docs/multi-pod-fuse-stability-report.md)**。

---

## 核心特性

1. **原生 Linux 6.8+ 内核客户端 (`dtfs.ko`) 与内核服务端 (`dtfs_srv.ko`)**
   - 基于二进制 [DTF1](kernel/WIRE.md) 协议实现 VFS 到 TCP 直通数据面，绕过 FUSE 用户态拷贝；
   - 支持内核页缓存写回缓冲、批量 RPC（`READ_BATCH` / `WRITE_BATCH` / `META_BATCH` / `LOOKUP_BATCH`）、本地盘只读缓存与挂载热预取。
2. **惰性 `user.sha256` 扩展属性（显著优化 Bazel 冷启动、消除频繁 SHA-256 重复计算）**
   - 直接对接 Bazel `startup --digest_function=SHA256 --unix_digest_hash_attribute_name=user.sha256`；
   - **默认按需惰性计算（`digest_xattr_eager=0`）**：写入普通构建中间产物零后台哈希开销；仅在首次 `getxattr("user.sha256")` 时对 `<= 2 GiB` 的静默文件有界计算 32 字节原始 SHA-256，写回服务端并保留 `ctime`/`mtime`；
   - **服务端权威失效 + 乐观内容代次前置条件 (`DTFS_CAP_DIGEST_VER`)**：任何写/截断/重命名覆盖/Clone 操作在服务端 ack 前原子删除旧属性，并发写入通过内容代次拒绝陈旧摘要回填，彻底杜绝构建缓存污染；
   - **实测效果**（`8x codex`，83,680 文件 / 853.8 MB，Bazel 9.3.2 冷挂载）：
     - 文件内容网络读取量从 `879.87 MB` 降至 **`23.50 MB`（减少 `97.33%`）**，客户端页读请求从 `204,473` 次降至 **`9` 次**；
     - 单命令冷启动总耗时较无属性 DTFS 加速 **`1.259x`（`-20.57%`）**，并反超本地 NVMe `ext4` 冷盘基线 **`1.395x`（纯摘要阶段加速 `1.495x` / `-33.11%`）**；
     - 单次 Bazel JVM 冷启动节省 **`3.85–4.10 CPU-s`**，首次冷惰性生成（`lazy_seed`）零耗时劣化。
3. **客户端直连对象存储旁路 (`dtfs-clientd`) 与 100 亿小文件冷元数据引擎**
   - `dtfs-clientd` 承接节点级 Direct-S3/BOS 数据面读写，支持零拷贝刷盘池、融合打包哈希、客户端去重、CAS 写准入与本地磁盘溢出缓存；
   - `dtfs-server` 支持纯元数据权威模式（`metadata_only` + `direct_bos`）与 100 亿（10B）级分层冷元数据检查点引擎（`DTFSC003`、2-tier COW `InodeMap` + `ColdPageDirectory`、`DTFSPG02`/`DTFSLZ02` V2 二进制零写锁单 inode 冷点读 `RawPageCache`、`DTFSPR01` 分片 pack 引用块、无锁 `CoherenceHub`、`sub-10ms` Checkpoint 锁与分块僵尸回收）。
4. **Linux 6.x 高性能 FUSE v2 (`dtfs-fuse`)**
   - 新增 FUSE v2 引擎：支持 `/dev/fuse` `io_uring` 传输、`splice` 零拷贝、嵌入式 Direct-S3/BOS 旁路、自适应一致性流与 recall 冲刷、内联同步快路径、`KILLPRIV_V2`、零 JSON `fuse_grpc` 与冷文件主动内核 dentry 回收（`DTFS_FUSE_MAX_PINNED_INODES` 长稳内存治理），无需内核头文件或 `.ko` 加载即可获得高吞吐，同时保留 `libfuse3` v1 兼容档位。
5. **统一标准 S3 网关 (`dtfs-s3`)**
   - 基于同一 DTFS 命名空间与 Direct-S3 数据面提供标准 S3 协议网关，支持 Kernel / FUSE v2 / S3 跨客户端一致性、多云 SDK 兼容及 `>=20 GiB` 大对象分片稳定传输。
6. **S3 / 多桶分片持久化、CoW 克隆与无锁 Data GC**
   - 支持分段压缩 Checkpoint、内容寻址去重、目录 CoW 克隆与持久化快照；
   - 支持无锁两阶段 Data GC 与多桶并行列表/清理，强化服务端重启后 `ESTALE` 与 OOM 防护，以及 O(1) 子树配额路径优化。
7. **Kubernetes CSI 驱动、Operator 与选择性 Helm Chart (`dtfs-csi`, `dtfs-csi-operator`, `charts/dtfs-csi`)**
   - 完整实现 CSI v1.9 卷生命周期、快照、克隆、`VOLUME_MOUNT_GROUP`（O(1) 根目录 `fsGroup` 处理）、选择性 `kernel`/`fuse`/`both` DaemonSet 镜像隔离部署、节点级共享挂载点与 `cgroup v2` CPU/缓存/限速治理。
8. **纯 Starlark Bazel 9.3.2 构建体系**
   - 通过 `MODULE.bazel` 扩展自动拉取并校验固定版本 Rust `1.95.0` 与全部 `Cargo.lock` 依赖，无需手写前置准备脚本；支持通过本地未提交的 `--downloader_config` 重写到任意私有镜像源。

---

## Kernel 与 FUSE 客户端定位与场景差异

DTFS 同时维护 **Kernel 客户端（`dtfs.ko`）** 与 **FUSE 客户端（`dtfs-fuse`）**，两者并非相互替代，而是面向不同约束与负载的**互补双轨接入层**：

- **Kernel 客户端（`dtfs.ko`）—— 应用层最强兼容 + 极致性能**
  - 聚焦**生产高强度负载与特殊内核态语义场景**：直接运行在 Linux VFS 层，通过 DTF1 二进制 TCP 协议直通服务端，绕过 FUSE 用户态拷贝与上下文切换；
  - 支持通过 `--report-fstype ext4`（亦支持 `xfs`/`btrfs`）在 `statfs` 层面模拟成 `ext4`（携带对应 `SUPER_MAGIC` 与稳定 `f_fsid`），并在 VFS 层补齐 `O_TMPFILE`、`RENAME_WHITEOUT` / `RENAME_EXCHANGE`、`trusted.overlay.*` 负向探针缓存、`FILEID_INO64_GEN` 文件句柄编解码等底层原语，可稳定承载 **Docker `overlay2` / `overlayfs`**、高并发 CI/CD、大规模 Bazel Monorepo 等特殊及重负载场景。
- **FUSE 客户端（`dtfs-fuse` v2 / v1）—— Client OS 最佳兼容 + 无需重编内核的通用接入点**
  - 聚焦**异构环境通用接入与免编内核高性能需求**：纯用户态进程运行，v2 支持 Linux 6.x `/dev/fuse` `io_uring`、`splice` 零拷贝、嵌入式 Direct-S3/BOS 直连与自适应一致性流，v1 保留标准 `libfuse3` 兜底；
  - **无需为客户端主机重编内核或匹配 `linux-headers` 编译/加载 `.ko` 模块**，对不同 Linux 发行版、内核版本以及无内核模块加载权限的节点具备最好的客户端 OS 兼容性，提供开箱即用的通用挂载入口。

### 场景差异对比

| 对比维度 | Kernel 客户端（`dtfs.ko`） | FUSE 客户端（`dtfs-fuse`） |
| --- | --- | --- |
| **核心定位** | **应用层最强兼容 + 极致性能**（生产主力与特殊负载承载） | **Client OS 最佳兼容 + 通用接入点**（低负载常规需求与免编内核接入） |
| **兼容性重心** | **面向应用层 / 特殊负载**：完整对齐 Linux VFS 与本地文件系统语义，适配对底层 FS 行为敏感的框架与容器运行时 | **面向客户端操作系统**：摆脱内核版本与头文件耦合，跨发行版/跨内核版本即装即用 |
| **文件系统伪装与特殊负载** | 支持 `--report-fstype ext4\|xfs\|btrfs` 模拟 `ext4` 等底层 `statfs` 类型及 `f_fsid`；完整支持 `O_TMPFILE`、`RENAME_WHITEOUT`/`RENAME_EXCHANGE`、`trusted.overlay.*` 负向缓存、64-bit `export_ops` 文件句柄，可运行 **Docker `overlay2` / `overlayfs`**、`dpkg`/`apt` 解包等特殊负载 | 面向标准 POSIX 常规文件/目录读写；不提供内核态 `ext4` 伪装与高强度 `overlayfs` 上/下层深度协同，不建议承载 Docker `overlay2` 等内核态特殊负载 |
| **数据面与传输路径** | 原生 VFS → 内核页缓存 → DTF1 二进制 TCP 直通（`dtfs-server` / `dtfs-clientd` Direct-S3 / `dtfs_srv.ko`），热路径零 FUSE 用户态拷贝 | VFS → `/dev/fuse`（v2 支持 `io_uring` + `splice`，v1 基于 `libfuse3`）→ 用户态 `dtfs-fuse` → gRPC 元数据面 + 嵌入式 Direct-S3/BOS 或 HTTP 数据面 |
| **性能与加速特性** | **极致性能**：内核页缓存写回、fresh-inode 零 RMW、批量 RPC（`READ_BATCH` / `WRITE_BATCH` / `META_BATCH` / `LOOKUP_BATCH`）、本地盘只读缓存、挂载热预取（`MOUNT_PREFETCH`）、惰性 `user.sha256` 扩展属性加速 Bazel 冷启动 | **高吞吐用户态（v2）+ 广泛兜底（v1）**：v2 提供 `/dev/fuse` `io_uring`、`splice`、Direct-S3/BOS 旁路、内联同步快路径与自适应一致性；v1 提供 `compatible`、`isolated-cache`、`isolated-writeback` 三档缓存策略 |
| **Client OS 与内核依赖** | 强耦合内核 ABI：要求 Linux 6.8+、匹配版本的 `linux-headers` 与编译器构建，并需具备加载 `.ko` 模块（`insmod`）的宿主机权限 | 极低 OS 依赖：仅需标准 `libfuse3` 运行时与用户态二进制，**无需重编内核、无需 `linux-headers`、无需加载内核模块** |
| **运维与交付形态** | 需随宿主机内核版本维护 `dtfs.ko` 编译与加载（kbuild / `vermagic` 校验），适合受控集群节点统一交付 | 单一用户态二进制，升级重启无内核态风险（崩溃不影响宿主机内核），适合快速分发与多环境接入 |
| **典型适用场景** | 高并发 CI/CD 构建节点（如 GitLab Runner）；大规模 Monorepo / Bazel 构建工作区；Docker `overlay2` / 容器镜像构建等对 `ext4` 与 `overlayfs` 语义敏感的特殊负载；Kubernetes CSI 高性能持久化/临时卷 | 低负载常规文件访问、配置/制品读取与日常共享；异构 Client OS、非标准/旧版内核、无法编译或禁止加载内核模块的节点；快速接入、临时挂载、开发测试与内核模块不可用时的兜底通道 |

### 选型原则

1. **优先选择 Kernel 客户端（`dtfs.ko`）的场景**：
   - 宿主机内核版本受控（Linux 6.8+ 且可加载内核模块）；
   - 需要跑 **Docker `overlay2` / `overlayfs`**、需要通过 `--report-fstype ext4` 满足上层应用对 `ext4` 的文件系统类型校验；
   - 对 IOPS、延迟、大目录元数据吞吐或 Bazel 冷启动（`user.sha256`）有极致性能诉求的生产/CI 核心负载。
2. **优先选择 FUSE 客户端（`dtfs-fuse`）的场景**：
   - 客户端 OS 种类多、内核版本不统一、或环境受限不允许编译/加载内核模块；
   - 以低负载、常规 POSIX 读写为主，看重零内核耦合、部署简单与通用接入能力；
   - 作为 Kernel 客户端不可用时的标准用户态兜底接入方式。

---

## 单点本地一体模式（集成 Stripped `libdtfs_local_server.so` 与 `dtfs_srv_local.ko`）

除连接远端 DTFS 集群外，`dtfs-client` v0.3.0 支持零网络监听端口的单点本地一体挂载（发布产物校验清单见 [artifacts/local-server-manifest.json](artifacts/local-server-manifest.json)）：

- **用户态 FUSE v2 进程内零拷贝直连（`include/dtfs_local_server.h`）**：`dtfs-fuse` 与 `dtfs-clientd` 通过冻结版本化 `dtfs_local_*` C-ABI（`0x00030000`）直接调用经完整 strip 的 `libdtfs_local_server.so`，消除进程间回环 Socket/HTTP2/gRPC 拷贝，完整保留本地 NVMe 缓存盘、百亿冷元数据、CoW 克隆、快照与多桶 S3/BOS 直连能力。
- **内核态零拷贝直连（`kernel/dtfs_local_transport.h`）**：`dtfs.ko` 通过 `-o transport=local` 动态发现 `dtfs_srv_local.ko` 导出的唯一 GPL 符号 `dtfs_local_transport_ops_v1`（`0x00030001`），直接传递 `struct page **` 数组完成内核态读写，零回环拷贝、零 TCP 监听端口。

---

## 快速构建（Cargo / Kbuild / Bazel）

```bash
# 安装宿主机编译依赖（Ubuntu 24.04）
sudo apt-get update && sudo apt-get install -y \
  pkg-config libfuse3-dev libssl-dev \
  gcc-13 make python3 linux-headers-$(uname -r)

# 独立检查并构建全部开源客户端 Rust 组件
cargo check --workspace
cargo build --release --workspace

# 编译 Linux 6.8+ 客户端内核模块 dtfs.ko（仅静态编译，不加载模块）
make -C kernel && make -C kernel clean

# 或使用纯 Starlark Bazel 9.3.2 构建全部客户端目标
bazel build //...
```

详细使用方式、稳定性报告与特性原理解析请阅读：
- [docs/multi-pod-fuse-stability-report.md](docs/multi-pod-fuse-stability-report.md)
- [docs/getting-started.md](docs/getting-started.md)
- [docs/lazy-sha256-bazel-optimization.md](docs/lazy-sha256-bazel-optimization.md)
- [docs/architecture.md](docs/architecture.md)
- [docs/configuration.md](docs/configuration.md)
- [AGENTS.md](AGENTS.md)
