# 基于 MLS 的 Rust IM 服务端架构方案

版本：0.1  
日期：2026-08-21  
目标：单组织自部署、暂不联邦；SQLite 首版；多设备同步；一对一与群聊；MLS 消息经 TLS 443 传输；支持端到端加密文件分享，并为 WebRTC + SFU 群组音视频预留架构。

## 1. 结论与关键决策

建议首版采用“模块化单体 + 独立对象存储目录”的 Rust 服务端：

- Rust 服务端同时实现认证服务（AS）、投递服务（DS）、KeyPackage 目录、群组 Commit 排序器、离线密文存储、附件元数据和设备事件流。
- **MLS 群组状态、群组秘密、消息明文全部只存在于客户端。服务端不是 MLS 群成员，不保存 MLS epoch secret。**
- 每个设备是一个独立 MLS client/leaf。一个用户有多少设备，在每个会话中通常就有多少个 leaf。
- 一对一聊天也建成 MLS 群组：群成员是双方所有已授权设备。这样一对一、群聊、多设备同步共用同一套协议。
- 所有 MLS 应用消息使用 `PrivateMessage`。首版的成员变更 Commit 使用 TLS 内的 `PublicMessage`，方便服务端核对成员变更和维持投递 ACL；服务端本来就需要知道投递成员，因此不会额外扩大首版的服务端可见元数据。
- 普通应用消息允许乱序；成员变更 Commit 由服务端按群组进行强一致串行化，一个 epoch 只接受第一个合法 Commit。
- 新设备的历史恢复不传输旧 MLS epoch 密钥，也不复制旧 MLS 群状态；已有设备把本地历史重新加密后，经一次性设备迁移通道传给新设备。
- 文件和媒体在客户端分块加密，服务端/对象存储只保存密文；文件密钥和加密清单通过 MLS 消息发送。
- 音视频使用独立 SFU。WebRTC 的 DTLS-SRTP 负责终端到 SFU 的链路保护，SFrame 负责穿过 SFU 的媒体端到端加密，SFrame 短期密钥由独立的“通话 MLS 群”派生。

[RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html) 定义 MLS 协议；[RFC 9750](https://www.rfc-editor.org/rfc/rfc9750.html) 明确把系统划分为客户端、认证服务和投递服务，并指出多设备通常应表示为多个 MLS clients。规范也明确说明，新设备不会自动获得历史消息，历史恢复需要应用在 MLS 之外实现，并可能削弱原始的前向保密语义。

## 2. 系统边界和威胁模型

### 2.1 首版保护目标

- 网络监听者不能读取消息、群操作、文件内容；TLS 1.3 保护传输和有限的 MLS 元数据。
- 服务端、SQLite 或附件目录泄露后，攻击者仍不能读取消息、文件名、MIME、缩略图和文件内容。
- 服务端不能伪造一个能够被正常客户端接受的 MLS 应用消息。
- 被移除的设备不能读取移除之后的新消息和新媒体密钥。
- 一个设备曾被攻破后，只要攻击者失去控制且群组继续进行安全的 Update/Commit，系统能够恢复未来消息的安全性（PCS）。

### 2.2 不承诺解决的问题

- 服务端仍能看到账号、设备、随机会话 ID、群成员投递关系、时间、频率和密文大小等元数据。
- 服务端可以拒绝、延迟或选择性丢弃消息，即造成 DoS；MLS 无法强迫投递服务正常工作。
- 已解锁终端被完全控制时，攻击者可以读取该终端能读取的消息。
- 端到端加密使服务端全文搜索、内容审核、病毒扫描、服务器生成缩略图和无感服务端录制不可用。
- 首版不提供匿名通信、联邦、服务器不可见的社交关系或密钥透明日志。

RFC 9750 建议 MLS 消息使用 TLS 或 QUIC 等可靠加密传输，并指出 TLS 保护的是网络观察者看不到的元数据；MLS 则保护跨越投递系统的应用内容。因此“MLS + TLS”不是无意义的重复加密，而是保护不同边界。

## 3. 总体架构

```mermaid
flowchart TB
    C["Chromium Views 客户端"] -->|"HTTPS / WSS :443"| E["TLS 入口"]
    E --> S["Rust IM 模块化单体"]
    S --> D[("SQLite WAL")]
    S --> O["加密附件目录 / S3 接口"]
    C -->|"WebRTC"| F["SFU + TURN"]
    S -->|"房间授权 / 短期令牌"| F
```

### 3.1 首版部署单元

1. `im-server`：Rust 单进程或单容器。
2. TLS 入口：可由 Caddy、nginx 或 Rust/rustls 直接承担；生产环境推荐独立入口负责证书自动续期、限流和路径分发。
3. `im.db`：本机 SSD 上的 SQLite 数据库，开启 WAL；不得放在 NFS/SMB 等网络文件系统上。
4. `media/`：本机文件系统保存附件密文；数据库只保存索引、大小、哈希、状态与引用计数，不保存大 BLOB。
5. 音视频阶段增加独立 SFU/TURN 服务；不要把 RTP 转发逻辑塞进 IM 进程。

SQLite 官方文档说明 WAL 依赖同一主机共享内存，不能工作在网络文件系统上；SQLite 也建议当大量程序跨网络并发写同一数据库时改用客户端/服务器数据库。因此首版必须是**单主机、单写入节点**，但在代码层抽象 Repository，后续可迁移 PostgreSQL。

### 3.2 Rust 模块

建议 workspace：

```text
crates/
  protocol/          # protobuf 定义、外层 envelope、错误码和版本协商
  domain/            # User/Device/Conversation/Event 等领域类型
  auth/              # OIDC、会话、设备授权和组织策略
  credential/        # MLS Credential 与设备身份绑定、吊销
  key_package/       # KeyPackage 上传、领取、一次性消费和补充
  delivery/          # MLS 消息接收、校验、存储、拉取和 ACK
  sequencer/         # 每群 epoch/Commit 强一致排序
  sync/              # WSS 事件通知、游标、补拉和幂等
  attachment/        # 分块上传、配额、完成确认和垃圾回收
  device_transfer/   # 新旧设备历史迁移的中继控制面
  call_control/      # 通话邀请、SFU 房间授权、短期 token
  storage/           # SQLite 实现与未来 PostgreSQL trait
  server/            # axum/tokio 入口、配置、可观测性
```

可采用 Tokio + Axum + Tower + rustls；数据库层可使用 SQLx SQLite，但领域层不能直接暴露 SQLx 类型。OpenMLS 可用于协议解析、测试向量、互操作测试和必要的公开结构校验，但生产服务端不得为聊天群创建持有秘密的 `MlsGroup`。

[OpenMLS](https://github.com/openmls/openmls) 是 RFC 9420 的 Rust 实现，提供可替换的加密和存储 provider，也包含 SQLite storage；它是构件而不是完整生产 IM 服务端。仓库中的示例 delivery service 只能作为协议实验参考，不能直接当生产服务器。

## 4. 身份、设备与 MLS Credential

### 4.1 身份层次

```text
Organization
  └── User（登录身份）
       ├── Device A（独立签名密钥、独立 MLS leaf）
       ├── Device B（独立签名密钥、独立 MLS leaf）
       └── Device C（独立签名密钥、独立 MLS leaf）
```

- `user_id`、`device_id`、`conversation_id` 均使用随机 128-bit ID，不把邮箱或用户名嵌入协议标识。
- 每台设备本地生成 MLS signature key、HPKE/KeyPackage 私钥；私钥永不上传。
- 首版推荐单组织 OIDC + Authorization Code/PKCE 登录；另保留本地 bootstrap 管理员。若暂时不接 OIDC，则密码必须使用 Argon2id，并强制 MFA/Passkey 作为后续安全项。
- AS 签发“设备身份绑定记录”：`org_id + user_id + device_id + MLS signature public key + validity + status`，由组织 AS 密钥签名。
- MLS `BasicCredential` 仅承载随机 `device_id`；客户端查询并验证 AS 签名的绑定记录，确认该 leaf 属于哪个用户。后续可升级 X.509 Credential 或 Key Transparency，而不改变会话 ID。
- 新设备、移除设备和凭据变化必须作为安全事件显示给同组用户，至少显示“某用户新增设备”。

### 4.2 KeyPackage 生命周期

- 每个设备预生成一批一次性 KeyPackages，推荐低水位 20、高水位 50（可配置）。
- 服务端验证大小、协议版本、ciphersuite、签名格式、credential 绑定和过期时间。
- `claim` 必须在 SQLite 事务中把 KeyPackage 从 `available` 原子改成 `claimed`，禁止重复发放。
- 未使用 KeyPackage 设置过期时间；设备定期补充。
- 首版只启用一个必选套件，建议 `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`，减少协商和测试矩阵；若移动设备性能测试更适合 ChaCha20，再增加对应套件。

RFC 9420 要求普通 KeyPackage 只使用一次，并允许设备预先发布多个包以支持异步入群。

## 5. 会话和群组模型

### 5.1 一对一与群聊统一

- `direct` 会话：两位用户所有已授权设备构成一个 MLS 群。
- `group` 会话：所有成员用户的所有已授权设备构成一个 MLS 群。
- `self` 会话：用户自己的所有设备，可用于草稿、设置或设备间控制消息，但不能代替每个聊天群中真实的多 leaf 成员关系。
- 服务端维护投递 ACL 的镜像；客户端以 MLS ratchet tree 为加密成员真相。两者每次成员变化必须通过同一个 `MembershipIntent` 事务绑定。

### 5.2 成员变化的两阶段协议

1. 有权限的客户端创建 `MembershipIntent`：增加/移除哪些用户或设备。
2. 服务端按群策略校验操作者权限，并锁定相应 KeyPackages。
3. 客户端根据 intent 生成 MLS Proposals/Commit 和被添加设备的 Welcome。
4. 客户端提交 `expected_epoch + intent_id + PublicMessage Commit + Welcome[]`。
5. 服务端解析公开握手结构，核对 proposal 集合与 intent、发送设备、credential 和 KeyPackage 引用。
6. 在一个 SQLite `BEGIN IMMEDIATE` 事务中：
   - 检查 `expected_epoch == conversations.current_epoch`；
   - 确保该 epoch 尚无已接受 Commit；
   - 追加 Commit 事件；
   - 保存目标设备的 Welcome；
   - 更新投递 ACL、成员区间和 `current_epoch`；
   - 提交事务。
7. 发送方只有在从服务端事件流收到自己 Commit 的正式回显后才 merge pending commit；若另一 Commit 获胜，丢弃 pending commit、拉取获胜 Commit 后重试。

这对应 RFC 9750 描述的 strongly consistent DS：当两个成员同时发 Commit 时，投递服务负责打破并发，只让同一 epoch 的一个 Commit 成为全组顺序。普通聊天消息不需要这把全局锁。

首版应进一步限定：成员变化 proposal 必须 by-value 放在该 Commit 中，拒绝服务端无法解析的私有 handshake 和未知 proposal type。服务端做的是投递 ACL、epoch、签名身份和应用权限核对；由于服务端没有群秘密，它不能验证 membership/confirmation tag，**完整 MLS 合法性仍由每个客户端验证**。任何客户端验证失败都应冻结该群的发送、报告安全错误，而不是静默跳过 Commit。

### 5.3 新设备加入所有会话

- 新设备通过账号登录不等于自动成为任何 MLS 群成员。
- 已有可信设备批准新设备后，后台枚举该用户的所有活跃会话，为每个会话创建 Add intent 和 Commit/Welcome。
- 迁移 UI 显示总数和进度；允许部分成功及幂等重试。
- 大量会话时按批次执行，防止短时间生成数千个 Commit 冲击 SQLite 和离线成员。
- 如果没有任何旧设备在线，首版只能由群管理员把新设备作为新 client 加入；该设备从加入时开始读取新消息，不能恢复旧历史。

### 5.4 移除和丢失设备

- 用户或管理员吊销设备后，服务端立即撤销登录 token、KeyPackage 和上传/通话授权。
- 后台为该设备所在的所有 MLS 群创建 Remove intents；在 Remove Commit 完成前，不能声称端到端撤销已经完成。
- 客户端明显显示“正在从 N 个会话移除设备”的安全状态。
- 紧急场景可先停止 DS 向该设备投递，但这只是服务端访问控制，不等于 MLS 密钥轮换。

## 6. 消息传输和多设备同步

### 6.1 传输通道

- `HTTPS :443`：登录、设备、KeyPackage、群组控制、历史补拉、附件上传/下载和 SFU token。
- `WSS :443`：轻量事件通知、在线 ACK、输入状态和通话信令。WSS 断开不是数据丢失；恢复后按持久化游标通过 HTTPS 补拉。
- HTTP/2 作为首版默认；未来可透明增加 HTTP/3/QUIC，不改变 MLS application protocol。
- 所有外层二进制结构使用长度限制和版本字段；禁止无限制反序列化。

建议使用 Protocol Buffers 定义 MLS `application_data` 和服务 API 的二进制 envelope：Rust 使用 `prost`，Chromium C++ 可直接复用已有 protobuf 构建体系。MLS 本身仍使用 RFC 9420 的 TLS presentation language 编码，不要把 MLS 对象再转换为 JSON。

### 6.2 消息可靠性语义

- 投递保证：at-least-once。
- 发送方生成 `client_message_id`（随机 UUID）；服务端以 `(sender_device_id, client_message_id)` 唯一索引实现幂等。
- 服务端为每个会话分配单调递增 `group_seq`，用于同步、缺口检测和 UI 排序；它不是 MLS generation counter。
- 客户端以 `event_id` 去重，保存每会话 `received_seq` 和每设备全局 `event_cursor`。
- 普通 MLS application messages 可以乱序处理；客户端必须限制最大 ratchet 前跳和暂存旧 key/nonce 的数量，防止恶意 generation 导致海量派生计算。
- `accepted` 表示服务端已持久化；`delivered_to_device` 表示目标设备游标越过该事件；用户可见的“已读”回执应作为 MLS 加密 application message，而不是服务端明文状态。

RFC 9420 明确允许 application message 乱序，并要求应用规定未用 key/nonce 的保留时间和最大 ratchet 前跳。

### 6.3 应用消息结构（示意）

```protobuf
message ChatContent {
  uint32 schema_version = 1;
  bytes client_message_id = 2;
  int64 client_time_ms = 3;
  oneof body {
    TextMessage text = 10;
    AttachmentMessage attachment = 11;
    Reaction reaction = 12;
    Edit edit = 13;
    DeleteTombstone delete = 14;
    Receipt receipt = 15;
    RoomState room_state = 16;
    CallEvent call = 17;
  }
}
```

- 回复、编辑、表情和撤回通过不可变 `client_message_id` 引用原消息。
- 撤回是加密 tombstone，不保证从已接收设备或备份中物理擦除。
- 群名称、头像、主题、公告和角色展示信息作为加密 `RoomState` 事件；服务端只保留最小权限 ACL。
- 新设备被加入后，由现有设备发送一份当前 `RoomState` 快照，避免依赖它不能解密的旧状态消息。

## 7. 新设备历史安全迁移

这是独立于 MLS 的 Device Transfer Protocol，不能通过复制旧 MLS group secrets 来完成。

### 7.1 流程

1. 新设备完成组织登录，生成新的 MLS 签名密钥、KeyPackages 和一次性 X25519 迁移公钥。
2. 新设备显示二维码：`transfer_session_id + ephemeral_pubkey + nonce + 短认证码`。
3. 已有设备扫描二维码，通过服务端确认两台设备属于同一用户，并让用户核对短认证码。
4. 两端建立经认证的 HPKE/Noise 风格一次性会话密钥；TLS 443 上的服务端只做密文中继。
5. 旧设备从本地加密数据库读取用户选择的历史范围，把**解密后的规范化消息记录、房间状态、附件引用和附件内容密钥**重新分块加密给新设备。
6. 新设备校验每块 AEAD、总 Merkle root/清单哈希和旧设备签名后导入本地数据库。
7. 旧设备开始把新设备加入各 MLS 群；每个 Welcome 生效后，新设备开始正常接收该群的新消息。
8. 双方删除一次性迁移密钥和服务端中继密文。

### 7.2 安全规则

- 绝不传输旧 `MlsGroup` 序列化状态、epoch secret、sender ratchet 或旧 KeyPackage 私钥。
- 导入消息标记 `restored_from_device_id`；它们是旧设备授权导出的历史副本，不声称新设备参与过原 epoch。
- 旧设备不可用时，首版没有历史恢复。服务器保存的旧 MLS ciphertext 通常不足以让新设备解密，这正是 MLS 的安全属性。
- 用户可以选择迁移全部历史、最近 N 天、仅文字或同时迁移已下载附件。
- 为降低历史迁移对前向保密的影响，旧客户端本地也应有可配置保留策略，并使用 OS 密钥库保护数据库主密钥。

## 8. 文件、图片和视频分享

### 8.1 加密上传协议

1. 客户端生成随机 256-bit `file_key` 和随机 `file_id`。
2. 文件按 4 MiB（可配置）分块；每块使用 AES-256-GCM 或 ChaCha20-Poly1305 独立加密。
3. nonce 必须由随机 `nonce_base` 与单调 chunk index 按规范方法组合，且同一 key 下绝不重复。
4. 客户端计算每块密文哈希和整体清单哈希。
5. 通过 HTTPS 创建 upload session，支持断点续传、幂等 PUT、大小上限和配额。
6. 上传完成后，服务端核对密文块数量、大小和哈希，返回不可猜测的 `attachment_id`。
7. 客户端把 `file_key、nonce_base、filename、MIME、原始大小、清单哈希、attachment_id` 放入 MLS 加密消息。

### 8.2 存储布局

```text
media/
  ab/cd/<ciphertext_object_id>/
    manifest.server
    chunk-000000
    chunk-000001
```

- 首版本地文件系统；实现 `ObjectStore` trait，未来替换 S3/MinIO。
- SQLite 保存对象状态：`uploading / complete / quarantined / deleting`、密文大小、创建者、过期时间和引用计数。
- 不做基于明文的全局去重；收敛加密会泄露文件相等性，不建议使用。
- 图片/视频缩略图由客户端生成并单独加密上传。流媒体播放通过 HTTP Range 或分块清单按需下载和客户端解密。
- 超大文件不要通过 WSS；WSS 只发事件和小型控制消息。
- 未完成上传定时回收；孤儿对象采用延迟 GC，避免消息事务和对象存储事务不一致造成误删。

### 8.3 必须接受的产品限制

- 服务端不能扫描 E2EE 文件中的病毒或违法内容。
- 服务端不能生成缩略图、转码或建立内容搜索索引。
- 若将来需要服务端转码，必须由用户明确授权一个“媒体处理 bot/device”成为会话成员，或只上传用户选择的非 E2EE 副本；两者都改变安全承诺。

## 9. 语音和视频：WebRTC + SFU 演进

### 9.1 服务拆分

首版仅实现 `call_control` 数据模型和加密 CallEvent，不实现媒体转发。第二阶段部署成熟的独立 SFU。建议优先评估自部署 [LiveKit](https://docs.livekit.io/transport/self-hosting/)（SFU 为 Go，不影响 Rust IM 主服务），不要在首版自行用 Rust 写 SFU；成熟 SFU 还要处理 ICE、TURN、拥塞控制、simulcast/SVC、NACK/PLI、带宽估计、订阅策略和大规模房间调度。

IM 服务端负责：

- 谁可以创建/加入通话；
- 把聊天会话成员映射为 SFU 房间权限；
- 签发极短期、绑定 `user_id + device_id + call_id` 的 SFU token；
- 通过 MLS 消息传递邀请、结束、主持人动作和通话 MLS Welcome；
- 审计非内容型事件，不接触媒体明文。

SFU 负责：

- WebRTC signaling 对接、ICE、DTLS-SRTP、RTP/RTCP 转发；
- simulcast/SVC、带宽适配、活跃说话人和订阅控制；
- TURN/UDP 和受限网络下的 TURN/TLS fallback。

### 9.2 媒体 E2EE

单纯 WebRTC 到 SFU 的 DTLS-SRTP 只提供 hop-by-hop 加密，SFU 端通常能接触媒体帧。若要求与聊天相同的端到端承诺，应增加 [RFC 9605 SFrame](https://www.rfc-editor.org/rfc/rfc9605.html)：SFU 能看到转发所需元数据，但不能读取媒体帧。

建议每次通话创建独立、短生命周期的 MLS 群：

- leaf 是实际加入通话的设备，而不是聊天群的全部设备；
- 加入/离开通话触发通话 MLS epoch 更新；
- 使用 MLS exporter 加上 `call_id、track_id、direction、epoch` 派生 SFrame key；
- SFrame header 携带短 key id，接收端允许短暂 epoch overlap 处理网络乱序；
- SFU token 权限与通话 MLS 成员关系同时检查，但二者不能互相替代。

这样即使聊天群有 1,000 人而当前只有 20 人入会，也不会让每位未入会成员获得实时媒体密钥。

### 9.3 端口现实

- 消息、信令和管理 API 可以统一为 TLS 443。
- WebRTC 正常媒体应优先使用 UDP；强迫所有媒体走 TCP/TLS 443 会增加延迟和队头阻塞。
- 企业网络 fallback 可提供 `turn.example.com:443` 的 TURN/TLS。它与 `im.example.com:443` 的 HTTPS 是不同上层协议；同一公网 IP 时需要按 SNI 做四层 TLS 分流，部署上更简单的方式是给 TURN 独立 IP/域名。
- LiveKit 官方自部署文档也建议启用 TURN/TLS 来提高受限网络覆盖率，但媒体仍应以 UDP 路径为首选。

### 9.4 录制限制

- E2EE 通话无法让普通服务端透明录制。
- 要录制，必须让一个明确显示的 recording bot 作为 MLS/SFrame 授权成员加入，或由某个终端本地录制再上传。
- 入会 UI 必须提示录制者身份和录制状态。

## 10. Chromium Views 桌面客户端复用方案

### 10.1 推荐组件

| 能力 | Chromium 可复用模块 | 用法 |
|---|---|---|
| UI | `//ui/views`、`//ui/base`、`//ui/gfx` | 会话列表、消息气泡、弹窗、通话布局 |
| 基础设施 | `//base` | task runner、线程、定时器、文件、UUID、日志、metrics |
| HTTPS/TLS/HTTP2/QUIC | `//net`、`//services/network` | API、代理、证书、上传下载、未来 HTTP/3 |
| IPC | Mojo | UI、网络、MLS/数据库、媒体进程隔离 |
| 本地数据库 | `//sql` | 消息、游标、会话索引；正文额外逐记录 AEAD |
| 本机密钥保护 | `//components/os_crypt`、`//crypto` | Windows DPAPI、macOS Keychain、Linux Secret Service 保护数据库主密钥和 token |
| MLS C++ | [MLS++](https://github.com/cisco/mlspp) + Chromium BoringSSL | RFC 9420 客户端状态、KeyPackage、Commit、消息加解密 |
| 音视频 | `//third_party/webrtc` | PeerConnection、ICE、DTLS-SRTP、拥塞控制、音视频处理 |
| 采集与播放 | `//media`、`//media/capture`、`//services/video_capture` | 摄像头、麦克风、设备切换、编解码接入 |
| 屏幕分享 | libwebrtc desktop capture + Chromium desktop picker | 屏幕/窗口采集和权限 UI |
| 渲染 | Skia、`//gpu`、`//viz` | 视频合成、缩放、头像和高性能列表绘制 |
| 数据协议 | Chromium protobuf | 与 Rust `prost` 共享 `.proto` |

MLS++ 使用 C++17，并声明支持 OpenSSL/BoringSSL，因而比把 Rust OpenMLS 直接嵌入 Views 更贴合现有 libcr/Chromium 构建。建议在客户端定义窄接口 `MlsEngine`，不要让 UI 直接依赖 MLS++ 类型：

```cpp
class MlsEngine {
 public:
  virtual KeyPackageBatch GenerateKeyPackages(size_t count) = 0;
  virtual CommitBundle AddOrRemoveMembers(const MembershipIntent&) = 0;
  virtual Bytes Encrypt(const ConversationId&, const ChatContent&) = 0;
  virtual DecryptResult ProcessIncoming(ByteSpan mls_message) = 0;
  virtual void PersistGroupState(const ConversationId&) = 0;
};
```

如果 MLS++ 与移动端或 OpenMLS 互操作测试长期出现问题，可以在不影响 UI/网络层的情况下，将实现替换为 OpenMLS Rust staticlib + `cxx`/C ABI。

### 10.2 客户端进程建议

```mermaid
flowchart LR
    U["Views UI"] --> M["Messaging Service"]
    M --> N["Network Service"]
    M --> K["MLS + Key Service"]
    M --> L["Local Store"]
    U --> R["WebRTC Media"]
```

- 首版可以把 Messaging/MLS/Local Store 放在一个 utility process，使用 Mojo 与 UI 通信；私钥和解密正文不进入 renderer。
- 不需要 WebContents 才能做聊天 UI；Views 直接渲染更轻量。
- 音视频应沿用 Chromium/libwebrtc 已有线程模型，避免自己重写 RTP、抖动缓冲、AEC/NS/AGC 和拥塞控制。
- 本地 `//sql` 并不等于数据库加密。可用 OS 密钥库封装一个随机 database master key，再对正文、群状态和附件密钥逐记录 AES-GCM；若需要整个 SQLite 文件透明加密，再评估 SQLCipher。

### 10.3 强制互操作测试

- MLS++ ↔ OpenMLS：创建群、Add/Remove/Update、Welcome、乱序消息、并发 Commit、state reload。
- 固定 RFC test vectors 和自有 golden protobuf fixtures。
- 每次升级 Chromium/BoringSSL、MLS++ 或 OpenMLS 都运行交叉实现测试。
- fuzz MLS 解码器、protobuf envelope、附件 manifest 和服务端 PublicMessage parser。

## 11. SQLite 数据模型

建议的核心表（字段为概念模型，实施时补充外键、CHECK 和 WITHOUT ROWID 评估）：

```text
organizations(id, name, policy_json, created_at)
users(id, org_id, external_subject, display_state_ciphertext, status)
devices(id, user_id, credential_blob, signature_pubkey, status, created_at, last_seen)
sessions(id, device_id, refresh_token_hash, expires_at, revoked_at)

key_packages(id, device_id, cipher_suite, ref_hash, blob, state, expires_at)

conversations(id, org_id, kind, creator_device_id,
              current_epoch, next_group_seq, last_commit_hash, created_at)
conversation_roles(conversation_id, user_id, role, state)
conversation_device_intervals(conversation_id, device_id,
                              joined_seq, left_seq, leaf_index)
membership_intents(id, conversation_id, expected_epoch, actor_device_id,
                   delta_blob, state, expires_at)

events(id, conversation_id, group_seq, epoch, kind,
       sender_device_id, client_message_id, mls_blob, created_at, expires_at)
welcomes(id, target_device_id, conversation_id, event_id, welcome_blob, consumed_at)
device_cursors(device_id, conversation_id, received_seq, updated_at)

attachments(id, owner_device_id, cipher_size, chunk_size, chunk_count,
            cipher_hash, state, ref_count, expires_at)
attachment_chunks(attachment_id, chunk_index, cipher_size, cipher_hash, state)

transfer_sessions(id, old_device_id, new_device_id, state, expires_at)
transfer_chunks(id, transfer_session_id, chunk_index, cipher_hash, expires_at)

calls(id, conversation_id, creator_device_id, sfu_room_id, state, created_at, ended_at)
call_participants(call_id, device_id, role, joined_at, left_at)
```

关键索引：

- `events(conversation_id, group_seq)` UNIQUE
- `events(sender_device_id, client_message_id)` UNIQUE
- `key_packages(ref_hash)` UNIQUE
- `conversation_device_intervals(device_id, conversation_id, left_seq)`
- `welcomes(target_device_id, consumed_at)`
- `attachments(state, expires_at)`

SQLite 配置建议：

- `PRAGMA journal_mode=WAL;`
- `PRAGMA foreign_keys=ON;`
- `PRAGMA synchronous=FULL` 作为安全默认；性能测试后才考虑 NORMAL。
- `busy_timeout`、短事务、单独的写入调度器；不得在事务中做网络 I/O 或文件上传。
- 定期 checkpoint，但监控 WAL 体积和长读事务。
- 数据库迁移必须向前兼容并可回滚应用版本。

## 12. API 草案

```text
POST /v1/auth/oidc/exchange
POST /v1/session/refresh
POST /v1/devices/link/start
POST /v1/devices/link/approve
DELETE /v1/devices/{device_id}

POST /v1/key-packages/batch
POST /v1/key-packages/claim

POST /v1/conversations
GET  /v1/conversations/{id}/state
POST /v1/conversations/{id}/membership-intents
POST /v1/conversations/{id}/commits
GET  /v1/devices/{device_id}/welcomes

POST /v1/conversations/{id}/messages
GET  /v1/events?after=<cursor>&limit=<n>
POST /v1/events/ack
GET  /v1/realtime                 # WebSocket upgrade

POST /v1/attachments/uploads
PUT  /v1/attachments/uploads/{id}/chunks/{index}
POST /v1/attachments/uploads/{id}/complete
GET  /v1/attachments/{id}/chunks/{index}

POST /v1/device-transfers/{id}/chunks
GET  /v1/device-transfers/{id}/chunks?after=<n>

POST /v1/calls
POST /v1/calls/{id}/join-token
POST /v1/calls/{id}/leave
```

所有修改接口要求：短期 access token、设备签名、`request_id` 幂等键、严格 body 上限。高风险操作（新增设备、导出历史、移除最后一个管理设备）要求最近重新认证。

## 13. 运维、备份与升级

- SQLite、附件对象和服务器配置必须作为同一恢复点设计；仅备份 DB 会留下丢失文件，仅备份文件会留下不可达对象。
- 使用 SQLite Online Backup API 或 `VACUUM INTO` 生成一致性快照，不要直接复制正在写入的 DB 主文件而忽略 WAL。
- 备份加密后离机保存，定期做真实恢复演练；恢复测试比“备份任务成功”更重要。
- TLS 私钥、AS 签名密钥、OIDC secret 和备份密钥不能写入 SQLite 明文字段，使用系统 secret/文件权限或外部 secret manager。
- 日志绝不记录 MLS blob、KeyPackage 私有材料、access token、附件密钥或解密后的消息。
- 指标：Commit 冲突率、每群事件延迟、WSS 在线数、补拉 backlog、KeyPackage 低水位、WAL 大小、DB busy 时间、附件孤儿量、设备移除未完成数。
- 数据保留策略分别设置：应用密文、Commit/Proposal、Welcome、附件、中继历史包和审计日志。握手事件的保留期应显著长于普通消息，离线客户端必须按顺序获得所有需要的 Commit。

## 14. PostgreSQL 迁移边界

首版不要提前拆微服务，但以下条件出现任一项时启动迁移：

- 需要两个以上 IM server 实例同时写入；
- SQLite 写锁等待或 WAL checkpoint 持续成为主要延迟来源；
- 需要跨主机高可用和自动 failover；
- 消息吞吐、在线连接或群 Commit 调度超过单机压测目标；
- 需要按组织/会话分片。

为了可迁移：

- ID 不使用 SQLite 自增 ROWID 作为跨系统协议 ID；
- 所有事务边界放在 repository service，不散落在 handler；
- 不依赖 SQLite 特有的隐式类型转换；
- 事件和附件使用逻辑 ID，不把本地绝对路径写入客户端协议；
- Commit sequencer 以后可替换为 PostgreSQL row lock/advisory lock 或按会话分区的队列。

## 15. 首版范围和实施顺序

### Phase 0：协议冻结与 CLI 垂直切片

- `.proto`、错误码、版本协商、身份和会话 ID。
- OpenMLS/MLS++ 互操作：两个用户、各两台设备、一对一与三人群。
- 并发 Commit、离线补拉和进程重启测试。

退出条件：CLI 端完成创建群、发消息、新增/移除设备、重启恢复 MLS state。

### Phase 1：账号、设备、KeyPackage、投递

- OIDC/本地管理员、设备凭据、KeyPackage 池。
- SQLite schema、HTTPS/WSS、事件游标、幂等和 Commit sequencer。
- 一对一和群聊，不含文件。

### Phase 2：Chromium Views 桌面 Alpha

- Views 会话 UI、`//services/network`、MLS++、本地加密 `//sql`。
- 文本、表情、回复、编辑、回执、多设备同步。
- 安全事件和设备管理 UI。

### Phase 3：设备历史迁移

- QR/SAS、一次性迁移密钥、分块中继、导入校验。
- 加入全部会话的进度、重试和设备吊销。

### Phase 4：附件

- 分块加密、断点续传、缩略图、Range 下载、GC、配额与备份。

### Phase 5：生产加固

- fuzz、故障注入、压测、备份恢复、升级回滚、安全审计。
- 明确支持规模，不凭 SQLite 理论值承诺容量。

### Phase 6：WebRTC + SFU

- SFU 选型验证、C++ PeerConnection 对接、TURN、simulcast/SVC。
- 独立通话 MLS 群、SFrame、成员变更重钥和录制策略。

## 16. 工期和复杂度判断

这是中高复杂度安全通信系统，不是“OpenMLS + WebSocket + SQLite”三个库拼起来即可完成。粗略工程量（有 MLS/WebRTC/Chromium 经验的团队）：

| 工作项 | 工程量参考 |
|---|---:|
| 协议、CLI 原型、双实现互操作 | 1.5–2.5 人月 |
| Rust AS/DS、设备、KeyPackage、群组与同步 | 3–5 人月 |
| 历史迁移 | 1.5–2.5 人月 |
| E2EE 附件与运维加固 | 2.5–4 人月 |
| Chromium Views 可用桌面客户端 | 5–8 人月 |
| WebRTC/SFU + 群通话 + SFrame | 6–12 人月 |

这些可以并行，不能简单相加为日历时间。建议 3–4 人团队先用约 4–6 个月做到“文本/群聊/多设备/附件”的内部 Alpha；达到可公开部署的安全和可靠性标准通常需要 6–9 个月。群组音视频作为独立里程碑，不应阻塞 IM 首版。

## 17. 首版建议的默认限制（需压测后确认）

- 每用户最多 8 台活跃设备。
- 每群最多 1,000 个设备 leaf，而不是 1,000 个用户；管理员可下调。
- MLS application_data 最大 256 KiB；更大内容必须走附件。
- 默认单文件 2 GiB、4 MiB 分块；组织管理员可配置。
- WSS frame 最大 512 KiB；大事件通过 HTTPS 拉取。
- KeyPackage 有效期 30 天，池低水位 20。
- 设备历史迁移包保留不超过 24 小时，完成后立即删除。
- 普通消息密文保留由组织策略决定；Commit/Proposal 和审计保留更久。

上述不是能力上限，而是首版防止资源滥用的安全护栏。

## 18. 实施前产品确认的五项参数

1. 组织用户数 10k+、同时在线设备数 2000+ 和消息峰值目标。
2. 登录源：第一版本通过用户产生 UUID来登录
3. 最大群用户数500、每用户最大设备数 6 和群管理员权限模型 采用 单群主模型。
4. 消息、附件和审计日志的默认保留期限 30天 及最大文件 500MB
5. 首批桌面系统范围：Windows/Linux/macOS 同时发布，以后必须支持 Android/iOS。

## 19. 主要参考资料

- [RFC 9420 — The Messaging Layer Security (MLS) Protocol](https://www.rfc-editor.org/rfc/rfc9420.html)
- [RFC 9750 — The Messaging Layer Security (MLS) Architecture](https://www.rfc-editor.org/rfc/rfc9750.html)
- [RFC 9605 — Secure Frame (SFrame)](https://www.rfc-editor.org/rfc/rfc9605.html)
- [OpenMLS Book](https://book.openmls.tech/)
- [OpenMLS GitHub](https://github.com/openmls/openmls)
- [MLS++ GitHub](https://github.com/cisco/mlspp)
- [SQLite WAL documentation](https://www.sqlite.org/wal.html)
- [SQLite appropriate uses](https://sqlite.org/whentouse.html)
- [LiveKit self-hosting overview](https://docs.livekit.io/transport/self-hosting/)
- [LiveKit deployment and TURN/TLS](https://docs.livekit.io/transport/self-hosting/deployment/)
