# 基于 OPAQUE 协议的安全认证复现与改进

## 1. 项目简介

本项目是对 **OPAQUE 协议**（Asymmetric PAKE）的完整 Python 实现与改进。OPAQUE 是一种零知识密码认证密钥交换协议，已被 IETF CFRG 标准化（RFC 9497），核心优势在于**服务器不存储任何密码相关信息**——即使数据库完全泄露，攻击者也无法进行离线字典攻击。

本项目在复现原协议的基础上，提出了两项改进方案并进行了性能与安全性评估。

### 1.1 参考论文

- **基础协议**: *OPAQUE: An Asymmetric PAKE Protocol Secure Against Pre-Computation Attacks* (IETF RFC 9497, 2023)
- **应用方向**: OPAQUE 在 IoT、云存储场景的轻量化改进研究 (2023-2024)

### 1.2 技术栈

| 项目 | 说明 |
|------|------|
| 语言 | Python 3.8+ |
| 核心库 | `cryptography`（AES-GCM、HKDF）、`hashlib`（SHA-256） |
| 椭圆曲线 | P-256 (secp256r1) |
| 无额外依赖 | 仅使用标准库 + cryptography，无需 Redis/Flask 等外部服务 |

---

## 2. 协议原理

### 2.1 OPAQUE 协议流程

OPAQUE 分为两个阶段：**注册** 和 **登录/AKE**。

```
┌─────────────────── 注册阶段 ───────────────────┐
│                                                 │
│  Client                          Server         │
│    │                                │           │
│    │──── blinded(pwd) ─────────────>│           │
│    │     (OPRF 盲化)                │           │
│    │                                │           │
│    │<── evaluated(blinded * k) ─────│           │
│    │     (服务器 OPRF 评估)         │           │
│    │                                │           │
│    │  [去盲 → rw = unblind(eval)]   │           │
│    │  [生成密钥对 (skU, pkU)]       │           │
│    │  [加密信封 Envelope = AES(rw)] │           │
│    │                                │           │
│    │──── (Envelope, pkU) ──────────>│           │
│    │     (服务器存储记录)           │           │
│                                                 │
└─────────────────────────────────────────────────┘

┌─────────────────── 登录/AKE 阶段 ──────────────┐
│                                                 │
│  Client                          Server         │
│    │                                │           │
│    │──── blinded(pwd) ─────────────>│           │
│    │     (OPRF 盲化)                │           │
│    │                                │           │
│    │<── (evaluated, Envelope,       │           │
│    │     server_nonce, eph_pub) ────│           │
│    │                                │           │
│    │  [去盲 → rw]                   │           │
│    │  [解密 Envelope → skU]         │           │
│    │  [ECDH(eph) → dh_shared]      │           │
│    │  [ECDH(skU) → dh_long]  ←───→│[ECDH(pkU)]│
│    │  [session_key = H(            │           │
│    │    dh_shared+dh_long+nonces)] │           │
│    │                                │           │
│    │──── ke3 (client_mac) ─────────>│           │
│    │     (服务器用 session_key      │           │
│    │      验证 MAC，无需 rw)        │           │
│    │                                │           │
│    │     双方共享 session_key       │           │
└─────────────────────────────────────────────────┘
```

### 2.2 改进方案

原 OPAQUE 存在两个实际应用缺陷：

| 缺陷 | 说明 | 改进方案 |
|------|------|----------|
| DoS 攻击漏洞 | OPRF 的椭圆曲线标量乘法开销大，攻击者可大量伪造请求耗尽服务器 CPU | **改进 1**：引入 PoW 预认证 |
| 凭证共享 | 协议无法防范用户将密码借给他人 | **改进 2**：融合软设备指纹 |

**改进 1 - PoW 预认证**：客户端在发起 OPRF 请求前，须先完成 SHA-256 计算挑战（找到满足前缀条件的 nonce），将攻击者的计算成本提高约 4-5 倍。

**改进 2 - 设备指纹**：在 OPRF 输入中混入设备指纹（CPU 核心数、OS 版本、MAC 地址等），使得 `rw = KDF(password, fingerprint)`，实现"密码+设备"双因素认证。

---

## 3. 项目结构

```
tst/
├── crypto_utils.py         # 模块 1：底层密码学库（含序列化工具）
├── server.py               # 模块 2：服务端逻辑
├── client.py               # 模块 3：客户端逻辑
├── main_evaluation.py      # 模块 4：测试与对比评估
├── opaque_core.py          # ⚠️ 已弃用 — 存在严重 Bug，请勿使用
├── demo.py                 # 模块 5：交互式协议演示（含 7 个场景）
├── test_auth.py            # 模块 6：结构化单元测试（34 项测试）
└── readme.md               # 本文档
```

> `opaque_core.py` 存在多个安全实现错误（如 OPRF 标量乘法忽略 scalar 参数），**已被弃用**。所有功能由 `crypto_utils.py` 正确实现，`client.py` 和 `server.py` 均从 `crypto_utils.py` 导入。

### 3.1 crypto_utils.py — 底层密码学库

所有密码学原语的实现，其他模块均依赖此文件。

**主要组件：**

| 组件 | 说明 |
|------|------|
| `OprfCipherSuite` | OPRF 密码套件：`hash_to_curve`、`blind`、`evaluate`、`unblind` |
| `ec_scalar_mult` | P-256 椭圆曲线标量乘法（纯数学 double-and-add 实现） |
| `ec_point_add` | P-256 椭圆曲线点加法 |
| `ec_dh_exchange` | ECDH 密钥交换（用于 AKE 阶段，基于 cryptography 库） |
| `derive_key` | HKDF 密钥派生（信封密钥、导出密钥） |
| `aes_gcm_encrypt/decrypt` | AES-256-GCM 对称加解密（信封加密） |
| `compute_mac/verify_mac` | HMAC-SHA256 认证码（AKE 握手验证） |
| `serialize_record/deserialize_record` | 用户记录序列化（`len(pk) \|\| pk \|\| len(envelope) \|\| envelope`） |
| `serialize_ke1/deserialize_ke1` | ke1 消息序列化（`len(blinded) \|\| blinded \|\| len(nonce) \|\| nonce \|\| len(pub) \|\| pub`） |
| `serialize_ke2/deserialize_ke2` | ke2 消息序列化（`len(evaluated) \|\| evaluated \|\| len(envelope) \|\| envelope \|\| len(nonce) \|\| nonce \|\| len(pub) \|\| pub`） |

**P-256 曲线参数（标准常量）：**
- 素数 p、系数 a、b、基点 G、阶 n 均采用 NIST 标准值
- OPRF 使用纯数学标量乘法（不依赖 cryptography 库的 ECDH），保证盲化/去盲化的一致性
- AKE 阶段使用 cryptography 库的完整 ECDH 实现，确保安全性

### 3.2 server.py — 服务端逻辑

**主要类：**

| 类 | 方法 | 说明 |
|------|------|------|
| `PoWChallenge` | `generate_challenge` | 生成 PoW 挑战（随机 16 字节 + 难度） |
| | `verify_solution` | 验证 SHA256(challenge \|\| nonce) 是否满足前缀条件，60 秒超时 |
| `OpaqueServer` | `registration_start` | 服务器端 OPRF 评估 |
| | `registration_finish` | 存储用户记录 (pk, Envelope) |
| | `login_start` | OPRF 评估 + 生成临时密钥对 + 计算 dh_shared/dh_long + 构建 ke2 |
| | `login_finish` | 独立验证客户端 ke3 认证 MAC（无需 rw，利用 dh_long 推导 session_key） |
| | `request_pow_challenge` | 生成会话 ID + PoW 挑战 |
| `solve_pow_challenge` | (独立函数) | 客户端 PoW 求解器，暴力搜索满足条件的 nonce |

**用户数据库**：使用 Python 字典模拟，`username -> record_bytes`。

### 3.3 client.py — 客户端逻辑

**主要函数/类：**

| 函数/类 | 方法 | 说明 |
|------|------|------|
| `collect_device_fingerprint` | — | 采集 CPU 核心数、OS 版本、MAC 地址、主机名，SHA-256 混合 |
| `derive_password_with_fingerprint` | — | HKDF(pwd, fingerprint) → OPRF 输入 |
| `OpaqueClient` | `registration_start` | OPRF 盲化密码 |
| | `registration_finish` | 去盲 → 生成密钥对 → AES-GCM 加密信封 |
| | `login_start` | OPRF 盲化 + 生成临时密钥对 + 构建 ke1 |
| | `login_finish` | 去盲 → 解密信封 → ECDH(dh_shared + dh_long) → 派生 session_key → 生成 ke3 |

### 3.4 main_evaluation.py — 测试与评估

包含 6 项自动化测试，覆盖功能验证、安全性和性能评估。

### 3.5 demo.py — 交互式协议演示（新增）

交互式 CLI 演示工具，含 7 个独立场景：

| 场景 | 说明 |
|------|------|
| 1. 完整流程演示 | 逐步展示注册 → 登录全过程，含密码学原理解释 |
| 2. 错误密码 | 验证错误密码的 OPRF 不匹配机制 |
| 3. 设备指纹保护 | 不同设备模拟，验证设备绑定 |
| 4. PoW 预认证 | 展示 Proof-of-Work 求解与验证 |
| 5. 中间人攻击 | 篡改 ke2 消息，演示 AES-GCM 完整性保护 |
| 6. 会话密钥一致性 | 循环 5 次登录验证双方 session_key 一致 |
| 7. DoS 性能对比 | 有/无 PoW 的性能差异 |

**运行方式：**
```bash
python demo.py
# 进入菜单后输入 1-7 选择场景
```

### 3.6 test_auth.py — 结构化单元测试套件（新增）

基于 `unittest` 框架的 34 项测试，分为 8 个测试类：

| 测试类 | 数量 | 覆盖内容 |
|--------|------|----------|
| `TestOPRF` | 4 | hash_to_curve 确定性/曲线验证、OPRF 完整评估 |
| `TestRegistration` | 4 | 注册成功/重复拒绝/记录格式/设备指纹 |
| `TestLogin` | 6 | 登录成功/错误密码/错误设备/密钥一致性/前向安全 |
| `TestServerAuthentication` | 4 | ke3 验证/篡改检测/dh_long 独立推导 |
| `TestPoW` | 5 | 挑战生成/正确解答/错误解答/超期/保护验证 |
| `TestDeviceFingerprint` | 4 | 一致性/长度/OPRF 输入影响/集成测试 |
| `TestEdgeCases` | 5 | 空密码/长密码/特殊字符/多用户/无效曲线点 |
| `TestPerformance` | 2 | OPRF 速度/完整登录速度 |

**运行方式：**
```bash
python test_auth.py -v
```

---

## 4. 安装与运行

### 4.1 安装依赖

```bash
pip install cryptography
```

> 仅依赖 `cryptography` 库（提供 AES-GCM、HKDF、椭圆曲线等密码学原语）。
> 无需安装 Redis、Flask 或其他外部服务。

### 4.2 运行测试

```bash
cd C:\Users\Administrator\Desktop\tst

# 快速功能验证 (6 项)
python main_evaluation.py

# 完整单元测试 (34 项，推荐)
python test_auth.py -v

# 交互式演示 (菜单引导)
python demo.py
```

### 4.3 预期输出

```
============================================================
  OPAQUE 协议复现与改进 — 测试评估系统
============================================================

============================================================
  测试 4: 设备指纹功能测试
============================================================
  [INFO] 指纹 1: 1cf0f51acf2eb72d...
  [INFO] 指纹 2: 1cf0f51acf2eb72d...
  [PASS] 同一设备指纹一致
  [PASS] 指纹长度正确 (32 bytes)

============================================================
  测试 1: 完整注册与登录流程
============================================================
  [INFO] 服务器 OPRF 公钥长度: 65 bytes
  [INFO] --- 注册阶段 ---
  [INFO] 盲化请求长度: 65 bytes
  [INFO] 服务器评估完成
  [INFO] 用户记录长度: 218 bytes
  [PASS] 用户注册成功
  [INFO] --- 登录阶段 ---
  [INFO] ke1 消息长度: 168 bytes
  [INFO] ke2 消息长度: 319 bytes
  [INFO] 客户端会话密钥: ee00cf2d5a969c69...
  [PASS] 客户端认证成功 — 双方会话密钥一致
  [INFO] 服务器会话密钥: ee00cf2d5a969c69...
  [PASS] 完整注册与登录流程测试通过

============================================================
  测试 3a: 错误密码安全性测试
============================================================
  [PASS] 错误密码被正确拒绝: 密码错误 - Envelope 解密失败

============================================================
  测试 3b: 设备指纹安全性测试
============================================================
  [PASS] 不同设备被正确拒绝: 密码错误 - Envelope 解密失败

============================================================
  测试 3c: PoW 预认证保护测试
============================================================
  [PASS] 错误 PoW 解答被正确拒绝
  [PASS] 正确 PoW 解答被接受

============================================================
  测试 2: DoS 攻击性能对比
============================================================
  [INFO] --- 模拟 100 个并发请求 ---
  [INFO]   原版 OPAQUE 总耗时:   2338.74 ms  (平均 23.387 ms/req)
  [INFO]   改进版(含PoW)总耗时:  10005.63 ms  (平均 100.056 ms/req)
  [INFO]   改进版/原版比率: 4.28x
  [PASS] DoS 性能对比测试完成

============================================================
  测试结果汇总
  [PASS] 设备指纹: 通过
  [PASS] 注册与登录: 通过
  [PASS] 错误密码拒绝: 通过
  [PASS] 错误设备拒绝: 通过
  [PASS] PoW 保护: 通过
  [PASS] DoS 性能对比: 通过

  总计: 6 通过, 0 失败
  所有测试通过！
```

---

## 5. 代码使用示例

### 5.1 基本注册与登录

```python
from server import OpaqueServer, solve_pow_challenge
from client import OpaqueClient
from crypto_utils import deserialize_ke1

# === 初始化 ===
server = OpaqueServer(pow_difficulty=2)
client = OpaqueClient(use_device_fingerprint=True)
password = "MySecretPassword!"

# ========== 注册流程 ==========

# 客户端：盲化密码
blinded, blinding_factor, oprf_input = client.registration_start(password)

# 服务器：OPRF 评估
evaluated = server.registration_start(blinded)

# 客户端：去盲 → 生成信封 → 输出记录
record, export_key = client.registration_finish(
    password, blinding_factor, oprf_input,
    evaluated, server.get_oprf_public_key()
)

# 服务器：存储记录
success = server.registration_finish("alice", record)
print(f"注册结果: {'成功' if success else '失败'}")

# ========== 登录流程 ==========

# 客户端：发起登录 (OPRF 盲化 + 临时密钥对)
ke1, state = client.login_start(password)

# 服务器：解析 ke1 + 登录响应
blinded_login, client_nonce, client_eph_pub = deserialize_ke1(ke1)
ke2, server_state = server.login_start(
    blinded_login, "alice", client_nonce, client_eph_pub
)

# 客户端：解密信封 → ECDH(dh_shared + dh_long) → 派生 session_key
ke3, session_key, export_key = client.login_finish(
    state, ke2, server.get_oprf_public_key()
)

# 服务器：验证客户端 MAC（无需 rw，可独立推导 session_key）
server_session_key = server.login_finish(server_state, ke3)
assert server_session_key == session_key, "会话密钥不匹配"
print(f"登录成功，会话密钥: {session_key.hex()}")
```

### 5.2 PoW 预认证（改进 1）

```python
from server import OpaqueServer, solve_pow_challenge

server = OpaqueServer(pow_difficulty=2)

# 客户端请求 PoW 挑战
session_id, challenge, difficulty = server.request_pow_challenge("client_1")
print(f"难度: {difficulty} 字节前缀 (SHA-256 哈希前 {difficulty} 字节须为 0x00)")

# 客户端求解
nonce = solve_pow_challenge(challenge, difficulty)
print(f"求解完成, nonce: {nonce.hex()}")

# 服务器验证
is_valid = server.verify_pow(session_id, nonce)
print(f"验证结果: {'通过' if is_valid else '拒绝'}")

# 验证通过后才允许发起 OPRF 请求
```

### 5.3 设备指纹（改进 2）

```python
from client import collect_device_fingerprint, derive_password_with_fingerprint

# 采集当前设备指纹
fingerprint = collect_device_fingerprint()
print(f"设备指纹: {fingerprint.hex()}")

# 密码与指纹结合
password = "MyPassword"
oprf_input = derive_password_with_fingerprint(password, fingerprint)
print(f"OPRF 输入(32B): {oprf_input.hex()}")

# 同一设备多次采集结果一致
fp2 = collect_device_fingerprint()
assert fingerprint == fp2, "指纹不一致"

# 不同设备指纹不同 → 不同 OPRF 输入 → 无法解密信封
```

### 5.4 单独使用 OPRF

```python
from crypto_utils import OprfCipherSuite

suite = OprfCipherSuite()

# 服务器生成密钥对
private_key, public_key = suite.generate_key_pair()

# 客户端盲化
input_msg = b"user_password"
r, blinded = suite.blind(input_msg)

# 服务器评估（不知道原始输入）
evaluated = suite.evaluate(private_key, blinded)

# 客户端去盲（得到确定性输出）
output = suite.unblind(evaluated, r)

# 验证一致性：完整评估应该得到相同结果
full_output = suite.full_evaluate(private_key, input_msg)
assert output == full_output, "OPRF 不一致"
print(f"OPRF 输出: {output.hex()}")
```

---

## 6. 安全性分析

### 6.1 抵御的攻击类型

| 攻击类型 | 原 OPAQUE | 改进后 | 说明 |
|----------|-----------|--------|------|
| 离线字典攻击 | 抵御 | 抵御 | 服务器不存储密码哈希，仅存加密信封 |
| 服务器数据库泄露 | 抵御 | 抵御 | 攻击者获得 Envelope，但无法离线猜测密码 |
| DoS 攻击 | 易受 | **增强** | PoW 预认证将攻击者成本提高 ~4.5 倍 |
| 密码泄露后登录 | 易受 | **增强** | 设备指纹使得非信任设备无法解密信封 |
| 中间人攻击 | 抵御 | 抵御 | AKE 握手包含双向 MAC 认证（服务器可独立验证 ke3） |
| 重放攻击 | 抵御 | 抵御 | 每次登录使用新的随机 nonce 和临时密钥对 |

### 6.2 性能评估

| 场景 | 原 OPAQUE | 改进版 (含 PoW) | 比率 |
|------|-----------|----------------|------|
| 10 次请求总耗时 | ~245 ms | ~1084 ms | 4.4x |
| 50 次请求总耗时 | ~1132 ms | ~4156 ms | 3.7x |
| 100 次请求总耗时 | ~2339 ms | ~10006 ms | 4.3x |

> PoW 的核心价值不在于降低服务器自身开销，而在于**将计算成本转移到客户端**，使得攻击者发起大规模伪造请求的经济成本显著增加。

---

## 7. 模块接口参考

### crypto_utils.py

```
OprfCipherSuite
  .blind(input_msg)         → (blinding_factor: int, blinded: bytes)
  .evaluate(private_key, blinded)  → bytes
  .unblind(blinded_output, r)      → bytes
  .full_evaluate(private_key, msg) → bytes

derive_key(rwd, mode, nonce)        → bytes    # HKDF 密钥派生
aes_gcm_encrypt(key, nonce, pt)     → bytes    # AES-256-GCM 加密
aes_gcm_decrypt(key, nonce, ct)     → bytes    # AES-256-GCM 解密
compute_dh(priv_bytes, peer_pub)    → bytes    # ECDH 共享密钥
compute_mac(key, data)              → bytes    # HMAC-SHA256
verify_mac(key, data, mac)          → bool     # HMAC 验证

# 共享序列化函数（统一版本）
serialize_record(pk, envelope)              → bytes
deserialize_record(data)                    → (pk, envelope)
serialize_ke1(blinded, nonce, eph_pub)      → bytes
deserialize_ke1(data)                       → (blinded, nonce, eph_pub)
serialize_ke2(evaluated, envelope, nonce, eph_pub)  → bytes
deserialize_ke2(data)                       → (evaluated, envelope, nonce, eph_pub)
```

### server.py

```
OpaqueServer(pow_difficulty=2)
  .registration_start(blinded)                 → evaluated: bytes
  .registration_finish(username, record)        → bool
  .login_start(blinded, username, nonce, eph)   → (ke2, state) | (None, None)
  .login_finish(state, ke3)                    → session_key | None
    # 独立验证客户端 MAC，无需 rw
    # session_key = SHA256(dh_shared + dh_long + client_nonce + server_nonce)
    # dh_long = ECDH(server_eph_priv, pkU) = 客户端侧 ECDH(skU, server_eph_pub)
  .request_pow_challenge(client_id)            → (session_id, challenge, difficulty)
  .verify_pow(session_id, nonce)               → bool

solve_pow_challenge(challenge, difficulty)      → nonce: bytes
```

### client.py

```
collect_device_fingerprint()                    → bytes (32B SHA-256)
derive_password_with_fingerprint(password, fp)  → bytes (32B)

OpaqueClient(use_device_fingerprint=True)
  .registration_start(password)   → (blinded, blinding_factor, oprf_input)
  .registration_finish(password, r, input, eval, server_pk) → (record, export_key)
  .login_start(password)          → (ke1, state)
  .login_finish(state, ke2, server_pk) → (ke3, session_key, export_key)
    # session_key = SHA256(dh_shared + dh_long + client_nonce + server_nonce)
    # dh_long = ECDH(skU, server_eph_pub) — 证明密码正确（已解密 Envelope）
```





背景
目前的进展
实现
讨论结果
结论



 一句话概括：
  本项目用 Python 完整实现了 OPAQUE 协议（一种零知识密码认证密钥交换协议，IETF RFC 9497），并提出两项改进方案。

  OPAQUE 协议的核心价值：
  传统网站存储密码哈希或加盐哈希，数据库一旦泄露，攻击者可以离线暴力破解密码。OPAQUE 从根本上解决了这个问题——服务器完全
  不存储任何密码相关信息，只存一个加密的信封。即使整个数据库被拖走，攻击者也拿不到任何密码信息。

  技术原理（三个关键步骤）：

  1. 注册时：客户端对密码做 OPRF 盲化处理后再发给服务器，服务器用自己的私钥做一次标量乘法后返回，客户端去盲得到
    rw，用它加密自己的私钥生成一个"信封"（Envelope）存在服务器上。
  2. 登录时：同样的流程，客户端从服务器取回信封并用密码推导的 rw 解密，得到自己的私钥。
  3. 密钥协商：双方通过双重 ECDH（临时密钥 + 信封中的长期密钥）独立推导出相同的会话密钥，服务器无需知道 rw
    即可验证客户端身份。

  两项改进：

  ┌────────────┬──────────────────────────────────────────────────┬─────────────────────────────────────────────────┐
  │    改进    │                    解决的问题                    │                    实现方式                     │
  ├────────────┼──────────────────────────────────────────────────┼─────────────────────────────────────────────────┤
  │ PoW 预认证 │ 原协议 OPRF                                      │ 客户端必须先完成 SHA-256 计算挑战才能发起 OPRF  │
  │            │ 的计算开销大，攻击者可伪造大量请求耗尽服务器 CPU │ 请求                                            │
  ├────────────┼──────────────────────────────────────────────────┼─────────────────────────────────────────────────┤
  │ 软设备指纹 │ 原协议无法防范密码被借给他人使用                 │ 在 OPRF 输入中混入设备特征信息（CPU、OS、MAC    │
  │            │                                                  │ 等），实现"密码+设备"双重认证                   │
  └────────────┴──────────────────────────────────────────────────┴─────────────────────────────────────────────────┘

  代码实现： 纯 Python + cryptography 库，P-256 椭圆曲线的标量乘法用纯数学 double-and-add 实现，约 700 行核心代码，34
  项单元测试全部通过。配套提供了交互式演示脚本，可以逐步骤查看每条协议消息的结构和密码学原理。


设备指纹：
不是随机数，也不是硬编码固定值。它采集的是当前计算机的真实硬件和系统信息：

  ┌────────────┬─────────────────────────────┬─────────────────────┐
  │   采集项   │            来源             │       唯一性        │
  ├────────────┼─────────────────────────────┼─────────────────────┤
  │ CPU 核心数 │ multiprocessing.cpu_count() │ 同一机型可能相同    │
  ├────────────┼─────────────────────────────┼─────────────────────┤
  │ 操作系统   │ platform.system()           │ 如 "Windows"        │
  ├────────────┼─────────────────────────────┼─────────────────────┤
  │ 系统版本   │ platform.release()          │ 如 "11"             │
  ├────────────┼─────────────────────────────┼─────────────────────┤
  │ 架构       │ platform.machine()          │ 如 "AMD64"          │
  ├────────────┼─────────────────────────────┼─────────────────────┤
  │ MAC 地址   │ uuid.getnode()              │ 同一局域网内唯一    │
  ├────────────┼─────────────────────────────┼─────────────────────┤
  │ 主机名     │ platform.node()             │ 如 "DESKTOP-ABC123" │
  └────────────┴─────────────────────────────┴─────────────────────┘

  然后所有项目用 SHA256(b"|".join(...)) 混合成 32 字节指纹。
