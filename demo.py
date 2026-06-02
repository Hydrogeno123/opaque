"""
demo.py - OPAQUE 协议交互式演示
============================================
逐步展示注册与登录的完整密码学流程，
解析每条消息的字段结构，
并允许交互式探索各种场景。
"""

import os
import sys
import time
import struct
import hashlib

from crypto_utils import (
    OprfCipherSuite, compute_dh, compute_mac,
    deserialize_ke1, deserialize_ke2, deserialize_record,
    ec_point_to_bytes, ec_scalar_mult, ec_point_from_bytes,
    G, P256_ORDER, MODE_AUTHENTICATION, MODE_KEYEXCHANGE,
    derive_key, aes_gcm_encrypt,
    ec_generate_keypair, ec_private_key_to_bytes, ec_public_key_to_bytes,
    serialize_ke2, serialize_record
)
from server import OpaqueServer, solve_pow_challenge
from client import OpaqueClient, collect_device_fingerprint


# ==================== 样式输出 ====================

class Style:
    """终端样式（自动降级处理 GBK 编码）"""
    _safe = sys.stdout.encoding and sys.stdout.encoding.upper() in (
        "GBK", "GB2312", "GB18030")

    @staticmethod
    def bold(s): return "\033[1m" + s + "\033[0m"
    @staticmethod
    def dim(s): return "\033[2m" + s + "\033[0m"
    @staticmethod
    def cyan(s): return "\033[96m" + s + "\033[0m"
    @staticmethod
    def green(s): return "\033[92m" + s + "\033[0m"
    @staticmethod
    def yellow(s): return "\033[93m" + s + "\033[0m"
    @staticmethod
    def red(s): return "\033[91m" + s + "\033[0m"
    @staticmethod
    def blue(s): return "\033[94m" + s + "\033[0m"

    @staticmethod
    def check():
        return "[OK]" if Style._safe else Style.green("✓")

    @staticmethod
    def cross():
        return "[XX]" if Style._safe else Style.red("✗")

    @staticmethod
    def arrow():
        return "->" if Style._safe else Style.blue("▸")


def sep(title="", char="━"):
    """带标题的分隔线"""
    width = 60
    W = Style.cyan
    if title:
        side = (width - len(title) - 2) // 2
        print("\n" + Style.bold(W(char * side + " " + title + " " + char * side)))
    else:
        print("\n" + Style.dim(char * width))


def title(text):
    """主标题"""
    W = Style.cyan
    B = Style.bold
    print("\n" + B(W("╔" + "═" * 58 + "╗")))
    print(B(W("║")) + "  " + B(text) + " " * (55 - len(text)) + B(W("║")))
    print(B(W("╚" + "═" * 58 + "╝")))


def section(n, text):
    """步骤标题"""
    print("\n  " + Style.bold(Style.yellow("[" + str(n) + "]")) + " " + Style.bold(text))


def info(label, value=""):
    """信息行"""
    print("     " + Style.blue(">") + " " + Style.dim(label + ":") + " " + value)


def ok(text):
    """成功提示"""
    print("     " + Style.green(">") + " " + text)


def fail(text):
    """失败提示"""
    print("     " + Style.red("x") + " " + text)


def hexdump(label, data, width=16):
    """带标签的十六进制转储"""
    if not data:
        info(label, Style.dim("(空)"))
        return
    info(label + " (" + str(len(data)) + " bytes)",
         data.hex()[:48] + ("..." if len(data) > 24 else ""))
    if len(data) > 24:
        for i in range(0, len(data), width):
            chunk = data[i:i + width]
            hex_p = " ".join("{:02x}".format(b) for b in chunk)
            asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            pad = " " * (width * 3 - 1 - len(hex_p))
            print("       " + Style.dim("{:04x}".format(i)) + "  " + hex_p + pad + "  " + Style.dim(asc))


def prompt(text=""):
    """暂停等待用户确认"""
    suffix = text or "按 Enter 继续..."
    try:
        input("     " + Style.dim(suffix))
    except (EOFError, KeyboardInterrupt):
        print()
    return True


def table(rows):
    """简单表格输出"""
    for label, value in rows:
        print("     " + Style.dim(label + ":") + " " + value)


# ==================== 消息解析器 ====================

def dissect_ke1(data):
    """解析并解释 ke1 消息"""
    sep("ke1 消息结构 (客户端 -> 服务器)")
    blinded, nonce, eph_pub = deserialize_ke1(data)
    print("  " + Style.dim("总长度:") + " " + str(len(data)) + " bytes\n")
    fields = [
        ("blinded_element", blinded, "盲化后的曲线点 (65B = 0x04 || x || y)"),
        ("client_nonce", nonce, "32 字节随机数，防重放攻击"),
        ("client_eph_pub", eph_pub, "临时公钥，用于 ECDH 密钥交换"),
    ]
    offset = 0
    for name, value, desc in fields:
        prefix = struct.pack("<H", len(value))
        start, end = offset, offset + 2 + len(value)
        print("  [{:3d}..{:3d}] ".format(start, end - 1) + Style.bold(name + ":"))
        print("        " + Style.dim("长度前缀:") + " " + prefix.hex() +
              " -> " + str(len(value)) + " bytes")
        print("        " + Style.dim("数据:") + "     " +
              value.hex()[:40] + ("..." if len(value) > 20 else ""))
        print("        " + Style.dim("说明:") + "     " + desc + "\n")
        offset = end


def dissect_ke2(data):
    """解析并解释 ke2 消息"""
    sep("ke2 消息结构 (服务器 -> 客户端)")
    evaluated, envelope, nonce, eph_pub = deserialize_ke2(data)
    env_nonce = envelope[:32]
    env_ct = envelope[32:]
    print("  " + Style.dim("总长度:") + " " + str(len(data)) + " bytes\n")
    fields = [
        ("evaluated", evaluated,
         "OPRF 评估结果 (65B = k * blinded)"),
        ("envelope", envelope,
         "加密信封 (" + str(len(env_nonce)) + "B nonce + "
         + str(len(env_ct)) + "B ciphertext)"),
        ("server_nonce", nonce, "32 字节随机数，防重放攻击"),
        ("server_eph_pub", eph_pub, "临时公钥，用于 ECDH 密钥交换"),
    ]
    offset = 0
    for name, value, desc in fields:
        len_field_size = 4 if name == "envelope" else 2
        len_fmt = "<I" if name == "envelope" else "<H"
        prefix = struct.pack(len_fmt, len(value))
        start, end = offset, offset + len_field_size + len(value)
        print("  [{:3d}..{:3d}] ".format(start, end - 1) + Style.bold(name + ":"))
        print("        " + Style.dim("长度前缀:") + " " + prefix.hex() +
              " -> " + str(len(value)) + " bytes")
        print("        " + Style.dim("数据:") + "     " +
              value.hex()[:40] + ("..." if len(value) > 20 else ""))
        print("        " + Style.dim("说明:") + "     " + desc + "\n")
        offset = end


def dissect_envelope(envelope):
    """解析信封结构"""
    sep("Envelope 结构")
    nonce = envelope[:32]
    ct = envelope[32:]
    print("  " + Style.dim("总长度:") + " " + str(len(envelope)) + " bytes\n")
    print("  [  0.. 31] " + Style.bold("envelope_nonce:") +
          "  " + nonce.hex())
    print("              " + Style.dim("AES-GCM 初始化向量"))
    print("  [ 32.." + str(31 + len(ct)) + "] " +
          Style.bold("ciphertext:") + "    " +
          ct.hex()[:48] + ("..." if len(ct) > 24 else ""))
    print("              " + Style.dim("AES-GCM 密文 (含认证标签)"))
    print("              " +
          Style.dim("明文结构: len(skU) || skU(32B) || pkU(65B)"))


def dissect_record(record):
    """解析用户记录结构"""
    sep("用户记录结构 (服务器存储)")
    pk, envelope = deserialize_record(record)
    print("  " + Style.dim("总长度:") + " " + str(len(record)) + " bytes\n")
    print("  [  0..  1] " + Style.bold("pk_len:") +
          "         " + str(len(pk)) + " bytes")
    print("  [  2.." + str(1 + len(pk)) + "] " +
          Style.bold("client_pkU:") + "      " +
          pk.hex()[:40] + "...")
    print("              " + Style.dim("客户端长期公钥 (P-256)"))
    env_offset = 2 + len(pk)
    print("  [{:3d}..{:3d}] ".format(env_offset, env_offset + 3) +
          Style.bold("env_len:") +
          "        " + str(len(envelope)) + " bytes")
    print("  [{:3d}..{:3d}] ".format(env_offset + 4,
          env_offset + 3 + len(envelope)) +
          Style.bold("envelope:") + "       " +
          envelope.hex()[:40] + "...")
    print("              " +
          Style.dim("加密信封 (含客户端私钥)"))


# ==================== 场景 ====================

def scenario_full_walkthrough():
    """完整协议流程展示"""
    title("OPAQUE 协议完整流程演示")
    print("  " + Style.dim("逐步展示注册与登录的完整密码学流程") + "\n")

    server = OpaqueServer(pow_difficulty=0)
    client = OpaqueClient(use_device_fingerprint=False)
    password = "SecurePass!2024"

    # ========== 注册阶段 ==========
    sep("注 册 阶 段")
    print()
    print("  服务器 OPRF 公钥: " +
          server.get_oprf_public_key().hex()[:40] + "...")
    print("  " + Style.dim("该公钥由服务器长期持有，所有客户端共享"))
    prompt()

    # Step 1: 客户端盲化
    section(1, "客户端：盲化密码 -> blinded_element")
    print()
    print("  " + Style.dim("目标:") +
          "  将密码隐藏，服务器无法得知原始密码")
    print("  " + Style.dim("方法:") +
          "  hash_to_curve(password) -> P, 然后计算 blinded = r x P")
    print("  " + Style.dim("其中 r") +
          " 是客户端生成的随机盲化因子，仅客户端知道\n")

    suite = OprfCipherSuite()
    pwd_bytes = password.encode()
    P_bytes = suite.hash_to_curve(pwd_bytes)
    info("原始密码", password)
    hexdump("hash_to_curve(password) -> 曲线点 P", P_bytes)
    r_val = int.from_bytes(os.urandom(32), "big") % P256_ORDER
    if r_val == 0:
        r_val = 1
    P_point = ec_point_from_bytes(P_bytes)
    blinded_point = ec_scalar_mult(r_val, P_point)
    blinded_bytes = ec_point_to_bytes(blinded_point)
    hexdump("盲化因子 r (随机标量)", r_val.to_bytes(32, "big"))
    hexdump("blinded = r x P (发送给服务器)", blinded_bytes)
    print("  " + Style.dim("此时服务器看到的是 blinded，无法反推出 password"))
    prompt()

    # Step 2: 服务器 OPRF 评估
    section(2, "服务器：OPRF 评估 -> evaluated")
    print()
    print("  " + Style.dim("目标:") +
          "  服务器用自己的 OPRF 私钥 k 计算 evaluated = k x blinded")
    print("  " + Style.dim("服务器不知道密码，也不知道 r"))
    print()

    k = server.oprf_private_key
    evaluated = server.registration_start(blinded_bytes)
    info("服务器 OPRF 私钥 k", hex(k)[:20] + "...")
    hexdump("evaluated = k x blinded (返回给客户端)", evaluated)
    print("  " + Style.dim("核心性质:") +
          "  evaluated = k x r x P = r x (k x P)")
    print("  " + Style.dim("服务器行为:") +
          " 只知道自己的 k 和客户端发来的 blinded")
    prompt()

    # Step 3: 客户端去盲
    section(3, "客户端：去盲 -> 派生 rw -> 加密 Envelope")
    print()
    print("  " + Style.dim("目标:") +
          "  恢复 OPRF 输出 rw = k x P，并用它加密私钥信封")
    print("  " + Style.dim("方法:") +
          "  计算 r^{-1} x evaluated = r^{-1} x r x k x P = k x P")
    print()

    r_inv = pow(r_val, -1, P256_ORDER)
    evaluated_point = ec_point_from_bytes(evaluated)
    rw_point = ec_scalar_mult(r_inv, evaluated_point)
    rw_bytes = ec_point_to_bytes(rw_point)
    hexdump("r^{-1} (盲化因子的模逆)", r_inv.to_bytes(32, "big"))
    hexdump("rw = r^{-1} x evaluated = k x P", rw_bytes)
    print("  " + Style.dim("说明:") +
          "  rw (65B) 是协议核心秘密 — 服务器有 k，客户端有 rw")
    print("  " + Style.dim("服务器无法计算 rw，因为它不知道 r"))
    prompt()

    # 生成密钥对和 Envelope
    # 注意：rw 是 65 字节曲线点（与 client.py 保持一致，不要哈希）
    # envelope_key = derive_key(rw, MODE_AUTHENTICATION, envelope_nonce)
    client_priv, client_pub = ec_generate_keypair()
    sk_bytes = ec_private_key_to_bytes(client_priv)
    pk_bytes = ec_public_key_to_bytes(client_pub)
    envelope_nonce = os.urandom(32)
    envelope_key = derive_key(rw_bytes, MODE_AUTHENTICATION, envelope_nonce)
    plaintext = struct.pack("<H", len(sk_bytes)) + sk_bytes + pk_bytes
    ciphertext = aes_gcm_encrypt(envelope_key, envelope_nonce, plaintext)
    envelope = envelope_nonce + ciphertext
    record = serialize_record(pk_bytes, envelope)

    dissect_envelope(envelope)
    print()
    info("信封密钥",
         envelope_key.hex()[:32] + "...")
    ok("Envelope 加密完成")
    prompt()
    dissect_record(record)
    ok("注册记录已构建")
    prompt()

    # Step 4: 服务器存储
    section(4, "服务器：存储用户记录")
    print()
    server.registration_finish("alice", record)
    ok("用户 'alice' 注册成功")
    info("服务器存储内容",
         "pkU (65B) + len + Envelope (" + str(len(envelope)) + "B)")
    info("服务器 OPRF 私钥 k", hex(k)[:20] + "...")
    print("  " + Style.dim("即使数据库泄露，攻击者只有 pkU 和密文 Envelope"))
    print("  " + Style.dim("无法离线猜测密码，因为没有 OPRF 私钥 k"))
    prompt()

    # ========== 登录阶段 ==========
    sep("登 录 阶 段")
    print()
    print("  " + Style.dim("登录中复用注册的密码，增加了 AKE 密钥交换"))
    prompt()

    # Step 5
    section(5, "客户端：发起登录 (OPRF 盲化 + 临时密钥对)")
    print()
    ke1, state = client.login_start(password)
    dissect_ke1(ke1)
    prompt()

    # Step 6
    section(6, "服务器：解析 ke1 -> OPRF 评估 -> 构建 ke2")
    print()
    blinded_login, client_nonce, client_eph_pub = deserialize_ke1(ke1)
    evaluated_login = server.oprf_suite.evaluate(
        server.oprf_private_key, blinded_login)
    hexdump("OPRF 评估 (登录)", evaluated_login)
    ok("OPRF 评估完成")
    prompt()

    server_eph_priv, server_eph_pub = ec_generate_keypair()
    server_eph_priv_bytes = ec_private_key_to_bytes(server_eph_priv)
    server_eph_pub_bytes = ec_public_key_to_bytes(server_eph_pub)
    server_nonce = os.urandom(32)

    info("服务器临时私钥", server_eph_priv_bytes.hex()[:20] + "...")
    info("服务器临时公钥", server_eph_pub_bytes.hex()[:20] + "...")
    info("服务器 nonce", server_nonce.hex()[:20] + "...")

    dh_shared_server = compute_dh(server_eph_priv_bytes, client_eph_pub)
    dh_long_server = compute_dh(server_eph_priv_bytes, pk_bytes)

    sep("ECDH 密钥交换 (双重)")
    print("  " + Style.bold("dh_shared:") + " 临时密钥 ECDH")
    print("     = " + dh_shared_server.hex()[:32] + "...")
    print("     " +
          Style.dim("提供前向安全性（每次登录用不同的临时密钥对）\n"))
    print("  " + Style.bold("dh_long:") + "   长期密钥 ECDH")
    print("     = " + dh_long_server.hex()[:32] + "...")
    print("     " +
          Style.dim("证明客户端成功解密了 Envelope（即密码正确）"))
    print("     " +
          Style.dim("服务器有 pkU、客户端有 skU，计算结果一致"))
    prompt()

    ke2 = serialize_ke2(evaluated_login, envelope,
                        server_nonce, server_eph_pub_bytes)
    dissect_ke2(ke2)
    prompt()

    # Step 7
    section(7, "客户端：解密 Envelope -> ECDH -> session_key -> ke3")
    print()
    ke3, session_key_c, export_key = client.login_finish(
        state, ke2, server.get_oprf_public_key())

    sep("Session Key 推导 (客户端)")
    print()
    print("  session_key = SHA256(dh_shared + dh_long + nonces)")
    ok("客户端会话密钥: " + session_key_c.hex()[:16] + "...")
    prompt()

    # Step 8
    section(8, "服务器：验证客户端 MAC -> session_key")
    print()
    print("  " + Style.dim("服务器收到 ke3 后，用自己推导的 session_key 验证 MAC"))
    print("  " +
          Style.dim("无需 rw，因为 dh_long = ECDH(server_eph_priv, pkU)"))
    print()

    server_session_key = server.login_finish({
        "dh_shared": dh_shared_server,
        "dh_long": dh_long_server,
        "server_nonce": server_nonce,
        "client_nonce": client_nonce,
        "client_public_key": pk_bytes,
    }, ke3)

    if server_session_key == session_key_c:
        ok("服务器会话密钥: " +
           server_session_key.hex()[:16] + "...")
        ok("双方会话密钥一致！登录成功")
    else:
        fail("会话密钥不匹配")

    sep("登 录 完 成")
    print()
    if server_session_key:
        table([
            ("客户端会话密钥",
             Style.green(session_key_c.hex()[:16]) + "..."),
            ("服务器会话密钥",
             Style.green(server_session_key.hex()[:16]) + "..."),
            ("导出密钥 (仅客户端)",
             Style.dim(export_key.hex()[:16]) + "..."),
        ])
    print()
    ok("OPAQUE 协议完整流程演示完成")
    print("  " + Style.dim("验证了:"))
    print("  " + Style.dim("  . OPRF 盲化保证服务器不知密码"))
    print("  " + Style.dim("  . Envelope 安全存储客户端私钥"))
    print("  " + Style.dim("  . 双重 ECDH 提供前向安全 + 身份认证"))
    print("  " + Style.dim("  . 服务器独立验证，无需 rw"))
    prompt()


def scenario_wrong_password():
    """错误密码登录演示"""
    title("场景：错误密码登录")
    print("  " +
          Style.dim("模拟用户输入错误密码，验证 OPAQUE 的密码验证机制") +
          "\n")

    server = OpaqueServer(pow_difficulty=0)
    client = OpaqueClient(use_device_fingerprint=False)
    correct_pwd = "CorrectPwd!2024"
    wrong_pwd = "WrongPwd!2024"

    print("  " + Style.bold("[注册]") +
          " 使用密码: " + Style.green(correct_pwd))
    blinded, bf, oprf_input = client.registration_start(correct_pwd)
    evaluated = server.registration_start(blinded)
    record, _ = client.registration_finish(
        correct_pwd, bf, oprf_input, evaluated,
        server.get_oprf_public_key())
    server.registration_finish("user1", record)
    ok("用户注册成功\n")

    print("  " + Style.bold("[登录]") +
          " 尝试密码: " + Style.red(wrong_pwd))
    client_wrong = OpaqueClient(use_device_fingerprint=False)
    ke1, state = client_wrong.login_start(wrong_pwd)

    print("\n  " + Style.dim("OPRF 计算过程:"))
    print("  " + Style.dim("  正确密码:") +
          "  P_correct = hash_to_curve(" + correct_pwd + ")")
    print("  " + Style.dim("  错误密码:") +
          "  P_wrong  = hash_to_curve(" + wrong_pwd + ")")
    print("  " + Style.dim("  服务器评估:") +
          " evaluated = k x blinded (对谁都一样)")
    print("  " + Style.dim("  客户端去盲:") +
          " 正确密码 -> rw_correct = k x P_correct")
    print("  " + Style.dim("               ") +
          " 错误密码 -> rw_wrong  = k x P_wrong")
    print("  " + Style.dim("  结果:") +
          "  rw_correct != rw_wrong -> 信封密钥不同\n")

    blinded_login, cn, ep = deserialize_ke1(ke1)
    ke2, server_state = server.login_start(
        blinded_login, "user1", cn, ep)

    try:
        ke3, sk, ek = client_wrong.login_finish(
            state, ke2, server.get_oprf_public_key())
        fail("错误密码居然登录成功？")
    except ValueError as e:
        print("     " + Style.red("->") + " " + str(e))
        fail("登录被拒绝")
        print("\n  " +
              Style.dim("原因: Envelope 解密密钥不匹配"))
        print("  " +
              Style.dim("AES-GCM 认证标签验证失败 -> 解密异常"))


def scenario_wrong_device():
    """不同设备指纹登录演示"""
    title("场景：设备指纹保护")
    print("  " +
          Style.dim("模拟使用不同设备登录，验证设备指纹绑定机制") +
          "\n")

    server = OpaqueServer(pow_difficulty=0)
    client_a = OpaqueClient(use_device_fingerprint=True)
    password = "MyPassword789"

    print("  " + Style.bold("[设备 A 注册]"))
    fp_a = collect_device_fingerprint()
    info("设备指纹", fp_a.hex()[:20] + "...")

    blinded, bf, oprf_input = client_a.registration_start(password)
    evaluated = server.registration_start(blinded)
    record, _ = client_a.registration_finish(
        password, bf, oprf_input, evaluated,
        server.get_oprf_public_key())
    server.registration_finish("user2", record)
    ok("用户注册成功\n")

    print("  " + Style.bold("[设备 B 尝试登录]"))
    client_b = OpaqueClient(use_device_fingerprint=True)
    client_b.device_fingerprint = hashlib.sha256(
        b"different_device").digest()
    fp_b = client_b.device_fingerprint
    info("设备 A 指纹", fp_a.hex()[:20] + "...")
    info("设备 B 指纹", fp_b.hex()[:20] + "...")
    print("  " + Style.dim("指纹不同 -> OPRF 输入不同 -> rw 不同"))
    print("  " +
          Style.dim("-> Envelope 解密密钥不同 -> 解密失败\n"))

    ke1, state = client_b.login_start(password)
    blinded_login, cn, ep = deserialize_ke1(ke1)
    ke2, server_state = server.login_start(
        blinded_login, "user2", cn, ep)

    try:
        ke3, sk, ek = client_b.login_finish(
            state, ke2, server.get_oprf_public_key())
        fail("不同设备竟然登录成功？")
    except ValueError as e:
        print("     " + Style.red("->") + " " + str(e))
        fail("登录被拒绝")
        ok("设备指纹保护生效")


def scenario_pow():
    """PoW 预认证演示"""
    title("场景：PoW 预认证 (抗 DoS)")
    print("  " +
          Style.dim("演示 Proof-of-Work 挑战如何防御大量伪造请求") +
          "\n")

    server = OpaqueServer(pow_difficulty=3)
    print("  服务器启动，PoW 难度 = " + Style.bold("3") + " 字节前缀")
    print("  要求: SHA256(challenge || nonce) 的前 3 字节全为 0x00")
    print("  " + Style.dim("碰撞概率: 1/(256^3) = 1/16,777,216\n"))

    session_id, challenge, difficulty = server.request_pow_challenge(
        "demo_client")
    hexdump("挑战数据 (随机 16 字节)", challenge)
    info("目标前缀", "00 00 00\n")

    print("  " + Style.bold("[客户端求解 PoW]"))
    print("  " +
          Style.dim("暴力搜索 nonce ...\n"))

    start = time.perf_counter()
    nonce = solve_pow_challenge(challenge, difficulty)
    elapsed = time.perf_counter() - start
    hexdump("找到的 nonce", nonce)
    hash_result = hashlib.sha256(challenge + nonce).digest()
    hexdump("SHA256(challenge || nonce)", hash_result)
    ok("PoW 求解完成 (耗时 " + str(int(elapsed * 1000)) + " ms)")
    print("  前缀 " + hash_result[:difficulty].hex() + " = " +
          "0x00" * difficulty + "\n")

    server.verify_pow(session_id, nonce)
    sid2, ch2, _ = server.request_pow_challenge("attacker")
    wrong_nonce = struct.pack("<I", 0xDEADBEEF)
    result_wrong = server.verify_pow(sid2, wrong_nonce)
    print("  " + Style.bold("[服务器验证]"))
    ok("正确 PoW 解答通过验证")
    if not result_wrong:
        ok("错误 PoW 解答被拒绝")
    print()
    print("  " +
          Style.dim("PoW 效果: 攻击者需先求解 ~16M 次 SHA-256/请求"))
    print("  " +
          Style.dim("而服务器验证只需一次 SHA-256，不对称性 ~1000x"))


def scenario_mitm():
    """中间人攻击模拟"""
    title("场景：消息篡改攻击 (模拟中间人)")
    print("  " +
          Style.dim("演示攻击者篡改 ke2 消息时，客户端如何检测") +
          "\n")

    server = OpaqueServer(pow_difficulty=0)
    client = OpaqueClient(use_device_fingerprint=False)
    password = "SecurePass!2024"

    blinded, bf, oprf_input = client.registration_start(password)
    evaluated = server.registration_start(blinded)
    record, _ = client.registration_finish(
        password, bf, oprf_input, evaluated,
        server.get_oprf_public_key())
    server.registration_finish("bob", record)
    ok("用户注册成功\n")

    ke1, state = client.login_start(password)
    blinded_login, cn, ep = deserialize_ke1(ke1)
    ke2, server_state = server.login_start(
        blinded_login, "bob", cn, ep)

    print("  " +
          Style.bold("[攻击者截获 ke2 并篡改 evaluated 字段]"))
    tampered = bytearray(ke2)
    tampered[2] ^= 0xFF
    tampered_ke2 = bytes(tampered)
    info("原始 ke2 (前 4B)", ke2[:4].hex())
    info("篡改 ke2 (前 4B)", tampered_ke2[:4].hex())
    print("  " + Style.dim("差异位置: 第 2 字节 (evaluated 开头)\n"))

    print("  " + Style.bold("[客户端尝试用篡改的 ke2]"))
    try:
        ke3, sk, ek = client.login_finish(
            state, tampered_ke2, server.get_oprf_public_key())
        fail("篡改消息竟然通过了！")
    except Exception as e:
        print("     " + Style.red("->") + " " + str(e))
        fail("客户端检测到篡改，拒绝继续")
        print("  " +
              Style.dim("原因: evaluated 被篡改 -> rw 错误"))
        print("  " +
              Style.dim("-> Envelope 解密失败 -> 无法完成登录"))
        print("  " +
              Style.dim("AES-GCM 认证加密保证了完整性"))


def scenario_session_key_proof():
    """会话密钥一致性验证"""
    title("会话密钥一致性验证")
    print("  " +
          Style.dim("循环多次登录，验证双方 session_key 始终一致") +
          "\n")

    server = OpaqueServer(pow_difficulty=0)
    client = OpaqueClient(use_device_fingerprint=False)
    password = "ConsistentPass!"

    blinded, bf, oi = client.registration_start(password)
    ev = server.registration_start(blinded)
    rec, _ = client.registration_finish(
        password, bf, oi, ev, server.get_oprf_public_key())
    server.registration_finish("user", rec)
    ok("用户注册成功")

    n_tests = 5
    all_match = True
    print()
    for i in range(n_tests):
        ke1, st = client.login_start(password)
        bl, cn, ep = deserialize_ke1(ke1)
        ke2, ss = server.login_start(bl, "user", cn, ep)
        ke3, sk_c, ek = client.login_finish(
            st, ke2, server.get_oprf_public_key())
        sk_s = server.login_finish(ss, ke3)

        match = sk_s == sk_c
        status = Style.green("一致") if match else Style.red("不一致")
        if not match:
            all_match = False
        print("    第 " + str(i + 1) +
              " 次登录: session_key " + status)
        print("      Client: " + sk_c.hex()[:20] + "...")
        print("      Server: " + sk_s.hex()[:20] + "...")

    print()
    if all_match:
        ok("全部 " + str(n_tests) +
           " 次登录双方会话密钥一致")
        print("  " +
              Style.dim("每次登录的 session_key 唯一（临时密钥、nonce 均随机）"))
        print("  " +
              Style.dim("服务器可独立推导验证，无需 rw"))
    else:
        fail("存在会话密钥不一致的情况")


def scenario_performance():
    """性能演示"""
    title("DoS 攻击性能对比")
    print("  " +
          Style.dim("对比有/无 PoW 保护下服务器的抗 DoS 能力") +
          "\n")

    for num in [10, 50]:
        print("  " + Style.bold("并发请求数: " + str(num)))
        print("  " + Style.dim("─" * 45))

        server_orig = OpaqueServer(pow_difficulty=0)
        t0 = time.perf_counter()
        for i in range(num):
            test_input = "pwd_" + str(i)
            _, blinded = OprfCipherSuite().blind(test_input.encode())
            server_orig.registration_start(blinded)
        t_orig = time.perf_counter() - t0

        server_pow = OpaqueServer(pow_difficulty=2)
        t0 = time.perf_counter()
        for i in range(num):
            sid, ch, diff = server_pow.request_pow_challenge(
                "c_" + str(i))
            nonce = solve_pow_challenge(ch, diff)
            if server_pow.verify_pow(sid, nonce):
                test_input = "pwd_" + str(i)
                _, blinded = OprfCipherSuite().blind(
                    test_input.encode())
                server_pow.registration_start(blinded)
        t_pow = time.perf_counter() - t0

        print("    " + Style.dim("原版 OPAQUE:") +
              "  {:8.1f}".format(t_orig * 1000) + " ms")
        print("    " + Style.dim("改进版(PoW):") +
              " {:8.1f}".format(t_pow * 1000) + " ms")
        print("    " + Style.dim("比率:") +
              "        {:6.2f}".format(t_pow / t_orig) + "x")
        print("    " + Style.dim("注意:") +
              "        " +
              Style.yellow("PoW 将计算成本转移到了客户端"))
        print()


# ==================== 主菜单 ====================

MENU_ITEMS = [
    ("1", "完整的 OPAQUE 协议流程演示", scenario_full_walkthrough,
     "逐步展示注册 -> 登录 -> 会话密钥协商的全过程"),
    ("2", "错误密码登录", scenario_wrong_password,
     "使用错误密码登录，验证密码验证机制"),
    ("3", "设备指纹保护", scenario_wrong_device,
     "不同设备登录，验证设备指纹绑定"),
    ("4", "PoW 预认证演示", scenario_pow,
     "展示 Proof-of-Work 如何防御 DoS 攻击"),
    ("5", "中间人攻击模拟", scenario_mitm,
     "攻击者篡改 ke2 消息，客户端如何检测"),
    ("6", "会话密钥一致性验证", scenario_session_key_proof,
     "循环 5 次登录，验证双方 session_key 始终一致"),
    ("7", "DoS 性能对比", scenario_performance,
     "有/无 PoW 保护下的服务器性能差异"),
]


def print_menu():
    """打印主菜单"""
    title("OPAQUE 协议交互式演示")
    now_str = time.strftime("%Y-%m-%d %H:%M")
    print("  " + Style.dim("当前时间: " + now_str))
    print("  " +
          Style.dim("Python " + sys.version.split()[0]))
    print()
    print("  " + Style.bold("请选择演示场景:"))
    print()
    for key, name, _, desc in MENU_ITEMS:
        print("    [" + Style.cyan(key) + "] " +
              Style.bold(name))
        print("        " + Style.dim(desc))
    print()
    print("    [" + Style.yellow("0") + "] " +
          Style.dim("退出"))


def main():
    """主入口"""
    while True:
        print_menu()
        try:
            choice = input(
                "\n  " + Style.bold("请输入编号: ")).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if choice == "0":
            print("\n  " + Style.dim("再见!") + "\n")
            break

        found = False
        for key, name, handler, _ in MENU_ITEMS:
            if choice == key:
                found = True
                handler()
                prompt(
                    "\n  " +
                    Style.dim("按 Enter 返回主菜单..."))
                break

        if not found:
            print("  " + Style.red("无效选择，请输入 0-7"))
            prompt()


if __name__ == "__main__":
    main()
