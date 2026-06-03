"""
web_demo.py — OPAQUE 协议 Web 交互式演示
Flask 后端，提供逐步执行的 API + 攻击模拟
"""

import os
import sys
import json
import struct
import hashlib
import time

from flask import Flask, jsonify, request, render_template
from flask_cors import CORS

from crypto_utils import (
    OprfCipherSuite, compute_dh, compute_mac, verify_mac,
    derive_key, aes_gcm_encrypt, aes_gcm_decrypt,
    deserialize_ke1, deserialize_ke2, deserialize_record,
    serialize_ke2, serialize_record,
    ec_point_to_bytes, ec_scalar_mult, ec_point_from_bytes,
    ec_generate_keypair, ec_private_key_to_bytes, ec_public_key_to_bytes,
    G, P256_ORDER, NONCE_SIZE, ENVELOPE_NONCE_SIZE,
    MODE_AUTHENTICATION, MODE_KEYEXCHANGE
)
from server import OpaqueServer, solve_pow_challenge
from client import OpaqueClient, collect_device_fingerprint, \
    derive_password_with_fingerprint

app = Flask(__name__)
CORS(app)


# ==================== Demo 全局状态 ====================

class DemoState:
    """管理演示会话的状态"""

    def __init__(self):
        self.reset()

    def reset(self):
        self.server = OpaqueServer(pow_difficulty=0)
        self.registered_users = {}  # username -> {record, fingerprint, client}
        self.current_user = None
        self.current_password = None
        self.current_phase = None  # "register" | "login" | "attack"
        self.current_step = 0
        self.intermediate = {}  # 保存供后续步骤使用的中间值
        self.demo_clients = {}  # 用于攻击场景的额外客户端
        self.log = []

    def add_log(self, msg):
        self.log.append({"time": time.strftime("%H:%M:%S"), "msg": msg})
        if len(self.log) > 50:
            self.log.pop(0)

    def set_user(self, username, password):
        self.current_user = username
        self.current_password = password

    def save_intermediate(self, **kwargs):
        self.intermediate.update(kwargs)

    def get_intermediate(self, key, default=None):
        return self.intermediate.get(key, default)

    def to_dict(self):
        return {
            "current_user": self.current_user,
            "current_phase": self.current_phase,
            "current_step": self.current_step,
            "user_count": self.server.get_user_count(),
            "usernames": list(self.registered_users.keys()),
            "log": self.log[-10:]
        }


demo = DemoState()


# ==================== 工具函数 ====================

def hex_short(data, length=16):
    """字节转短十六进制字符串"""
    if isinstance(data, bytes):
        return data.hex()[:length] + "..."
    return str(data)[:length]


def make_response(step, total, phase, step_title, description,
                  sections=None, server_state=None,
                  zero_knowledge=None, attack=None):
    """构造统一格式的 API 响应"""
    if sections is None:
        sections = []
    if server_state is None:
        server_state = {}

    # 构建服务器状态视图
    default_server = {
        "oprf_pubkey": demo.server.get_oprf_public_key().hex()[:24] + "...",
        "user_count": demo.server.get_user_count(),
        "users": {}
    }
    for uname, uinfo in demo.registered_users.items():
        rec = uinfo["record"]
        pk, envelope = deserialize_record(rec)
        env_det = uinfo.get("envelope_detail", {})
        default_server["users"][uname] = {
            "pkU": pk.hex()[:24] + "...",
            "pkU_full": pk.hex(),
            "envelope_size": len(envelope),
            "envelope_nonce": env_det.get("nonce", "-"),
            "envelope_ct_preview": env_det.get("ciphertext", "-")[:48] + "...",
            "envelope_ct_full": env_det.get("ciphertext", "-"),
            "fingerprint_bound": uinfo.get("has_fingerprint", False),
            "decrypted": env_det.get("decrypted", False),
            "skU": env_det.get("skU", "")[:24] + "...",
            "pkU_inner": env_det.get("pkU", "")[:24] + "...",
        }
    default_server.update(server_state)

    result = {
        "step": step,
        "total": total,
        "phase": phase,
        "step_title": step_title,
        "description": description,
        "sections": sections,
        "zero_knowledge": zero_knowledge or "",
        "server_state": default_server,
        "demo_state": demo.to_dict(),
    }
    if attack:
        result["attack"] = attack
    return jsonify(result)


def value_block(section_title, icon, items):
    """创建一个值区块"""
    return {
        "title": section_title,
        "icon": icon,
        "items": items
    }


def item(label, value, note="", value_class=""):
    """创建一个值条目"""
    return {
        "label": label,
        "value": value if isinstance(value, str) else value.hex() if isinstance(value, bytes) else str(value),
        "note": note,
        "class": value_class
    }


def note_item(text):
    return {
        "label": "",
        "value": "",
        "note": text,
        "class": "note"
    }


# ==================== API: 注册流程 ====================

REGISTER_TOTAL = 4


@app.route("/api/register/step1", methods=["POST"])
def register_step1():
    """Step 1: 客户端盲化密码"""
    data = request.get_json() or {}
    username = data.get("username", "demo_user")
    password = data.get("password", "DemoPass!2024")
    demo.set_user(username, password)
    demo.current_phase = "register"
    demo.current_step = 1
    demo.add_log(f"注册 Step 1: 客户端盲化密码")

    # 创建客户端
    use_fp = data.get("use_fingerprint", False)
    client = OpaqueClient(use_device_fingerprint=use_fp)
    demo.save_intermediate(register_client=client)

    # 执行盲化
    blinded, blinding_factor, oprf_input = client.registration_start(password)

    # 保存中间值
    fp_bytes = client.device_fingerprint if use_fp else None
    demo.save_intermediate(
        blinded=blinded,
        blinding_factor=blinding_factor,
        oprf_input=oprf_input,
        fingerprint=fp_bytes,
        use_fingerprint=use_fp,
        password=password,
    )

    # 构造响应
    suite = OprfCipherSuite()
    pwd_bytes = password.encode("utf-8")
    if use_fp and fp_bytes:
        # 显示设备指纹的 OPRF 输入推导
        mixed_input = derive_password_with_fingerprint(password, fp_bytes)
        input_display = mixed_input.hex()[:32] + "..."
    else:
        mixed_input = pwd_bytes
        input_display = password

    sections = [
        value_block("客户端计算", "client", [
            item("原始密码", "*** (保密)", "客户端输入，不发送给服务器"),
            item("设备指纹", fp_bytes.hex()[:24] + "..." if use_fp and fp_bytes else "未启用",
                 "改进点 2：指纹绑定"),
            item("OPRF 输入 (密码)", input_display,
                 "hash_to_curve(password) 的输入"),
            item("盲化因子 r", blinding_factor.to_bytes(32, "big").hex()[:24] + "...",
                 "随机 256 位标量，仅客户端知道"),
            item("blinded = r × P", blinded.hex()[:32] + "...",
                 "盲化后的曲线点，发送给服务器"),
        ]),
        value_block("发送给服务器的数据", "send", [
            item("blinded_element", blinded.hex()[:32] + "...",
                 "服务器只看到这个盲化点"),
        ]),
        value_block("服务器不知道", "lock", [
            note_item("原始密码 (password)"),
            note_item("盲化因子 r（只知道有 r，不知道具体值）"),
            note_item("hash_to_curve 的结果点 P"),
            note_item("设备指纹" if use_fp else ""),
        ]),
    ]

    return make_response(
        step=1, total=REGISTER_TOTAL,
        phase="register",
        step_title="客户端盲化密码（OPRF 盲化）",
        description="客户端将密码通过 hash_to_curve 映射到椭圆曲线点 P，"
                    "然后乘以随机盲化因子 r，得到 blinded = r × P。"
                    "由于椭圆曲线离散对数难题，服务器无法从 blinded 反推出原始密码。",
        sections=sections,
        zero_knowledge="服务器只收到盲化后的曲线点 blinded，"
                       "不知道原始密码、盲化因子 r、以及曲线点 P。"
                       "即使服务器记录所有交互数据，也无法离线穷举密码。"
    )


@app.route("/api/register/step2", methods=["POST"])
def register_step2():
    """Step 2: 服务器 OPRF 评估"""
    demo.current_step = 2
    demo.add_log(f"注册 Step 2: 服务器 OPRF 评估")

    blinded = demo.get_intermediate("blinded")
    if not blinded:
        return jsonify({"error": "请先执行 Step 1"}), 400

    # 服务器评估
    evaluated = demo.server.registration_start(blinded)
    oprf_key = demo.server.oprf_private_key

    demo.save_intermediate(evaluated=evaluated)

    sections = [
        value_block("服务器操作", "server", [
            item("服务器 OPRF 私钥 k",
                 hex(oprf_key)[:16] + "...",
                 "服务器长期密钥，所有用户共享"),
            item("收到客户端数据", "blinded_element",
                 ""),
            item("evaluated = k × blinded",
                 evaluated.hex()[:32] + "...",
                 "服务器用自己的私钥进行标量乘法"),
        ]),
        value_block("返回给客户端", "send", [
            item("evaluated", evaluated.hex()[:32] + "...",
                 "客户端将用它去盲得到 rw"),
        ]),
        value_block("核心性质", "key", [
            note_item("服务器不知道 blinded 对应的原始密码是什么"),
            note_item("evaluated = k × r × P = r × (k × P)"),
            note_item("服务器没有保存本次评估的任何记录（无状态）"),
        ]),
    ]

    return make_response(
        step=2, total=REGISTER_TOTAL,
        phase="register",
        step_title="服务器 OPRF 评估",
        description="服务器收到盲化元素后，用自己的 OPRF 私钥 k 进行标量乘法："
                    "evaluated = k × blinded。结果返回给客户端。"
                    "服务器不保存任何状态——它不记得这个请求对应的密码。",
        sections=sections,
        zero_knowledge="服务器在这个步骤中没有学到任何关于密码的信息。"
                       "它只是在 blinded 上做了标量乘法。"
                       "即使服务器被攻破，攻击者也得不到密码信息。"
    )


@app.route("/api/register/step3", methods=["POST"])
def register_step3():
    """Step 3: 客户端去盲 + 生成 Envelope"""
    demo.current_step = 3
    demo.add_log(f"注册 Step 3: 客户端去盲并生成信封")

    evaluated = demo.get_intermediate("evaluated")
    blinding_factor = demo.get_intermediate("blinding_factor")
    password = demo.get_intermediate("password")
    use_fp = demo.get_intermediate("use_fingerprint", False)
    fp_bytes = demo.get_intermediate("fingerprint")

    if not all([evaluated, blinding_factor, password]):
        return jsonify({"error": "请先执行前面步骤"}), 400

    client = demo.get_intermediate("register_client")
    if not client:
        return jsonify({"error": "客户端状态丢失，请重置"}), 400

    oprf_suite = OprfCipherSuite()

    # 手动去盲显示过程
    r_inv = pow(blinding_factor, -1, P256_ORDER)
    eval_point = ec_point_from_bytes(evaluated)
    rw_point = ec_scalar_mult(r_inv, eval_point)
    rw_bytes = ec_point_to_bytes(rw_point)

    # 使用客户端完成注册
    oprf_input = demo.get_intermediate("oprf_input")
    record, export_key = client.registration_finish(
        password, blinding_factor, oprf_input,
        evaluated, demo.server.get_oprf_public_key()
    )

    # 服务器存储
    username = demo.current_user
    success = demo.server.registration_finish(username, record)

    # 解析 Envelope 并尝试解密（数据存入 demo.registered_users）
    pk, envelope = deserialize_record(record)
    env_nonce = envelope[:32]
    env_ct = envelope[32:]

    rw = client.oprf_suite.unblind(evaluated, blinding_factor)
    env_key = derive_key(rw, MODE_AUTHENTICATION, env_nonce)
    try:
        plaintext = aes_gcm_decrypt(env_key, env_nonce, env_ct)
        sk_len = struct.unpack("<H", plaintext[:2])[0]
        skU = plaintext[2:2 + sk_len]
        pkU = plaintext[2 + sk_len:]
        has_decrypted = True
    except Exception:
        skU = b""
        pkU = b""
        has_decrypted = False

    # 保存信封详情到用户数据
    demo.registered_users[username] = {
        "record": record,
        "export_key": export_key,
        "has_fingerprint": use_fp,
        "fingerprint": fp_bytes,
        "client": client,
        "password": password,
        "envelope_detail": {
            "nonce": env_nonce.hex(),
            "ciphertext": env_ct.hex(),
            "plaintext": plaintext.hex() if has_decrypted else "",
            "skU": skU.hex() if has_decrypted else "",
            "pkU": pkU.hex() if has_decrypted else "",
            "decrypted": has_decrypted,
        }
    }

    # 格式化 hex dump
    def fmt_hex(data, cols=16):
        lines = []
        for i in range(0, len(data), cols):
            chunk = data[i:i+cols]
            hex_p = " ".join("{:02x}".format(b) for b in chunk)
            asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append("{:04x}  {}  {}".format(i, hex_p.ljust(cols*3-1), asc))
        return "\n".join(lines[:8])  # 最多8行

    sections = [
        value_block("客户端去盲", "client", [
            item("盲化因子 r", blinding_factor.to_bytes(32, "big").hex()[:24]+"...", ""),
            item("r^{-1} (模逆)", r_inv.to_bytes(32, "big").hex()[:24]+"...", ""),
            item("rw = r^{-1} × evaluated", rw_bytes.hex()[:32]+"...",
                 "65B 曲线点 — OPRF 最终输出，唯一能解开 Envelope 的秘密"),
        ]),
        value_block("生成长期密钥对", "client", [
            item("skU (私钥)", skU.hex()[:32]+"...", "32B，仅客户端掌握"),
            item("pkU (公钥)", pkU.hex()[:32]+"...", "65B，发送给服务器存储"),
        ]),
        value_block("加密 Envelope", "encrypt", [
            item("信封密钥 = derive_key(rw, nonce)", env_key.hex()[:32]+"...",
                 "rw 派生的 AES-256-GCM 密钥"),
            item("nonce (32B)", env_nonce.hex(), "AES-GCM 初始化向量 — 每次注册随机"),
            item("ciphertext ({0}B)".format(len(env_ct)), env_ct.hex()[:64]+"...",
                 "AES-GCM 加密数据 + 认证标签"),
            item("明文结构", "len(2B) || skU(32B) || pkU(65B) = 99B",
                 "序列化格式: H(skU长度) + skU + pkU"),
        ] + ([
            item("解密后 skU", skU.hex()[:32]+"...", "客户端长期私钥"),
            item("解密后 pkU", pkU.hex()[:32]+"...", "客户端长期公钥"),
        ] if has_decrypted else [note_item("(无法解密)")])),
        value_block("信封完整 hex dump", "note", [
            note_item("nonce + ciphertext 共 {} 字节:".format(len(envelope))),
            note_item("<pre style='font-size:10px;line-height:1.3;color:#8b949e;background:#0d1117;padding:6px;border-radius:4px;margin-top:4px'>" +
                      fmt_hex(envelope) + "</pre>"),
        ]),
        value_block("用户记录 (服务器存储)", "server", [
            item("总长度", "{} 字节".format(len(record)), "pkU(65B) + len(4B) + Envelope"),
            item("pkU (公钥)", pk.hex()[:32]+"...", "65B P-256 未压缩点"),
            item("Envelope 大小", "{} 字节".format(len(envelope)), "nonce(32B) + ciphertext"),
        ]),
    ]

    return make_response(
        step=3, total=REGISTER_TOTAL,
        phase="register",
        step_title="客户端去盲 → 生成密钥对 → 加密信封 → 服务器存储",
        description="客户端计算 r 的模逆 r^{-1}，然后计算 rw = r^{-1} × evaluated = k × P。"
                    "rw 是 OPRF 的最终输出——知道它就能解开所有后续交互。"
                    "客户端用 rw 派生出信封密钥，将自己的私钥 skU 加密到 Envelope 中，"
                    "然后将 pkU 和 Envelope 一起发给服务器存储。",
        sections=sections,
        zero_knowledge="服务器只存储了 pkU（公钥）和加密后的 Envelope。"
                       "服务器没有 rw，无法解密 Envelope 获取私钥。"
                       "服务器不知道密码。服务器不知道客户端私钥。"
                       "这就是『零知识』——服务器存储的数据不泄露任何密码信息。"
    )


@app.route("/api/register/step4", methods=["POST"])
def register_step4():
    """Step 4: 总结 — 零知识验证"""
    demo.current_step = 4
    demo.add_log(f"注册完成")

    username = demo.current_user
    record_data = demo.registered_users.get(username, {})
    record = record_data.get(b"record" if isinstance(
        record_data.get("record"), bytes) else "record")

    if isinstance(record_data, dict) and "record" in record_data:
        rec_bytes = record_data["record"]
        pk, envelope = deserialize_record(rec_bytes)
    else:
        pk, envelope = b"", b""

    sections = [
        value_block("服务器最终存储了什么？", "server", [
            item("用户名", username, ""),
            item("pkU (公钥)", pk.hex()[:24] + "...",
                 "公钥是公开信息，不需要保密"),
            item("Envelope (加密信封)", envelope.hex()[:24] + "...",
                 f"{len(envelope)} 字节密文"),
        ]),
        value_block("服务器没有保存什么？", "lock", [
            note_item("❌ 原始密码 — 密码从未发送给服务器"),
            note_item("❌ 密码哈希 — 没有任何密码衍生物"),
            note_item("❌ 客户端私钥 skU — 加密在 Envelope 中，服务器没有 rw 无法解密"),
            note_item("❌ 盲化因子 r — 客户端销毁了这个值"),
            note_item("❌ rw (OPRF 输出) — 客户端只用来加密信封后丢弃"),
        ]),
        value_block("即使数据库完全泄露", "warning", [
            note_item("攻击者拥有：用户名、pkU（公钥）、Envelope（密文）"),
            note_item("攻击者没有：OPRF 私钥 k（服务器内存中的长期密钥）"),
            note_item("攻击者无法：离线穷举密码，因为没有 k 无法验证猜测"),
            note_item("攻击者无法：解密 Envelope，因为没有 rw（需要密码 + k）"),
            note_item("OPRF 私钥 k 不在数据库中，在服务器进程内存中"),
        ]),
    ]

    return make_response(
        step=4, total=REGISTER_TOTAL,
        phase="register",
        step_title="注册完成 — 零知识证明",
        description=f"用户 '{username}' 注册成功！"
                    f"服务器现在有 1 条用户记录。"
                    f"如果攻击者窃取了整个数据库，他得到的是："
                    f"一个用户名、一个公钥、一段无法解密的密文。"
                    f"没有密码、没有密码哈希、没有可用于离线穷举的信息。"
                    f"这就是 OPAQUE 协议的『零知识』特性。",
        sections=sections,
        zero_knowledge="OPAQUE 的核心安全属性：服务器不存储任何"
                       "可用于验证密码的信息。即使数据库完全泄露，"
                       "攻击者也无法进行离线字典攻击。"
    )


# ==================== API: 登录流程 ====================

LOGIN_TOTAL = 4


@app.route("/api/login/step1", methods=["POST"])
def login_step1():
    """Step 1: 客户端盲化 + 临时密钥对（支持攻击场景）"""
    data = request.get_json() or {}
    username = data.get("username", demo.current_user or "demo_user")
    password = data.get("password", "")
    scenario = data.get("scenario", "normal")

    if not password:
        password = demo.current_password or "DemoPass!2024"

    if username not in demo.registered_users:
        return jsonify({"error": f"用户 '{username}' 未注册，请先注册"}), 400

    demo.set_user(username, password)
    demo.current_phase = "login"
    demo.current_step = 1
    demo.save_intermediate(scenario=scenario)

    # ── 场景处理 ──
    scenario_pwd = password
    scenario_fp = demo.registered_users[username].get("has_fingerprint", False)
    scenario_label = "正常"

    if scenario == "wrong-password":
        scenario_pwd = "WrongPwd_" + password[-8:]
        scenario_label = "错误密码攻击"
        demo.add_log(f"⚠️ 攻击场景: 使用错误密码 ({scenario_pwd}) 尝试登录")
    elif scenario == "wrong-device":
        scenario_fp = True  # 强制启用指纹
        scenario_label = "不同设备攻击"
        demo.add_log(f"⚠️ 攻击场景: 使用伪造的设备指纹尝试登录")
    elif scenario == "mitm":
        scenario_label = "中间人攻击"
        demo.add_log(f"⚠️ 攻击场景: 将在 ke2 传输中篡改数据")

    # 创建客户端（可能使用伪造的密码或指纹）
    client = OpaqueClient(use_device_fingerprint=scenario_fp)
    if scenario == "wrong-device":
        client.device_fingerprint = hashlib.sha256(b"fake_device_mac").digest()

    demo.save_intermediate(login_client=client, scenario_label=scenario_label)

    # 登录开始（使用场景密码）
    ke1, state = client.login_start(scenario_pwd)
    blinded_login, client_nonce, client_eph_pub = deserialize_ke1(ke1)

    demo.save_intermediate(
        ke1=ke1,
        blinded_login=blinded_login,
        client_nonce=client_nonce,
        client_eph_pub=client_eph_pub,
        login_state=state,
        login_client=client,
    )

    sl = demo.get_intermediate("scenario_label", "正常")
    scenario_sections = []
    if sl != "正常":
        scenario_sections = [
            value_block("⚠️ 攻击场景", "warning", [
                note_item(f"当前场景: {sl}"),
                note_item("本次登录尝试将故意使用异常参数，" if sl == "错误密码攻击"
                          else "本次登录尝试将模拟不同设备的指纹，"
                          if sl == "不同设备攻击"
                          else "本次登录尝试将在 ke2 传输中篡改数据，"),
            ]),
        ]

    sections = scenario_sections + [
        value_block("客户端计算", "client", [
            item("OPRF 盲化", "同注册流程",
                 "与注册时完全相同的盲化过程"),
            item("临时私钥 (eph_priv)",
                 state["ephemeral_private"].hex()[:24] + "...",
                 "每次登录随机生成，提供前向安全性"),
            item("临时公钥 (eph_pub)",
                 state["ephemeral_public"].hex()[:24] + "...",
                 "用于 ECDH 密钥交换"),
            item("客户端 Nonce", client_nonce.hex()[:24] + "...",
                 "32 字节随机数，防重放攻击"),
        ]),
        value_block("ke1 消息结构", "send", [
            item("字段 1: blinded_element", blinded_login.hex()[:24] + "...",
                 "OPRF 盲化结果 (65B)"),
            item("字段 2: client_nonce", client_nonce.hex()[:24] + "...",
                 "防重放随机数 (32B)"),
            item("字段 3: client_eph_pub", client_eph_pub.hex()[:24] + "...",
                 "ECDH 临时公钥 (65B)"),
            item("ke1 总长度", str(len(ke1)) + " 字节", ""),
        ]),
    ]

    return make_response(
        step=1, total=LOGIN_TOTAL,
        phase="login",
        step_title="客户端发起登录 — ke1",
        description="客户端盲化密码（与注册时完全相同），同时生成临时密钥对用于 ECDH。"
                    "ke1 消息包含 blinded、client_nonce、client_eph_pub 三个字段。",
        sections=sections,
        zero_knowledge="和注册时一样，服务器只看到 blinded，不知道密码。"
                       "临时密钥对每次登录随机生成，即使本次会话密钥泄露，"
                       "也不影响过去或将来的会话（前向安全）。"
    )


@app.route("/api/login/step2", methods=["POST"])
def login_step2():
    """Step 2: 服务器 OPRF 评估 + ke2"""
    demo.current_step = 2
    demo.add_log(f"登录 Step 2: 服务器 OPRF + ke2")

    username = demo.current_user
    blinded_login = demo.get_intermediate("blinded_login")
    client_nonce = demo.get_intermediate("client_nonce")
    client_eph_pub = demo.get_intermediate("client_eph_pub")

    if not all([blinded_login, client_nonce, client_eph_pub]):
        return jsonify({"error": "请先执行 Step 1"}), 400

    # 服务器处理
    ke2, server_state = demo.server.login_start(
        blinded_login, username, client_nonce, client_eph_pub
    )

    if ke2 is None:
        return jsonify({"error": f"用户 '{username}' 不存在"}), 400

    # ── MITM 场景：在 ke2 传输过程中篡改 evaluated 字段 ──
    scenario = demo.get_intermediate("scenario", "normal")
    scenario_label = demo.get_intermediate("scenario_label", "正常")
    mitm_tampered = False

    if scenario == "mitm":
        tampered = bytearray(ke2)
        tampered[2] ^= 0xFF  # 翻转 evaluated 第一个字节
        ke2 = bytes(tampered)
        mitm_tampered = True
        demo.add_log(f"⚠️ MITM: ke2 中的 evaluated 字段已被篡改")
        scenario_label = "中间人攻击 — ke2 被篡改"

    demo.save_intermediate(scenario_label=scenario_label, mitm_tampered=mitm_tampered)

    # 解析 ke2 获取详细信息（可能是篡改后的）
    evaluated, envelope, server_nonce, server_eph_pub = deserialize_ke2(ke2)

    demo.save_intermediate(
        ke2=ke2,
        evaluated_login=evaluated,
        server_nonce=server_nonce,
        server_eph_pub=server_eph_pub,
        login_server_state=server_state,
    )

    dh_shared = server_state.get("dh_shared", b"")
    dh_long = server_state.get("dh_long", b"")

    # 场景信息注入
    scenario_sections = []
    if demo.get_intermediate("mitm_tampered", False):
        scenario_sections = [
            value_block("⚠️ 攻击场景: 中间人篡改", "warning", [
                note_item("攻击者在 ke2 传输过程中篡改了 evaluated 字段！"),
                note_item("原始 evaluated 的第 1 字节被 XOR 0xFF"),
                note_item("客户端将用错误的值去盲 -> rw 错误 -> Envelope 解密失败"),
            ]),
        ]

    sections = scenario_sections + [
        value_block("服务器操作", "server", [
            item("OPRF 评估", evaluated.hex()[:24] + "...",
                 "与注册时相同的评估过程"),
            item("服务器临时私钥",
                 server_state.get("server_eph_priv", b"").hex()[:24] + "...",
                 "每次登录随机生成"),
            item("服务器临时公钥", server_eph_pub.hex()[:24] + "...",
                 "65 字节，发送给客户端"),
            item("服务器 Nonce", server_nonce.hex()[:24] + "...",
                 "32 字节随机数"),
        ]),
        value_block("双重 ECDH 计算", "key", [
            item("dh_shared (临时 ECDH)",
                 dh_shared.hex()[:24] + "...",
                 "server_eph_priv × client_eph_pub — 前向安全"),
            item("dh_long (长期 ECDH)",
                 dh_long.hex()[:24] + "...",
                 "server_eph_priv × pkU — 身份认证（新增改进）"),
            note_item("dh_long 是改进的核心：服务器用存储的 pkU 计算，"
                      "客户端用从 Envelope 解密的 skU 计算，结果相同"),
        ]),
        value_block("ke2 消息结构", "send", [
            item("字段 1: evaluated", evaluated.hex()[:24] + "...",
                 "OPRF 评估结果 (65B)"),
            item("字段 2: Envelope", envelope.hex()[:24] + "...",
                 f"注册时存储的加密信封 ({len(envelope)}B)"),
            item("字段 3: server_nonce", server_nonce.hex()[:24] + "...",
                 "随机数 (32B)"),
            item("字段 4: server_eph_pub", server_eph_pub.hex()[:24] + "...",
                 "服务器临时公钥 (65B)"),
            item("ke2 总长度", str(len(ke2)) + " 字节", ""),
        ]),
    ]

    return make_response(
        step=2, total=LOGIN_TOTAL,
        phase="login",
        step_title="服务器 OPRF 评估 + 构建 ke2",
        description="服务器进行 OPRF 评估，生成自己的临时密钥对，"
                    "计算双重 ECDH（dh_shared + dh_long），"
                    "然后将 evaluated、Envelope、server_nonce、server_eph_pub 打包为 ke2 返回。",
        sections=sections,
        zero_knowledge="服务器仍然不知道密码。它只是返回了之前存储的 Envelope，"
                       "没有进行任何密码验证。只有知道正确密码的客户端才能解密 Envelope。"
    )


@app.route("/api/login/step3", methods=["POST"])
def login_step3():
    """Step 3: 客户端解密 Envelope → session_key → ke3"""
    demo.current_step = 3
    demo.add_log(f"登录 Step 3: 客户端解密 + 会话密钥")

    state = demo.get_intermediate("login_state")
    ke2 = demo.get_intermediate("ke2")
    if not state or not ke2:
        return jsonify({"error": "请先执行前面步骤"}), 400

    client = demo.get_intermediate("login_client")
    if not client:
        return jsonify({"error": "客户端状态丢失"}), 400

    try:
        ke3, session_key, export_key = client.login_finish(
            state, ke2, demo.server.get_oprf_public_key()
        )
    except ValueError as e:
        sl = demo.get_intermediate("scenario_label", "正常")
        if sl == "正常":
            desc = "密码错误"
            reasons = [
                note_item("输入的密码与注册时不同"),
                note_item("OPRF 输出 rw 不同 → 信封密钥不同 → AES-GCM 认证失败"),
            ]
        elif sl == "错误密码攻击":
            desc = f"攻击场景: 错误密码 — 已拦截！"
            reasons = [
                note_item(f"攻击者使用了错误密码"),
                note_item("hash_to_curve(错误密码) → P_wrong ≠ P_correct"),
                note_item("rw_wrong ≠ rw_correct → Envelope 解密失败 ❌"),
                note_item("OPRF 保证了不同密码输入得到不同的输出"),
            ]
        elif sl == "不同设备攻击":
            desc = f"攻击场景: 设备指纹不匹配 — 已拦截！"
            reasons = [
                note_item("攻击者的设备指纹与注册时的指纹不同"),
                note_item("OPRF 输入 = KDF(password, fingerprint) → 不同指纹产生不同 rw"),
                note_item("rw_wrong ≠ rw_correct → Envelope 解密失败 ❌"),
                note_item("设备指纹绑定了密码学身份，无法伪造"),
            ]
        elif "中间人攻击" in sl:
            desc = f"攻击场景: ke2 被篡改 — 已拦截！"
            reasons = [
                note_item("攻击者在传输中篡改了 ke2 中的 evaluated 字段"),
                note_item("客户端去盲得到错误的 rw → 信封密钥错误"),
                note_item("AES-GCM 认证加密检测到篡改 → 解密失败 ❌"),
                note_item("消息完整性由 AES-GCM 保证"),
            ]
        else:
            desc = "登录失败"
            reasons = [note_item(f"错误信息: {e}")]

        return jsonify({
            "error": str(e),
            "step": 3,
            "phase": "login",
            "step_title": desc,
            "description": desc,
            "sections": [
                value_block("❌ 验证失败详情", "error", [
                    note_item(desc),
                ] + reasons)
            ],
            "zero_knowledge": "攻击被成功拦截。"
        }), 200

    # 解析 ke2 获取中间值
    evaluated, envelope, server_nonce, server_eph_pub = deserialize_ke2(ke2)

    # 获取内部步骤值用于展示
    ev_point = ec_point_from_bytes(evaluated)
    bf = state["blinding_factor"]
    rw_point = ec_scalar_mult(pow(bf, -1, P256_ORDER), ev_point)
    rw_bytes = ec_point_to_bytes(rw_point)

    # 解密 Envelope 查看内部
    rw = client.oprf_suite.unblind(evaluated, bf)
    env_nonce = envelope[:32]
    env_ct = envelope[32:]
    env_key = derive_key(rw, MODE_AUTHENTICATION, env_nonce)
    plaintext = aes_gcm_decrypt(env_key, env_nonce, env_ct)
    sk_len = struct.unpack("<H", plaintext[:2])[0]
    skU = plaintext[2:2 + sk_len]
    pkU = plaintext[2 + sk_len:]

    # 计算 dh_shared 和 dh_long（客户端侧）
    eph_priv = state["ephemeral_private"]
    dh_shared_c = compute_dh(eph_priv, server_eph_pub)
    dh_long_c = compute_dh(skU, server_eph_pub)

    demo.save_intermediate(ke3=ke3, session_key=session_key)

    sections = [
        value_block("客户端去盲", "client", [
            item("rw = r^{-1} × evaluated",
                 rw_bytes.hex()[:24] + "...",
                 "与注册时计算方式完全相同"),
        ]),
        value_block("解密 Envelope", "encrypt", [
            item("信封密钥 = derive_key(rw, nonce)",
                 env_key.hex()[:24] + "...",
                 "只有知道正确密码的客户端才能得到这个密钥"),
            item("解密得到 skU", skU.hex()[:24] + "...",
                 "32 字节 — 客户端长期私钥"),
            item("解密得到 pkU", pkU.hex()[:24] + "...",
                 "65 字节 — 应与服务器存储的 pkU 一致"),
        ]),
        value_block("双重 ECDH", "key", [
            item("dh_shared = ECDH(eph_priv, server_eph_pub)",
                 dh_shared_c.hex()[:24] + "...",
                 "与服务器的 dh_shared 一致"),
            item("dh_long = ECDH(skU, server_eph_pub)",
                 dh_long_c.hex()[:24] + "...",
                 "与服务器的 dh_long 一致 — 证明密码正确！"),
        ]),
        value_block("派生会话密钥", "key", [
            item("session_key = SHA256(dh_shared + dh_long + nonces)",
                 session_key.hex()[:24] + "...",
                 "32 字节 — 后续通信使用"),
            item("导出密钥 (仅客户端)",
                 export_key.hex()[:24] + "...",
                 "用于应用层加密"),
        ]),
        value_block("生成 ke3", "send", [
            item("ke3 = HMAC(session_key, transcript)",
                 ke3.hex()[:24] + "...",
                 "客户端认证消息，发送给服务器验证"),
        ]),
    ]

    return make_response(
        step=3, total=LOGIN_TOTAL,
        phase="login",
        step_title="客户端解密 Envelope → 派生 session_key → ke3",
        description="客户端用正确的 rw 解密 Envelope，获取长期私钥 skU。"
                    "然后计算 dh_long = ECDH(skU, server_eph_pub)，"
                    "与服务器的 dh_long = ECDH(server_eph_priv, pkU) 相同。"
                    "最后派生 session_key = SHA256(dh_shared + dh_long + nonces)。",
        sections=sections,
        zero_knowledge="只有密码正确的客户端才能解密 Envelope 获取 skU，"
                       "从而计算出正确的 dh_long 和 session_key。"
                       "服务器可以在 Step 4 独立验证 ke3，无需知道 rw。"
    )


@app.route("/api/login/step4", methods=["POST"])
def login_step4():
    """Step 4: 服务器验证 ke3"""
    demo.current_step = 4
    demo.add_log(f"登录 Step 4: 服务器验证 ke3")

    server_state = demo.get_intermediate("login_server_state")
    ke3 = demo.get_intermediate("ke3")
    session_key_client = demo.get_intermediate("session_key")

    if not server_state or not ke3:
        return jsonify({"error": "请先执行前面步骤"}), 400

    # 服务器验证
    session_key_server = demo.server.login_finish(server_state, ke3)

    if session_key_server is None:
        return jsonify({
            "error": "服务器拒绝认证 — 客户端 MAC 验证失败",
            "step": 4,
            "phase": "login",
            "sections": [
                value_block("验证结果", "error", [
                    note_item("❌ 服务器拒绝连接"),
                    note_item("ke3 MAC 验证失败 → 客户端身份不合法"),
                ])
            ]
        }), 200

    keys_match = session_key_server == session_key_client

    sections = [
        value_block("服务器验证", "server", [
            item("收到 ke3", ke3.hex()[:24] + "...",
                 "客户端认证消息"),
            item("验证方式",
                 "verify_mac(session_key, transcript, ke3)",
                 "服务器用自己推导的 session_key 验证 MAC"),
            note_item("服务器不需要 rw 来验证！"),
        ]),
        value_block("会话密钥对比", "key" if keys_match else "error", [
            item("客户端 session_key",
                 session_key_client.hex()[:24] + "...",
                 "从 Envelope 解密 + 双重 ECDH 推导"),
            item("服务器 session_key",
                 session_key_server.hex()[:24] + "...",
                 "从存储的 pkU + 双重 ECDH 推导"),
            item("是否一致",
                 "✅ 一致" if keys_match else "❌ 不一致",
                 "一致 = 客户端密码正确，认证成功"),
        ]),
        value_block("总结", "note" if keys_match else "error", [
            note_item("服务器独立验证了客户端身份" if keys_match else "认证失败"),
            note_item("双方共享相同的 session_key" if keys_match else ""),
            note_item("整个过程中服务器从未接触密码" if keys_match else ""),
        ]),
    ]

    zk = "登录完成！服务器成功验证了客户端身份，全程不知道密码。" \
         "服务器使用 dh_long（从存储的 pkU 推导）验证了客户端知道正确的 rw，" \
         "但服务器本身不知道 rw 的值。这就是 OPAQUE 的零知识认证。"

    return make_response(
        step=4, total=LOGIN_TOTAL,
        phase="login",
        step_title="登录完成 — 服务器验证 ke3 成功",
        description=f"服务器成功验证 ke3，双方 session_key 一致！\n"
                    f"{'✅ 认证通过' if keys_match else '❌ 认证失败'}",
        sections=sections,
        zero_knowledge=zk
    )


# ==================== API: 攻击场景 ====================

@app.route("/api/attack/wrong-password", methods=["POST"])
def attack_wrong_password():
    """攻击场景 1: 错误密码尝试"""
    username = demo.current_user
    if not username or username not in demo.registered_users:
        return jsonify({"error": "请先完成注册"}), 400

    wrong_pwd = "WrongPassword!2024"
    demo.add_log(f"攻击模拟: 错误密码登录 (尝试密码: {wrong_pwd})")

    use_fp = demo.registered_users.get(username, {}).get("has_fingerprint", False)
    attacker = OpaqueClient(use_device_fingerprint=use_fp)

    ke1, state = attacker.login_start(wrong_pwd)
    blinded, cn, ep = deserialize_ke1(ke1)
    ke2, server_state = demo.server.login_start(
        blinded, username, cn, ep
    )

    if not ke2:
        return jsonify({"error": "用户不存在"}), 400

    try:
        ke3, sk, ek = attacker.login_finish(
            state, ke2, demo.server.get_oprf_public_key())
        attack_success = True
        error_msg = None
    except ValueError as e:
        attack_success = False
        error_msg = str(e)

    # 解析 ke2 获取 evaluated 用于展示 OPRF 差异
    evaluated, envelope, _, _ = deserialize_ke2(ke2)

    sections = [
        value_block("攻击者输入", "warning", [
            item("正确密码", "*** (注册时使用的密码)", ""),
            item("攻击者尝试", f"'{wrong_pwd}'", "错误密码"),
        ]),
        value_block("OPRF 过程分析", "key", [
            item("hash_to_curve(正确密码)", "P_correct", ""),
            item("hash_to_curve(错误密码)", "P_wrong", "≠ P_correct"),
            item("服务器评估", "k × blinded (对两个密码相同)", ""),
            item("去盲结果 (攻击者)", "rw_wrong = k × P_wrong", ""),
            item("注册时实际 rw", "rw_correct = k × P_correct", ""),
            note_item("rw_correct ≠ rw_wrong → 信封密钥不同 → 解密失败"),
        ]),
        value_block("攻击结果",
                     "error" if not attack_success else "success", [
            item("解密 Envelope",
                 "失败 ❌" if not attack_success else "成功 ✅",
                 error_msg or "攻击者竟然成功了？"),
        ]),
    ]

    result = make_response(
        step=0, total=0,
        phase="attack",
        step_title=f"攻击场景：错误密码登录",
        description="攻击者使用错误密码尝试登录。因为 OPRF 保证不同的密码输入"
                    "得到不同的 rw，所以攻击者无法解密 Envelope。"
                    "AES-GCM 认证加密会在解密时检测到密钥不匹配并抛出异常。",
        sections=sections,
        zero_knowledge="OPRF 的核心性质：即使攻击者截获了所有网络通信，"
                       "也无法用错误密码得到正确的 rw。"
                       "没有 rw 就无法解密 Envelope，无法获取 skU，无法完成登录。"
    )

    result = result.get_json() if hasattr(result, 'get_json') else result.json
    result["attack"] = {
        "type": "wrong_password",
        "success": attack_success,
        "detail": "错误密码导致 OPRF 输出 rw 不同 → Envelope 解密失败"
    }
    return jsonify(result)


@app.route("/api/attack/wrong-device", methods=["POST"])
def attack_wrong_device():
    """攻击场景 2: 不同设备指纹"""
    username = demo.current_user
    if not username or username not in demo.registered_users:
        return jsonify({"error": "请先完成注册"}), 400

    demo.add_log(f"攻击模拟: 不同设备指纹登录")

    # 创建攻击者客户端（不同设备）
    attacker = OpaqueClient(use_device_fingerprint=True)
    attacker.device_fingerprint = hashlib.sha256(b"attacker_device").digest()

    reg_info = demo.registered_users.get(username, {})
    pwd = reg_info.get("password", "DemoPass!2024")
    ke1, state = attacker.login_start(pwd)
    blinded, cn, ep = deserialize_ke1(ke1)
    ke2, server_state = demo.server.login_start(
        blinded, username, cn, ep
    )

    try:
        ke3, sk, ek = attacker.login_finish(
            state, ke2, demo.server.get_oprf_public_key())
        attack_success = True
        error_msg = None
    except ValueError as e:
        attack_success = False
        error_msg = str(e)

    registered_fp = demo.registered_users.get(username, {}).get("fingerprint")

    sections = [
        value_block("注册设备", "client", [
            item("设备指纹",
                 registered_fp.hex()[:24] + "..." if registered_fp else "未启用",
                 "注册时绑定的真实设备指纹"),
        ]),
        value_block("攻击者设备", "warning" if not attack_success else "error", [
            item("模拟指纹",
                 attacker.device_fingerprint.hex()[:24] + "...",
                 "攻击者使用自己的设备指纹"),
            item("OPRF 输入",
                 derive_password_with_fingerprint(
                     pwd, attacker.device_fingerprint).hex()[:24] + "...",
                 "指纹不同 → OPRF 输入不同 → rw 不同"),
        ]),
        value_block("攻击结果",
                     "error" if not attack_success else "success", [
            item("解密 Envelope",
                 "失败 ❌" if not attack_success else "成功 ✅",
                 error_msg or "不同设备竟然通过了！"),
        ]),
    ]

    zk = ("设备指纹将 OPRF 输入从 password 变为 "
          "KDF(password, fingerprint)。"
          "不同设备有不同指纹 → 不同的 OPRF 输入 → 不同的 rw。"
          "即使其他设备知道密码，也无法解密当前设备的 Envelope。")

    result = make_response(
        step=0, total=0,
        phase="attack",
        step_title=f"攻击场景：不同设备指纹",
        description="攻击者知道密码，但在不同设备上尝试登录。"
                    "因为设备指纹被混入 OPRF 输入中，不同设备得到不同的 rw。",
        sections=sections,
        zero_knowledge=zk
    )

    result = result.get_json() if hasattr(result, 'get_json') else result.json
    result["attack"] = {
        "type": "wrong_device",
        "success": attack_success,
        "detail": "设备指纹不同 → OPRF 输入不同 → rw 不同 → Envelope 解密失败"
    }
    return jsonify(result)


@app.route("/api/attack/mitm", methods=["POST"])
def attack_mitm():
    """攻击场景 3: 中间人篡改 ke2"""
    username = demo.current_user
    if not username or username not in demo.registered_users:
        return jsonify({"error": "请先完成注册"}), 400

    demo.add_log(f"攻击模拟: 中间人篡改 ke2")

    reg_info = demo.registered_users.get(username, {})
    pwd = reg_info.get("password", "DemoPass!2024")
    use_fp = reg_info.get("has_fingerprint", False)
    client = OpaqueClient(use_device_fingerprint=use_fp)

    # 正常 ke1
    ke1, state = client.login_start(pwd)
    blinded, cn, ep = deserialize_ke1(ke1)
    ke2, server_state = demo.server.login_start(
        blinded, username, cn, ep
    )

    # 攻击者篡改 ke2
    tampered = bytearray(ke2)
    tampered[2] ^= 0xFF  # 翻转 evaluated 的第一个字节
    tampered_ke2 = bytes(tampered)

    try:
        ke3, sk, ek = client.login_finish(
            state, tampered_ke2, demo.server.get_oprf_public_key())
        attack_success = True
        error_msg = None
    except Exception as e:
        attack_success = False
        error_msg = str(e)

    sections = [
        value_block("正常 ke2 消息", "send", [
            item("前 4 字节", ke2[:4].hex(), "原始数据"),
        ]),
        value_block("攻击者篡改", "warning", [
            item("篡改位置", "evaluated 字段第 1 字节",
                 "翻转一个 bit：第 2 字节 XOR 0xFF"),
            item("篡改后前 4 字节", tampered_ke2[:4].hex(),
                 "evaluated 值被改变"),
        ]),
        value_block("攻击结果",
                     "error" if not attack_success else "success", [
            item("客户端检测",
                 "成功 ❌" if not attack_success else "失败 ✅",
                 error_msg or "篡改未被检测到！"),
        ]),
        value_block("为什么 AES-GCM 能检测？", "key", [
            note_item("evaluated 被篡改 → 客户端去盲得到错误的 rw_wrong"),
            note_item("错误的 rw → 错误的信封密钥 → AES-GCM 解密认证失败"),
            note_item("AES-GCM 是认证加密模式，任何篡改都会导致解密异常"),
        ]),
    ]

    result = make_response(
        step=0, total=0,
        phase="attack",
        step_title=f"攻击场景：中间人篡改 ke2",
        description="攻击者截获服务器返回的 ke2 消息，修改了 evaluated 字段。"
                    "客户端使用篡改后的 evaluated 去盲，得到错误的 rw，"
                    "导致 Envelope 解密失败。AES-GCM 认证加密保证了消息完整性。",
        sections=sections,
        zero_knowledge="即使攻击者能完全控制网络通信，篡改任何字段"
                       "都会导致客户端检测到异常。AES-GCM 认证加密"
                       "提供了消息完整性保护。"
    )

    result = result.get_json() if hasattr(result, 'get_json') else result.json
    result["attack"] = {
        "type": "mitm",
        "success": attack_success,
        "detail": "ke2 被篡改 → 客户端去盲得到错误 rw → AES-GCM 解密失败"
    }
    return jsonify(result)


@app.route("/api/attack/pow", methods=["POST"])
def attack_pow():
    """攻击场景 4: PoW 抗 DoS"""
    demo.add_log(f"攻击模拟: PoW 预认证")

    pow_server = OpaqueServer(pow_difficulty=2)
    data = request.get_json() or {}
    try_wrong = data.get("try_wrong", True)

    # 正确流程
    session_id_ok, challenge_ok, diff = pow_server.request_pow_challenge("legit")
    t0 = time.perf_counter()
    nonce_ok = solve_pow_challenge(challenge_ok, diff)
    t_legit = time.perf_counter() - t0
    verify_ok = pow_server.verify_pow(session_id_ok, nonce_ok)

    # 攻击者（随机 nonce）
    session_id_bad, challenge_bad, _ = pow_server.request_pow_challenge("attacker")
    wrong_nonce = os.urandom(4)
    verify_bad = pow_server.verify_pow(session_id_bad, wrong_nonce)

    # 尝试暴力破解（显示尝试次数）
    t0 = time.perf_counter()
    attempts = 0
    for i in range(100000):
        test_nonce = struct.pack("<I", i)
        h = hashlib.sha256(challenge_bad + test_nonce).digest()
        if h[:diff] == b"\x00" * diff:
            break
        attempts = i + 1
    t_brute = time.perf_counter() - t0

    sections = [
        value_block("PoW 挑战", "server", [
            item("难度", f"{diff} 字节前缀",
                 "SHA256 哈希前 2 字节须全为 0x00"),
            item("挑战数据", challenge_ok.hex()[:24] + "...",
                 "16 字节随机数"),
            item("目标", "00 00 ..." + " " * 10 + "(前 16 bit 为 0)",
                 ""),
        ]),
        value_block("合法客户端", "client", [
            item("求解耗时", f"{t_legit * 1000:.0f} ms",
                 "暴力搜索满足条件的 nonce"),
            item("找到的 nonce", nonce_ok.hex(), ""),
            item("验证结果", "✅ 通过" if verify_ok else "❌ 拒绝", ""),
        ]),
        value_block("攻击者（随机猜测）", "warning", [
            item("尝试 nonce", wrong_nonce.hex(), "随机值"),
            item("验证结果", "❌ 拒绝" if not verify_bad else "✅ 通过", ""),
        ]),
        value_block("性能不对称性", "key", [
            item("客户端求解", f"~16,000 次 SHA-256 / 请求",
                 "PoW 将计算成本转移给攻击者"),
            item("服务器验证", "1 次 SHA-256 / 请求",
                 "合法用户不受影响"),
            item("攻击成本增加", f"~4-5× (含 OPRF)",
                 "改进版比原版慢约 4-5 倍"),
        ]),
    ]

    result = make_response(
        step=0, total=0,
        phase="attack",
        step_title="攻击场景：PoW 抗 DoS",
        description="PoW (Proof of Work) 预认证要求客户端在发起 OPRF 请求前"
                    "先完成 SHA-256 计算挑战。合法客户端只需完成一次，"
                    "但攻击者每发起一个请求都需重新求解。",
        sections=sections,
        zero_knowledge="PoW 不涉及密码信息。它是网络层的防御，"
                       "在密码学协议之前加了一层计算门槛。"
    )

    result = result.get_json() if hasattr(result, 'get_json') else result.json
    result["attack"] = {
        "type": "pow",
        "legitimate_time_ms": round(t_legit * 1000, 1),
        "attacker_attempts": attempts,
        "verify_legitimate": verify_ok,
        "verify_attacker": verify_bad
    }
    return jsonify(result)


# ==================== API: 状态管理 ====================

@app.route("/api/status", methods=["GET"])
def api_status():
    return jsonify({
        "server": {
            "oprf_pubkey": demo.server.get_oprf_public_key().hex()[:24] + "...",
            "user_count": demo.server.get_user_count(),
            "users": list(demo.registered_users.keys()),
        },
        "demo": demo.to_dict()
    })


@app.route("/api/reset", methods=["POST"])
def api_reset():
    demo.reset()
    demo.add_log("🔄 演示状态已重置")
    return jsonify({"status": "ok", "message": "Demo reset successful"})


# ==================== 页面路由 ====================

@app.route("/")
def index():
    return render_template("index.html")


# ==================== 启动 ====================

if __name__ == "__main__":
    print("=" * 60)
    print("  OPAQUE 协议 Web 交互式演示")
    print("  " + "-" * 50)
    print("  http://127.0.0.1:5000")
    print("=" * 60)
    app.run(debug=True, host="127.0.0.1", port=5000)
