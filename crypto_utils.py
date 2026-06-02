"""
crypto_utils.py - OPAQUE 协议底层密码学工具库
基于 P-256 椭圆曲线，实现 OPRF、HKDF 密钥派生、AES-GCM 信封加解密
"""

import os
import hashlib
import hmac as hmac_mod
import struct
from typing import Tuple, Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ec import (
    generate_private_key, SECP256R1, EllipticCurvePublicKey,
    EllipticCurvePrivateNumbers, EllipticCurvePublicNumbers
)
from cryptography.hazmat.primitives.asymmetric import ec


# ==================== 常量 ====================

OPAQUE_VERSION = b"OPAQUE-v1"
NONCE_SIZE = 32
ENVELOPE_NONCE_SIZE = 32

# 密钥派生模式
MODE_OPRF = 0
MODE_KEYEXCHANGE = 1
MODE_AUTHENTICATION = 2

# P-256 (secp256r1) 曲线参数
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

# P-256 基点 G
P256_Gx = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_Gy = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

POINT_SIZE = 65  # P-256 未压缩点: 0x04 || x(32B) || y(32B)


def hkdf_derive(key: bytes, length: int, salt: Optional[bytes],
                info: bytes) -> bytes:
    """HKDF 密钥派生"""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info
    )
    return hkdf.derive(key)


def derive_key(rwd: bytes, mode: int, nonce: bytes) -> bytes:
    """根据 rwd、模式和 nonce 派生密钥"""
    info = b"OPAQUE-" + struct.pack("<B", mode) + nonce
    return hkdf_derive(rwd, 32, None, info)


def aes_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes,
                     aad: Optional[bytes] = None) -> bytes:
    """AES-256-GCM 加密"""
    aesgcm = AESGCM(key)
    return aesgcm.encrypt(nonce, plaintext, aad)


def aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes,
                     aad: Optional[bytes] = None) -> bytes:
    """AES-256-GCM 解密"""
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, aad)


# ==================== P-256 椭圆曲线纯数学运算 ====================

# 点用 (x, y) 元组表示，或 None 表示无穷远点
ECPoint = Optional[Tuple[int, int]]


def ec_is_on_curve(point: ECPoint) -> bool:
    """验证点是否在 P-256 曲线上"""
    if point is None:
        return True
    x, y = point
    return (y * y - x * x * x - P256_A * x - P256_B) % P256_P == 0


def ec_point_add(P: ECPoint, Q: ECPoint) -> ECPoint:
    """P-256 椭圆曲线点加法"""
    if P is None:
        return Q
    if Q is None:
        return P

    x1, y1 = P
    x2, y2 = Q

    if x1 == x2:
        if y1 != y2:
            return None  # P + (-P) = O
        # 倍点
        lam = (3 * x1 * x1 + P256_A) * pow(2 * y1, -1, P256_P) % P256_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P256_P) % P256_P

    x3 = (lam * lam - x1 - x2) % P256_P
    y3 = (lam * (x1 - x3) - y1) % P256_P
    return (x3, y3)


def ec_scalar_mult(k: int, point: ECPoint) -> ECPoint:
    """标量乘法 k * P (double-and-add)"""
    if point is None or k % P256_ORDER == 0:
        return None
    k = k % P256_ORDER
    result = None
    addend = point
    while k:
        if k & 1:
            result = ec_point_add(result, addend)
        addend = ec_point_add(addend, addend)
        k >>= 1
    return result


def ec_point_to_bytes(point: ECPoint) -> bytes:
    """曲线点 → 65 字节未压缩格式"""
    if point is None:
        raise ValueError("Cannot serialize point at infinity")
    x, y = point
    return b'\x04' + x.to_bytes(32, 'big') + y.to_bytes(32, 'big')


def ec_point_from_bytes(data: bytes) -> ECPoint:
    """65 字节未压缩格式 → 曲线点"""
    if len(data) != 65 or data[0] != 0x04:
        raise ValueError("Invalid point encoding")
    x = int.from_bytes(data[1:33], 'big')
    y = int.from_bytes(data[33:65], 'big')
    point = (x, y)
    if not ec_is_on_curve(point):
        raise ValueError("Point not on curve")
    return point


# ==================== ECDH 工具 (用于 AKE) ====================

CURVE = SECP256R1()


def ec_generate_keypair() -> Tuple[object, object]:
    """生成 P-256 密钥对 (使用 cryptography 库，用于 AKE)"""
    private_key = generate_private_key(CURVE)
    public_key = private_key.public_key()
    return private_key, public_key


def ec_private_key_to_bytes(private_key) -> bytes:
    """私钥 → 32 字节原始值"""
    return private_key.private_numbers().private_value.to_bytes(32, 'big')


def ec_public_key_to_bytes(public_key) -> bytes:
    """公钥 → 65 字节未压缩点"""
    return public_key.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint
    )


def ec_public_key_from_bytes(data: bytes):
    """65 字节未压缩点 → 公钥对象 (cryptography)"""
    return EllipticCurvePublicKey.from_encoded_point(CURVE, data)


def ec_dh_exchange(private_key_bytes: bytes, peer_public_bytes: bytes) -> bytes:
    """
    ECDH 密钥交换 (用于 AKE 阶段)
    使用 cryptography 库的完整 ECDH 实现
    """
    # 用 PKCS8 DER 模板方式构造私钥
    private_value = int.from_bytes(private_key_bytes, 'big')

    # 从基点计算公钥
    pub_point = ec_scalar_mult(private_value, (P256_Gx, P256_Gy))
    if pub_point is None:
        raise ValueError("Invalid private key")

    # 构造 EllipticCurvePrivateNumbers
    pub_x, pub_y = pub_point
    pub_nums = EllipticCurvePublicNumbers(pub_x, pub_y, CURVE)
    priv_nums = EllipticCurvePrivateNumbers(private_value, pub_nums)
    private_key = priv_nums.private_key()

    # 加载对端公钥
    peer_public_key = ec_public_key_from_bytes(peer_public_bytes)

    # ECDH
    return private_key.exchange(ec.ECDH(), peer_public_key)


# ==================== OPRF 实现 ====================

# OPRF 使用纯数学标量乘法，不依赖 cryptography 的 ECDH
G = (P256_Gx, P256_Gy)


class OprfCipherSuite:
    """
    OPRF (Oblivious Pseudorandom Function) 密码套件
    基于 P-256 曲线，符合 RFC 9497 标准
    """

    def __init__(self):
        self.curve_order = P256_ORDER

    def generate_key_pair(self) -> Tuple[int, bytes]:
        """生成 OPRF 密钥对 (私钥标量, 公钥点)"""
        private_key = int.from_bytes(os.urandom(32), 'big') % self.curve_order
        if private_key == 0:
            private_key = 1
        public_point = ec_scalar_mult(private_key, G)
        public_key_bytes = ec_point_to_bytes(public_point)
        return private_key, public_key_bytes

    def hash_to_curve(self, msg: bytes) -> bytes:
        """
        哈希到曲线点
        使用 hash-and-check 方法将消息映射到 P-256 曲线上的点
        """
        dst = b"OPAQUE-P256-SHA256-OPRF"
        for counter in range(256):
            hash_input = dst + msg + struct.pack("<H", counter)
            hash_digest = hashlib.sha256(hash_input).digest()

            x = int.from_bytes(hash_digest, 'big') % self.curve_order
            if x == 0:
                continue

            # 计算 y² = x³ + ax + b (mod p)
            y_squared = (pow(x, 3, P256_P) + P256_A * x + P256_B) % P256_P

            # P-256: p ≡ 3 (mod 4)，用 y = y^((p+1)/4) mod p
            y = pow(y_squared, (P256_P + 1) // 4, P256_P)
            if (y * y) % P256_P == y_squared:
                point = (x, y)
                if ec_is_on_curve(point):
                    return ec_point_to_bytes(point)
        raise ValueError("Failed to hash to curve")

    def blind(self, input_msg: bytes) -> Tuple[int, bytes]:
        """
        客户端盲化操作
        Returns: (blinding_factor, blinded_element_bytes)
        """
        P_bytes = self.hash_to_curve(input_msg)
        P = ec_point_from_bytes(P_bytes)

        r = int.from_bytes(os.urandom(32), 'big') % self.curve_order
        if r == 0:
            r = 1

        blinded = ec_scalar_mult(r, P)
        return r, ec_point_to_bytes(blinded)

    def evaluate(self, private_key: int, blinded_element: bytes) -> bytes:
        """服务器评估 OPRF: Q = blinded * k"""
        point = ec_point_from_bytes(blinded_element)
        result = ec_scalar_mult(private_key, point)
        return ec_point_to_bytes(result)

    def unblind(self, blinded_output: bytes, blinding_factor: int) -> bytes:
        """客户端去盲: result = blinded_output * r^(-1)"""
        point = ec_point_from_bytes(blinded_output)
        r_inv = pow(blinding_factor, -1, self.curve_order)
        result = ec_scalar_mult(r_inv, point)
        return ec_point_to_bytes(result)

    def full_evaluate(self, private_key: int, input_msg: bytes) -> bytes:
        """完整 OPRF 评估 (用于验证)"""
        P_bytes = self.hash_to_curve(input_msg)
        P = ec_point_from_bytes(P_bytes)
        result = ec_scalar_mult(private_key, P)
        return ec_point_to_bytes(result)

    def point_to_bytes(self, point: bytes) -> bytes:
        """将曲线点哈希为最终输出"""
        return hashlib.sha256(point).digest()


# ==================== 密钥交换工具 ====================

def compute_dh(private_key_bytes: bytes, peer_public_bytes: bytes) -> bytes:
    """ECDH 共享密钥计算 (用于 AKE)"""
    shared = ec_dh_exchange(private_key_bytes, peer_public_bytes)
    return hkdf_derive(shared, 32, None, b"OPAQUE-DH-Shared")


def compute_mac(key: bytes, data: bytes) -> bytes:
    """HMAC-SHA256 计算"""
    return hmac_mod.new(key, data, hashlib.sha256).digest()


def verify_mac(key: bytes, data: bytes, expected_mac: bytes) -> bool:
    """HMAC-SHA256 验证"""
    computed = compute_mac(key, data)
    return hmac_mod.compare_digest(computed, expected_mac)


def concat(*args: bytes) -> bytes:
    """拼接多个字节串"""
    return b''.join(args)


# ==================== 序列化辅助函数（统一版本） ====================

def serialize_record(pk: bytes, envelope: bytes) -> bytes:
    """序列化用户记录: len(pk) || pk || len(envelope) || envelope"""
    return struct.pack("<H", len(pk)) + pk + struct.pack("<I", len(envelope)) + envelope


def deserialize_record(data: bytes) -> Tuple[bytes, bytes]:
    """反序列化用户记录 → (pk, envelope)"""
    offset = 0
    pk_len = struct.unpack("<H", data[offset:offset + 2])[0]
    offset += 2
    pk = data[offset:offset + pk_len]
    offset += pk_len
    env_len = struct.unpack("<I", data[offset:offset + 4])[0]
    offset += 4
    envelope = data[offset:offset + env_len]
    return pk, envelope


def serialize_ke1(blinded: bytes, nonce: bytes, eph_pub: bytes) -> bytes:
    """序列化 ke1 消息: len(blinded) || blinded || len(nonce) || nonce || len(pub) || pub"""
    return (
        struct.pack("<H", len(blinded)) + blinded +
        struct.pack("<H", len(nonce)) + nonce +
        struct.pack("<H", len(eph_pub)) + eph_pub
    )


def deserialize_ke1(data: bytes) -> Tuple[bytes, bytes, bytes]:
    """反序列化 ke1 消息 → (blinded, nonce, eph_pub)"""
    offset = 0
    blinded_len = struct.unpack("<H", data[offset:offset + 2])[0]
    offset += 2
    blinded = data[offset:offset + blinded_len]
    offset += blinded_len
    nonce_len = struct.unpack("<H", data[offset:offset + 2])[0]
    offset += 2
    nonce = data[offset:offset + nonce_len]
    offset += nonce_len
    pub_len = struct.unpack("<H", data[offset:offset + 2])[0]
    offset += 2
    pub = data[offset:offset + pub_len]
    return blinded, nonce, pub


def serialize_ke2(evaluated: bytes, envelope: bytes,
                  nonce: bytes, eph_pub: bytes) -> bytes:
    """序列化 ke2 消息: len(evaluated) || evaluated || len(envelope) || envelope || len(nonce) || nonce || len(pub) || pub"""
    return (
        struct.pack("<H", len(evaluated)) + evaluated +
        struct.pack("<I", len(envelope)) + envelope +
        struct.pack("<H", len(nonce)) + nonce +
        struct.pack("<H", len(eph_pub)) + eph_pub
    )


def deserialize_ke2(data: bytes) -> Tuple[bytes, bytes, bytes, bytes]:
    """反序列化 ke2 消息 → (evaluated, envelope, nonce, eph_pub)"""
    offset = 0
    eval_len = struct.unpack("<H", data[offset:offset + 2])[0]
    offset += 2
    evaluated = data[offset:offset + eval_len]
    offset += eval_len
    env_len = struct.unpack("<I", data[offset:offset + 4])[0]
    offset += 4
    envelope = data[offset:offset + env_len]
    offset += env_len
    nonce_len = struct.unpack("<H", data[offset:offset + 2])[0]
    offset += 2
    nonce = data[offset:offset + nonce_len]
    offset += nonce_len
    pub_len = struct.unpack("<H", data[offset:offset + 2])[0]
    offset += 2
    pub = data[offset:offset + pub_len]
    return evaluated, envelope, nonce, pub
