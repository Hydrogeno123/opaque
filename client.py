"""
client.py - OPAQUE 协议客户端逻辑
包含：设备指纹采集、注册流程、登录流程（含 PoW 预认证）
"""

import os
import hashlib
import platform
import uuid
import struct
from typing import Dict, Tuple, Optional

from crypto_utils import (
    OprfCipherSuite, derive_key, compute_dh, compute_mac,
    aes_gcm_encrypt, aes_gcm_decrypt, hkdf_derive,
    ec_generate_keypair, ec_public_key_to_bytes, ec_private_key_to_bytes,
    NONCE_SIZE, ENVELOPE_NONCE_SIZE,
    MODE_AUTHENTICATION, MODE_KEYEXCHANGE
)
from server import solve_pow_challenge


# ==================== 设备指纹 ====================

def collect_device_fingerprint() -> bytes:
    """
    改进点 2：软设备指纹采集
    收集当前设备的软硬件上下文信息并生成混合哈希
    """
    fingerprint_parts = []

    # CPU 核心数
    try:
        import multiprocessing
        fingerprint_parts.append(str(multiprocessing.cpu_count()).encode())
    except Exception:
        fingerprint_parts.append(b"unknown_cpu")

    # 操作系统信息
    fingerprint_parts.append(platform.system().encode())
    fingerprint_parts.append(platform.release().encode())
    fingerprint_parts.append(platform.machine().encode())

    # MAC 地址
    try:
        mac = uuid.getnode()
        fingerprint_parts.append(str(mac).encode())
    except Exception:
        fingerprint_parts.append(b"unknown_mac")

    # 主机名
    try:
        fingerprint_parts.append(platform.node().encode())
    except Exception:
        fingerprint_parts.append(b"unknown_host")

    # 混合哈希
    combined = b"|".join(fingerprint_parts)
    return hashlib.sha256(combined).digest()


def derive_password_with_fingerprint(password: str, fingerprint: bytes) -> bytes:
    """
    改进点 2：将密码与设备指纹结合
    rw_input = KDF(password, fingerprint)
    """
    pwd_bytes = password.encode('utf-8')
    return hkdf_derive(pwd_bytes, 32, fingerprint, b"OPAQUE-PWD-FINGERPRINT")


# ==================== OPAQUE 客户端 ====================

class OpaqueClient:
    """
    OPAQUE 协议客户端
    实现完整的注册和登录流程
    """

    def __init__(self, use_device_fingerprint: bool = True):
        self.oprf_suite = OprfCipherSuite()
        self.use_device_fingerprint = use_device_fingerprint
        self.device_fingerprint = collect_device_fingerprint() if use_device_fingerprint else None

    # ============== 注册阶段 ==============

    def registration_start(self, password: str) -> Tuple[bytes, int, bytes]:
        """
        客户端注册第一步：OPRF 盲化

        Returns:
            blinded_request: 发送给服务器的盲化请求
            blinding_factor: 客户端保留的盲化因子
            oprf_input: OPRF 输入 (密码派生值)
        """
        # 构造 OPRF 输入
        if self.use_device_fingerprint and self.device_fingerprint:
            oprf_input = derive_password_with_fingerprint(password, self.device_fingerprint)
        else:
            oprf_input = password.encode('utf-8')

        # 盲化
        blinding_factor, blinded_element = self.oprf_suite.blind(oprf_input)

        return blinded_element, blinding_factor, oprf_input

    def registration_finish(
        self,
        password: str,
        blinding_factor: int,
        oprf_input: bytes,
        server_evaluated: bytes,
        server_oprf_public_key: bytes
    ) -> Tuple[bytes, bytes]:
        """
        客户端注册完成：去盲 → 派生密钥 → 加密信封

        Returns:
            record: 发送给服务器的用户记录
            export_key: 导出密钥 (客户端保留)
        """
        # 1. 去盲得到 OPRF 输出
        oprf_output = self.oprf_suite.unblind(server_evaluated, blinding_factor)

        # 2. 派生随机密钥 rw
        rw = oprf_output

        # 3. 生成客户端长期密钥对 (用于 AKE)
        client_private_key, client_public_key = ec_generate_keypair()
        sk_bytes = ec_private_key_to_bytes(client_private_key)
        pk_bytes = ec_public_key_to_bytes(client_public_key)

        # 4. 生成随机 nonce
        envelope_nonce = os.urandom(ENVELOPE_NONCE_SIZE)

        # 5. 派生信封加密密钥
        envelope_key = derive_key(rw, MODE_AUTHENTICATION, envelope_nonce)

        # 6. 构建信封明文: len(skU) || skU || pkU
        plaintext = struct.pack("<H", len(sk_bytes)) + sk_bytes + pk_bytes

        # 7. AES-GCM 加密
        ciphertext = aes_gcm_encrypt(envelope_key, envelope_nonce, plaintext)

        # 8. 构建 Envelope: nonce || ciphertext
        envelope = envelope_nonce + ciphertext

        # 9. 构建记录: len(pk) || pk || len(envelope) || envelope
        record = (
            struct.pack("<H", len(pk_bytes)) + pk_bytes +
            struct.pack("<I", len(envelope)) + envelope
        )

        # 10. 派生导出密钥
        export_key = derive_key(rw, MODE_KEYEXCHANGE, envelope_nonce)

        return record, export_key

    # ============== 登录阶段 ==============

    def login_start(self, password: str) -> Tuple[bytes, Dict]:
        """
        客户端登录第一步：OPRF 盲化 + 生成临时密钥对

        Returns:
            ke1: 第一条密钥交换消息
            state: 客户端状态字典
        """
        # 构造 OPRF 输入
        if self.use_device_fingerprint and self.device_fingerprint:
            oprf_input = derive_password_with_fingerprint(password, self.device_fingerprint)
        else:
            oprf_input = password.encode('utf-8')

        # OPRF 盲化
        blinding_factor, blinded_element = self.oprf_suite.blind(oprf_input)

        # 生成客户端临时密钥对
        ephemeral_private, ephemeral_public = ec_generate_keypair()
        eph_priv_bytes = ec_private_key_to_bytes(ephemeral_private)
        eph_pub_bytes = ec_public_key_to_bytes(ephemeral_public)

        # 生成客户端 nonce
        client_nonce = os.urandom(NONCE_SIZE)

        # 构建 ke1
        ke1 = (
            struct.pack("<H", len(blinded_element)) + blinded_element +
            struct.pack("<H", len(client_nonce)) + client_nonce +
            struct.pack("<H", len(eph_pub_bytes)) + eph_pub_bytes
        )

        # 保存客户端状态
        state = {
            'oprf_input': oprf_input,
            'blinding_factor': blinding_factor,
            'client_nonce': client_nonce,
            'ephemeral_private': eph_priv_bytes,
            'ephemeral_public': eph_pub_bytes
        }

        return ke1, state

    def login_finish(
        self,
        state: Dict,
        ke2: bytes,
        server_oprf_public_key: bytes
    ) -> Tuple[bytes, bytes, bytes]:
        """
        客户端登录完成：去盲 → 解密信封 → AKE

        Returns:
            ke3: 客户端认证消息
            session_key: 会话密钥
            export_key: 导出密钥
        """
        blinding_factor = state['blinding_factor']
        client_nonce = state['client_nonce']
        eph_priv_bytes = state['ephemeral_private']

        # 1. 解析 ke2
        evaluated, envelope, server_nonce, server_eph_pub = self._deserialize_ke2(ke2)

        # 2. 去盲得到 OPRF 输出
        oprf_output = self.oprf_suite.unblind(evaluated, blinding_factor)
        rw = oprf_output

        # 3. 解密 Envelope
        envelope_nonce = envelope[:ENVELOPE_NONCE_SIZE]
        ciphertext = envelope[ENVELOPE_NONCE_SIZE:]

        envelope_key = derive_key(rw, MODE_AUTHENTICATION, envelope_nonce)

        try:
            plaintext = aes_gcm_decrypt(envelope_key, envelope_nonce, ciphertext)
        except Exception:
            raise ValueError("密码错误 - Envelope 解密失败")

        # 4. 提取客户端长期密钥
        sk_len = struct.unpack("<H", plaintext[:2])[0]
        client_private_key_bytes = plaintext[2:2 + sk_len]
        client_public_key_bytes = plaintext[2 + sk_len:]

        # 5. 计算 ECDH 共享密钥
        dh_shared = compute_dh(eph_priv_bytes, server_eph_pub)

        # 6. 派生会话密钥
        session_key_input = dh_shared + rw + client_nonce + server_nonce
        session_key = hashlib.sha256(session_key_input).digest()

        # 7. 派生导出密钥
        export_key = derive_key(rw, MODE_KEYEXCHANGE, envelope_nonce)

        # 8. 生成客户端认证 MAC
        transcript = client_nonce + server_nonce + client_public_key_bytes
        mac_key = compute_mac(session_key, b"client_mac")
        client_mac = compute_mac(mac_key, transcript)

        ke3 = client_mac

        return ke3, session_key, export_key

    # ============== 序列化辅助 ==============

    def _deserialize_ke2(self, data: bytes) -> Tuple[bytes, bytes, bytes, bytes]:
        """反序列化 ke2 消息"""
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
