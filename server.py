"""
server.py - OPAQUE 协议服务端逻辑
包含：PoW 挑战、数据库模拟、OPRF 评估、AKE 服务端
"""

import os
import time
import hashlib
import struct
from typing import Dict, Tuple, Optional

from crypto_utils import (
    OprfCipherSuite, compute_dh, compute_mac, verify_mac,
    ec_generate_keypair, ec_public_key_to_bytes, ec_private_key_to_bytes,
    serialize_ke2, deserialize_record,
    NONCE_SIZE
)


class PoWChallenge:
    """
    改进点 1：轻量级预认证机制 (Proof of Work)
    服务器下发计算挑战，客户端须找到满足前缀条件的 nonce
    """

    def __init__(self, difficulty: int = 2):
        """
        difficulty: 哈希前缀中连续零字节的数量
        difficulty=2 表示哈希前 2 字节必须为 0x00
        """
        self.difficulty = difficulty
        self._active_challenges: Dict[str, dict] = {}

    def generate_challenge(self, session_id: str) -> Tuple[bytes, int]:
        """
        生成 PoW 挑战
        Returns: (challenge_data, difficulty)
        """
        challenge_data = os.urandom(16)
        self._active_challenges[session_id] = {
            'challenge': challenge_data,
            'difficulty': self.difficulty,
            'timestamp': time.time(),
            'solved': False
        }
        return challenge_data, self.difficulty

    def verify_solution(self, session_id: str, nonce: bytes) -> bool:
        """
        验证 PoW 解答
        检查 SHA256(challenge || nonce) 是否满足前缀条件
        """
        if session_id not in self._active_challenges:
            return False

        challenge_info = self._active_challenges[session_id]

        # 检查是否过期 (60 秒)
        if time.time() - challenge_info['timestamp'] > 60:
            del self._active_challenges[session_id]
            return False

        challenge_data = challenge_info['challenge']
        difficulty = challenge_info['difficulty']

        # 计算哈希
        hash_result = hashlib.sha256(challenge_data + nonce).digest()

        # 检查前缀
        prefix_ok = hash_result[:difficulty] == b'\x00' * difficulty

        if prefix_ok:
            challenge_info['solved'] = True
            return True

        return False

    def is_solved(self, session_id: str) -> bool:
        """检查挑战是否已解决"""
        if session_id not in self._active_challenges:
            return False
        return self._active_challenges[session_id]['solved']


class OpaqueServer:
    """
    OPAQUE 协议服务端
    管理用户注册、OPRF 密钥、登录验证
    """

    def __init__(self, pow_difficulty: int = 2):
        self.oprf_suite = OprfCipherSuite()

        # 服务器 OPRF 长期密钥对
        self.oprf_private_key, self.oprf_public_key = self.oprf_suite.generate_key_pair()

        # 用户数据库: username -> record_data
        self.user_db: Dict[str, bytes] = {}

        # 会话管理
        self._sessions: Dict[str, dict] = {}

        # PoW 挑战器
        self.pow = PoWChallenge(difficulty=pow_difficulty)

        # 速率限制
        self._rate_limits: Dict[str, list] = {}
        self._max_requests_per_minute = 30

    def get_oprf_public_key(self) -> bytes:
        """获取服务器 OPRF 公钥"""
        return self.oprf_public_key

    # ============== PoW 预认证 ==============

    def request_pow_challenge(self, client_id: str) -> Tuple[str, bytes, int]:
        """
        请求 PoW 挑战
        Returns: (session_id, challenge_data, difficulty)
        """
        session_id = hashlib.sha256(os.urandom(32)).hexdigest()[:16]
        challenge_data, difficulty = self.pow.generate_challenge(session_id)
        return session_id, challenge_data, difficulty

    def verify_pow(self, session_id: str, nonce: bytes) -> bool:
        """验证 PoW 解答"""
        return self.pow.verify_solution(session_id, nonce)

    # ============== 速率限制 ==============

    def _check_rate_limit(self, client_ip: str) -> bool:
        """检查客户端速率限制"""
        now = time.time()
        if client_ip not in self._rate_limits:
            self._rate_limits[client_ip] = []

        # 清理过期记录
        self._rate_limits[client_ip] = [
            t for t in self._rate_limits[client_ip] if now - t < 60
        ]

        if len(self._rate_limits[client_ip]) >= self._max_requests_per_minute:
            return False

        self._rate_limits[client_ip].append(now)
        return True

    # ============== 注册阶段 ==============

    def registration_start(self, blinded_request: bytes) -> bytes:
        """
        服务器注册第一步：评估 OPRF
        """
        # OPRF 评估
        evaluated = self.oprf_suite.evaluate(
            self.oprf_private_key,
            blinded_request
        )
        return evaluated

    def registration_finish(self, username: str, record: bytes) -> bool:
        """
        服务器注册完成：存储用户记录
        """
        if username in self.user_db:
            return False  # 用户已存在
        self.user_db[username] = record
        return True

    # ============== 登录阶段 ==============

    def login_start(self, blinded_request: bytes, username: str,
                    client_nonce: bytes, client_ephemeral_pub: bytes) -> Tuple[Optional[bytes], Optional[dict]]:
        """
        服务器登录第一步
        计算 dh_eph = ECDH(server_eph, client_eph_nonce_pub)
        计算 dh_long = ECDH(server_eph, client_long_term_pkU)
        两者均用于派生 session_key

        Returns: (ke2_response, server_state) 或 (None, None)
        """
        # 检查用户是否存在
        if username not in self.user_db:
            return None, None

        record = self.user_db[username]

        # OPRF 评估
        evaluated = self.oprf_suite.evaluate(
            self.oprf_private_key,
            blinded_request
        )

        # 从记录中提取客户端长期公钥和信封
        client_public_key, envelope = deserialize_record(record)

        # 生成服务器临时密钥对
        server_ephemeral_private, server_ephemeral_public = ec_generate_keypair()
        server_eph_priv_bytes = ec_private_key_to_bytes(server_ephemeral_private)
        server_eph_pub_bytes = ec_public_key_to_bytes(server_ephemeral_public)

        # 生成服务器 nonce
        server_nonce = os.urandom(NONCE_SIZE)

        # 计算 ECDH 共享密钥（临时密钥）
        dh_shared = compute_dh(server_eph_priv_bytes, client_ephemeral_pub)

        # [改进] 计算 ECDH-长期密钥：服务器用临时私钥 × 客户端长期公钥
        # 客户端在解密 Envelope 后，用 skU × 服务器临时公钥 得到相同值
        dh_long = compute_dh(server_eph_priv_bytes, client_public_key)

        # 构建 ke2
        ke2 = serialize_ke2(
            evaluated, envelope, server_nonce, server_eph_pub_bytes
        )

        # 保存服务端状态
        server_state = {
            'dh_shared': dh_shared,
            'dh_long': dh_long,
            'server_nonce': server_nonce,
            'client_nonce': client_nonce,
            'server_eph_priv': server_eph_priv_bytes,
            'client_public_key': client_public_key,
            'envelope': envelope
        }

        return ke2, server_state

    def login_finish(self, server_state: dict, ke3: bytes) -> Optional[bytes]:
        """
        服务器验证客户端认证消息
        服务器独立计算 session_key（利用 dh_shared + dh_long + nonces），
        无需 rw，因为 dh_long = ECDH(server_eph_priv, pkU) 双方一致

        Returns: session_key 或 None
        """
        dh_shared = server_state['dh_shared']
        dh_long = server_state['dh_long']
        server_nonce = server_state['server_nonce']
        client_nonce = server_state['client_nonce']
        client_public_key = server_state['client_public_key']

        # 重建 session_key（不含 rw，服务器可独立推导）
        session_key_input = dh_shared + dh_long + client_nonce + server_nonce
        session_key = hashlib.sha256(session_key_input).digest()

        # 验证客户端 MAC
        transcript = client_nonce + server_nonce + client_public_key
        mac_key = compute_mac(session_key, b"client_mac")

        if not verify_mac(mac_key, transcript, ke3):
            return None

        return session_key

    # ============== 辅助函数 ==============

    def user_exists(self, username: str) -> bool:
        """检查用户是否存在"""
        return username in self.user_db

    def get_user_count(self) -> int:
        """获取注册用户数"""
        return len(self.user_db)


# ==================== 辅助：PoW 求解器 ====================

def solve_pow_challenge(challenge_data: bytes, difficulty: int) -> bytes:
    """
    客户端求解 PoW 挑战
    寻找 nonce 使得 SHA256(challenge || nonce) 满足前缀条件
    """
    target_prefix = b'\x00' * difficulty
    for nonce_val in range(2 ** 24):
        nonce = struct.pack("<I", nonce_val)
        hash_result = hashlib.sha256(challenge_data + nonce).digest()
        if hash_result[:difficulty] == target_prefix:
            return nonce
    raise RuntimeError("Failed to solve PoW challenge")
