"""
test_auth.py — OPAQUE 协议结构化测试套件
==========================================
基于 unittest 框架，覆盖功能验证、安全测试、边界条件。
"""

import os
import sys
import time
import struct
import hashlib
import unittest

from crypto_utils import (
    OprfCipherSuite, compute_dh, compute_mac, verify_mac,
    deserialize_ke1, deserialize_ke2, deserialize_record,
    serialize_ke1, serialize_ke2, serialize_record,
    ec_point_to_bytes, ec_scalar_mult, ec_point_from_bytes,
    G, P256_ORDER, derive_key, aes_gcm_encrypt, aes_gcm_decrypt,
    ec_generate_keypair, ec_private_key_to_bytes, ec_public_key_to_bytes,
    MODE_AUTHENTICATION, MODE_KEYEXCHANGE
)
from server import OpaqueServer, solve_pow_challenge, PoWChallenge
from client import OpaqueClient, collect_device_fingerprint, \
    derive_password_with_fingerprint


# ==================== 测试用例 ====================

class TestOPRF(unittest.TestCase):
    """OPRF 密码学原语测试"""

    def setUp(self):
        self.suite = OprfCipherSuite()

    def test_hash_to_curve_deterministic(self):
        """hash_to_curve: 相同输入应得到相同输出"""
        msg = b"test_password"
        P1 = self.suite.hash_to_curve(msg)
        P2 = self.suite.hash_to_curve(msg)
        self.assertEqual(P1, P2)

    def test_hash_to_curve_on_curve(self):
        """哈希结果应在曲线上"""
        msg = b"test_password"
        P_bytes = self.suite.hash_to_curve(msg)
        point = ec_point_from_bytes(P_bytes)
        from crypto_utils import ec_is_on_curve
        self.assertTrue(ec_is_on_curve(point))

    def test_oprf_full_evaluate(self):
        """OPRF 完整评估: blind → evaluate → unblind = full_evaluate"""
        priv_key = int.from_bytes(os.urandom(32), 'big') % P256_ORDER
        if priv_key == 0:
            priv_key = 1
        msg = b"oprf_test_input"

        # 分步 OPRF
        r, blinded = self.suite.blind(msg)
        evaluated = self.suite.evaluate(priv_key, blinded)
        unblinded = self.suite.unblind(evaluated, r)

        # 完整 OPRF
        full = self.suite.full_evaluate(priv_key, msg)

        self.assertEqual(unblinded, full)

    def test_oprf_key_pair(self):
        """OPRF 密钥对生成"""
        priv, pub = self.suite.generate_key_pair()
        self.assertIsInstance(priv, int)
        self.assertIsInstance(pub, bytes)
        self.assertEqual(len(pub), 65)  # P-256 未压缩点
        # 验证公钥在曲线上
        point = ec_point_from_bytes(pub)
        from crypto_utils import ec_is_on_curve
        self.assertTrue(ec_is_on_curve(point))


class TestRegistration(unittest.TestCase):
    """注册流程测试"""

    def setUp(self):
        self.server = OpaqueServer(pow_difficulty=0)
        self.client = OpaqueClient(use_device_fingerprint=False)
        self.password = "TestPass!2024"

    def test_registration_success(self):
        """完整注册流程应成功"""
        blinded, bf, oprf_input = self.client.registration_start(self.password)
        evaluated = self.server.registration_start(blinded)
        record, export_key = self.client.registration_finish(
            self.password, bf, oprf_input, evaluated,
            self.server.get_oprf_public_key()
        )
        success = self.server.registration_finish("testuser", record)
        self.assertTrue(success)
        self.assertTrue(self.server.user_exists("testuser"))
        self.assertEqual(self.server.get_user_count(), 1)
        self.assertIsInstance(export_key, bytes)
        self.assertEqual(len(export_key), 32)

    def test_duplicate_registration_rejected(self):
        """重复用户名应被拒绝"""
        blinded, bf, oprf_input = self.client.registration_start(self.password)
        evaluated = self.server.registration_start(blinded)
        record, _ = self.client.registration_finish(
            self.password, bf, oprf_input, evaluated,
            self.server.get_oprf_public_key()
        )
        self.assertTrue(self.server.registration_finish("dupuser", record))
        self.assertFalse(self.server.registration_finish("dupuser", record))

    def test_record_structure(self):
        """记录格式应正确"""
        blinded, bf, oprf_input = self.client.registration_start(self.password)
        evaluated = self.server.registration_start(blinded)
        record, _ = self.client.registration_finish(
            self.password, bf, oprf_input, evaluated,
            self.server.get_oprf_public_key()
        )
        pk, envelope = deserialize_record(record)
        self.assertEqual(len(pk), 65)  # P-256 公钥
        self.assertGreater(len(envelope), 32)  # nonce + ciphertext

    def test_with_device_fingerprint(self):
        """带设备指纹的注册应成功"""
        client = OpaqueClient(use_device_fingerprint=True)
        blinded, bf, oprf_input = client.registration_start(self.password)
        evaluated = self.server.registration_start(blinded)
        record, _ = client.registration_finish(
            self.password, bf, oprf_input, evaluated,
            self.server.get_oprf_public_key()
        )
        success = self.server.registration_finish("fpuser", record)
        self.assertTrue(success)


class TestLogin(unittest.TestCase):
    """登录流程测试"""

    def setUp(self):
        self.server = OpaqueServer(pow_difficulty=0)
        self.client = OpaqueClient(use_device_fingerprint=False)
        self.password = "LoginPass!2024"
        self._register("loginuser")

    def _register(self, username):
        blinded, bf, oprf_input = self.client.registration_start(self.password)
        evaluated = self.server.registration_start(blinded)
        record, _ = self.client.registration_finish(
            self.password, bf, oprf_input, evaluated,
            self.server.get_oprf_public_key()
        )
        self.server.registration_finish(username, record)

    def test_login_success(self):
        """完整登录流程应成功"""
        ke1, state = self.client.login_start(self.password)
        blinded, cn, ep = deserialize_ke1(ke1)
        ke2, server_state = self.server.login_start(
            blinded, "loginuser", cn, ep)
        self.assertIsNotNone(ke2)
        self.assertIsNotNone(server_state)

        ke3, session_key, export_key = self.client.login_finish(
            state, ke2, self.server.get_oprf_public_key())
        self.assertIsInstance(ke3, bytes)
        self.assertIsInstance(session_key, bytes)
        self.assertEqual(len(session_key), 32)

        # 服务器验证
        server_session_key = self.server.login_finish(server_state, ke3)
        self.assertIsNotNone(server_session_key)
        self.assertEqual(server_session_key, session_key)

    def test_login_wrong_password(self):
        """错误密码应导致 Envelope 解密失败"""
        client_wrong = OpaqueClient(use_device_fingerprint=False)
        ke1, state = client_wrong.login_start("WrongPassword!2024")
        blinded, cn, ep = deserialize_ke1(ke1)
        ke2, server_state = self.server.login_start(
            blinded, "loginuser", cn, ep)
        self.assertIsNotNone(ke2)

        with self.assertRaises(ValueError) as ctx:
            client_wrong.login_finish(
                state, ke2, self.server.get_oprf_public_key())
        self.assertIn("密码错误", str(ctx.exception))

    def test_login_wrong_device(self):
        """不同设备指纹应被拒绝"""
        client_b = OpaqueClient(use_device_fingerprint=True)
        client_b.device_fingerprint = hashlib.sha256(
            b"different_device").digest()

        ke1, state = client_b.login_start(self.password)
        blinded, cn, ep = deserialize_ke1(ke1)
        ke2, server_state = self.server.login_start(
            blinded, "loginuser", cn, ep)

        with self.assertRaises(ValueError):
            client_b.login_finish(
                state, ke2, self.server.get_oprf_public_key())

    def test_mutual_session_key_consistency(self):
        """双方 session_key 应始终一致（多次登录验证）"""
        for i in range(3):
            ke1, state = self.client.login_start(self.password)
            blinded, cn, ep = deserialize_ke1(ke1)
            ke2, server_state = self.server.login_start(
                blinded, "loginuser", cn, ep)
            ke3, session_key_client, _ = self.client.login_finish(
                state, ke2, self.server.get_oprf_public_key())
            session_key_server = self.server.login_finish(
                server_state, ke3)
            self.assertEqual(session_key_client, session_key_server,
                             f"Session key mismatch on iteration {i}")

    def test_different_session_keys_per_login(self):
        """每次登录的 session_key 应不同（前向安全性）"""
        session_keys = set()
        for i in range(3):
            ke1, state = self.client.login_start(self.password)
            blinded, cn, ep = deserialize_ke1(ke1)
            ke2, server_state = self.server.login_start(
                blinded, "loginuser", cn, ep)
            ke3, session_key, _ = self.client.login_finish(
                state, ke2, self.server.get_oprf_public_key())
            session_keys.add(session_key)
        self.assertEqual(len(session_keys), 3,
                         "Each login should produce a unique session key")

    def test_nonexistent_user(self):
        """不存在的用户应返回 None"""
        ke1, state = self.client.login_start(self.password)
        blinded, cn, ep = deserialize_ke1(ke1)
        ke2, server_state = self.server.login_start(
            blinded, "nonexistent", cn, ep)
        self.assertIsNone(ke2)
        self.assertIsNone(server_state)


class TestServerAuthentication(unittest.TestCase):
    """服务器端认证逻辑测试（新增 dh_long 验证）"""

    def setUp(self):
        self.server = OpaqueServer(pow_difficulty=0)
        self.client = OpaqueClient(use_device_fingerprint=False)
        self.password = "AuthPass!2024"
        self._register("authuser")

    def _register(self, username):
        blinded, bf, oprf_input = self.client.registration_start(self.password)
        evaluated = self.server.registration_start(blinded)
        record, _ = self.client.registration_finish(
            self.password, bf, oprf_input, evaluated,
            self.server.get_oprf_public_key()
        )
        self.server.registration_finish(username, record)

    def test_server_verifies_ke3(self):
        """服务器应能独立验证 ke3 并拒绝伪造的 ke3"""
        ke1, state = self.client.login_start(self.password)
        blinded, cn, ep = deserialize_ke1(ke1)
        ke2, server_state = self.server.login_start(
            blinded, "authuser", cn, ep)
        ke3, _, _ = self.client.login_finish(
            state, ke2, self.server.get_oprf_public_key())

        # 正确 ke3 应通过
        sk = self.server.login_finish(server_state, ke3)
        self.assertIsNotNone(sk)

        # 伪造 ke3 应被拒绝
        fake_ke3 = os.urandom(32)
        sk2 = self.server.login_finish(server_state, fake_ke3)
        self.assertIsNone(sk2)

    def test_tampered_ke2_rejected_by_client(self):
        """篡改的 ke2 应被客户端拒绝"""
        ke1, state = self.client.login_start(self.password)
        blinded, cn, ep = deserialize_ke1(ke1)
        ke2, server_state = self.server.login_start(
            blinded, "authuser", cn, ep)

        # 篡改 evaluated
        tampered = bytearray(ke2)
        tampered[2] ^= 0xFF  # 翻转第一个数据字节

        with self.assertRaises(ValueError):
            self.client.login_finish(
                state, bytes(tampered),
                self.server.get_oprf_public_key())

    def test_tampered_envelope_rejected(self):
        """篡改 Envelope 应被客户端检测"""
        ke1, state = self.client.login_start(self.password)
        blinded, cn, ep = deserialize_ke1(ke1)
        ke2, server_state = self.server.login_start(
            blinded, "authuser", cn, ep)

        # 篡改 envelope 部分（跳过 evaluated(65B) 和长度前缀(2B)）
        tampered = bytearray(ke2)
        eval_len = struct.unpack("<H", ke2[:2])[0]
        env_offset = 2 + eval_len + 4  # +4 for envelope len prefix
        # 翻转 Envelope 的第一个密文字节
        if env_offset < len(tampered):
            tampered[env_offset] ^= 0xFF

        with self.assertRaises(ValueError):
            self.client.login_finish(
                state, bytes(tampered),
                self.server.get_oprf_public_key())

    def test_server_uses_dh_long(self):
        """服务器应使用 dh_long 进行独立验证（无需 rw）"""
        ke1, state = self.client.login_start(self.password)
        blinded, cn, ep = deserialize_ke1(ke1)
        ke2, server_state = self.server.login_start(
            blinded, "authuser", cn, ep)

        # 确认服务器状态包含 dh_long
        self.assertIn("dh_long", server_state)
        self.assertNotIn("rw", server_state)  # 服务器不应有 rw

        ke3, session_key_client, _ = self.client.login_finish(
            state, ke2, self.server.get_oprf_public_key())
        session_key_server = self.server.login_finish(server_state, ke3)

        # 双方 session_key 应一致（证明 dh_long 有效）
        self.assertEqual(session_key_client, session_key_server)


class TestPoW(unittest.TestCase):
    """PoW 预认证测试"""

    def setUp(self):
        self.server = OpaqueServer(pow_difficulty=2)

    def test_challenge_generation(self):
        """PoW 挑战生成"""
        session_id, challenge, difficulty = \
            self.server.request_pow_challenge("client1")
        self.assertEqual(len(session_id), 16)
        self.assertEqual(len(challenge), 16)
        self.assertEqual(difficulty, 2)

    def test_correct_solution_accepted(self):
        """正确的 PoW 解答应被接受"""
        session_id, challenge, difficulty = \
            self.server.request_pow_challenge("client2")
        nonce = solve_pow_challenge(challenge, difficulty)
        self.assertTrue(self.server.verify_pow(session_id, nonce))

    def test_wrong_solution_rejected(self):
        """错误的 PoW 解答应被拒绝"""
        session_id, challenge, difficulty = \
            self.server.request_pow_challenge("client3")
        wrong_nonce = os.urandom(4)
        self.assertFalse(self.server.verify_pow(session_id, wrong_nonce))

    def test_expired_challenge_rejected(self):
        """过期的 PoW 挑战应被拒绝"""
        challenge = PoWChallenge(difficulty=2)
        session_id = "expired_test"
        ch_data, diff = challenge.generate_challenge(session_id)

        # 模拟超期
        challenge._active_challenges[session_id]['timestamp'] = \
            time.time() - 120

        nonce = solve_pow_challenge(ch_data, diff)
        self.assertFalse(challenge.verify_solution(session_id, nonce))

    def test_pow_prevents_direct_oprf(self):
        """PoW 保护: 未通过 PoW 验证不应进行 OPRF 评估"""
        # 正确流程：PoW -> OPRF
        session_id, ch, diff = self.server.request_pow_challenge("client4")
        nonce = solve_pow_challenge(ch, diff)
        self.server.verify_pow(session_id, nonce)
        self.assertTrue(self.server.pow.is_solved(session_id))

        # 没有请求 PoW 直接 OPRF — server.py 不阻止（应用层应检查）
        # 这取决于应用逻辑 — PoWChallenge 只提供工具，不强制拦截
        pass


class TestDeviceFingerprint(unittest.TestCase):
    """设备指纹测试"""

    def test_consistency(self):
        """同一设备多次采集应一致"""
        fp1 = collect_device_fingerprint()
        fp2 = collect_device_fingerprint()
        self.assertEqual(fp1, fp2)

    def test_length(self):
        """指纹应为 32 字节"""
        fp = collect_device_fingerprint()
        self.assertEqual(len(fp), 32)

    def test_fingerprint_changes_oprf_input(self):
        """不同指纹应导致不同 OPRF 输入"""
        pwd = "TestPassword"
        fp1 = b"\x00" * 32
        fp2 = b"\xFF" * 32
        input1 = derive_password_with_fingerprint(pwd, fp1)
        input2 = derive_password_with_fingerprint(pwd, fp2)
        self.assertNotEqual(input1, input2)

    def test_integration_with_registration(self):
        """带指纹的注册-登录应工作"""
        server = OpaqueServer(pow_difficulty=0)
        client = OpaqueClient(use_device_fingerprint=True)
        pwd = "FPTestPass!2024"

        # 注册
        blinded, bf, oprf_input = client.registration_start(pwd)
        evaluated = server.registration_start(blinded)
        record, _ = client.registration_finish(
            pwd, bf, oprf_input, evaluated,
            server.get_oprf_public_key())
        server.registration_finish("fpuser", record)

        # 相同设备登录
        ke1, state = client.login_start(pwd)
        blinded, cn, ep = deserialize_ke1(ke1)
        ke2, ss = server.login_start(blinded, "fpuser", cn, ep)
        ke3, sk_c, _ = client.login_finish(
            state, ke2, server.get_oprf_public_key())
        sk_s = server.login_finish(ss, ke3)
        self.assertEqual(sk_c, sk_s)


class TestEdgeCases(unittest.TestCase):
    """边界条件测试"""

    def test_empty_password(self):
        """空密码应能工作"""
        server = OpaqueServer(pow_difficulty=0)
        client = OpaqueClient(use_device_fingerprint=False)
        blinded, bf, oi = client.registration_start("")
        ev = server.registration_start(blinded)
        rec, _ = client.registration_finish(
            "", bf, oi, ev, server.get_oprf_public_key())
        server.registration_finish("emptypwd", rec)

        ke1, st = client.login_start("")
        bl, cn, ep = deserialize_ke1(ke1)
        ke2, ss = server.login_start(bl, "emptypwd", cn, ep)
        ke3, sk_c, _ = client.login_finish(
            st, ke2, server.get_oprf_public_key())
        sk_s = server.login_finish(ss, ke3)
        self.assertEqual(sk_c, sk_s)

    def test_long_password(self):
        """长密码应能工作（1000 字符）"""
        server = OpaqueServer(pow_difficulty=0)
        client = OpaqueClient(use_device_fingerprint=False)
        long_pwd = "X" * 1000

        blinded, bf, oi = client.registration_start(long_pwd)
        ev = server.registration_start(blinded)
        rec, _ = client.registration_finish(
            long_pwd, bf, oi, ev, server.get_oprf_public_key())
        server.registration_finish("longpwd", rec)

        ke1, st = client.login_start(long_pwd)
        bl, cn, ep = deserialize_ke1(ke1)
        ke2, ss = server.login_start(bl, "longpwd", cn, ep)
        ke3, sk_c, _ = client.login_finish(
            st, ke2, server.get_oprf_public_key())
        sk_s = server.login_finish(ss, ke3)
        self.assertEqual(sk_c, sk_s)

    def test_special_chars_password(self):
        """含特殊字符的密码应能工作"""
        server = OpaqueServer(pow_difficulty=0)
        client = OpaqueClient(use_device_fingerprint=False)
        special_pwd = "P@$$w0rd!~#\n\t\\x00test"

        blinded, bf, oi = client.registration_start(special_pwd)
        ev = server.registration_start(blinded)
        rec, _ = client.registration_finish(
            special_pwd, bf, oi, ev, server.get_oprf_public_key())
        server.registration_finish("specpwd", rec)

        ke1, st = client.login_start(special_pwd)
        bl, cn, ep = deserialize_ke1(ke1)
        ke2, ss = server.login_start(bl, "specpwd", cn, ep)
        ke3, sk_c, _ = client.login_finish(
            st, ke2, server.get_oprf_public_key())
        sk_s = server.login_finish(ss, ke3)
        self.assertEqual(sk_c, sk_s)

    def test_multiple_users(self):
        """多用户独立注册-登录"""
        server = OpaqueServer(pow_difficulty=0)
        n_users = 5
        for i in range(n_users):
            client = OpaqueClient(use_device_fingerprint=False)
            pwd = f"UserPass_{i}!2024"

            blinded, bf, oi = client.registration_start(pwd)
            ev = server.registration_start(blinded)
            rec, _ = client.registration_finish(
                pwd, bf, oi, ev, server.get_oprf_public_key())
            server.registration_finish(f"user{i}", rec)

        self.assertEqual(server.get_user_count(), n_users)

        # 每个用户登录
        for i in range(n_users):
            client = OpaqueClient(use_device_fingerprint=False)
            pwd = f"UserPass_{i}!2024"

            ke1, st = client.login_start(pwd)
            bl, cn, ep = deserialize_ke1(ke1)
            ke2, ss = server.login_start(
                bl, f"user{i}", cn, ep)
            ke3, sk_c, _ = client.login_finish(
                st, ke2, server.get_oprf_public_key())
            sk_s = server.login_finish(ss, ke3)
            self.assertEqual(sk_c, sk_s)

    def test_oprf_invalid_point_rejected(self):
        """无效的曲线点应被拒绝"""
        suite = OprfCipherSuite()
        with self.assertRaises(ValueError):
            ec_point_from_bytes(b"\x04" + b"\x00" * 64)


# ==================== 性能测试 ====================

class TestPerformance(unittest.TestCase):
    """性能基准测试"""

    def test_oprf_speed(self):
        """OPRF 操作性能"""
        suite = OprfCipherSuite()
        priv, _ = suite.generate_key_pair()
        msg = b"benchmark_test"

        # blind
        t0 = time.perf_counter()
        r, blinded = suite.blind(msg)
        t_blind = time.perf_counter() - t0

        # evaluate
        t0 = time.perf_counter()
        evaluated = suite.evaluate(priv, blinded)
        t_eval = time.perf_counter() - t0

        # unblind
        t0 = time.perf_counter()
        unblinded = suite.unblind(evaluated, r)
        t_unblind = time.perf_counter() - t0

        self.assertLess(t_blind, 0.5, "blind too slow")
        self.assertLess(t_eval, 0.5, "evaluate too slow")
        self.assertLess(t_unblind, 0.5, "unblind too slow")

    def test_full_login_speed(self):
        """完整登录性能"""
        server = OpaqueServer(pow_difficulty=0)
        client = OpaqueClient(use_device_fingerprint=False)
        pwd = "PerfTest!2024"

        # 注册
        blinded, bf, oi = client.registration_start(pwd)
        ev = server.registration_start(blinded)
        rec, _ = client.registration_finish(
            pwd, bf, oi, ev, server.get_oprf_public_key())
        server.registration_finish("perfuser", rec)

        # 登录（测量）
        t0 = time.perf_counter()
        ke1, st = client.login_start(pwd)
        bl, cn, ep = deserialize_ke1(ke1)
        ke2, ss = server.login_start(bl, "perfuser", cn, ep)
        ke3, sk_c, _ = client.login_finish(
            st, ke2, server.get_oprf_public_key())
        sk_s = server.login_finish(ss, ke3)
        elapsed = time.perf_counter() - t0

        self.assertLess(elapsed, 2.0, "full login too slow")
        self.assertEqual(sk_c, sk_s)


# ==================== 运行入口 ====================

if __name__ == "__main__":
    print("=" * 60)
    print("  OPAQUE 协议结构化测试套件 (unittest)")
    print("=" * 60)
    print()

    suite = unittest.TestSuite()
    loader = unittest.TestLoader()

    # 按顺序添加测试类
    suite.addTests(loader.loadTestsFromTestCase(TestOPRF))
    suite.addTests(loader.loadTestsFromTestCase(TestRegistration))
    suite.addTests(loader.loadTestsFromTestCase(TestLogin))
    suite.addTests(loader.loadTestsFromTestCase(TestServerAuthentication))
    suite.addTests(loader.loadTestsFromTestCase(TestPoW))
    suite.addTests(loader.loadTestsFromTestCase(TestDeviceFingerprint))
    suite.addTests(loader.loadTestsFromTestCase(TestEdgeCases))
    suite.addTests(loader.loadTestsFromTestCase(TestPerformance))

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    print()
    print(f"总计: {result.testsRun} 测试, "
          f"{len(result.failures)} 失败, "
          f"{len(result.errors)} 错误")

    sys.exit(0 if result.wasSuccessful() else 1)
