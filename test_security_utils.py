import base64
import unittest

from security_utils import (
    decrypt_message,
    encrypt_message,
    generate_otp,
    hash_password,
    verify_otp,
    verify_password,
)


class PasswordHashTests(unittest.TestCase):
    """覆盖密码哈希模块：成功验证、失败验证、空值分支。"""

    def test_hash_password_creates_non_plaintext_hash(self):
        password = "abc12345"

        password_hash = hash_password(password)

        self.assertNotEqual(password, password_hash)
        self.assertTrue(verify_password(password_hash, password))

    def test_verify_password_rejects_wrong_password(self):
        password_hash = hash_password("abc12345")

        self.assertFalse(verify_password(password_hash, "wrong12345"))

    def test_verify_password_rejects_missing_input(self):
        self.assertFalse(verify_password("", "abc12345"))
        self.assertFalse(verify_password("stored-hash", ""))

    def test_hash_password_rejects_empty_password(self):
        with self.assertRaises(ValueError):
            hash_password("")


class EncryptionTests(unittest.TestCase):
    """覆盖对称加密模块：正常解密、错误密钥、篡改密文、非法 token、空输入。"""

    def test_encrypt_and_decrypt_round_trip(self):
        token = encrypt_message("secret message", "shared-secret")

        plaintext = decrypt_message(token, "shared-secret")

        self.assertEqual("secret message", plaintext)

    def test_encrypt_same_plaintext_produces_different_tokens(self):
        first = encrypt_message("secret message", "shared-secret")
        second = encrypt_message("secret message", "shared-secret")

        self.assertNotEqual(first, second)

    def test_decrypt_rejects_wrong_key(self):
        token = encrypt_message("secret message", "shared-secret")

        with self.assertRaises(ValueError):
            decrypt_message(token, "wrong-secret")

    def test_decrypt_rejects_tampered_token(self):
        token = encrypt_message("secret message", "shared-secret")
        raw = bytearray(base64.urlsafe_b64decode(token.encode("ascii")))
        raw[-1] ^= 1
        tampered = base64.urlsafe_b64encode(raw).decode("ascii")

        with self.assertRaises(ValueError):
            decrypt_message(tampered, "shared-secret")

    def test_decrypt_rejects_invalid_token(self):
        with self.assertRaises(ValueError):
            decrypt_message("not-valid-base64", "shared-secret")

    def test_decrypt_rejects_missing_token(self):
        with self.assertRaises(ValueError):
            decrypt_message(None, "shared-secret")

    def test_encrypt_rejects_missing_plaintext(self):
        with self.assertRaises(ValueError):
            encrypt_message(None, "shared-secret")

    def test_encrypt_rejects_missing_secret(self):
        with self.assertRaises(ValueError):
            encrypt_message("secret message", "")


class OTPTests(unittest.TestCase):
    """覆盖 OTP 模块：生成格式、正确校验、错误码、手机号不匹配、缺失值、非法长度。"""

    def test_generate_otp_returns_numeric_code(self):
        code = generate_otp()

        self.assertEqual(6, len(code))
        self.assertTrue(code.isdigit())

    def test_generate_otp_supports_custom_length(self):
        code = generate_otp(4)

        self.assertEqual(4, len(code))
        self.assertTrue(code.isdigit())

    def test_generate_otp_rejects_invalid_length(self):
        with self.assertRaises(ValueError):
            generate_otp(0)

    def test_verify_otp_accepts_correct_code_and_phone(self):
        self.assertTrue(verify_otp("123456", "123456", "13800138000", "13800138000"))

    def test_verify_otp_rejects_wrong_code(self):
        self.assertFalse(verify_otp("123456", "654321", "13800138000", "13800138000"))

    def test_verify_otp_rejects_wrong_phone(self):
        self.assertFalse(verify_otp("123456", "123456", "13800138000", "13900139000"))

    def test_verify_otp_rejects_missing_values(self):
        self.assertFalse(verify_otp("", "123456"))
        self.assertFalse(verify_otp("123456", ""))

    def test_verify_otp_works_without_phone_binding(self):
        self.assertTrue(verify_otp("123456", "123456"))


class BulkEncryptionSampleTests(unittest.TestCase):
    """批量样例：生成 500 个独立加密解密测试方法，验证不同明文和密钥。"""


class BulkOTPSampleTests(unittest.TestCase):
    """批量样例：生成 500 个独立 OTP 测试方法，覆盖正确和错误验证码。"""


def make_encryption_sample(index):
    def test_method(self):
        # 每个样例使用不同明文和密钥，确保加密解密流程对多组输入稳定。
        plaintext = f"message-{index:04d}-安全测试"
        secret = f"shared-secret-{index % 17}"

        token = encrypt_message(plaintext, secret)

        self.assertEqual(plaintext, decrypt_message(token, secret))
        self.assertNotIn(plaintext, token)

    return test_method


def make_otp_sample(index):
    def test_method(self):
        # 偶数样例验证正确 OTP，奇数样例验证错误 OTP。
        expected = f"{index % 1000000:06d}"
        wrong = f"{(index + 1) % 1000000:06d}"
        phone = f"138{index % 100000000:08d}"

        if index % 2 == 0:
            self.assertTrue(verify_otp(expected, expected, phone, phone))
        else:
            self.assertFalse(verify_otp(expected, wrong, phone, phone))

    return test_method


for sample_index in range(500):
    setattr(
        BulkEncryptionSampleTests,
        f"test_encrypt_decrypt_sample_{sample_index:04d}",
        make_encryption_sample(sample_index),
    )
    setattr(
        BulkOTPSampleTests,
        f"test_otp_sample_{sample_index:04d}",
        make_otp_sample(sample_index),
    )


if __name__ == "__main__":
    unittest.main(verbosity=2)
