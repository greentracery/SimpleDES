# Тест для проверки совместимости предыдущей и обновленной версии библиотек

import unittest
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from simpledes.simpledes import Des as NewDes, TripleDes as NewTripleDes

# Для теста импортируем старую версию (simpledes_legacy_1.py)
from legacy.simpledes_1_0 import Des as OldDes, TripleDes as OldTripleDes

class TestCrossVersionCompatibility(unittest.TestCase):
    def setUp(self):
        self.passphrases = [
            "simple_password",
            "ПарольНаКириллице123!@#",
            "  password_with_spaces  ",
        ]
        self.biases = [0, 5, 64, 150]  # Включая bias больше длины SHA-512 hex (128)
        self.ascii_payload = "Secret ASCII message 12345"
        self.utf8_payload = "Тестовое сообщение с кириллицей и символами unicode 🚀"
        self.binary_payload = b"\x00\x01\x02\xff\xfe\xfd"
    
    def test_des_keys_are_identical(self):
        """ Проверяем, что ключи внутри pyDes совпадают байт-в-байт."""
        for pwd in self.passphrases:
            for bias in self.biases:
                old_cipher = OldDes(pwd, bias=bias)
                new_cipher = NewDes(pwd, bias=bias)
                self.assertEqual(
                    old_cipher.k.getKey(),
                    new_cipher.k.getKey(),
                    f"Ключи DES не совпали для pwd={pwd!r}, bias={bias}",
                )
    
    def test_triple_des_keys_are_identical(self):
        """ Проверяем, что 24-байтные ключи TripleDES совпадают байт-в-байт."""
        for pwd in self.passphrases:
            for bias in self.biases:
                old_cipher = OldTripleDes(pwd, bias=bias)
                new_cipher = NewTripleDes(pwd, bias=bias)
                self.assertEqual(
                    old_cipher.k.getKey(),
                    new_cipher.k.getKey(),
                    f"Ключи 3DES не совпали для pwd={pwd!r}, bias={bias}",
                )
    
    def test_old_encrypt_to_new_decrypt(self):
        """ Старая версия шифрует -> Обновленная версия расшифровывает"""
        for cls_old, cls_new in [(OldDes, NewDes), (OldTripleDes, NewTripleDes)]:
            for pwd in self.passphrases:
                for bias in self.biases:
                    old_c = cls_old(pwd, bias=bias)
                    new_c = cls_new(pwd, bias=bias)

                    # Обычный ASCII + raw bytes
                    enc_ascii = old_c.encrypt(self.ascii_payload, b64=False)
                    self.assertEqual(new_c.decrypt(enc_ascii, b64=False), self.ascii_payload)

                    # Кириллица (в старой версии передаётся как UTF-8 bytes) + Base64
                    enc_utf8_b64 = old_c.encrypt(self.utf8_payload.encode("utf-8"), b64=True)
                    self.assertEqual(new_c.decrypt(enc_utf8_b64, b64=True), self.utf8_payload)

                    # Сырые бинарные данные (новая версия возвращает bytes при encoding=None)
                    enc_bin = old_c.encrypt(self.binary_payload, b64=False)
                    self.assertEqual(
                        new_c.decrypt(enc_bin, b64=False, encoding=None),
                        self.binary_payload,
                    )
    
    def test_new_encrypt_to_old_decrypt(self):
        """ Обновленная версия шифрует -> Старая версия расшифровывает """
        for cls_old, cls_new in [(OldDes, NewDes), (OldTripleDes, NewTripleDes)]:
            for pwd in self.passphrases:
                for bias in self.biases:
                    old_c = cls_old(pwd, bias=bias)
                    new_c = cls_new(pwd, bias=bias)

                    # Обычный ASCII + Base64
                    enc_ascii_b64 = new_c.encrypt(self.ascii_payload, b64=True)
                    self.assertEqual(old_c.decrypt(enc_ascii_b64, b64=True), self.ascii_payload)

                    # Кириллица (новая принимает str напрямую, старая декодирует в UTF-8)
                    enc_utf8 = new_c.encrypt(self.utf8_payload, b64=False)
                    self.assertEqual(
                        old_c.decrypt(enc_utf8, b64=False, encoding="UTF-8"),
                        self.utf8_payload,
                    )
    
if __name__ == "__main__":
    unittest.main(verbosity=2)
