# Тест шифрования/дешифрования

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from simpledes.simpledes import Crypton, Des, TripleDes

class TestSimpleDES(unittest.TestCase):
    def setUp(self):
        self.ciphers = [Des, TripleDes]
        self.passphrases = [
            "simple_password",
            "ПарольНаКириллице123!@#",
            "  password_with_spaces  ",
        ]
        self.biases = [0, 5, 64, 150]
        self.ascii_payload = "Secret ASCII message 12345"
        self.utf8_payload = "Секретное сообщение с кириллицей 🚀"
        self.binary_payload = b"\x00\x01\x02\xff\xfe\xfd"

    def test_encrypt_decrypt_roundtrip(self):
        """Проверка полного цикла шифрования и расшифровки для DES и TripleDES."""
        for cipher_cls in self.ciphers:
            for pwd in self.passphrases:
                for bias in self.biases:
                    with self.subTest(algo=cipher_cls.__name__, pwd=pwd, bias=bias):
                        cipher = cipher_cls(pwd, bias=bias)

                        # ASCII строка -> raw bytes -> строка
                        enc_ascii = cipher.encrypt(self.ascii_payload, b64=False)
                        self.assertIsInstance(enc_ascii, bytes)
                        self.assertEqual(cipher.decrypt(enc_ascii, b64=False), self.ascii_payload)

                        # Кириллица (UTF-8) -> Base64 -> строка
                        enc_utf8_b64 = cipher.encrypt(self.utf8_payload, b64=True)
                        self.assertEqual(cipher.decrypt(enc_utf8_b64, b64=True), self.utf8_payload)

                        # Бинарные данные -> raw bytes -> bytes (encoding=None)
                        enc_bin = cipher.encrypt(self.binary_payload, b64=False)
                        dec_bin = cipher.decrypt(enc_bin, b64=False, encoding=None)
                        self.assertIsInstance(dec_bin, bytes)
                        self.assertEqual(dec_bin, self.binary_payload)

    def test_different_biases_produce_different_ciphertexts(self):
        """ Разный bias должен генерировать разные ключи и разный шифротекст """
        for cipher_cls in self.ciphers:
            with self.subTest(algo=cipher_cls.__name__):
                c1 = cipher_cls("my_secret_key", bias=0)
                c2 = cipher_cls("my_secret_key", bias=1)
                self.assertNotEqual(
                    c1.encrypt(self.ascii_payload),
                    c2.encrypt(self.ascii_payload),
                )

    def test_invalid_arguments_raise_errors(self):
        """ Проверка валидации пустого пароля, отрицательного bias и абстрактного класса """
        with self.assertRaises(TypeError): # Нельзя создать экземпляр абстрактного класса Crypton напрямую
            Crypton("password")

        for cipher_cls in self.ciphers:
            with self.subTest(algo=cipher_cls.__name__):
                # Пустой пароль или пароль из пробелов
                with self.assertRaises(ValueError):
                    cipher_cls("")
                with self.assertRaises(ValueError):
                    cipher_cls("   ")

                # Отрицательный bias
                with self.assertRaises(ValueError):
                    cipher_cls("valid_password", bias=-1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
