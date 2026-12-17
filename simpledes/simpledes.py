# SimpleDES - the simplest wrapper wrapper for pyDES library
# Homepage: https://github.com/greentracery/SimpleDES
# Requirements:
# - pyDES
# Usage:
#   from . simpledes import Des, TripleDes
#
#   c1 = Des("passphrase" [, bias=[0..n])
#   encrypted_data = c1.encrypt(source_data [, b64=True|False])
#   source_data = c1.decrypt(encrypted_data [, b64=True|False])
#
#   c2 = TripleDes("passphrase" [, bias=0..n])
#   encrypted_data = c2.encrypt(source_data [, b64=True|False])
#   source_data = c2.decrypt(encrypted_data [, b64=True|False])
#
# See also pyDEC documentation on https://github.com/twhiteman/pyDes
#

import base64
import hashlib
from abc import ABC, abstractmethod
from typing import Optional, Union

import pyDes

class Crypton(ABC):
    """
    Abstract base class for SimpleDES encoder-decoder.
    SimpleDES is a simple wrapper for the pyDes library.
    """

    IV = b"\0\0\0\0\0\0\0\0"  # Initial Value for CBC mode

    def __init__(self, passphrase: str, bias: int = 0) -> None:
        self.k = self._create_cipher(passphrase, bias)

    @abstractmethod
    def _create_cipher(self, passphrase: str, bias: int):
        """Creates and returns a configured pyDes cipher instance."""

    @staticmethod
    def _derive_key(passphrase: str, key_length: int, bias: int = 0) -> bytes:
        """
        Generates a key of exact `key_length` bytes from the passphrase.
        Preserves backward-compatible SHA-512 hex slice behavior.
        """
        if not passphrase or not passphrase.strip():
            raise ValueError("Passphrase can't be empty")
        if bias < 0:
            raise ValueError("Bias must be a non-negative integer")
        
        keyphrase = hashlib.sha512(passphrase.strip().encode("utf-8")).hexdigest()
        max_offset = len(keyphrase) - key_length
        if bias > max_offset:
            bias = bias % max_offset
        
        return keyphrase.encode("ascii")[bias : key_length + bias]
        
    def encrypt(self, src_data: Union[str, bytes], b64: bool = False) -> bytes:
        """
        Encrypts source data.
        
        :param src_data: Original string or bytes to encrypt
        :param b64: Return encrypted result encoded in base64 (default False)
        :return: Encrypted bytes
        """
        if isinstance(src_data, str):
            src_data = src_data.encode("utf-8")
        
        enc_data = self.k.encrypt(src_data)
        if b64:
            return base64.b64encode(enc_data)
        return enc_data
        
    def decrypt(
        self,
        enc_data: Union[str, bytes],
        b64: bool = False,
        encoding: Optional[str] = "UTF-8",
    ) -> Union[str, bytes]:
        """
        Decrypts encrypted data.

        :param enc_data: Encrypted data to decrypt
        :param b64: Whether input data is base64-encoded (default False)
        :param encoding: Text encoding for output (default 'UTF-8'). Pass None to get raw bytes.
        :return: Decrypted string or raw bytes if encoding is None
        """
        if b64:
            enc_data = base64.b64decode(enc_data)
        
        data = self.k.decrypt(enc_data)
        if encoding is None:
            return data
        return data.decode(encoding)
        

class Des(Crypton):
    """Implementation for DES encoder-decoder."""
    
    KEY_LENGTH = 8
    
    def _create_cipher(self, passphrase: str, bias: int = 0):
        key = self._derive_key(passphrase, self.KEY_LENGTH, bias)
        return pyDes.des(key, pyDes.CBC, self.IV, pad=None, padmode=pyDes.PAD_PKCS5)


class TripleDes(Crypton):
    """Implementation for TripleDES encoder-decoder."""
    
    KEY_LENGTH = 24
    
    def _create_cipher(self, passphrase: str, bias: int = 0):
        key = self._derive_key(passphrase, self.KEY_LENGTH, bias)
        return pyDes.triple_des(key, pyDes.CBC, self.IV, pad=None, padmode=pyDes.PAD_PKCS5)
    
