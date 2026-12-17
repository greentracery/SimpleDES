# SimpleDES - the simplest wrapper for pyDES library

A simple library (acting as a wrapper around pyDES) that implements basic symmetric encryption using the DES and TripleDES algorithms, 
with the generation of a one-time key derived from a passphrase based on a specified offset.

Простая библиотека (как обертка над pyDES), реализующая несложное симметиричное шифрование по алгоритмам DES, TripleDES 
с генерацией разового ключа из парольной фразы по заданному смещению

Homepage: https://github.com/greentracery/SimpleDES
    
## Requirements:
    
    - Python >= 3.6

    - pyDES

## Preparing:
    
    - Install package: pip install dist/SimpleDES-[version].tar.gz
    
    - Or copy required files manually in your project folder & install requirements
    
## Usage:

```python
    
    import random
    
    passphrase = "ThisIsVeryLongPassPhraseForChiperKey" # the longer, the better
    
    bias = random.randint(0, len(passphrase)) 
    
    from simpledes.simpledes import Des, TripleDes
    
    c1 = Des(passphrase, bias) 
    
    encrypted_data = c1.encrypt(source_data, b64=True) # b64=True sais that output must be encoded in base64
    
    source_data = c1.decrypt(encrypted_data, b64=True) # b64=True sais that input encoded in base64

    c2 = TripleDes(passphrase, bias)
    
    encrypted_data = c2.encrypt(source_data, b64=True) # b64=True sais that output must be encoded in base64
    
    source_data = c2.decrypt(encrypted_data, b64=True) # b64=True sais that input encoded in base64
    
```

See also [sample.py](https://github.com/greentracery/SimpleDES/blob/main/sample.py)

## Ext.documentation:

See also [pyDEC documentation](https://github.com/twhiteman/pyDes)

## Build:
```python3 setup.py sdist``` (or ```python3 -m build --sdist```).

## Run tests:
    - compability test: ```python3 -m unittest test_compatibility.py```
    
    - encryption\decryption test:  ```python3 -m unittest test_encrypt_decrypt.py```
    
    - all: ```python3 -m unittest discover```
