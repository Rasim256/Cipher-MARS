import os
from MARS import set_key, encrypt_block, decrypt_block, bytes_to_words, words_to_bytes

BLOCK_SIZE = 16

def pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)

def unpad(data: bytes) -> bytes:
    pad_len = data[-1]
    if pad_len < 1 or pad_len > BLOCK_SIZE:
        raise ValueError("Invalid PKCS#7 padding")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Padding verification failed")
    return data[:-pad_len]

def encrypt(plaintext: bytes, key_bytes: bytes, iv: bytes = None) -> tuple:
    if iv is None:
        iv = os.urandom(BLOCK_SIZE)
    assert len(iv) == BLOCK_SIZE
    
    K = set_key(bytes_to_words(key_bytes, len(key_bytes) // 4))
    padded = pad(plaintext)
    
    prev = iv
    out = bytearray()
    for i in range(0, len(padded), BLOCK_SIZE):
        block = padded[i:i+BLOCK_SIZE]
        xored = bytes(a ^ b for a, b in zip(block, prev))
        ct_block = words_to_bytes(encrypt_block(bytes_to_words(xored, 4), K))
        out.extend(ct_block)
        prev = ct_block
    
    return iv, bytes(out)

def decrypt(ciphertext: bytes, key_bytes: bytes, iv: bytes) -> bytes:
    K = set_key(bytes_to_words(key_bytes, len(key_bytes) // 4))
    assert len(ciphertext) % BLOCK_SIZE == 0
    
    prev = iv
    out = bytearray()
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        ct_block = ciphertext[i:i+BLOCK_SIZE]
        pt_block = words_to_bytes(decrypt_block(bytes_to_words(ct_block, 4), K))
        xored = bytes(a ^ b for a, b in zip(pt_block, prev))
        out.extend(xored)
        prev = ct_block
    
    return unpad(bytes(out))