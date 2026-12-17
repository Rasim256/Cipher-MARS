from MARS import set_key, encrypt_block, bytes_to_words, words_to_bytes

BLOCK_SIZE = 16
KEY_SIZE   = 16
HASH_SIZE  = 16

H0 = bytes.fromhex("000102030405060708090A0B0C0D0E0F")


def _encrypt_with_key_block(block: bytes, key: bytes) -> bytes:
    assert len(block) == BLOCK_SIZE and len(key) == KEY_SIZE
    K = set_key(bytes_to_words(key, 4))
    ct = encrypt_block(bytes_to_words(block, 4), K)
    return words_to_bytes(ct)


def _md_pad(message: bytes) -> bytes:
    bit_len = len(message) * 8
    padded = message + b"\x80"
    while (len(padded) + 8) % BLOCK_SIZE != 0:
        padded += b"\x00"
    padded += bit_len.to_bytes(8, "big")
    return padded


def mars_hash(message: bytes) -> bytes:
    padded = _md_pad(message)
    H = H0
    for i in range(0, len(padded), BLOCK_SIZE):
        m_i = padded[i:i + BLOCK_SIZE]          # блок сообщения = ключ
        E_out = _encrypt_with_key_block(H, m_i) # E_{m_i}(H)
        H = bytes(a ^ b for a, b in zip(E_out, H))
    return H


def hmac_mars(key: bytes, message: bytes) -> bytes:
    if len(key) > BLOCK_SIZE:
        key = mars_hash(key)
    key_pad = key + b"\x00" * (BLOCK_SIZE - len(key))
    ipad = bytes(b ^ 0x36 for b in key_pad)
    opad = bytes(b ^ 0x5C for b in key_pad)
    inner = mars_hash(ipad + message)
    outer = mars_hash(opad + inner)
    return outer