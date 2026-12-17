import os
from cbc import encrypt, decrypt
from mars_hash import hmac_mars, HASH_SIZE

TAG_SIZE = HASH_SIZE


def encrypt_file_authenticated(in_path: str, out_path: str,
                               key_enc_hex: str, key_mac_hex: str):
    key_enc = bytes.fromhex(key_enc_hex)
    key_mac = bytes.fromhex(key_mac_hex)

    plaintext = open(in_path, "rb").read()
    iv, ciphertext = encrypt(plaintext, key_enc)

    mac_input = iv + ciphertext
    tag = hmac_mars(key_mac, mac_input)

    with open(out_path, "wb") as f:
        f.write(iv)
        f.write(ciphertext)
        f.write(tag)

    print(f"[+] Зашифровано: {in_path} -> {out_path}")
    print(f"    IV  = {iv.hex()}")
    print(f"    MAC = {tag.hex()}")


def decrypt_file_authenticated(in_path: str, out_path: str,
                               key_enc_hex: str, key_mac_hex: str) -> bool:
    key_enc = bytes.fromhex(key_enc_hex)
    key_mac = bytes.fromhex(key_mac_hex)

    raw = open(in_path, "rb").read()
    if len(raw) < 16 + TAG_SIZE:
        print("[!] ОШИБКА: файл слишком короткий — повреждён или не является шифртекстом.")
        return False

    iv = raw[:16]
    tag = raw[-TAG_SIZE:]
    ciphertext = raw[16:-TAG_SIZE]

    expected_tag = hmac_mars(key_mac, iv + ciphertext)
    if not _constant_time_compare(tag, expected_tag):
        print("[!] ПРЕДУПРЕЖДЕНИЕ: целостность нарушена! "
              "Шифртекст повреждён или был изменён.")
        print(f"    Ожидаемый MAC: {expected_tag.hex()}")
        print(f"    Полученный MAC: {tag.hex()}")
        return False

    try:
        plaintext = decrypt(ciphertext, key_enc, iv)
    except ValueError as e:
        print(f"[!] ОШИБКА расшифрования/паддинга: {e}")
        return False

    with open(out_path, "wb") as f:
        f.write(plaintext)
    print(f"[+] Целостность подтверждена. Расшифровано: {in_path} -> {out_path}")
    return True


def _constant_time_compare(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0