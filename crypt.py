from cbc import encrypt, decrypt

def encrypt_file(in_path: str, out_path: str, key_hex: str):
    key = bytes.fromhex(key_hex)
    data = open(in_path, "rb").read()
    iv, ct = encrypt(data, key)
    with open(out_path, "wb") as f:
        f.write(iv)
        f.write(ct)
    print(f"Encrypted: {in_path} -> {out_path} (IV={iv.hex()[:16]}...)")

def decrypt_file(in_path: str, out_path: str, key_hex: str):
    key = bytes.fromhex(key_hex)
    raw = open(in_path, "rb").read()
    iv, ct = raw[:16], raw[16:]
    pt = decrypt(ct, key, iv)
    with open(out_path, "wb") as f:
        f.write(pt)
    print(f"Decrypted: {in_path} -> {out_path}")

if __name__ == "__main__":
    key = "0123456789ABCDEF0123456789ABCDEF"
    encrypt_file("test.jpg", "test.jpg.enc", key)
    decrypt_file("test.jpg.enc", "test.jpg.dec", key)
    assert open("test.jpg", "rb").read() == open("test.jpg.dec", "rb").read()
    print("File round-trip verified.")