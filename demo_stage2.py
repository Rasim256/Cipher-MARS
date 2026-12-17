# demo_stage2.py
import os
from mars_hash import mars_hash, hmac_mars
from secure_file import encrypt_file_authenticated, decrypt_file_authenticated

def test_hash_basic():
    print("=== Тест хеш-функции MARS-DM ===")
    # Детерминированность
    h1 = mars_hash(b"hello")
    h2 = mars_hash(b"hello")
    assert h1 == h2, "Хеш не детерминирован!"
    print(f"hash('hello')       = {h1.hex()}")
    print(f"hash('hello!')      = {mars_hash(b'hello!').hex()}")
    print(f"hash('')            = {mars_hash(b'').hex()}")
    # Лавинный эффект хеша
    h_a = mars_hash(b"message A")
    h_b = mars_hash(b"message B")
    dist = sum(bin(x ^ y).count("1") for x, y in zip(h_a, h_b))
    print(f"Лавинный эффект хеша: {dist}/128 бит = {dist/128*100:.2f}%")
    assert 40 <= dist/128*100 <= 60, "Лавинный эффект хеша вне нормы"


def test_hmac():
    print("\n=== Тест HMAC-MARS ===")
    k = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    t1 = hmac_mars(k, b"data")
    t2 = hmac_mars(k, b"data")
    t3 = hmac_mars(k, b"datA")
    assert t1 == t2
    assert t1 != t3
    print(f"HMAC(K,'data') = {t1.hex()}")
    print(f"HMAC(K,'datA') = {t3.hex()}")


def test_file_integrity():
    print("\n=== Тест целостности файла (Encrypt-then-MAC) ===")
    key_enc = "0123456789ABCDEF0123456789ABCDEF"
    key_mac = "FEDCBA9876543210FEDCBA9876543210"

    # Создаём тестовый файл
    open("secret.txt", "wb").write(b"Top secret message for integrity check!")

    encrypt_file_authenticated("secret.txt", "secret.enc", key_enc, key_mac)

    # 1) Корректное расшифрование
    ok = decrypt_file_authenticated("secret.enc", "secret.dec", key_enc, key_mac)
    assert ok, "Корректный файл не прошёл проверку!"
    assert open("secret.txt","rb").read() == open("secret.dec","rb").read()
    print("[+] Корректное расшифрование: OK")

    # 2) Повреждение шифртекста (меняем 1 байт в середине)
    data = bytearray(open("secret.enc", "rb").read())
    data[20] ^= 0x01
    open("secret_corrupt.enc", "wb").write(bytes(data))
    ok = decrypt_file_authenticated("secret_corrupt.enc", "secret_bad.dec",
                                    key_enc, key_mac)
    assert not ok, "Повреждённый файл не был обнаружен!"

    # 3) Подмена MAC
    data2 = bytearray(open("secret.enc", "rb").read())
    data2[-1] ^= 0xFF
    open("secret_badtag.enc", "wb").write(bytes(data2))
    ok = decrypt_file_authenticated("secret_badtag.enc", "secret_bad2.dec",
                                    key_enc, key_mac)
    assert not ok, "Подмена MAC не была обнаружена!"

    # 4) Неверный ключ MAC
    ok = decrypt_file_authenticated("secret.enc", "secret_bad3.dec",
                                    key_enc,
                                    "00000000000000000000000000000000")
    assert not ok, "Неверный ключ MAC не был обнаружен!"
    print("[+] Все тесты целостности прошли: повреждения корректно детектируются.")


if __name__ == "__main__":
    test_hash_basic()
    test_hmac()
    test_file_integrity()
    print("\n=== Этап 2 завершён успешно ===")