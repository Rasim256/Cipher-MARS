import MARS as mars
import random


def pad(data: bytes) -> bytes:
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len] * pad_len)


def unpad(data: bytes) -> bytes:
    pad_len = data[-1]
    return data[:-pad_len]


def split_blocks(data: bytes):
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        words = mars.bytes_to_words(chunk, 4)
        yield words


def join_blocks(blocks):
    out = bytearray()
    for blk in blocks:
        out += mars.words_to_bytes(blk)
    return bytes(out)


def encrypt_text(text: str, key_words) -> bytes:
    data = text.encode("utf-8")
    data = pad(data)
    K = mars.set_key(key_words)
    ct_blocks = [mars.encrypt_block(blk, K) for blk in split_blocks(data)]
    return join_blocks(ct_blocks)


def decrypt_text(ct: bytes, key_words) -> str:
    K = mars.set_key(key_words)
    pt_blocks = [mars.decrypt_block(blk, K) for blk in split_blocks(ct)]
    data = join_blocks(pt_blocks)
    data = unpad(data)
    return data.decode("utf-8")


def hex_dump(data: bytes, width: int = 16) -> str:
    lines = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        hexpart = f"{hexpart:<{width*3 - 1}}"
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"  {off:04x}  {hexpart}  |{ascii_part}|")
    return "\n".join(lines)


def bits_diff(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def flip_one_bit(data: bytes, bit_index: int) -> bytes:
    buf = bytearray(data)
    byte_i, bit_i = divmod(bit_index, 8)
    buf[byte_i] ^= (1 << bit_i)
    return bytes(buf)


def avalanche_stats(name: str, values, total_bits: int = 128):
    avg = sum(values) / len(values)
    mn, mx = min(values), max(values)
    print(f"{name}")
    print(f"  Среднее изменённых бит : {avg:.2f} / {total_bits} "
          f"({avg / total_bits * 100:.1f}%)")
    print(f"  Мин / Макс             : {mn} / {mx}")
    print(f"  Идеал                  : 50.0%  (~{total_bits // 2} бит)")
    print()


if __name__ == "__main__":
    plaintext = (
        "MARS — это блочный шифр, разработанный IBM и предложенный "
        "на конкурс AES в 1998 году. Он сочетает сеть Фейстеля, "
        "SP-сеть и арифметику с умножением. Несмотря на то, что "
        "победителем стал Rijndael (AES), MARS прошёл в финал "
        "и остаётся интересным примером гетерогенного дизайна."
    )

    key_words = [0x01234567, 0x89ABCDEF, 0xFEDCBA98, 0x76543210]
    print("Исходный текст:\n")
    print(plaintext)
    print(f"Длина: {len(plaintext)} символов "
        f"({len(plaintext.encode('utf-8'))} байт UTF-8)")
    print('\n\n')

    print(f"{len(key_words) * 32}-битный ключ:")
    for i, w in enumerate(key_words):
        print(f"  K[{i}] = 0x{w:08x}")
    print('\n\n')
    ciphertext = encrypt_text(plaintext, key_words)

    print(f"Длина шифртекста: {len(ciphertext)} байт "
          f"({len(ciphertext) // 16} блоков по 16 байт)")
    print()
    print(hex_dump(ciphertext))
    print('\n\n')

    decrypted = decrypt_text(ciphertext, key_words)
    print('Дешифрованный текст:')
    print(decrypted)
    ok = (decrypted == plaintext)
    print(f"Исходный == расшифрованный: {'ДА ✅' if ok else 'НЕТ ❌'}")
    assert ok, "Round-trip не удался!"
    print('\n\n')

    print("Проверка лавинного эффекта:")
    pt_block = pad(plaintext.encode("utf-8"))[:16]
    K_base = mars.set_key(key_words)
    total_bits = 128
    N = 200

    key_diffs = []
    for _ in range(N):
        rnd_key = [random.getrandbits(32) for _ in range(4)]
        bit_pos = random.randrange(32)
        rnd_key2 = list(rnd_key)
        rnd_key2[0] ^= (1 << bit_pos)

        ct1 = mars.encrypt_block(mars.bytes_to_words(pt_block, 4),
                                 mars.set_key(rnd_key))
        ct2 = mars.encrypt_block(mars.bytes_to_words(pt_block, 4),
                                 mars.set_key(rnd_key2))
        key_diffs.append(bits_diff(mars.words_to_bytes(ct1),
                                    mars.words_to_bytes(ct2)))

    pt_diffs = []
    for _ in range(N):
        bit_pos = random.randrange(128)
        pt2 = flip_one_bit(pt_block, bit_pos)
        ct1 = mars.encrypt_block(mars.bytes_to_words(pt_block, 4), K_base)
        ct2 = mars.encrypt_block(mars.bytes_to_words(pt2, 4), K_base)
        pt_diffs.append(bits_diff(mars.words_to_bytes(ct1),
                                   mars.words_to_bytes(ct2)))

    print(f"{N} случайных испытаний, один 128-битный блок\n")
    avalanche_stats("Изменение 1 бита КЛЮЧА:", key_diffs, total_bits)
    avalanche_stats("Изменение 1 бита ОТКРЫТОГО ТЕКСТА:", pt_diffs, total_bits)

    print("Наглядно: изменим 1 бит ключа (K[0] ^= 1)")
    ct_a = mars.encrypt_block(mars.bytes_to_words(pt_block, 4), K_base)
    K_t = list(key_words)
    K_t[0] ^= 1
    ct_b = mars.encrypt_block(mars.bytes_to_words(pt_block, 4), mars.set_key(K_t))
    a_bytes = mars.words_to_bytes(ct_a)
    b_bytes = mars.words_to_bytes(ct_b)
    xor_int = int.from_bytes(a_bytes, "big") ^ int.from_bytes(b_bytes, "big")
    print(f"  CT (ключ A): {a_bytes.hex()}")
    print(f"  CT (ключ B): {b_bytes.hex()}")
    print(f"  изменено {bits_diff(a_bytes, b_bytes)} бит из 128")
    print()