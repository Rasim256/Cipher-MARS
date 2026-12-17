from MARS import set_key, encrypt_block, decrypt_block, bytes_to_words, words_to_bytes

def hex_to_words(h):
    b = bytes.fromhex(h)
    return bytes_to_words(b, len(b) // 4)

def words_to_hex(w):
    return words_to_bytes(w).hex().upper()

vectors = [
    ("00000000000000000000000000000000",
     "00000000000000000000000000000000",
     "DCC07B8DFB0738D6E30A22DFCF27E886"),
    ("00000000000000000000000000000000",
     "DCC07B8DFB0738D6E30A22DFCF27E886",
     "33CAFFBDDC7F1DDA0F9C15FA2F30E2FF"),
    ("CB14A1776ABBC1CDAFE7243DEF2CEA02",
     "F94512A9B42D034EC4792204D708A69B",
     "225DA2CB64B73F79069F21A5E3CB8522"),
    ("86EDF4DA31824CABEF6A4637C40B0BAB",
     "4DF955AD5B398D66408D620A2B27E1A9",
     "A4B737340AE6D2CAFD930BA97D86129F"),
]

for idx, (key_hex, pt_hex, ct_hex) in enumerate(vectors):
    key_words = hex_to_words(key_hex)
    K = set_key(key_words)
    plaintext = hex_to_words(pt_hex)
    ciphertext = encrypt_block(plaintext, K)
    ct_hex_got = words_to_hex(ciphertext)
    ok = ct_hex_got == ct_hex
    print(f"Vector {idx}: {'PASS' if ok else 'FAIL'}")
    if not ok:
        print(f"  expected: {ct_hex}")
        print(f"  got:      {ct_hex_got}")
    pt_dec = decrypt_block(ciphertext, K)
    pt_hex_dec = words_to_hex(pt_dec)
    assert pt_hex_dec == pt_hex, f"Decrypt mismatch: {pt_hex_dec} != {pt_hex}"