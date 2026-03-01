import secrets
import hashlib


def get_params():
    p_hex = """
    FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
    29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
    EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
    E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
    EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
    C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
    83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
    670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
    E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
    DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
    15728E5A 8AACAA68 FFFFFFFF FFFFFFFF
    """

    p = int(p_hex.replace("\n", "").replace(" ", ""), 16)
    g = 2

    return p, g


def generate_private_key(bits=256):
    return secrets.randbits(bits)


def generate_public_key(private_key, g, p):
    return pow(g, private_key, p)

def compute_shared_secret(private_key, other_public, p):
    return pow(other_public, private_key, p)

def derive_key(shared_secret):
    secret_bytes = shared_secret.to_bytes(
        (shared_secret.bit_length() + 7) // 8,
        "big"
    )
    return hashlib.sha256(secret_bytes).digest()

def to_hex(data, n=16):
    return ''.join(f"{b:02x}" for b in data[:n])


def main():

    p, g = get_params()

    print("Параметры:")
    print("p =", p)
    print("g =", g)
    print()

    alice_private = generate_private_key()
    alice_public = generate_public_key(alice_private, g, p)

    bob_private = generate_private_key()
    bob_public = generate_public_key(bob_private, g, p)

    print("Alice публичный ключ:")
    print(alice_public)
    print()

    print("Bob публичный ключ:")
    print(bob_public)
    print()

    # Общий секрет
    alice_secret = compute_shared_secret(alice_private, bob_public, p)
    bob_secret = compute_shared_secret(bob_private, alice_public, p)

    print("Секрет Alice:", alice_secret)
    print("Секрет Bob:  ", bob_secret)
    print()

    print("Секреты совпадают:", alice_secret == bob_secret)
    print()

    key = derive_key(alice_secret)

    print("Симметричный ключ:")
    print(to_hex(key))

if __name__ == "__main__":
    main()