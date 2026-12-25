# Part B - RSA (key generation, encryption, decryption)
# SKJ4143 Cryptography individual assignment
#
# Written from scratch, only uses the standard library.
# Note: this is "textbook" RSA, there is no OAEP padding.

import argparse
import random

# small primes used to throw away obvious composites quickly
SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71]


def egcd(a, b):
    """Extended Euclid. Returns (g, x, y) with a*x + b*y = g."""
    if b == 0:
        return a, 1, 0
    g, x1, y1 = egcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


def mod_inverse(e, phi):
    g, x, _ = egcd(e, phi)
    if g != 1:
        raise ValueError("e and phi(n) are not coprime, no inverse")
    return x % phi


def is_probable_prime(n, rounds=40, rng=random):
    """Miller-Rabin primality test."""
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    # write n-1 as 2^r * d with d odd
    r, d = 0, n - 1
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(rounds):
        a = rng.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False  # definitely composite
    return True


def generate_prime(bits, rng=random):
    while True:
        # force the top bit (so it really is `bits` long) and make it odd
        candidate = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate, rng=rng):
            return candidate


def generate_keys(bits=1024, e=65537, seed=None, p=None, q=None):
    """Returns (public, private, info). public=(e, n), private=(d, n).
    p and q can be given directly (used for the small textbook test case).
    seed makes the random primes repeatable for testing."""
    rng = random.Random(seed) if seed is not None else random.SystemRandom()

    if p is None or q is None:
        half = bits // 2
        while True:
            p = generate_prime(half, rng)
            q = generate_prime(half, rng)
            # p*q can come out 1 bit short, so check the size of n as well
            if p != q and (p * q).bit_length() == bits and egcd(e, (p - 1) * (q - 1))[0] == 1:
                break

    n = p * q
    phi = (p - 1) * (q - 1)
    d = mod_inverse(e, phi)
    info = {"p": p, "q": q, "phi": phi}
    return (e, n), (d, n), info


def block_size(n):
    # number of whole bytes that is always smaller than n
    return max(1, (n.bit_length() - 1) // 8)


def encrypt(message, public_key):
    """String -> list of ciphertext integers (one per block)."""
    e, n = public_key
    data = message.encode("utf-8")
    k = block_size(n)
    blocks = []
    for i in range(0, len(data), k):
        m = int.from_bytes(data[i:i + k], "big")
        blocks.append(pow(m, e, n))
    return blocks


def decrypt(blocks, private_key, msg_len=None):
    """List of ciphertext integers -> string."""
    d, n = private_key
    k = block_size(n)
    out = bytearray()
    for idx, c in enumerate(blocks):
        m = pow(c, d, n)
        # every block is k bytes except maybe the last one
        if idx == len(blocks) - 1 and msg_len is not None:
            size = msg_len - k * (len(blocks) - 1)
        else:
            size = k if idx < len(blocks) - 1 else max(1, (m.bit_length() + 7) // 8)
        out += m.to_bytes(size, "big")
    return out.decode("utf-8")


def blocks_to_hex(blocks):
    return ":".join(format(c, "x") for c in blocks)


def hex_to_blocks(text):
    return [int(part, 16) for part in text.strip().split(":") if part]


def main():
    parser = argparse.ArgumentParser(description="Textbook RSA demo")
    parser.add_argument("-b", "--bits", type=int, default=1024, help="modulus size (default 1024)")
    parser.add_argument("-t", "--text", help="message to encrypt")
    args = parser.parse_args()

    msg = args.text if args.text is not None else input("Message: ")
    print(f"Generating {args.bits}-bit keys ...")
    pub, priv, _ = generate_keys(args.bits)
    print("e =", pub[0])
    print("n =", pub[1])
    print("d =", priv[0])

    ct = encrypt(msg, pub)
    print("\nCiphertext (hex blocks):")
    print(blocks_to_hex(ct))

    pt = decrypt(ct, priv, msg_len=len(msg.encode("utf-8")))
    print("\nDecrypted:", pt)
    print("Match:", pt == msg)


if __name__ == "__main__":
    main()
