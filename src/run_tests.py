# Runs the test cases for Part A and Part B and prints the results.
# Output of this script is saved in test_logs/ for the submission.

import vigenere
import rsa

line = "-" * 70


def part_a():
    print(line)
    print("PART A - VIGENERE CIPHER TEST CASES")
    print(line)
    cases = [
        ("ATTACKATDAWN", "LEMON"),
        ("Hello, World!", "KEY"),
        ("Meet me at 5pm near Block C, OK?", "Crypto"),
        ("Final Exam 2027", "skj4143"),   # key has digits, they are ignored
    ]
    all_ok = True
    for i, (pt, key) in enumerate(cases, 1):
        ct = vigenere.encrypt(pt, key)
        back = vigenere.decrypt(ct, key)
        ok = back == pt
        all_ok &= ok
        print(f"Test {i}")
        print(f"  Plaintext : {pt}")
        print(f"  Key       : {key}")
        print(f"  Ciphertext: {ct}")
        print(f"  Decrypted : {back}")
        print(f"  Match     : {ok}\n")

    # invalid key check
    try:
        vigenere.encrypt("test", "1234")
    except ValueError as e:
        print(f"Invalid key '1234' -> ValueError: {e}\n")
    return all_ok


def part_b(only=None):
    print(line)
    print("PART B - RSA TEST CASES")
    print(line)
    cases = [
        # (description, message, keygen kwargs)
        ("Textbook primes p=61, q=53, e=17", "HI", dict(p=61, q=53, e=17)),
        ("512-bit key (seed=7), long message -> more than 1 block",
         "Cryptography and Its Applications SKJ4143 - individual assignment, semester 1 2026/2027.",
         dict(bits=512, seed=7)),
        ("1024-bit key (seed=2026)",
         "RSA test: the quick brown fox jumps over the lazy dog! 123", dict(bits=1024, seed=2026)),
    ]
    all_ok = True
    for i, (desc, msg, kw) in enumerate(cases, 1):
        if only and i not in only:
            continue
        pub, priv, info = rsa.generate_keys(**kw)
        ct = rsa.encrypt(msg, pub)
        back = rsa.decrypt(ct, priv, msg_len=len(msg.encode()))
        ok = back == msg
        all_ok &= ok
        print(f"Test {i}: {desc}")
        print(f"  p         = {info['p']}")
        print(f"  q         = {info['q']}")
        print(f"  n         = {pub[1]}  ({pub[1].bit_length()} bits)")
        print(f"  phi(n)    = {info['phi']}")
        print(f"  e         = {pub[0]}")
        print(f"  d         = {priv[0]}")
        print(f"  Check e*d mod phi = {(pub[0] * priv[0]) % info['phi']}")
        print(f"  Block size: {rsa.block_size(pub[1])} byte(s), {len(ct)} block(s)")
        print(f"  Plaintext : {msg}")
        print(f"  Ciphertext: {rsa.blocks_to_hex(ct)}")
        print(f"  Decrypted : {back}")
        print(f"  Match     : {ok}\n")
    return all_ok


if __name__ == "__main__":
    import sys
    # optional: "python3 run_tests.py a" or "python3 run_tests.py b" to run only one part
    which = sys.argv[1].lower() if len(sys.argv) > 1 else "ab"
    # e.g. "python3 run_tests.py b 1 2" runs only RSA tests 1 and 2
    only = [int(x) for x in sys.argv[2:]] or None
    results = []
    if "a" in which:
        results.append(("Part A", part_a()))
    if "b" in which:
        results.append(("Part B", part_b(only)))
    print(line)
    for name, ok in results:
        print(name, "all passed:", ok)
