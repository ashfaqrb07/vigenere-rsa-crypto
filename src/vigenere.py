# Part A - Vigenere cipher
# SKJ4143 Cryptography individual assignment
#
# Only letters A-Z / a-z get shifted. Anything else (spaces, digits,
# punctuation) is copied to the output as it is and does NOT use up a
# key letter. Upper/lower case of the original is kept.

import argparse

ALPHA_LEN = 26


def clean_key(key):
    """Keep only the letters of the key and turn them into shift values (A=0 ... Z=25)."""
    shifts = [ord(ch) - ord('A') for ch in key.upper() if 'A' <= ch <= 'Z']
    if not shifts:
        raise ValueError("Key must have at least one letter (A-Z)")
    return shifts


def vigenere(text, key, mode):
    shifts = clean_key(key)
    if mode not in ("encrypt", "decrypt"):
        raise ValueError("mode must be 'encrypt' or 'decrypt'")
    direction = 1 if mode == "encrypt" else -1

    result = []
    k = 0  # position in the key, only moves forward on letters
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            s = shifts[k % len(shifts)] * direction
            result.append(chr((ord(ch) - base + s) % ALPHA_LEN + base))
            k += 1
        else:
            result.append(ch)
    return "".join(result)


def encrypt(plaintext, key):
    return vigenere(plaintext, key, "encrypt")


def decrypt(ciphertext, key):
    return vigenere(ciphertext, key, "decrypt")


def main():
    parser = argparse.ArgumentParser(description="Vigenere cipher (encrypt/decrypt)")
    parser.add_argument("-m", "--mode", choices=["encrypt", "decrypt"])
    parser.add_argument("-k", "--key")
    parser.add_argument("-t", "--text")
    args = parser.parse_args()

    # if something is missing just ask for it
    mode = args.mode or input("Mode (encrypt/decrypt): ").strip().lower()
    key = args.key or input("Key: ")
    text = args.text if args.text is not None else input("Text: ")

    try:
        print(vigenere(text, key, mode))
    except ValueError as e:
        print("Error:", e)


if __name__ == "__main__":
    main()
