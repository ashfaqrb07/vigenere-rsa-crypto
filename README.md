# Vigenère and RSA in Python

A classical cipher and a modern one, written from scratch with the Python standard library only. Individual assignment for **SKJ4143 Cryptography and Its Applications**, Universiti Sains Islam Malaysia (2026/27, Semester 1).

- **`src/vigenere.py`**: Vigenère encryption and decryption
- **`src/rsa.py`**: RSA key generation, encryption and decryption
- **`src/run_tests.py`**: test cases for both
- **`test_logs/test_output.txt`**: saved output of a full test run

## Usage

Run these from the `src` folder. There is nothing to install.

```bash
# Vigenère
python3 vigenere.py -m encrypt -k LEMON -t "Attack at dawn!"
python3 vigenere.py -m decrypt -k LEMON -t "Lxfopv ef rnhr!"

# RSA: makes a new key pair, encrypts the message, then decrypts it again
python3 rsa.py -b 1024 -t "Hello RSA"

# Tests
python3 run_tests.py        # everything
python3 run_tests.py a      # Vigenère only
python3 run_tests.py b      # RSA only
```

Leave out the arguments and the programs ask for the values instead. On Windows, use `python` if `python3` isn't recognised.

## Not for real use

This is a learning project. The RSA test cases use fixed seeds so that results can be repeated, and the keys in the test log are throwaway examples. For real encryption, use a maintained library such as [`cryptography`](https://cryptography.io).

## Author

Ashfaq Rahman Bhuiyan
