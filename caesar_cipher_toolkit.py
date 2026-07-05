"""
DecodeLabs Industrial Training Kit — Batch 2026
Project 2: Basic Encryption & Decryption (Caesar Cipher)

Goal:
    Encrypt user text using a basic reversible technique (Caesar cipher),
    then decrypt it back to the original message.

Key Skills demonstrated:
    - Encryption concepts (IPO model: Input -> Process -> Output)
    - ord() / chr() for character <-> ASCII conversion
    - Modular arithmetic to "wrap" around the alphabet
    - Edge-case handling (spaces, punctuation, digits, mixed case)

Bonus (from the training kit's conclusion):
    - User-selectable shift key
    - A simple Vigenère cipher implementation (a step up from Caesar)
"""

import string


# ---------------------------------------------------------------------
# CAESAR CIPHER
# ---------------------------------------------------------------------
def caesar_encrypt(text: str, shift: int) -> str:
    """
    Encrypt text using a Caesar cipher shift.
    E_n(x) = (x + n) % 26

    Non-alphabetic characters (spaces, punctuation, digits) are
    left untouched — this is the "Handle Edge Cases" requirement.
    """
    result = []
    for char in text:
        if char.isupper():
            base = ord('A')
            new_char = chr((ord(char) - base + shift) % 26 + base)
        elif char.islower():
            base = ord('a')
            new_char = chr((ord(char) - base + shift) % 26 + base)
        else:
            # Leave spaces, punctuation, numbers, emoji, etc. as-is
            new_char = char
        result.append(new_char)
    return "".join(result)


def caesar_decrypt(text: str, shift: int) -> str:
    """
    Decrypt text using a Caesar cipher shift.
    D_n(x) = (x - n) % 26

    Symmetric encryption: the same key that locks it, unlocks it —
    decryption is just encryption with a negative shift.
    """
    return caesar_encrypt(text, -shift)


# ---------------------------------------------------------------------
# BONUS: VIGENÈRE CIPHER
# (mentioned in the training kit's conclusion as a "next step up")
# ---------------------------------------------------------------------
def vigenere_encrypt(text: str, keyword: str) -> str:
    """
    Encrypt text using a Vigenère cipher: each letter is shifted by
    a different amount, determined by the corresponding letter in
    a repeating keyword. This defeats simple frequency analysis,
    unlike the single-shift Caesar cipher.
    """
    keyword = "".join(c for c in keyword.lower() if c.isalpha())
    if not keyword:
        raise ValueError("Keyword must contain at least one letter.")

    result = []
    key_index = 0
    for char in text:
        if char.isalpha():
            shift = ord(keyword[key_index % len(keyword)]) - ord('a')
            base = ord('A') if char.isupper() else ord('a')
            new_char = chr((ord(char) - base + shift) % 26 + base)
            result.append(new_char)
            key_index += 1
        else:
            result.append(char)
    return "".join(result)


def vigenere_decrypt(text: str, keyword: str) -> str:
    """Decrypt Vigenère ciphertext by reversing each letter's shift."""
    keyword = "".join(c for c in keyword.lower() if c.isalpha())
    if not keyword:
        raise ValueError("Keyword must contain at least one letter.")

    result = []
    key_index = 0
    for char in text:
        if char.isalpha():
            shift = ord(keyword[key_index % len(keyword)]) - ord('a')
            base = ord('A') if char.isupper() else ord('a')
            new_char = chr((ord(char) - base - shift) % 26 + base)
            result.append(new_char)
            key_index += 1
        else:
            result.append(char)
    return "".join(result)


# ---------------------------------------------------------------------
# DEMO / CLI
# ---------------------------------------------------------------------
def get_int(prompt: str) -> int:
    while True:
        try:
            return int(input(prompt))
        except ValueError:
            print("Please enter a whole number.")


def run_caesar_demo():
    message = input("Enter the text to encrypt: ")
    shift = get_int("Enter your shift key (e.g. 3): ")

    encrypted = caesar_encrypt(message, shift)
    decrypted = caesar_decrypt(encrypted, shift)

    print("\n" + "=" * 50)
    print("CAESAR CIPHER — DecodeLabs Project 2")
    print("=" * 50)
    print(f"Original  : {message}")
    print(f"Shift Key : {shift}")
    print(f"Encrypted : {encrypted}")
    print(f"Decrypted : {decrypted}")
    print(f"Match     : {'✔ Success' if decrypted == message else '✘ Mismatch'}")
    print("=" * 50)


def run_vigenere_demo():
    message = input("Enter the text to encrypt: ")
    keyword = input("Enter a keyword (letters only, e.g. 'LOCK'): ")

    try:
        encrypted = vigenere_encrypt(message, keyword)
        decrypted = vigenere_decrypt(encrypted, keyword)
    except ValueError as e:
        print(f"Error: {e}")
        return

    print("\n" + "=" * 50)
    print("VIGENÈRE CIPHER — Bonus Challenge")
    print("=" * 50)
    print(f"Original  : {message}")
    print(f"Keyword   : {keyword}")
    print(f"Encrypted : {encrypted}")
    print(f"Decrypted : {decrypted}")
    print(f"Match     : {'✔ Success' if decrypted == message else '✘ Mismatch'}")
    print("=" * 50)


def main():
    print("🔐 DecodeLabs Encryption & Decryption Toolkit 🔐\n")
    while True:
        print("Choose a cipher:")
        print("  1. Caesar Cipher (core project requirement)")
        print("  2. Vigenère Cipher (bonus challenge)")
        print("  3. Quit")
        choice = input("> ").strip()

        if choice == "1":
            run_caesar_demo()
        elif choice == "2":
            run_vigenere_demo()
        elif choice == "3":
            print("Goodbye, Analyst. Stay secure!")
            break
        else:
            print("Invalid choice, please enter 1, 2, or 3.")
        print()


if __name__ == "__main__":
    main()
