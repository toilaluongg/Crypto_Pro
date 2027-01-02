def unsafe_decrypt(cipher, nonce: bytes, ciphertext: bytes) -> bytes:
    # InvalidTag is left to the caller: there is no plaintext to return.
    return cipher.decrypt(nonce, ciphertext, None)
