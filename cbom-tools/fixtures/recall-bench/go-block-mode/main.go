package main

import (
    "crypto/aes"
    "crypto/cipher"
)

func encrypt(key, iv []byte) cipher.BlockMode {
    block, err := aes.NewCipher(key)
    if err != nil {
        panic(err)
    }
    return cipher.NewCBCEncrypter(block, iv)
}
