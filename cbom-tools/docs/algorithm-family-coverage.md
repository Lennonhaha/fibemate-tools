# Algorithm family coverage

Generated from `algo-metadata.json` and the vendored CycloneDX 1.7 `cryptography-defs.schema.json`.

| | count |
|---|---:|
| Enum values | 98 |
| Covered | 26 |
| Missing | 72 |

## Covered

- 3DES
- AES
- ARIA
- Argon2
- BLAKE2
- Blowfish
- CAMELLIA
- ChaCha20
- DES
- DSA
- ECDH
- ECDSA
- EdDSA
- LMS
- MD5
- ML-DSA
- ML-KEM
- Poly1305
- SHA-1
- SHA-2
- SHA-3
- SLH-DSA
- SM2
- SM3
- SM4
- XMSS

## Missing

- 3GPP-XOR
- A5/1
- A5/2
- ANSI-KDF
- Ascon
- BLAKE3
- BLS
- CAST5
- CAST6
- CMAC
- CMEA
- CTR_DRBG
- ChaCha
- ECIES
- ElGamal
- FFDH
- Fortuna
- GOST
- HC
- HKDF
- HMAC
- HMAC_DRBG
- HPKE
- Hash_DRBG
- IDEA
- IKE-PRF
- J-PAKE
- MD2
- MD4
- MILENAGE
- MQV
- OPAQUE
- PBES1
- PBES2
- PBKDF1
- PBKDF2
- PBMAC1
- RABBIT
- RC2
- RC4
- RC5
- RC6
- RIPEMD
- RSA-X931
- RSAES-OAEP
- RSAES-PKCS1
- RSASSA-PKCS1
- RSASSA-PSS
- SEED
- SM9
- SNOW3G
- SP800-108
- SP800-56C
- SPAKE2
- SPAKE2PLUS
- SRP
- SSH-KDF
- Salsa20
- Serpent
- SipHash
- Skipjack
- TLS-PRF
- TUAK
- Twofish
- UMAC
- Whirlpool
- X3DH
- Yarrow
- ZUC
- bcrypt
- scrypt
- yescrypt

## Scanner names that cannot be mapped to a legal family

These entries carry `algorithmFamilyNote`: the scanner recognises the name, but the 1.7 enum has no matching family, and mapping to a neighbour would be an approximation.

- BIKE
- CROSS
- Classic-McEliece
- Dilithium
- Double-Ratchet
- Falcon
- FrodoKEM
- HQC
- Keccak
- Kyber
- MAYO
- MQOM
- NTRU
- NTRU-Prime
- NTT
- QR-UOV
- RSA
- SDitH
- SNOVA
- SQIsign
- UOV

## Actionable now

`LMS` and `XMSS` were the only enum members the scanner already emitted with no metadata. Both are now covered; the fixture under `test/fixtures/e6-algorithm-family/` pins them.

`SM9`, `BLS`, and `Ascon` are enum members but have no scanner identifier in this tree. Adding metadata alone would be dead data; they need a detection rule first.
