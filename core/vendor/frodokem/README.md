# FrodoKEM

Reference implementation of FrodoKEM by its authors, from
https://github.com/microsoft/PQCrypto-LWEKE at commit
e1edeb3af1fae0d5727683bd2f5465280ec2437a, MIT licence (see `LICENSE`).

Only the files needed for FrodoKEM-1344 with AES matrix generation are kept,
unmodified. AES and the random source are supplied by the Rust side
(`src/frodo.rs`) through the declarations in `common/aes/aes.h` and
`common/random/random.h`.
