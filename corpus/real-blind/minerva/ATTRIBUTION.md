# Minerva timing datasets (third-party, MIT)

`time_athena.csv` and `time_gcrypt.csv` are from the Minerva artifact repository
(https://github.com/crocs-muni/minerva, `data/`), accompanying "Minerva: The curse of ECDSA nonces"
(Jancar et al., CHES 2020). Each line is `time_ns,leading_zero_bits` for one real ECDSA signature
(secp256r1) measured from a leaking implementation (Athena IDProtect smartcard; libgcrypt). 50 000
signatures each. Used here as a blind real-data check for the KN007 nonce-bias rule.

MIT License, Copyright (c) 2019-2021 Jan Jancar. The leak these datasets exhibit is a *timing*
side-channel; the nonce VALUES are uniform (mean leading-zero bits ≈ 1.0, the unbiased expectation),
which is exactly why the value-distribution bias test must stay silent on them.
