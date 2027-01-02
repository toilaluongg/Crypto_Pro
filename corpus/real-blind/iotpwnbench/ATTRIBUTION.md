# IoTPwnBench shared MAC key (third-party, MIT)

`shared_mac_key.json` records the hardcoded HMAC-SHA256 key and the device-profile list from
IoTPwnBench (https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench),
`meta-iotbench/recipes-vulns/weak-cipher/files/iotbench-weak-cipher.c` (CWE-327). The weak-cipher
module is compiled unchanged into every `iotbench-<device>-cwe327-weak-cipher` image, so all 11
device types share one symmetric MAC key - the condition KN055 flags. IoTPwnBench is a *synthetic*
benchmark (arXiv:2611.15316), used here the same way the project uses CamBench and CryptoAPI-Bench:
an independent, third-party benchmark we did not craft for our own detector. No raw benchmark source
is imported or executed; only the published key constant and device list are recorded.

MIT License, Copyright (c) 2026 Router Dashboard contributors.
