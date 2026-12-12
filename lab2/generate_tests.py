import os
import base64
import subprocess
import json

ciphers = [
    ("VIGENERE-BIN", 16, base64.b64encode(b"0123456789abcdef").decode(), base64.b64encode(b"0123456789abcdef").decode()),
    ("AES-128", 16, base64.b64encode(b"0123456789abcdef").decode(), base64.b64encode(b"0123456789abcdef").decode()),
    ("AES-192", 16, base64.b64encode(b"0123456789abcdef01234567").decode(), base64.b64encode(b"0123456789abcdef").decode()),
    ("AES-256", 16, base64.b64encode(b"0123456789abcdef0123456789abcdef").decode(), base64.b64encode(b"0123456789abcdef").decode()),
    ("DES", 8, base64.b64encode(b"01234567").decode(), base64.b64encode(b"01234567").decode()),
    ("3DES", 8, base64.b64encode(b"0123456789abcdef01234567").decode(), base64.b64encode(b"01234567").decode()),
]

modes = ["ECB", "CBC", "CFB", "OFB", "CTR"]
paddings = ["ZERO", "DES", "SF"]

os.makedirs("test_data", exist_ok=True)

idx = 1
for cipher, bs, key_b64, iv_b64 in ciphers:
    for mode in modes:
        for padding in paddings:
            in_file = f"test_data/test_in{idx}"
            cfg_file = f"test_data/test_config{idx}.json"
            exp_file = f"test_data/exp{idx}"

            input_data = b"Hello crypto test!" if bs == 16 else b"Hello test!"
            with open(in_file, "wb") as f:
                f.write(input_data)

            cfg = {
                "blocksize": bs,
                "cipher": cipher,
                "key": key_b64,
                "mode": mode,
                "padding": padding
            }
            if mode != "ECB":
                cfg["iv"] = iv_b64

            with open(cfg_file, "w") as f:
                json.dump(cfg, f, indent=2)

            subprocess.run(["./cipher_cli", "encrypt", cfg_file, in_file, exp_file], check=True)

            idx += 1

print(f"Generated {idx - 1} test cases successfully.")
