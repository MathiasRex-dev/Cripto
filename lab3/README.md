# Lab 3 — RSA-2048 + tömbtitkosító „PKI”

## Felépítés
- `keyserver.hpp` / `keyserver.cpp`: hitelesítés nélküli telefonkönyv (`POST /register`, `GET /lookup/{client_id}`, `GET /log`, `GET /health`).
- `client.hpp` / `client.cpp`: szekvenciális protokoll, saját RSA-2048-OAEP kulcscsere, szimmetrikus `msg` burkoló (`../lab2/cipher_engine.hpp` másolás nélküli importálása).
- `proxy.hpp` / `proxy.cpp`: támadó proxy `passive` MITM és `bitflip` CBC módokkal.
- `common.hpp` / `common.cpp`: szigorú RFC 4648 base64, UTF-8 validátor, mutexes naplózó, `X-Control-Token` ellenőrzés (`CRYPTO_memcmp`), URL-normalizálás, kulcsszármaztatás, transfer/boríték parserek, HTTP kliens (45 mp timeout).
- `rsa.hpp` / `rsa.cpp`: saját RSA-2048 kulcsgenerálás, Miller-Rabin, CRT és OAEP-SHA256 (MGF1-SHA-256).
- `sha256.hpp` / `sha256.cpp`: saját SHA-256 implementáció.
- `test.cpp`: GTest egység- és helyi integrációs tesztek.

## Fordítás és tesztelés (`fish`)
```fish
cmake -S lab3 -B lab3/build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cmake --build lab3/build -j (nproc)
ctest --test-dir lab3/build --output-on-failure
```
Követelmény: C++23 fordító, `../lab2` elérhetősége, `OpenSSL`, `Boost`, `nlohmann_json`, `GTest`, `cpp-httplib` (`httplib.h`).

## Helyi futtatás (`fish`)
```fish
set -gx CONTROL_TOKEN (openssl rand -hex 16)

env PORT=8080 ./lab3/build/keyserver

env PORT=8081 CLIENT_ID=azim1234-1 \
  PUBLIC_URL=http://127.0.0.1:8081 \
  KEYSERVER_URL=http://127.0.0.1:8080 \
  ./lab3/build/client

env PORT=8082 CLIENT_ID=xyam0321-2 \
  PUBLIC_URL=http://127.0.0.1:8082 \
  KEYSERVER_URL=http://127.0.0.1:8080 \
  ./lab3/build/client

env PORT=8083 PUBLIC_URL=http://127.0.0.1:8083 \
  ./lab3/build/proxy
```

## Környezeti változók
| Változó | Szereplő | Leírás |
| :--- | :--- | :--- |
| `PORT` | mind | Figyelőport (`0.0.0.0` bind) |
| `CONTROL_TOKEN` | mind | `X-Control-Token` (kötelező) |
| `PUBLIC_URL` | kliens, proxy | Saját publikus HTTP(S) URL |
| `KEYSERVER_URL` | kliens | Kezdeti KeyServer URL |
| `CLIENT_ID` | kliens | `^[a-z]{2}(i\|a\|k)m[0-9]{4}-[0-9]+$` |
| `ALGORITHMS` | kliens | Opcionális JSON lista (kötelező: `AES-128/16/CBC/SF`) |

Nincs beégetett URL vagy token a kódban.

## Szimmetrikus kulcshosszak ($K = \text{SHA-256}(key_A \| key_B)[0:L]$)
| Cipher | $L$ (bájt) | Blokk (bájt) |
| :--- | :---: | :---: |
| `AES-128` | 16 | 16 |
| `AES-192` | 24 | 16 |
| `AES-256` | 32 | 16 |
| `DES` | 8 | 8 |
| `3DES` | 24 | 8 |
| `VIGENERE-BIN` (saját) | 32 | 1..255 |

`CBC`, `CFB`, `OFB` és `CTR` módban minden üzenethez új, `blocksize` hosszú véletlen `IV` (`RAND_bytes`) készül (`IV || ciphertext`). `ECB` esetén nincs `IV`. A `lab2` `Base64::decode` osztálya nem használható (nem szigorú).

## RSA-2048 jósági kritériumok (7.5)
- **64 körös Miller-Rabin teszt:** összetett szám átcsúszásának felső korlátja körönként $\le 1/4$, így 64 független bázissal $\le 4^{-64} = 2^{-128}$.
- **Két felső bit rögzítése (`3 << 1022`):** $p, q \ge 3 \cdot 2^{1022}$, ezért $n = p \cdot q \ge 9 \cdot 2^{2044} > 2^{2047}$ és $n < 2^{2048}$. Így $n$ garantáltan pontosan 2048 bites (`n[0] & 0x80 != 0`, vezető `0x00` nélküli 256 bájt).
- **$|p - q| > 2^{512}$ és $p \ne q$:** megakadályozza a Fermat-faktorizációt (közel eső prímek esetén $a^2 - n = b^2$ gyorsan megtalálható) és a triviális $n = p^2$ esetet. A generáló ciklus előjel-biztos különbséggel ismétel, amíg $|p - q| \le 2^{512}$.
- **$\gcd(e, \varphi(n)) = 1$:** mindkét prímre ellenőrizzük $\gcd(e, p - 1) = 1$ és $\gcd(e, q - 1) = 1$ feltételt ($e = 65537$), mert csak ekkor létezik $d \equiv e^{-1} \pmod{\varphi(n)}$ privát exponens.

## Kapcsolódó dokumentumok
- [DEPLOY.md](DEPLOY.md)
- [ATTACK.md](ATTACK.md)
