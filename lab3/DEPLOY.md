# Telepítési útmutató (`lab3`)

## Előfeltételek
- Állapotmegtartó, folyamatosan futó webszolgáltatás (pl. Render, Fly.io, Railway, Koyeb vagy ngrok/Cloudflare Tunnel). Szervermentes függvény (Vercel, Netlify Functions) **nem** megfelelő a memóriabeli állapot és a háttérszálak miatt.
- A build kontextusnak tartalmaznia kell mind a `lab3/`, mind a `lab2/` könyvtárat (mert `lab3/CMakeLists.txt` a `../lab2` útvonalról importálja a `cipher_engine.hpp`-t).
- C++23-kompatibilis fordító (GCC 13+ vagy Clang 17+), CMake 3.20+, OpenSSL 3+, Boost, `nlohmann_json`, `cpp-httplib`, GTest.

## Docker build (repo-gyökér kontextussal)
A `Dockerfile` a repo gyökeréből építve eléri a `lab2/` és `lab3/` könyvtárakat:

```dockerfile
FROM ubuntu:24.04 AS build
RUN apt-get update && apt-get install -y \
    cmake g++ libssl-dev libboost-dev \
    nlohmann-json3-dev libgtest-dev libcpp-httplib-dev
WORKDIR /src
COPY lab2 ./lab2
COPY lab3 ./lab3
RUN cmake -S lab3 -B lab3/build -DCMAKE_BUILD_TYPE=Release \
    && cmake --build lab3/build -j$(nproc)

FROM ubuntu:24.04
RUN apt-get update && apt-get install -y \
    libssl3 ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/lab3/build/keyserver /usr/local/bin/
COPY --from=build /src/lab3/build/client /usr/local/bin/
COPY --from=build /src/lab3/build/proxy /usr/local/bin/
ARG SERVICE=keyserver
ENV SERVICE_BIN=${SERVICE}
CMD sh -c "exec /usr/local/bin/${SERVICE_BIN}"
```

## Szolgáltatások és környezeti változók
Minden példány `0.0.0.0:$PORT` címen figyel, és token nélküli `GET /health` végpontot ad (`200 {"status":"ok"}`).

- **KeyServer** (`SERVICE=keyserver`): `PORT`, `CONTROL_TOKEN`
- **Client 1 / 2** (`SERVICE=client`): `PORT`, `CONTROL_TOKEN`, `CLIENT_ID`, `PUBLIC_URL`, `KEYSERVER_URL`, opcionálisan `ALGORITHMS`
- **Proxy** (`SERVICE=proxy`): `PORT`, `CONTROL_TOKEN`, `PUBLIC_URL`

## Üzemeltetés
- A repó nem tartalmaz beégetett URL-t vagy tokent; a 4 publikus HTTPS URL-t és a `CONTROL_TOKEN`-t a hosztoló platform titkos környezeti változóiból kell megadni.
- Ingyenes csomagokon labor előtt ébreszd fel mind a 4 példányt `GET /health` hívással; a kliensek és a proxy 45 mp HTTP időtúllépéssel dolgoznak.
- `KeyServer` újraindulásakor a memóriabeli regisztráció elvész, ekkor `POST /control/configure` hívással vagy újraindítással kell újraregisztrálni a klienseket.
