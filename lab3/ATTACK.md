# Támadások leírása (`lab3`)

## Közös gyengeség
A `KeyServer` nem hitelesíti a `POST /register` kéréseket: bármely kliens felülírhat egy már létező `client_id` bejegyzést. A támadó proxy először lekéri és elmenti mindkét áldozat eredeti `(url, pubkey)` adatait (`GET /lookup/{victim}`), majd csak ezután írja felül őket.

---

## 1. Passzív MITM (`mode: "passive"`)
1. A proxy mindkét áldozat neve alá a **saját URL-jét és saját RSA-2048 nyilvános kulcsát** regisztrálja.
2. `session_id`-nként elmenti a `hello`-ból a kezdeményező (`A`), az `ack`-ból pedig a fogadó (`B`) azonosítóját és a választott (`chosen`) algoritmust.
3. Mindkét `halfsecret` borítékot a saját privát kulcsával visszafejti (`key_A`, `key_B`), kiszámítja a közös kulcsot ($K = \text{SHA-256}(key_A \| key_B)[0:L]$), naplózza mindhármat hexában, majd az eredeti 32 bájtot a címzett valódi nyilvános kulcsával újratitkosítva továbbítja.
4. Minden `msg` borítékot visszafejt és naplóz, majd az eredeti titkosított üzenetet érintetlenül továbbítja.
5. A két kliens észrevétlenül, hiba nélkül befejezi a beszélgetést.

---

## 2. Aktív támadás: CBC bitflipping (`mode: "bitflip"`)
1. A proxy **csak az URL-t** cseréli le a sajátjára, az áldozatok valódi nyilvános kulcsát változatlanul regisztrálja vissza. A `halfsecret` üzeneteket nem tudja visszafejteni, $K$ ismeretlen előtte.
2. A proxy csak a `session_id` első `msg` üzenetét (az utalást) módosítja, és **kizárólag** akkor, ha az `ack`-ban egyeztetett algoritmus `CBC` módú és `blocksize == 16`. Egyéb esetben érintetlenül továbbít és naplózza a kihagyást.

### Matematikai levezetés
CBC visszafejtésnél az első 16 bájtos nyílt blokk:
$$P_1 = D_K(C_1) \oplus IV$$

A 3.5 szerinti utalásüzenet első 16 bájtja:
- `OSSZEG=` (7 bájt) + `<9 számjegy>` (9 bájt) = **16 bájt** (teljes egészében $P_1$-ben).

Ismerve az eredeti ($P_{1,\text{eredeti}} = \text{OSSZEG=} \| a_{\text{orig}}$) és a célblokkot ($P_{1,\text{cél}} = \text{OSSZEG=} \| a_{\text{target}}$), a proxy az elküldött `IV` első 16 bájtját így módosítja:
$$IV' = IV \oplus P_{1,\text{eredeti}} \oplus P_{1,\text{cél}}$$

A fogadó oldalon a visszafejtett első blokk:
$$P_1' = D_K(C_1) \oplus IV' = D_K(C_1) \oplus IV \oplus P_{1,\text{eredeti}} \oplus P_{1,\text{cél}}$$
Mivel $D_K(C_1) \oplus IV = P_1 = P_{1,\text{eredeti}}$, ezek kiejtik egymást:
$$P_1' = P_{1,\text{cél}}$$

Mivel $C_1$ változatlan marad, a további blokkok visszafejtése:
$$P_i' = D_K(C_i) \oplus C_{i-1} = P_i \quad (i \ge 2)$$
így a `TOKEN`, a `MEGJEGYZES` és az `SF` padding sértetlen marad. A fogadó naplójában `UTALAS osszeg=<target_amount> token=<eredeti token>` jelenik meg, a beszélgetés hiba nélkül folytatódik.
