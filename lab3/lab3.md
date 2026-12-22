# RSA + tömbtitkosító „PKI" — Kibővített Laborleírás

**Határidő:** Dec 16, 23:59  
**Pontszám:** 10 (+3 pluszpont)  
**Beadás:** Canvas szövegdobozban (a 4 publikus URL és a `CONTROL_TOKEN`), valamint Git repóban (`lab3/` könyvtár).

---

## Áttekintés és célkitűzés

Ebben a laborban egy **RSA-2048-ra** és a **2. laborban megírt tömbtitkosítókra** épülő, titkosított üzenetküldő rendszert építetek, majd meg is támadjátok. A rendszer szándékosan naiv: a nyilvános kulcsokat egy hitelesítés nélküli „telefonkönyv" (`KeyServer`) osztja ki, így nincs valódi PKI. A labor második felében kihasználjátok ezeket a gyengeségeket, a 4. laborban pedig digitális aláírással, CA-val és MAC-kel kijavítjátok őket.

* **Egyéni munka:** Mindenki minden szereplőt maga implementál: a `KeyServer`-t, a `Kliens`-t és a `Támadó proxy`-t.
* **Ráépül a 2. laborra:** A szimmetrikus titkosításhoz a 2. laborban megírt tömbtitkosító modult kell használni (importálni, nem másolni).
* **Közös specifikáció:** A laboron más hallgatók szolgáltatásaival kell együttműködnie a programotoknak, ezért az alábbi formátumtól nem lehet eltérni. Ami ebben a leírásban **kötelező (MUST)**, annak pontosan így kell működnie.
* **Forráskód:** A 2. laborban használt Git repóba, egy külön `lab3/` könyvtárba kerül.

---

## 1. Szereplők és architektúra

A rendszer három, egymástól független webszolgáltatásból áll, amelyek HTTP-n, JSON üzenetekkel kommunikálnak. Mindhármat publikus, az internetről elérhető címre kell telepíteni (lásd 4. fejezet).

| Szereplő | Feladata | Végpontjai |
| :--- | :--- | :--- |
| **KeyServer** | Nyilvános „telefonkönyv": `client_id` $\rightarrow$ `(URL, RSA nyilvános kulcs)`. Nem titkosít, nem hitelesít. | `POST /register`<br>`GET /lookup/{client_id}`<br>`GET /log` |
| **Kliens** | RSA kulcspárt generál, regisztrál, kulcsot cserél egy másik klienssel, majd titkosítva üzen neki. | `POST /inbox`<br>`POST /control/configure`<br>`POST /control/start`<br>`GET /log` |
| **Támadó proxy** | Az áldozatok neve alatt a saját URL-jét regisztrálja, így a két kliens közötti forgalom rajta halad át. | `POST /inbox`<br>`POST /control/attack`<br>`GET /log` |

* **Kliens azonosító (`client_id`):** Az egész évfolyamon egyedi: `<student_id>-<sorszám>`, pl. `azim1234-1`, `azim1234-2`. Formátuma: `^[a-z]{2}(i|a|k)m[0-9]{4}-[0-9]+$`.
* **Egy kódbázis, több példány:** Ugyanaz a kliensprogram fut két példányban, eltérő `client_id`-val és URL-lel. Mindkettőt telepíteni kell.
* **Peer-to-peer üzenetküldés:** A kliensek közvetlenül egymásnak küldenek üzenetet, nem a `KeyServer`-en keresztül. A partner URL-jét a `KeyServer`-től kérdezik le.
* **Titkosítási réteg:** A `KeyServer` felé menő forgalom nem titkosított, hiszen csak nyilvános adatot tárol. A kliensek közötti kommunikáció titkosítását ti valósítjátok meg, a HTTP(S) réteg ehhez nem számít bele.

---

## 2. Közös protokoll (kötelező)

Minden üzenet HTTP `POST`/`GET`, a törzs UTF-8 JSON (`Content-Type: application/json`). Minden bináris mező standard base64 (RFC 4648, `=` kitöltéssel). Ismeretlen mezőt figyelmen kívül kell hagyni, hibás kérésre `400`-as válasz jár.

### 2.1 KeyServer

**`POST /register` — regisztráció vagy frissítés:**
```json
{
  "client_id": "azim1234-1",
  "url": "[https://azim1234-1.onrender.com](https://azim1234-1.onrender.com)",
  "pubkey": { "n": "<base64>", "e": "AQAB" }
}
```
* Az `n` és `e` előjel nélküli, big-endian bájtsorozat, vezető nullák nélkül, base64-ben. Az `e` mindig `65537` (`AQAB`).
* **Válasz:** `200 {"status": "ok"}`
* Ha a `client_id` már létezik, az új adatok felülírják a régieket, bárki kéri is. **Ez szándékos gyengeség, nem szabad kijavítani.**

**`GET /lookup/{client_id}`:**
* **Válasz:** `200` ugyanazzal a JSON-nel, mint a regisztráció, vagy `404 {"error": "not found"}`.

### 2.2 Kliens: a boríték

A kliensek egyetlen végponton, a `POST /inbox`-on kapják az üzeneteket, mindig ebben a borítékban:
```json
{
  "type": "hello",
  "from": "azim1234-1",
  "to": "xyam0321-2",
  "session_id": "9f86d081884c7d65",
  "payload": "<base64>"
}
```
* A `/inbox` azonnal `202 {"status": "accepted"}`-del válaszol, a válaszüzenetet külön `POST`-ként küldi vissza a partner `/inbox`-ára. A válasz soha nem a HTTP-válaszban érkezik.
* A partner URL-jét és kulcsát a kliens minden új session elején lekéri a `KeyServer`-től (a kezdeményező a `hello` előtt, a fogadó a `hello` megérkezésekor). A lekérdezett adatot a session végéig használja, később nem kéri le újra.
* A `session_id` 8 véletlen bájt hexa alakban (16 kisbetűs/nagybetűs hexadecimális karakter), a kezdeményező választja.
* **Tipp:** Ha a szerver egyszálú, és a választ még a beérkező kérés kiszolgálása közben küldi el, holtpont alakulhat ki. A feldolgozást tegyétek háttérszálra vagy aszinkron feladatba.

### 2.3 Üzenettípusok

| `type` | Irány | A `payload` tartalma |
| :--- | :--- | :--- |
| `hello` | kezdeményező $\rightarrow$ fogadó | `base64(JSON)`: `{"algorithms": [ ... ]}`, a kezdeményező által támogatott algoritmusok preferencia szerinti sorrendben |
| `ack` | fogadó $\rightarrow$ kezdeményező | `base64(JSON)`: `{"algorithms": [...], "chosen": { ... }}`, a fogadó listája és a választott algoritmus (`null`, ha nincs közös) |
| `halfsecret` | mindkét irányban, előbb a kezdeményező | `base64(RSA-OAEP(címzett nyilvános kulcsa, 32 véletlen bájt))` |
| `msg` | mindkét irányban | `base64(IV \|\| titkosított szöveg)`, lásd 3.4 |
| `bye` | bármelyik fél | üres sztring (`""`); a session lezárul |

> **Megjegyzés:** A `hello` és az `ack` nyílt szöveg (csak base64, nem titkosított). Ennek gyakorlati oka is van: az RSA-2048-OAEP-SHA256 legfeljebb 190 bájtot tud egyben titkosítani, egy hosszabb algoritmuslista ebbe nem fér bele.

### 2.4 A kommunikáció menete

1. Induláskor és minden konfigurálás (`POST /control/configure`) után a kliens RSA-2048 kulcspárt generál, és regisztrál a `KeyServer`-nél. Máskor nem regisztrál újra.
2. A kezdeményező („A") lekéri a fogadó („B") adatait, és `hello`-t küld.
3. B lekéri A adatait, kiválasztja az algoritmust, és `ack`-ot küld. *(Ha `chosen` értéke `null`, A `bye`-jal azonnal lezárja a sessiont.)*
4. A `halfsecret`-et küld ($key_A$), B erre a saját `halfsecret`-jével ($key_B$) válaszol.
5. Mindketten kiszámítják a közös kulcsot (3.3).
6. A elküldi az opcionális utalásüzenetet (3.5), majd legalább két, egyenként legalább 256 karakteres `msg`-et. B minden kapott `msg`-re egy saját, legalább 256 karakteres `msg`-gel válaszol.
7. A `bye`-jal lezárja a sessiont.

```
A (kezdeményező)                  KeyServer                    B (fogadó)
      |--- register(A, URL, pk_A) --->|                            |
      |                               |<-- register(B, URL, pk_B) -|
      |--- lookup(B) -> URL, pk_B --->|                            |
      |------------------ hello: algoritmuslista (nyílt) --------->|
      |                               |<-- lookup(A) -> URL, pk_A -|
      |<----------------- ack: saját lista + chosen (nyílt) -------|
      |------------------ halfsecret: RSA-OAEP(pk_B, key_A) ------>|
      |<----------------- halfsecret: RSA-OAEP(pk_A, key_B) -------|
      |                                                            |
      |          [ Mindkét fél: K = SHA-256(key_A || key_B)[0:L] ] |
      |                                                            |
      |================== msg: utalás, majd min. 2x256 kar. ======>|
      |<================= msg: válasz minden üzenetre (min. 256) ==|
      |------------------ bye ------------------------------------>|
```

> **Implementációs pontosítások az interoperabilitáshoz:**
> * **Szekvenciális ütemezés:** A kezdeményező (A) mindig várja meg B válaszát az előző lépésre, mielőtt továbbhalad (azaz: `ack` megérkezése $\rightarrow$ `halfsecret` küldése; B `halfsecret`-jének megérkezése $\rightarrow$ utalás `msg` küldése $\rightarrow$ B válasza $\rightarrow$ 1. szöveges `msg` $\rightarrow$ B válasza $\rightarrow$ 2. szöveges `msg` $\rightarrow$ B válasza $\rightarrow$ `bye`). Így elkerülhető a versenyhelyzet (race condition), amikor egy `msg` előbb ér be, mint ahogy a fogadó kiszámolta a közös kulcsot, vagy a `bye` előbb zárja le a sessiont, mint ahogy B válasza megérkezne.
> * **`bye` kezelése:** Fogadáskor a `bye` üzenet `payload`-ját üres sztringként (`""`) kell elfogadni, a session állapotát pedig lezártra állítani (további `msg`-ekre már nem válaszol).

### 2.5 Vezérlő és napló végpontok

A laboron az oktató ezekkel indítja és ellenőrzi a futtatásokat, ezért ezek is kötelezők.

* **`POST /control/configure` (kliens):** Beállítja a használt `KeyServer`-t és az algoritmuslistát, majd a kliens új kulcspárt generál, és regisztrál az új `KeyServer`-nél.  
  Törzse: `{"keyserver": "https://...", "algorithms": [ ... ]}`, ahol az `algorithms` elhagyható *(ha elhagyják, a kliens tartsa meg a korábban beállított algoritmuslistáját)*. A környezeti változók csak az induláskori alapértékeket adják.
* **`POST /control/start` (kliens):** Elindít egy sessiont.  
  Törzse: `{"peer": "xyam0321-2", "transfer": {"amount": "000000100", "token": "<16 hexa>"}}`, ahol a `transfer` elhagyható.
* **`GET /log` (mindhárom szereplő):** A napló eddigi sorai `text/plain` formában, időrendben.
* **Autentikáció:** A `/control/*` és a `/log` végpontok csak helyes `X-Control-Token` fejléccel hívhatók, enélkül `401`-et adnak. A token értékét a `CONTROL_TOKEN` környezeti változóból olvassátok, és a leadott URL-ekkel együtt adjátok meg az oktatónak.

---

## 3. Kriptográfiai paraméterek (kötelező)

### 3.1 RSA
* **Kulcsméret és exponens:** RSA-2048, $e = 65537$, a kulcspárt a kliens minden induláskor (és `/control/configure` híváskor) újragenerálja.
* **Kitöltés:** `RSA-OAEP`, `SHA-256` hash, `MGF1-SHA-256`, üres címke (`label = b""`). Ezek bármelyik eltérése esetén a másik hallgató kliense nem tudja visszafejteni az üzenetet.
* **Kimenet hossza:** A titkosított `halfsecret` pontosan 256 bájt (big-endian, vezető nullákkal kiegészítve), majd ez kerül base64 kódolásra.

### 3.2 Algoritmusleírás és egyeztetés
Egy algoritmust a 2. labor konfigurációs objektuma ír le, a `key` és az `iv` mezők nélkül:
```json
{ "cipher": "AES-128", "blocksize": 16, "mode": "CBC", "padding": "SF" }
```
* Két leírás akkor egyezik, ha mind a négy mező (`cipher`, `blocksize`, `mode`, `padding`) megegyezik.
* Minden kliens listájában kötelezően szerepel a fenti `AES-128` / `16` / `CBC` / `SF` leírás, így bármely két hallgató kliense tud egymással beszélni.
* A lista és annak sorrendje konfigurálható legyen (környezeti változó vagy konfigurációs állomány), mert a laboron az oktató adhatja meg.
* **Választási szabály:** A fogadó a kezdeményező listájának első olyan elemét választja, amely az ő listájában is szerepel. A kezdeményező ellenőrzi, hogy a `chosen` megfelel-e ennek a szabálynak; ha nem (vagy ha `chosen == null`), `bye`-jal kilép.

### 3.3 A közös kulcs
A két fél 32-32 véletlen bájtot küld egymásnak ($key_A$ a kezdeményezőé, $key_B$ a fogadóé). A közös kulcs:
$$K = \text{SHA-256}(key_A \,\Vert{}\, key_B)[0:L]$$
* $L$ a választott algoritmus kulcshossza bájtban: `AES-128` $\rightarrow 16$, `AES-192` $\rightarrow 24$, `AES-256` $\rightarrow 32$, `DES` $\rightarrow 8$, `3DES` $\rightarrow 24$. Saját algoritmusnál (`VIGENERE-BIN`, `CUSTOM`) ti határozzátok meg, legfeljebb 32 bájt, és a `README.md`-ben le kell írni.
* **Tesztvektor:** `key_A = 00 01 02 ... 1f`, `key_B = 20 21 22 ... 3f` esetén az SHA-256 kimenet:  
  `fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108`  
  Az `AES-128` kulcs pedig:  
  `fdeab9acf3710362bd2658cdc9a29e8f`  
  Ezt unit tesztben ellenőrizzétek.
* Ez szándékosan egyszerű megoldás. A 4. laborban HKDF váltja fel.

### 3.4 A titkosított üzenet (`msg`)
* A titkosítás a 2. laborban megírt modullal történik, a nyílt szöveg UTF-8.
* `CBC`, `CFB`, `OFB` és `CTR` módban minden üzenethez új, véletlen `IV` jár, amelynek hossza a blokkméret (`blocksize`). A payload: `base64(IV || titkosított szöveg)`. `ECB` módban nincs `IV`.
* `CTR` módban az `IV` a kezdő számlálóblokk: big-endian egész, blokkonként eggyel nő, a blokkméretnek megfelelő modulussal ($2^{8 \cdot \text{blocksize}}$).
* Az `SF` kitöltés $n$ darab $n$ értékű bájt. Ha a szöveg hossza már a blokkméret többszöröse, egy teljes kitöltő blokk kerül a végére. A kitöltést minden módban alkalmazni kell.

### 3.5 Az utalásüzenet
Ha a `POST /control/start` hívás tartalmaz `transfer` mezőt, a kezdeményező a kulcscsere után első `msg`-ként ezt a szöveget küldi:
```text
OSSZEG=000000100; TOKEN=3f9a1c0b7d2e4a65; MEGJEGYZES=<tetszőleges szöveg>
```
* Az `OSSZEG` pontosan 9 számjegy, elöl nullákkal kiegészítve. A `TOKEN` 16 hexa karakter, az oktatótól kapjátok.
* A fogadó értelmezi az üzenetet, és ebben a formában naplózza:  
  `UTALAS osszeg=000000100 token=3f9a1c0b7d2e4a65`  
  Az összeget nem ellenőrzi, csak naplózza. A támadás sikere ebből a naplósorból derül ki.

---

## 4. Deploy-olás (kitelepítés)

A laboron nem feltételezhetünk közös helyi hálózatot (van, aki mobilinternetről csatlakozik), ezért mind a négy példánynak (`KeyServer`, két kliens, támadó proxy) saját, az internetről elérhető HTTPS címen kell futnia. A megfelelő szolgáltatás megtalálása és beállítása a feladat része.

* **Ami működik:** Folyamatosan futó webszolgáltatást adó platformok (pl. Render, Fly.io, Railway, Koyeb), vagy saját gép egy alagút mögött (pl. ngrok, Cloudflare Tunnel).
* **Ami nem működik:** Szervermentes függvények (pl. Vercel, Netlify Functions). Ezek nem tartanak meg állapotot a kérések között, és a válasz elküldése után nem futtatnak háttérmunkát, a protokoll pedig mindkettőt igényli.
* **Alvó szolgáltatások:** Az ingyenes csomagok gyakran elaltatják az inaktív szolgáltatást, és az első kérés lassan érkezik. A labor előtt „ébresszétek fel" a példányokat, és a kliens a HTTP-hívásoknál használjon bőkezű időtúllépést (pl. 30–60 mp).
* **Állapot:** A `KeyServer` tarthatja memóriában az adatokat. Ha újraindul, a kliensek regisztrációja elvész, ilyenkor a klienseket is újra kell indítani (vagy meghívni a `/control/configure`-t).
* **Konfiguráció környezeti változókból, legalább:**
  * `CLIENT_ID` (klienseknél)
  * `PUBLIC_URL` (saját publikus URL, regisztrációhoz)
  * `KEYSERVER_URL`
  * `CONTROL_TOKEN`
  * `ALGORITHMS` (JSON tömbként, pl. `'[{"cipher":"AES-128","blocksize":16,"mode":"CBC","padding":"SF"}]'`)
  * `PORT` (hosztolási platformról érkező figyelőport, `0.0.0.0` binddel és lokális alapértelmezéssel)
  * *A kódban nem lehet beégetett cím!*
* **Leadás:** A határidőig a négy URL-t és a `CONTROL_TOKEN`-t a Canvasban kell leadni. A repóban a `lab3/DEPLOY.md` írja le, hova és hogyan telepítettetek.

---

## 5. Támadások

A támadó proxy a `KeyServer` gyengeségét használja ki: bárki bármelyik `client_id` alá regisztrálhat. Ha a proxy a saját URL-jét regisztrálja az áldozatok neve alá, a kliensek egymásnak szánt üzenetei hozzá érkeznek. A támadást az oktató indítja el a proxy vezérlő végpontján, miután a kliensek már regisztráltak, de még nem kezdtek beszélgetni.

**`POST /control/attack` (támadó proxy, `X-Control-Token`-nel):**

Passzív mód:
```json
{
  "keyserver": "https://...",
  "victims": ["azim1234-1", "xyam0321-2"],
  "mode": "passive"
}
```

Aktív (bitflip) mód:
```json
{
  "keyserver": "https://...",
  "victims": ["azim1234-1", "xyam0321-2"],
  "mode": "bitflip",
  "original_amount": "000000100",
  "target_amount": "000900100"
}
```

### 5.1 Első lépcső: passzív MITM (`passive`)
* A proxy lekéri mindkét áldozat eredeti adatait (`GET /lookup/{victim}`), elmenti az eredeti URL-eket és nyilvános kulcsokat, majd a **saját URL-jét és a saját RSA nyilvános kulcsát** regisztrálja mindkét áldozat neve alá.
* Amikor egy üzenet érkezik a proxy `/inbox` végpontjára, a boríték `to` mezője alapján továbbítja a címzett eredeti URL-jére (ha a `to` nem ismert áldozat, `400`/`404`-et ad).
* A `halfsecret` üzeneteket a proxy a saját privát kulcsával visszafejti (így megkapja $key_A$-t és $key_B$-t), majd újratitkosítja a címzett eredeti nyilvános kulcsával, és úgy továbbítja.
* **Cél:** A proxy naplójában megjelenik $key_A$, $key_B$, a közös kulcs ($K$) és mindkét irány összes `msg`-ének visszafejtett szövege.
* **Feltétel:** A két kliens hiba nélkül végigviszi a beszélgetést, és a naplójukban semmi nem utal a támadásra.
* *Gondolkodnivaló:* Mi történik, ha a proxy csak az egyik áldozat bejegyzését írja felül? (Csak az egyik irányú forgalmat látná, a válaszok közvetlenül mennének.) És mikor kell lekérnie az áldozatok valódi adatait? (Még mielőtt felülírná őket a `KeyServer`-en!)

### 5.2 Második lépcső: aktív támadás CBC bitflippinggel (`bitflip`)
* A proxy lekéri az áldozatok eredeti adatait, és **csak az URL-t cseréli le** a sajátjára, az áldozatok **valódi nyilvános kulcsát** regisztrálja vissza. Így a kulcscserét nem tudja visszafejteni, a közös kulcsot nem ismeri, csak a titkosított forgalmat látja és továbbítja.
* Az oktató úgy állítja be a klienseket, hogy az egyeztetett algoritmus az `AES-128` / `CBC` / `SF` legyen.
* A támadó ismeri az utalásüzenet formátumát (3.5) és az eredeti összeget (`original_amount`, ismert nyílt szövegű helyzet), de a tokent nem.
* **Cél:** A fogadó naplójában `UTALAS osszeg=<target_amount> token=<az eredeti token>` sor jelenik meg, és a beszélgetés ezután is hiba nélkül folytatódik.
* **Matematikai háttér (`lab3/ATTACK.md`-hez):**
  * CBC visszafejtésnél az első 16 bájtos nyílt blokk: $P_1 = D_K(C_1) \oplus IV$.
  * Az utalásüzenet eleje pontosan 16 bájt: `OSSZEG=` (7 bájt) + `<9 számjegyű összeg>` (9 bájt) = **16 bájt** (teljes egészében a $P_1$ blokkban van!).
  * Ha a proxy az `IV` első 16 bájtját módosítja a következőképpen:
    $$IV' = IV \oplus P_{1,\text{eredeti}} \oplus P_{1,\text{cél}}$$
    akkor a fogadó által visszafejtett első blokk pontosan $P_{1,\text{cél}}$ lesz (`OSSZEG=<target_amount>`), miközben a $C_1$ blokk változatlan marad, így a következő blokkok ($P_2, P_3, \dots$, ahol a `TOKEN` és a padding található) **sértetlenek maradnak**, és a beszélgetés hiba nélkül folytatódik.
  * *Megjegyzés:* A proxy csak az első `msg` üzenetet (az utalást) módosítsa az adott `session_id`-n belül, a többi üzenetet érintetlenül továbbítja.

### 5.3 Szabályok
* Csak a laboron kisorsolt célpontokat szabad támadni, más hallgatók szolgáltatásait és a tárhelyszolgáltatót nem.
* Nem pontozott, de érdemes végiggondolni a 4. laborra: a `hello` és az `ack` nyílt szöveg. Mit tehetne a proxy az algoritmuslistákkal? *(Downgrade támadás: gyenge algoritmus kikényszerítése.)*

---

## 6. A labor menete

A laboron az oktató véletlenszerűen állítja össze a szereplőket a leadott szolgáltatásokból, így a programotoknak mások programjaival kell együttműködnie.

1. **A határidőig:** A négy URL és a `CONTROL_TOKEN` leadva a Canvasban, a szolgáltatások a labor idejére felébresztve.
2. **Sorsolás:** Minden futtatáshoz az oktató kisorsol egy `KeyServer`-t, két klienst és egy támadó proxyt, mindegyiket lehetőleg más hallgatótól.
3. **Beállítás:** A kliensek a `/control/configure` hívással a kisorsolt `KeyServer`-re kerülnek.
4. **Három futtatás ugyanazokkal a szereplőkkel:**
   1. normál beszélgetés támadás nélkül (interoperabilitás),
   2. passzív MITM (`passive`),
   3. bitflipping (`bitflip`), az oktatótól kapott összeggel és tokennel.
5. **Ellenőrzés:** Az oktató a `/log` végpontokból ellenőrzi az eredményt. Mindenki a saját szereplőjének viselkedéséért kap pontot. Ha egy futtatás egy másik hallgató hibája miatt bukik el, új sorsolással megismételjük.
6. **Rövid szóbeli kérdések:** A saját kódotokat és naplósorotokat el kell tudnotok magyarázni. Ha egy részt nem tudtok megmagyarázni, arra nem jár pont.

> Ha a saját szolgáltatásotok a laboron nem érhető el, az interoperabilitásért és a támadásokért járó pontok nem adhatók meg.

---

## 7. Egyéb követelmények

### 7.1 Naplózás
* Mindhárom szereplő naplózza a tevékenységét a képernyőre (`stdout`) és a `GET /log` végpontra: kulcsgenerálás, regisztráció, lekérdezés, minden elküldött és fogadott boríték, az egyeztetett algoritmus, a közös kulcs, valamint a titkosítás előtti és utáni szöveg (plusz fogadó oldalon az utalás naplósora).
* **Soronkénti formátum:** `időbélyeg | szereplő_azonosító | session_id | esemény` (a `session_id` lehet `-` globális eseményeknél, pl. indulás/regisztráció).
* Ebben a laborban a kulcsokat is naplózni kell (hexa formában), hogy a folyamat követhető legyen. Valós rendszerben ez súlyos hiba lenne.

### 7.2 Tesztek
Valamilyen szabványos tesztkeretrendszerrel (`pytest`, `JUnit`, `gtest`, `cargo test` stb.), legalább:
* **KeyServer:** regisztráció, lekérdezés, felülírás, `404` ismeretlen azonosítóra, `400` hibás kérésre.
* **Kliens:** RSA-OAEP oda-vissza, a 3.3 tesztvektora, az algoritmusválasztási szabály (közös elem van, illetve nincs), a boríték és az utalásüzenet értelmezése.
* **Integrációs teszt:** egy `KeyServer` és két kliens helyben elindítva végigviszi a teljes beszélgetést (illetve opcionálisan a proxy tesztelése is).

### 7.3 CI/CD
* A 2. laborhoz hasonlóan a repóban legyen pipeline (pl. GitHub Actions), amely minden push után buildel, és lefuttatja az összes tesztet.
* Ajánlott, hogy sikeres tesztek után a pipeline automatikusan deployolja is a szolgáltatásokat. A titkokat (tokenek, API-kulcsok) a CI titoktárában tároljátok, ne a repóban.

### 7.4 Repó és dokumentáció
* Minden a `lab3/` könyvtárba kerül, a 2. laboros modult importáljátok, ne másoljátok.
* `lab3/README.md`: a felépítés, a futtatás helyben, a konfigurációs változók, a saját algoritmusok kulcshossza.
* `lab3/DEPLOY.md`: hova és hogyan telepítettetek.
* `lab3/ATTACK.md`: a két támadás leírása, a bitflipping levezetésével.

### 7.5 Pluszpont: saját RSA (+2 pont)
* Saját RSA-2048 kulcsgenerálás, titkosítás és visszafejtés, valamint saját OAEP. A hash-függvény (`SHA-256`) jöhet könyvtárból.
* A prímgeneráláshoz meg kell írni a Miller-Rabin-tesztet, és ellenőrizni kell a „jósági" kritériumokat (pl. $p \ne q$, $|p - q|$ elég nagy, $n$ pontosan 2048 bites, $\gcd(e, \varphi(n)) = 1$). A `README.md`-ben indokolni kell, melyiket miért.
* Kompatibilisnek kell lennie a könyvtári implementációkkal. Ezt unit teszt bizonyítsa: amit a saját kód titkosít, azt egy szabványos könyvtár visszafejti, és fordítva.

### 7.6 Pluszpont: grafikus felület a klienshez (+1 pont)
* A kliensnek legyen grafikus felülete, legegyszerűbben a kliens saját webszolgáltatása által kiszolgált weboldal (pl. `GET /`). Asztali alkalmazás is elfogadható.
* **Chatablak:** Egy partner `client_id`-jának megadásával session indítható, a felhasználó által begépelt üzenetek titkosítva mennek ki, a beérkező üzenetek visszafejtve jelennek meg, időrendben.
* **Utalás űrlap:** Összeg és token megadásával elküldi a 3.5 szerinti utalásüzenetet. A fogadó oldalon a beérkezett utalás külön, jól látható módon jelenik meg.
* A felület is csak a `CONTROL_TOKEN` ismeretében használható, hiszen nyilvános címen fut.
* A felület nem helyettesíti a `/control/*` végpontokat: a laboron az automatikus futtatásoknak továbbra is működniük kell.

---

## 8. Pontozás ($10 + 3$ pont)

| Rész | Pont | Mi alapján |
| :--- | :---: | :--- |
| `KeyServer` implementálása és külön tesztelése | **2** | 2.1, 7.2, a laboron mások klienseivel |
| Kliens: teljes protokoll, RSA-OAEP, naplózás | **2,5** | 2.2–3.5, 7.1 |
| Deployolás publikus címre | **1** | 4., `DEPLOY.md` |
| Interoperabilitás a kisorsolt társakkal | **1** | 6., első futtatás |
| Passzív MITM | **1** | 5.1, a proxy naplója |
| Aktív támadás (CBC bitflipping) | **1,5** | 5.2, a fogadó naplója és `ATTACK.md` |
| CI/CD pipeline tesztekkel | **0,5** | 7.3 |
| Kódminőség, modularizáció, dokumentáció | **0,5** | 7.4 |
| *Pluszpont:* saját RSA-2048 (Miller-Rabin, jósági kritériumok, OAEP) | **+2** | 7.5 |
| *Pluszpont:* grafikus felület (chatablak, utalás űrlap) | **+1** | 7.6, bemutatás a laboron |

> A hiányzó dokumentáció vagy a nem magyarázható kód pontlevonással járhat (6. fejezet, 6. pont).

---

## 9. Implementációs pontosítások

Az eredeti specifikációban nem részletezett peremfeltételek és belső konvenciók egységesítése:

### 9.1 Vezérlő végpontok válaszai és hitelesítés
* **`POST /control/configure`:** siker esetén `200 {"status": "ok"}`, hibás bemenetre `400 {"error": "..."}`, elérhetetlen `KeyServer` esetén `502 {"error": "..."}` (ilyenkor a korábbi konfiguráció és kulcspár megmarad).
* **`POST /control/start`:** siker esetén `202 {"status": "started", "session_id": "..."}`, hibás bemenetre `400 {"error": "..."}`, elérhetetlen `KeyServer` esetén `502 {"error": "..."}`.
* **`POST /control/attack`:** siker esetén `200 {"status": "ok"}`, hibás bemenetre `400 {"error": "..."}`, elérhetetlen `KeyServer` vagy hiányzó áldozat esetén `502 {"error": "..."}` (vagy `404`).
* **`X-Control-Token`:** hiányzó vagy hibás token esetén minden `/control/*` és `/log` végpont `401 {"error": "unauthorized"}` választ ad.

### 9.2 Validáció és hibakezelés
* **`KeyServer` (`POST /register`):** ellenőrizni kell a `client_id` regexet (`^[a-z]{2}(i|a|k)m[0-9]{4}-[0-9]+$`), a `http://` vagy `https://` kezdetű URL-t, a `pubkey.e == "AQAB"` értéket, valamint azt, hogy a `pubkey.n` érvényes, kanonikus RFC 4648 base64 (sortörés és szóköz nélkül, `=` kitöltéssel, nulla felesleges záró bitekkel), amely pontosan **256 bájtra** dekódolódik és a legfelső bitje `1` (`n[0] & 0x80 != 0`, tehát vezető `0x00` nélküli RSA-2048 modulus); hiányzó vagy hibás mezőre `400` jár.
* **URL-normalizálás:** minden kimenő HTTP-hívás előtt a kliens és a proxy távolítsa el a partner/KeyServer URL végéről az esetleges záró `/`-t, hogy ne keletkezzen `//inbox` vagy `//lookup/...` útvonal.
* **Kliens (`POST /control/configure`):** ha az `algorithms` mező meg van adva, tartalmaznia kell a kötelező `{"cipher": "AES-128", "blocksize": 16, "mode": "CBC", "padding": "SF"}` elemet; ha elhagyják, a kliens megtartja a korábbi listát.
* **Kliens (`POST /control/start`):** megadott `transfer` esetén az `amount` pontosan 9 számjegy (`^[0-9]{9}$`), a `token` pontosan 16 hexadecimális karakter (`^[0-9a-fA-F]{16}$`); eltéréskor `400` jár.
* **Kliens (`POST /inbox`):** hibás base64, JSON, OAEP-visszafejtés, szimmetrikus padding vagy nem érvényes UTF-8 `msg` esetén a kliens naplózza a hibát és összeomlás nélkül lezárja az érintett sessiont.

### 9.3 Protokoll-, proxy- és utalásrészletek
* **Kódolás:** a `session_id` 8 véletlen bájt **kisbetűs** hexában (16 karakter); minden bináris mező standard RFC 4648 base64 (`=` kitöltéssel, sortörés nélkül).
* **Passzív proxy (`passive`):** `session_id`-nként elmenti a `hello`/`ack` üzenetekből a választott (`chosen`) algoritmust és a felek irányát (`A` kezdeményező, `B` fogadó), hogy a helyes kulcshosszal ($L$) és $key_A \mathbin{\|} key_B$ sorrendben származtassa a közös kulcsot ($K$).
* **Aktív proxy (`bitflip`):** `session_id`-nként csak az első `msg` üzenetet (az utalást) módosítja, és csak akkor, ha a választott mód `CBC` és `blocksize == 16`; egyéb esetben érintetlenül továbbítja az üzenetet, és naplózza a kihagyást. Ismeretlen címzett (`to`) esetén a `/inbox` `400` vagy `404` választ ad.
* **Utalás (`transfer`):** a fogadó fél az utalás `msg`-re is küld egy legalább 256 karakteres válasz `msg`-et, és pontosan `UTALAS osszeg=<9 számjegy> token=<16 hexa>` formátumú sort naplóz.

### 9.4 Naplózás
* Az időbélyeg **ISO-8601 UTC** formátumú (pl. `2026-12-16T18:30:00Z`).
* A napló tárolása szálbiztos (mutexszel védett) a párhuzamos `/inbox` háttérszálak és a `GET /log` kérések miatt.
* A `key_A`, `key_B` és a közös kulcs (`K`) hexadecimális alakban szerepel a naplóban; az RSA privát kulcskomponenseket (`d`, `p`, `q`, `dp`, `dq`, `q_inv`) nem kell és nem szabad naplózni.

### 9.5 Saját RSA (7.5), `lab2` integráció, tesztelés és build
* **`|p - q|` küszöbérték:** $|p - q| > 2^{512}$ (Fermat-faktorizáció ellen; szigorúbb FIPS-ajánláshoz igazodva választható $2^{924}$ is). A generáló ciklus akkor ismétel, ha a különbség $\le \varepsilon$ (előjel-biztos különbséggel vagy `boost::multiprecision::abs`-szal számítva).
* **OAEP-visszafejtés:** minden hibás bemenetre és ellenőrzési hibára egyetlen általános hibaüzenetet dob (padding-oracle ellen), a `32..222` bájttartomány elválasztó-keresése pedig bitmaszkos, korai kilépés nélküli logikával történik.
* **OpenSSL kereszt-teszt:** unit teszt igazolja a kétirányú kompatibilitást OpenSSL 3-mal (`OSSL_PARAM_BLD` + `EVP_PKEY_fromdata`, `RSA_PKCS1_OAEP_PADDING`, SHA-256 hash és MGF1-SHA-256): saját titkosítás $\rightarrow$ OpenSSL visszafejtés, és fordítva.
* **`lab2` integráció:** a `../lab2/cipher_engine.hpp` header-only módon, másolás nélkül kerül bekötésre a `WITH_OPENSSL` fordítási definícióval. A `lab2` `Base64::decode` osztálya (`config_parser.hpp`) nem használható, mert nem szigorú; a `lab3/common.*` saját, RFC 4648-kompatibilis base64 kódolót/dekódolót használ. Az `SF` visszafejtési padding (`CipherModule::remove_padding`) szigorú: üres vagy nem blokkméret-többszörös bemenetre, érvénytelen `pad_val` értékre és bármelyik eltérő kitöltő bájtra kivételt dob.
* **Build, CI és deploy:** C++23-kompatibilis fordító szükséges (pl. `std::vector::append_range` támogatással), a `lab3/CMakeLists.txt`-ben engedélyezett `WITH_OPENSSL` definícióval és `gtest_discover_tests(lab3_test)` bekötéssel; a `../lab2` könyvtár elérhetőségét a CI-ben és a deployban is biztosítani kell.

### 9.6 Opcionális webes felület (7.6)
* Megvalósítás esetén a `GET /` végponton érhető el, és ugyanazt a `CONTROL_TOKEN` alapú védelmet használja; a `/control/*` végpontokat továbbra is változatlanul elérhetően kell hagyni.

### 9.7 Egyéb peremesetek és health-check
* **`GET /health` (mindhárom szereplő):** token nélküli végpont, `200 {"status": "ok"}` választ ad a hosztoló platform health-checkjéhez és a szolgáltatások labor előtti felébresztéséhez.
* **Ismeretlen/lezárt session és hibás címzett (`POST /inbox`):** ha a `to` nem a kliens saját `client_id`-ja, vagy ismeretlen/már lezárt `session_id`-re érkezik üzenet (`halfsecret`, `msg`), a háttérfeldolgozás a `202`-es nyugtázás után csak naplózza az eseményt, válaszboríték küldése nélkül.
* **Újrakonfigurálás aktív session közben (`POST /control/configure`):** nem ad `409`-et; minden már futó session megtartja az induláskori kulcspárját és állapotát, az új konfiguráció csak az újonnan indított sessionökre érvényesül.
