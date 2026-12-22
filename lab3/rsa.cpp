#include "rsa.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <stdexcept>
#include <vector>
#include <openssl/rand.h>

static BigInt gcd_rsa(BigInt a, BigInt b) {
  BigInt tmp;
  while (b != (BigInt)0) {
    tmp = a;
    a = b;
    b = tmp % b;
  }
  return a;
}

static BigInt mod_pow_rsa(BigInt base, BigInt exp, BigInt mod) {
  if (mod == 1) return 0;
  
  BigInt res = 1;
  base %= mod;

  while (exp > 0) {
    if ((exp & 1) != 0) res = (res * base) % mod;
    exp >>= 1;
    base = (base * base) % mod;
  }
  return res;
}

static BigInt mod_inv_rsa(BigInt a, BigInt m) {
  BigInt old_r = a, r = m, old_s = 1, s = 0;
  BigInt q, tmp;

  while (r) {
    q = old_r / r;
    
    tmp = old_r;
    old_r = r;
    r = tmp - q * r;
    
    tmp = old_s;
    old_s = s;
    s = tmp - q * s;
  }

  if (old_r != 1) throw std::runtime_error(a.str() + " has no inverse modulo " + m.str());

  if (old_s < 0) old_s += m;
  return old_s;
}

BigInt bytes_to_bigint(const std::vector<uint8_t> num) {
  BigInt res = 0;
  for (auto byte : num) {
    res = (res << 8) | byte;
  }
  return res;
}

std::vector<uint8_t> bigint_to_bytes(const BigInt &val, size_t fixed_len) {
  std::vector<uint8_t> vec;
  BigInt num = val;
  while (num > 0) {
    vec.push_back((uint8_t)(num & 0xff));
    num = num >> 8;
  }
  if (fixed_len > 0 && vec.size() < fixed_len) vec.resize(fixed_len, 0);
  if (fixed_len > 0 && vec.size() > fixed_len) throw std::overflow_error("number is bigger than the given size"); 
  std::reverse(vec.begin(), vec.end());
  return vec;
}

static std::vector<uint8_t> random_bytes(size_t len) {
  std::vector<uint8_t> buf(len);
  if (RAND_bytes(buf.data(), static_cast<int>(len)) != 1) {
    throw std::runtime_error("RANDOM_bytes failed");
  }
  return buf;
}

static BigInt random_range(const BigInt& min, const BigInt& max){
  if (min > max) {
    throw std::invalid_argument("min is bigger than max");
  }
  if (min == max) {
    return min;
  }
  
  BigInt range = max - min + 1; 
  size_t number_of_bytes = bigint_to_bytes(range - 1).size();
  BigInt val = range;
  while (val >= range) {
    val = bytes_to_bigint(random_bytes(number_of_bytes));
  }
  
  return min + val;
}

static bool prime_test(const BigInt& num) {
  if (num < 2) return false;
  if (num == 2 || num == 3) return  true;
  if (!(num & 1)) return false;
  
  BigInt d = num - 1;
  size_t s = 0;

  while (!(d & 1)) {
    d >>= 1;
    s++;
  }

  for (size_t k = 0; k < 64; k++) {
    bool passed = false;

    BigInt a = random_range(2, num - 2);
    BigInt x = mod_pow_rsa(a, d, num);
    if (x == 1 || x == num - 1) {
      continue;
    }
    for (size_t i = 0; i < s - 1; i++) {
      x = (x * x) % num;
      if (x == num - 1) {
        passed = true;
        break;
      }
    }
    if (!passed) return false;
  }

  return true;
}

static BigInt generate_prime_1024() {
  static std::vector<uint32_t> primes;
  if (primes.empty()) {
    std::vector<bool> siev(18000, true);
    siev[0] = siev[1] = false;
    for (size_t i = 2; i * i < siev.size(); i++) {
      if (siev[i]) {
        for (size_t j = i * i ; j < siev.size(); j += i) {
          siev[j] = false;
        }
      }
    }
    for (size_t i = 0; i < siev.size(); i++) {
      if (siev[i]) primes.push_back(i);
    }
  }
  
  while (true) {
    BigInt cand = bytes_to_bigint(random_bytes(128));
    cand |= (BigInt(3) << 1022);
    cand |= BigInt(1);
    bool divisible = false;

    for (size_t i = 0; i < primes.size(); i++) {
      if (cand % primes[i] == 0) {
        divisible = true;
        break;
      }
    }
    if (divisible) continue;
    if (prime_test(cand)) return cand;
  }
}

RsaKeyPair generate_rsa_keypair() {
  BigInt e = 65537;
  BigInt p, q;
  BigInt epsilon = 1;
  epsilon <<= 512;

  do {
    p = generate_prime_1024();
  } while (gcd_rsa(e, p - 1) != 1);
  do {
    q = generate_prime_1024();
  } while (((p > q) ? (p - q) : (q - p)) <= epsilon || gcd_rsa(e, q - 1) != 1);

  BigInt n = p * q; 
  BigInt phi_n = (p - 1) * (q - 1);
  BigInt d = mod_inv_rsa(e, phi_n);
  BigInt dp = d % (p - 1);
  BigInt dq = d % (q - 1);
  BigInt q_inv = mod_inv_rsa(q, p);

  return {{n, e}, {n, e, d, p, q, dp, dq, q_inv}};
}

static std::vector<uint8_t> mgf1(std::vector<uint8_t> seed, size_t mask_len) {
  std::vector<uint8_t> T;
  T.reserve(mask_len + 32);
  std::vector<uint8_t> buff = seed;
  size_t n = buff.size();
  buff.resize(n + 4);

  uint32_t counter = 0;
  while (T.size() < mask_len) {
    buff[n] = (counter >> 24) & 0xff;
    buff[n + 1] = (counter >> 16) & 0xff;
    buff[n + 2] = (counter >> 8) & 0xff;
    buff[n + 3] = counter & 0xff;

    T.append_range(SHA256(buff));
    counter++;
  }

  T.resize(mask_len);
  return T;
}

std::vector<uint8_t> rsa_oaep_encrypt(const RsaPublicKey& pub, const std::vector<uint8_t> &plain_text) {
  if (plain_text.size() > 190) throw std::runtime_error("Plain text length exeeds 190 bytes");
  std::vector<uint8_t> DB;
  DB.append_range(SHA256({}));
  DB.append_range(std::vector<uint8_t>(190 - plain_text.size(), 0x00));
  DB.push_back(0x01);
  DB.append_range(plain_text);

  std::vector<uint8_t> seed = random_bytes(32);
  std::vector<uint8_t> dbMask = mgf1(seed, 223);
  std::vector<uint8_t> maskedDB(223);
  for (size_t i = 0; i < DB.size(); i++) {
    maskedDB[i] = DB[i] ^ dbMask[i];
  }

  std::vector<uint8_t> seedMask = mgf1(maskedDB, 32);
  std::vector<uint8_t> maskedSeed(32);
  for (size_t i = 0; i < seed.size(); i++) {
    maskedSeed[i] = seed[i] ^ seedMask[i];
  }

  std::vector<uint8_t> EM;
  EM.push_back(0x00);
  EM.append_range(maskedSeed);
  EM.append_range(maskedDB);

  return bigint_to_bytes(mod_pow_rsa(bytes_to_bigint(EM), pub.e, pub.n), 256);
}

std::vector<uint8_t> rsa_oaep_decrypt(const RsaPrivateKey& priv, const std::vector<uint8_t>& cipher_text) {
  if (cipher_text.size() != 256) throw std::runtime_error("Decrypt error");

  BigInt c = bytes_to_bigint(cipher_text);

  if (c >= priv.n) throw std::runtime_error("Decrypt error");

  BigInt m1 = mod_pow_rsa(c, priv.dp, priv.p);
  BigInt m2 = mod_pow_rsa(c, priv.dq, priv.q);
  BigInt diff = (m1 - m2) % priv.p;
  BigInt h = (priv.q_inv * diff) % priv.p;
  if (h < 0) h += priv.p;

  BigInt m = m2 + h * priv.q;

  std::vector<uint8_t> EM = bigint_to_bytes(m, 256);
  uint8_t Y = EM[0];
  std::vector<uint8_t> maskedSeed(32);
  std::copy(EM.begin() + 1, EM.begin() + 33, maskedSeed.begin());
  std::vector<uint8_t> maskedDB(223);
  std::copy(EM.begin() + 33, EM.end(), maskedDB.begin());

  std::vector<uint8_t> seedMask = mgf1(maskedDB, 32);
  std::vector<uint8_t> seed(32);
  for (size_t i = 0; i < 32; i++) {
    seed[i] = maskedSeed[i] ^ seedMask[i];
  }

  std::vector<uint8_t> dbMask = mgf1(seed, 223);
  std::vector<uint8_t> DB(223);
  for (size_t i = 0; i < 223; i++) {
    DB[i] = maskedDB[i] ^ dbMask[i];
  }

  // checking for errors
  std::vector<uint8_t> lHash = SHA256({});
  uint8_t bad = Y;

  for (size_t i = 0; i < 32; i++) {
    bad = bad | (DB[i] ^ lHash[i]);
  }
  uint8_t seen_sep = 0;
  size_t sep_idx = 0;
  for (size_t i = 32; i < 223; ++i) {
    uint8_t b = DB[i];
    uint8_t is_zero = static_cast<uint8_t>(((b | static_cast<uint8_t>(0u - b)) >> 7) ^ 1u);
    uint8_t bx = static_cast<uint8_t>(b ^ 0x01u);
    uint8_t is_one = static_cast<uint8_t>(((bx | static_cast<uint8_t>(0u - bx)) >> 7) ^ 1u);
    uint8_t not_seen = static_cast<uint8_t>(seen_sep ^ 1u);
    uint8_t found_here = static_cast<uint8_t>(not_seen & is_one);
    uint8_t invalid_here = static_cast<uint8_t>(
        not_seen & static_cast<uint8_t>(is_zero ^ 1u) & static_cast<uint8_t>(is_one ^ 1u));
    size_t mask = static_cast<size_t>(0) - static_cast<size_t>(found_here);
    sep_idx = (sep_idx & ~mask) | (i & mask);
    seen_sep |= found_here;
    bad |= invalid_here;
  }
  bad |= static_cast<uint8_t>(seen_sep ^ 1u);
  if (bad != 0) throw std::runtime_error("Decrypt error");

  return std::vector<uint8_t>(DB.begin() + sep_idx + 1, DB.end());

}
