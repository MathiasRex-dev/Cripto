#ifndef RSA_HPP
#define RSA_HPP

#include <boost/multiprecision/cpp_int.hpp>
#include <cstddef>
#include <cstdint>
#include <vector>

using BigInt = boost::multiprecision::cpp_int;

struct RsaPublicKey {
  BigInt n, e;
};

struct RsaPrivateKey {
  BigInt n, e, d;
  BigInt p, q, dp, dq, q_inv; // 4x speedup
};

struct RsaKeyPair {
  RsaPublicKey pub;
  RsaPrivateKey priv;
};

BigInt bytes_to_bigint(const std::vector<uint8_t> num);
std::vector<uint8_t> bigint_to_bytes(const BigInt& num, size_t fixed_len = 0);

RsaKeyPair generate_rsa_keypair();

std::vector<uint8_t> rsa_oaep_encrypt(const RsaPublicKey&, const std::vector<uint8_t>& plain_text);
std::vector<uint8_t> rsa_oaep_decrypt(const RsaPrivateKey&, const std::vector<uint8_t>& cipher_text);

#endif // !RSA_HPP
