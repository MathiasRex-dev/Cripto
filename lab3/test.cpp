#include "rsa.hpp"
#include "sha256.hpp"
#include <cstddef>
#include <cstdlib>
#include <string_view>
#include <boost/multiprecision/detail/integer_ops.hpp>
#include <cstdint>
#include <gtest/gtest.h>
#include <openssl/rand.h>
#include <string>
#include <vector>

namespace {

class RsaKeyGenTest : public ::testing::Test{
public:
  inline static RsaKeyPair kp;
  static void SetUpTestSuite(){
    kp = generate_rsa_keypair();
  }
};

TEST_F(RsaKeyGenTest, PublicAndPrivateKeyMatch){
  EXPECT_EQ(kp.pub.n, kp.priv.n);
  EXPECT_EQ(kp.pub.e, kp.priv.e);
  EXPECT_EQ(BigInt(65537), kp.pub.e);
}

TEST_F(RsaKeyGenTest, KeyBitLengthExpect) {
  ASSERT_NE(0, kp.priv.p);
  ASSERT_NE(0, kp.priv.q);
  ASSERT_NE(0, kp.priv.n);
  EXPECT_EQ(1023, boost::multiprecision::msb(kp.priv.p));
  EXPECT_EQ(1023, boost::multiprecision::msb(kp.priv.q));
  EXPECT_EQ(2047, boost::multiprecision::msb(kp.priv.n));
}

TEST_F(RsaKeyGenTest, BasicRsaConditionHold) {
  EXPECT_NE(kp.priv.q, kp.priv.p);
  EXPECT_EQ(kp.priv.p * kp.priv.q, kp.priv.n);
  
  BigInt phi = (kp.priv.p - 1) * (kp.priv.q - 1);
  EXPECT_EQ(BigInt(1), (kp.priv.e * kp.priv.d) % phi);
  
  BigInt epsilon = 1;
  epsilon <<= 512;
  EXPECT_GT(abs(kp.priv.p - kp.priv.q), epsilon);

  EXPECT_GE(kp.priv.d, 1);
  EXPECT_LE(kp.priv.d, phi);

  EXPECT_NE(kp.priv.q % 2, 0);
  EXPECT_NE(kp.priv.p % 2, 0);
  EXPECT_NE(kp.priv.n % 2, 0);
}

TEST_F(RsaKeyGenTest, CrtParametersAreValid) {
  EXPECT_EQ(kp.priv.dp, kp.priv.d % (kp.priv.p - 1));
  EXPECT_EQ(kp.priv.dq, kp.priv.d % (kp.priv.q - 1));
  EXPECT_EQ(BigInt(1), (kp.priv.q * kp.priv.q_inv) % kp.priv.p);

  EXPECT_GT(kp.priv.q_inv, 0);
  EXPECT_LT(kp.priv.q_inv, kp.priv.p);
}

TEST_F(RsaKeyGenTest, RawRoundTripMatchesCrt) {
  BigInt m;
  for (size_t i = 0; i < 10; i++) {
    m = kp.pub.n / (i + 2);

    BigInt c = boost::multiprecision::powm(m, kp.pub.e, kp.pub.n);
    BigInt dm = boost::multiprecision::powm(c, kp.priv.d, kp.pub.n);
    EXPECT_EQ(m, dm);

    BigInt m1 = boost::multiprecision::powm(c, kp.priv.dp, kp.priv.p);
    BigInt m2 = boost::multiprecision::powm(c, kp.priv.dq, kp.priv.q);
    BigInt diff = m1 - m2;
    if (diff < 0) diff += kp.priv.p;
    
    BigInt h = (kp.priv.q_inv * diff) % kp.priv.p;
    if (h < 0) h += kp.priv.p;
    EXPECT_EQ(m, m2 + h * kp.priv.q);
  }
}

TEST_F(RsaKeyGenTest, BytesConversionRoundTrip){
  std::vector<uint8_t> n_vec = bigint_to_bytes(kp.pub.n, 256);
  ASSERT_EQ(256, n_vec.size());

  BigInt n = bytes_to_bigint(n_vec);
  EXPECT_EQ(n, kp.pub.n);

  std::vector<uint8_t> num_vec = bigint_to_bytes(BigInt(256));
  BigInt num = bytes_to_bigint(num_vec);
  EXPECT_EQ(num, BigInt(256));
}

std::string to_hex(const std::vector<uint8_t>& bytes) {
  constexpr std::string_view hex = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (uint8_t b : bytes) {
    out.push_back(hex[static_cast<std::size_t>(b >> 4)]);
    out.push_back(hex[static_cast<std::size_t>(b & 0x0fu)]);
  }
  return out;
}

std::vector<uint8_t> to_bytes(std::string_view s) {
  std::vector<uint8_t> out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(static_cast<uint8_t>(c));
  }
  return out;
}

TEST(Sha256Test, EmptyString) {
  const auto hash = SHA256(to_bytes(""));
  ASSERT_EQ(std::size_t{32}, hash.size());
  EXPECT_EQ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            to_hex(hash));
}

TEST(Sha256Test, Abc) {
  const auto hash = SHA256(to_bytes("abc"));
  ASSERT_EQ(std::size_t{32}, hash.size());
  EXPECT_EQ("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            to_hex(hash));
}

TEST(Sha256Test, TwoBlockPaddingBoundary56Bytes) {
  constexpr std::string_view msg =
      "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
  ASSERT_EQ(std::size_t{56}, msg.size());
  const auto hash = SHA256(to_bytes(msg));
  ASSERT_EQ(std::size_t{32}, hash.size());
  EXPECT_EQ("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", to_hex(hash));
}

TEST_F(RsaKeyGenTest, EncryptionRoundTrip) {
  std::vector<uint8_t> empty;
  std::string hello = "Hello";
  std::vector<uint8_t> hText(hello.begin(), hello.end());
  std::vector<uint8_t> maxLenText(190);
  RAND_bytes(maxLenText.data(), static_cast<int>(maxLenText.size()));

  std::vector<uint8_t> empty_c = rsa_oaep_encrypt(kp.pub, empty);
  std::vector<uint8_t> hText_c = rsa_oaep_encrypt(kp.pub, hText);
  std::vector<uint8_t> maxLenText_c = rsa_oaep_encrypt(kp.pub, maxLenText);

  EXPECT_EQ(256, empty_c.size());
  EXPECT_EQ(256, hText_c.size());
  EXPECT_EQ(256, maxLenText_c.size());

  EXPECT_EQ(empty, rsa_oaep_decrypt(kp.priv, empty_c));
  EXPECT_EQ(hText, rsa_oaep_decrypt(kp.priv, hText_c));
  EXPECT_EQ(maxLenText, rsa_oaep_decrypt(kp.priv, maxLenText_c));

  std::vector<uint8_t> maxLenText_c2 = rsa_oaep_encrypt(kp.pub, maxLenText);
  EXPECT_NE(maxLenText_c, maxLenText_c2);
  EXPECT_EQ(maxLenText, rsa_oaep_decrypt(kp.priv, maxLenText_c2));

  std::vector<uint8_t> tooLongText(191);
  RAND_bytes(tooLongText.data(), static_cast<int>(tooLongText.size()));

  EXPECT_ANY_THROW(rsa_oaep_encrypt(kp.pub, tooLongText));

  std::vector<uint8_t> sizeNoMatchCipher_1(255), sizeNoMatchCipher_2(257);
  RAND_bytes(sizeNoMatchCipher_1.data(), static_cast<int>(sizeNoMatchCipher_1.size()));
  RAND_bytes(sizeNoMatchCipher_2.data(), static_cast<int>(sizeNoMatchCipher_2.size()));

  EXPECT_ANY_THROW(rsa_oaep_decrypt(kp.priv, sizeNoMatchCipher_1));
  EXPECT_ANY_THROW(rsa_oaep_decrypt(kp.priv, sizeNoMatchCipher_2));

  std::vector<uint8_t> c_ge_n = bigint_to_bytes(kp.pub.n + 1);
  EXPECT_ANY_THROW(rsa_oaep_decrypt(kp.priv, c_ge_n));

  std::vector<uint8_t> tempering = hText_c;
  int idx = 172;
  tempering[idx] ^= 0x10;

  EXPECT_ANY_THROW(rsa_oaep_decrypt(kp.priv, tempering));

  RsaKeyPair new_key = generate_rsa_keypair();
  EXPECT_ANY_THROW(rsa_oaep_decrypt(new_key.priv, hText_c));
}
}
