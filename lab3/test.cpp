#include "cipher_engine.hpp"
#include "client.hpp"
#include "common.hpp"
#include "keyserver.hpp"
#include "proxy.hpp"
#include "rsa.hpp"
#include "sha256.hpp"

#include <boost/multiprecision/detail/integer_ops.hpp>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <gtest/gtest.h>
#include <httplib.h>
#include <memory>
#include <nlohmann/json.hpp>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <string>
#include <string_view>
#include <thread>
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
  BigInt diff = (kp.priv.p > kp.priv.q) ? (kp.priv.p - kp.priv.q) : (kp.priv.q - kp.priv.p);
  EXPECT_GT(diff, epsilon);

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

struct BnDeleter {
  void operator()(BIGNUM* bn) const { BN_free(bn); }
};

struct ParamBldDeleter {
  void operator()(OSSL_PARAM_BLD* b) const { OSSL_PARAM_BLD_free(b); }
};

struct ParamDeleter {
  void operator()(OSSL_PARAM* p) const { OSSL_PARAM_free(p); }
};

struct EvpPkeyCtxDeleter {
  void operator()(EVP_PKEY_CTX* c) const { EVP_PKEY_CTX_free(c); }
};

struct EvpPkeyDeleter {
  void operator()(EVP_PKEY* k) const { EVP_PKEY_free(k); }
};

std::unique_ptr<BIGNUM, BnDeleter> bigint_to_bn(const BigInt& val) {
  const std::vector<uint8_t> bytes = bigint_to_bytes(val);
  return std::unique_ptr<BIGNUM, BnDeleter>(
      BN_bin2bn(bytes.data(), static_cast<int>(bytes.size()), nullptr));
}

std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> to_openssl_pkey(const RsaKeyPair& pair) {
  auto bn_n = bigint_to_bn(pair.priv.n);
  auto bn_e = bigint_to_bn(pair.priv.e);
  auto bn_d = bigint_to_bn(pair.priv.d);
  auto bn_p = bigint_to_bn(pair.priv.p);
  auto bn_q = bigint_to_bn(pair.priv.q);
  auto bn_dp = bigint_to_bn(pair.priv.dp);
  auto bn_dq = bigint_to_bn(pair.priv.dq);
  auto bn_qi = bigint_to_bn(pair.priv.q_inv);

  std::unique_ptr<OSSL_PARAM_BLD, ParamBldDeleter> bld(OSSL_PARAM_BLD_new());
  EXPECT_NE(bld, nullptr);
  EXPECT_EQ(1, OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_N, bn_n.get()));
  EXPECT_EQ(1, OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_E, bn_e.get()));
  EXPECT_EQ(1, OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_D, bn_d.get()));
  EXPECT_EQ(1, OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_FACTOR1, bn_p.get()));
  EXPECT_EQ(1, OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_FACTOR2, bn_q.get()));
  EXPECT_EQ(1, OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_EXPONENT1, bn_dp.get()));
  EXPECT_EQ(1, OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_EXPONENT2, bn_dq.get()));
  EXPECT_EQ(1, OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_COEFFICIENT1, bn_qi.get()));

  std::unique_ptr<OSSL_PARAM, ParamDeleter> params(OSSL_PARAM_BLD_to_param(bld.get()));
  EXPECT_NE(params, nullptr);

  std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter> ctx(
      EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr));
  EXPECT_NE(ctx, nullptr);
  EXPECT_EQ(1, EVP_PKEY_fromdata_init(ctx.get()));
  EVP_PKEY* raw_pkey = nullptr;
  EXPECT_EQ(1, EVP_PKEY_fromdata(ctx.get(), &raw_pkey, EVP_PKEY_KEYPAIR, params.get()));
  return std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>(raw_pkey);
}

std::vector<uint8_t> openssl_oaep_encrypt(EVP_PKEY* pkey, const std::vector<uint8_t>& pt) {
  std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter> ctx(EVP_PKEY_CTX_new(pkey, nullptr));
  EXPECT_NE(ctx, nullptr);
  EXPECT_EQ(1, EVP_PKEY_encrypt_init(ctx.get()));
  EXPECT_EQ(1, EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_OAEP_PADDING));
  EXPECT_EQ(1, EVP_PKEY_CTX_set_rsa_oaep_md(ctx.get(), EVP_sha256()));
  EXPECT_EQ(1, EVP_PKEY_CTX_set_rsa_mgf1_md(ctx.get(), EVP_sha256()));
  std::size_t out_len = 0;
  EXPECT_EQ(1, EVP_PKEY_encrypt(ctx.get(), nullptr, &out_len, pt.data(), pt.size()));
  std::vector<uint8_t> out(out_len);
  EXPECT_EQ(1, EVP_PKEY_encrypt(ctx.get(), out.data(), &out_len, pt.data(), pt.size()));
  out.resize(out_len);
  return out;
}

std::vector<uint8_t> openssl_oaep_decrypt(EVP_PKEY* pkey, const std::vector<uint8_t>& ct) {
  std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter> ctx(EVP_PKEY_CTX_new(pkey, nullptr));
  EXPECT_NE(ctx, nullptr);
  EXPECT_EQ(1, EVP_PKEY_decrypt_init(ctx.get()));
  EXPECT_EQ(1, EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_OAEP_PADDING));
  EXPECT_EQ(1, EVP_PKEY_CTX_set_rsa_oaep_md(ctx.get(), EVP_sha256()));
  EXPECT_EQ(1, EVP_PKEY_CTX_set_rsa_mgf1_md(ctx.get(), EVP_sha256()));
  std::size_t out_len = 0;
  EXPECT_EQ(1, EVP_PKEY_decrypt(ctx.get(), nullptr, &out_len, ct.data(), ct.size()));
  std::vector<uint8_t> out(out_len);
  EXPECT_EQ(1, EVP_PKEY_decrypt(ctx.get(), out.data(), &out_len, ct.data(), ct.size()));
  out.resize(out_len);
  return out;
}

TEST_F(RsaKeyGenTest, OpenSslBidirectionalOaepCrossTest) {
  auto pkey = to_openssl_pkey(kp);
  ASSERT_NE(pkey, nullptr);

  const std::vector<std::vector<uint8_t>> samples = {
      {},
      lab3::generate_random_bytes(32),
      lab3::generate_random_bytes(190),
  };

  for (const auto& msg : samples) {
    const std::vector<uint8_t> custom_ct = rsa_oaep_encrypt(kp.pub, msg);
    EXPECT_EQ(std::size_t{256}, custom_ct.size());
    EXPECT_EQ(msg, openssl_oaep_decrypt(pkey.get(), custom_ct));

    const std::vector<uint8_t> ossl_ct = openssl_oaep_encrypt(pkey.get(), msg);
    EXPECT_EQ(std::size_t{256}, ossl_ct.size());
    EXPECT_EQ(msg, rsa_oaep_decrypt(kp.priv, ossl_ct));
  }
}

TEST_F(RsaKeyGenTest, CiphertextEqualsModulusThrows) {
  const std::vector<uint8_t> c_eq_n = bigint_to_bytes(kp.pub.n, 256);
  ASSERT_EQ(std::size_t{256}, c_eq_n.size());
  EXPECT_ANY_THROW(rsa_oaep_decrypt(kp.priv, c_eq_n));
}

TEST(KeyDerivationTest, SpecSection33TestVector) {
  std::vector<uint8_t> key_a(32);
  std::vector<uint8_t> key_b(32);
  for (std::size_t i = 0; i < 32; ++i) {
    key_a[i] = static_cast<uint8_t>(i);
    key_b[i] = static_cast<uint8_t>(0x20 + i);
  }
  const std::vector<uint8_t> full_hash = lab3::derive_shared_key(key_a, key_b, 32);
  EXPECT_EQ(
      "fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108",
      lab3::bytes_to_hex(full_hash));
  const std::vector<uint8_t> aes128_key = lab3::derive_shared_key(key_a, key_b, 16);
  EXPECT_EQ("fdeab9acf3710362bd2658cdc9a29e8f", lab3::bytes_to_hex(aes128_key));
}

TEST(CommonTest, StrictBase64Rfc4648) {
  EXPECT_EQ("", lab3::base64_encode({}));
  EXPECT_TRUE(lab3::base64_decode("").empty());
  EXPECT_EQ("Zg==", lab3::base64_encode(to_bytes("f")));
  EXPECT_EQ("Zm8=", lab3::base64_encode(to_bytes("fo")));
  EXPECT_EQ("Zm9v", lab3::base64_encode(to_bytes("foo")));
  EXPECT_EQ(to_bytes("foo"), lab3::base64_decode("Zm9v"));
  EXPECT_EQ(to_bytes("fo"), lab3::base64_decode("Zm8="));
  EXPECT_EQ(to_bytes("f"), lab3::base64_decode("Zg=="));

  EXPECT_THROW(lab3::base64_decode("Zm9v\n"), std::invalid_argument);
  EXPECT_THROW(lab3::base64_decode("Zm9v\r\n"), std::invalid_argument);
  EXPECT_THROW(lab3::base64_decode("Zm 9v"), std::invalid_argument);
  EXPECT_THROW(lab3::base64_decode("Zm9"), std::invalid_argument);
  EXPECT_THROW(lab3::base64_decode("Zm=="), std::invalid_argument);
  EXPECT_THROW(lab3::base64_decode("Z=== "), std::invalid_argument);
  EXPECT_THROW(lab3::base64_decode("Zm==Zm9v"), std::invalid_argument);
  EXPECT_THROW(lab3::base64_decode("AB=="), std::invalid_argument);
  EXPECT_THROW(lab3::base64_decode("AAB="), std::invalid_argument);
  EXPECT_THROW(lab3::base64_decode("Zm-v"), std::invalid_argument);
  EXPECT_THROW(lab3::base64_decode("Zm_v"), std::invalid_argument);
}

TEST(CommonTest, StrictSfPaddingAndSymmetricWrapper) {
  lab3::ensure_openssl_providers();
  const std::vector<uint8_t> key(16, 0x11);
  auto cipher = std::make_shared<OpenSSLCipher>("AES-128", key);
  const std::vector<uint8_t> iv(16, 0x22);
  CipherModule module(cipher, Mode::CBC, Padding::SF, iv);

  EXPECT_THROW(module.remove_padding({}), std::invalid_argument);
  EXPECT_THROW(module.remove_padding(std::vector<uint8_t>(15, 0x01)), std::invalid_argument);
  EXPECT_THROW(module.remove_padding(std::vector<uint8_t>(16, 0x00)), std::invalid_argument);
  std::vector<uint8_t> too_big(16, 0x11);
  EXPECT_THROW(module.remove_padding(too_big), std::invalid_argument);
  std::vector<uint8_t> bad_tail(16, 0x41);
  bad_tail[13] = 0x03;
  bad_tail[14] = 0x02;
  bad_tail[15] = 0x03;
  EXPECT_THROW(module.remove_padding(bad_tail), std::invalid_argument);

  const std::vector<uint8_t> exact_block(16, 0x55);
  const std::vector<uint8_t> padded = module.add_padding(exact_block);
  ASSERT_EQ(std::size_t{32}, padded.size());
  EXPECT_EQ(exact_block, module.remove_padding(padded));

  for (const char* mode : {"ECB", "CBC", "CFB", "OFB", "CTR"}) {
    const lab3::AlgorithmSpec alg{"AES-128", 16, mode, "SF"};
    const std::vector<uint8_t> payload = lab3::encrypt_message_payload(alg, key, exact_block);
    if (std::string_view(mode) == "ECB") {
      EXPECT_EQ(std::size_t{32}, payload.size());
    } else {
      EXPECT_EQ(std::size_t{48}, payload.size());
    }
    EXPECT_EQ(exact_block, lab3::decrypt_message_payload(alg, key, payload));
  }
}

TEST(CommonTest, AlgorithmSelectionEnvelopeTransferUtf8) {
  const lab3::AlgorithmSpec a1{"AES-256", 16, "CTR", "SF"};
  const lab3::AlgorithmSpec a2{"AES-128", 16, "CBC", "SF"};
  const lab3::AlgorithmSpec a3{"DES", 8, "ECB", "SF"};

  const auto chosen = lab3::choose_algorithm({a1, a2}, {a2, a3});
  ASSERT_TRUE(chosen.has_value());
  EXPECT_EQ(a2, *chosen);

  const auto first_match = lab3::choose_algorithm({a3, a2}, {a2, a3});
  ASSERT_TRUE(first_match.has_value());
  EXPECT_EQ(a3, *first_match);

  EXPECT_FALSE(lab3::choose_algorithm({a1}, {a3}).has_value());

  const lab3::TransferInfo info{"000000100", "3f9a1c0b7d2e4a65", "proba"};
  const std::string formatted = lab3::format_transfer_message(info);
  EXPECT_EQ("OSSZEG=000000100; TOKEN=3f9a1c0b7d2e4a65; MEGJEGYZES=proba", formatted);
  lab3::TransferInfo parsed;
  ASSERT_TRUE(lab3::parse_transfer_message(formatted, parsed));
  EXPECT_EQ("UTALAS osszeg=000000100 token=3f9a1c0b7d2e4a65", lab3::format_transfer_log(parsed));
  EXPECT_FALSE(lab3::parse_transfer_message("OSSZEG=123; TOKEN=bad", parsed));

  EXPECT_EQ("https://example.com", lab3::normalize_url("https://example.com///"));
  EXPECT_TRUE(lab3::is_valid_utf8("Árvíztűrő tükörfúrógép 🚀"));
  EXPECT_FALSE(lab3::is_valid_utf8(std::string("\xc0\xaf", 2)));
  EXPECT_FALSE(lab3::is_valid_utf8(std::string("\xed\xa0\x80", 3)));
  EXPECT_FALSE(lab3::is_valid_utf8(std::string("\xf4\x90\x80\x80", 4)));
  EXPECT_FALSE(lab3::is_valid_utf8(std::string("\xe2\x82", 2)));

  lab3::Envelope env;
  std::string err;
  const nlohmann::json valid_env{
      {"type", "hello"},
      {"from", "azim1234-1"},
      {"to", "xyam0321-2"},
      {"session_id", "0123456789abcdef"},
      {"payload", "e30="},
      {"unknown_extra", 123},
  };
  EXPECT_TRUE(lab3::parse_envelope(valid_env, env, err));
  EXPECT_EQ("hello", env.type);

  nlohmann::json bad_bye = valid_env;
  bad_bye["type"] = "bye";
  EXPECT_FALSE(lab3::parse_envelope(bad_bye, env, err));
}

struct RunningServer {
  std::string url;
  std::thread thread;
};

template <typename App>
RunningServer start_local_server(App& app) {
  const int port = app.bind_to_any_port("127.0.0.1");
  EXPECT_GT(port, 0);
  std::thread th([&app]() { app.listen_after_bind(); });
  app.wait_until_ready();
  return {"http://127.0.0.1:" + std::to_string(port), std::move(th)};
}

bool wait_for_substring(
    const std::function<std::string()>& get_logs,
    std::string_view needle,
    std::chrono::milliseconds timeout = std::chrono::seconds(15)) {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    if (get_logs().find(needle) != std::string::npos) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  return false;
}

TEST(KeyServerTest, RegisterLookupOverwriteAndValidation) {
  const std::string token = "test-secret-token";
  lab3::KeyServerApp ks(token);
  auto srv = start_local_server(ks);

  httplib::Client cli(srv.url);
  auto health = cli.Get("/health");
  ASSERT_TRUE(health);
  EXPECT_EQ(200, health->status);

  auto unauth_log = cli.Get("/log");
  ASSERT_TRUE(unauth_log);
  EXPECT_EQ(401, unauth_log->status);

  auto miss = cli.Get("/lookup/azim1234-1");
  ASSERT_TRUE(miss);
  EXPECT_EQ(404, miss->status);

  std::vector<uint8_t> mod_bytes(256, 0x11);
  mod_bytes[0] = 0x80;
  const std::string valid_n = lab3::base64_encode(mod_bytes);

  const nlohmann::json reg1{
      {"client_id", "azim1234-1"},
      {"url", "https://example.org/a"},
      {"pubkey", {{"n", valid_n}, {"e", "AQAB"}}},
      {"extra_field", "ignored"},
  };
  auto r1 = cli.Post("/register", reg1.dump(), "application/json");
  ASSERT_TRUE(r1);
  EXPECT_EQ(200, r1->status);

  auto l1 = cli.Get("/lookup/azim1234-1");
  ASSERT_TRUE(l1);
  EXPECT_EQ(200, l1->status);
  const auto l1_json = nlohmann::json::parse(l1->body);
  EXPECT_EQ("https://example.org/a", l1_json["url"].get<std::string>());
  EXPECT_EQ(valid_n, l1_json["pubkey"]["n"].get<std::string>());

  nlohmann::json reg2 = reg1;
  reg2["url"] = "https://example.org/b";
  auto r2 = cli.Post("/register", reg2.dump(), "application/json");
  ASSERT_TRUE(r2);
  EXPECT_EQ(200, r2->status);
  auto l2 = cli.Get("/lookup/azim1234-1");
  ASSERT_TRUE(l2);
  EXPECT_EQ("https://example.org/b", nlohmann::json::parse(l2->body)["url"].get<std::string>());

  auto bad_json = cli.Post("/register", "{bad", "application/json");
  ASSERT_TRUE(bad_json);
  EXPECT_EQ(400, bad_json->status);

  nlohmann::json bad_id = reg1;
  bad_id["client_id"] = "INVALID";
  EXPECT_EQ(400, cli.Post("/register", bad_id.dump(), "application/json")->status);

  nlohmann::json bad_url = reg1;
  bad_url["url"] = "ftp://example.org";
  EXPECT_EQ(400, cli.Post("/register", bad_url.dump(), "application/json")->status);

  nlohmann::json bad_e = reg1;
  bad_e["pubkey"]["e"] = "Aw==";
  EXPECT_EQ(400, cli.Post("/register", bad_e.dump(), "application/json")->status);

  nlohmann::json bad_len = reg1;
  bad_len["pubkey"]["n"] = lab3::base64_encode(std::vector<uint8_t>(255, 0x80));
  EXPECT_EQ(400, cli.Post("/register", bad_len.dump(), "application/json")->status);

  std::vector<uint8_t> leading_zero(256, 0x11);
  leading_zero[0] = 0x00;
  nlohmann::json bad_msb = reg1;
  bad_msb["pubkey"]["n"] = lab3::base64_encode(leading_zero);
  EXPECT_EQ(400, cli.Post("/register", bad_msb.dump(), "application/json")->status);

  nlohmann::json bad_b64 = reg1;
  bad_b64["pubkey"]["n"] = valid_n + "\n";
  EXPECT_EQ(400, cli.Post("/register", bad_b64.dump(), "application/json")->status);

  httplib::Headers hdrs{{"X-Control-Token", token}};
  auto auth_log = cli.Get("/log", hdrs);
  ASSERT_TRUE(auth_log);
  EXPECT_EQ(200, auth_log->status);
  EXPECT_NE(auth_log->body.find("REGISTER client_id=azim1234-1"), std::string::npos);

  ks.stop();
  srv.thread.join();
}

TEST(IntegrationTest, FullSessionAndPassiveAndBitflipProxy) {
  const std::string token = "integration-token-99";
  lab3::KeyServerApp ks(token);
  auto ks_srv = start_local_server(ks);

  const auto reserve_port = []() {
    httplib::Server tmp;
    const int p = tmp.bind_to_any_port("127.0.0.1");
    tmp.stop();
    return p;
  };
  const int port_a = reserve_port();
  const int port_b = reserve_port();
  const int port_p = reserve_port();

  ASSERT_GT(port_a, 0);
  ASSERT_GT(port_b, 0);
  ASSERT_GT(port_p, 0);

  const std::string url_a = "http://127.0.0.1:" + std::to_string(port_a);
  const std::string url_b = "http://127.0.0.1:" + std::to_string(port_b);
  const std::string url_p = "http://127.0.0.1:" + std::to_string(port_p);

  const std::vector<lab3::AlgorithmSpec> algs{lab3::mandatory_algorithm()};
  lab3::ClientNode client_a("azim1234-1", url_a, ks_srv.url, token, algs);
  lab3::ClientNode client_b("xyam0321-2", url_b, ks_srv.url, token, algs);
  lab3::ProxyNode proxy(url_p, token);

  std::thread th_a([&]() { client_a.listen("127.0.0.1", port_a); });
  std::thread th_b([&]() { client_b.listen("127.0.0.1", port_b); });
  std::thread th_p([&]() { proxy.listen("127.0.0.1", port_p); });
  client_a.wait_until_ready();
  client_b.wait_until_ready();
  proxy.wait_until_ready();

  ASSERT_TRUE(client_a.register_self());
  ASSERT_TRUE(client_b.register_self());

  httplib::Client cli_a(url_a);
  httplib::Client cli_b(url_b);
  httplib::Client cli_p(url_p);
  httplib::Headers hdrs{{"X-Control-Token", token}};

  EXPECT_EQ(200, cli_a.Get("/health")->status);
  EXPECT_EQ(401, cli_a.Get("/log")->status);
  EXPECT_EQ(200, cli_p.Get("/health")->status);
  EXPECT_EQ(401, cli_p.Get("/log")->status);

  const nlohmann::json bad_cfg{
      {"keyserver", ks_srv.url},
      {"algorithms", nlohmann::json::array({{{"cipher", "AES-256"}, {"blocksize", 16}, {"mode", "CBC"}, {"padding", "SF"}}})},
  };
  EXPECT_EQ(400, cli_a.Post("/control/configure", hdrs, bad_cfg.dump(), "application/json")->status);

  const nlohmann::json unreachable_cfg{{"keyserver", "http://127.0.0.1:1"}};
  EXPECT_EQ(502, cli_a.Post("/control/configure", hdrs, unreachable_cfg.dump(), "application/json")->status);

  const nlohmann::json start_bad_transfer{
      {"peer", "xyam0321-2"},
      {"transfer", {{"amount", "123"}, {"token", "3f9a1c0b7d2e4a65"}}},
  };
  EXPECT_EQ(400, cli_a.Post("/control/start", hdrs, start_bad_transfer.dump(), "application/json")->status);

  const nlohmann::json wrong_to_env{
      {"type", "msg"},
      {"from", "azim1234-1"},
      {"to", "zzim9999-9"},
      {"session_id", "abcdef0123456789"},
      {"payload", "AAAA"},
  };
  EXPECT_EQ(202, cli_b.Post("/inbox", wrong_to_env.dump(), "application/json")->status);
  EXPECT_TRUE(wait_for_substring([&]() { return client_b.logs(); }, "IGNORED_WRONG_TO"));

  const nlohmann::json unknown_to_proxy = wrong_to_env;
  EXPECT_EQ(404, cli_p.Post("/inbox", unknown_to_proxy.dump(), "application/json")->status);

  const nlohmann::json start_normal{
      {"peer", "xyam0321-2"},
      {"transfer", {{"amount", "000000100"}, {"token", "3f9a1c0b7d2e4a65"}, {"note", "normal"}}},
  };
  auto s1 = cli_a.Post("/control/start", hdrs, start_normal.dump(), "application/json");
  ASSERT_TRUE(s1);
  EXPECT_EQ(202, s1->status);
  const std::string sid1 = nlohmann::json::parse(s1->body)["session_id"];
  EXPECT_EQ(std::size_t{16}, sid1.size());

  ASSERT_TRUE(wait_for_substring([&]() { return client_a.logs(); }, sid1 + " | SESSION_CLOSED reason=complete"));
  ASSERT_TRUE(wait_for_substring([&]() { return client_b.logs(); }, sid1 + " | SESSION_CLOSED reason=bye"));
  EXPECT_NE(
      client_b.logs().find(sid1 + " | UTALAS osszeg=000000100 token=3f9a1c0b7d2e4a65"),
      std::string::npos);

  const nlohmann::json arm_passive{
      {"keyserver", ks_srv.url},
      {"victims", nlohmann::json::array({"azim1234-1", "xyam0321-2"})},
      {"mode", "passive"},
  };
  auto ap = cli_p.Post("/control/attack", hdrs, arm_passive.dump(), "application/json");
  ASSERT_TRUE(ap);
  EXPECT_EQ(200, ap->status);

  const nlohmann::json start_passive{
      {"peer", "xyam0321-2"},
      {"transfer", {{"amount", "000000250"}, {"token", "0123456789abcdef"}, {"note", "mitm"}}},
  };
  auto s2 = cli_a.Post("/control/start", hdrs, start_passive.dump(), "application/json");
  ASSERT_TRUE(s2);
  EXPECT_EQ(202, s2->status);
  const std::string sid2 = nlohmann::json::parse(s2->body)["session_id"];

  ASSERT_TRUE(wait_for_substring([&]() { return client_a.logs(); }, sid2 + " | SESSION_CLOSED reason=complete"));
  ASSERT_TRUE(wait_for_substring([&]() { return client_b.logs(); }, sid2 + " | SESSION_CLOSED reason=bye"));
  ASSERT_TRUE(wait_for_substring([&]() { return proxy.logs(); }, sid2 + " | MITM_KEY_A"));
  ASSERT_TRUE(wait_for_substring([&]() { return proxy.logs(); }, sid2 + " | MITM_KEY_B"));
  ASSERT_TRUE(wait_for_substring([&]() { return proxy.logs(); }, sid2 + " | MITM_SHARED_KEY K="));
  ASSERT_TRUE(wait_for_substring(
      [&]() { return proxy.logs(); },
      "OSSZEG=000000250; TOKEN=0123456789abcdef; MEGJEGYZES=mitm"));
  EXPECT_NE(
      client_b.logs().find(sid2 + " | UTALAS osszeg=000000250 token=0123456789abcdef"),
      std::string::npos);

  const auto extract_shared_key = [](const std::string& log, const std::string& marker) {
    const auto pos = log.find(marker);
    if (pos == std::string::npos) return std::string();
    const auto start = pos + marker.size();
    const auto end = log.find('\n', start);
    return log.substr(start, end == std::string::npos ? std::string::npos : end - start);
  };
  const std::string k_a = extract_shared_key(client_a.logs(), sid2 + " | SHARED_KEY K=");
  const std::string k_b = extract_shared_key(client_b.logs(), sid2 + " | SHARED_KEY K=");
  const std::string k_p = extract_shared_key(proxy.logs(), sid2 + " | MITM_SHARED_KEY K=");
  EXPECT_FALSE(k_a.empty());
  EXPECT_EQ(k_a, k_b);
  EXPECT_EQ(k_a, k_p);

  const nlohmann::json reconfig_no_algs{{"keyserver", ks_srv.url}};
  auto rcfg = cli_a.Post("/control/configure", hdrs, reconfig_no_algs.dump(), "application/json");
  ASSERT_TRUE(rcfg);
  EXPECT_EQ(200, rcfg->status);
  ASSERT_TRUE(client_b.register_self());

  const nlohmann::json arm_bitflip{
      {"keyserver", ks_srv.url},
      {"victims", nlohmann::json::array({"azim1234-1", "xyam0321-2"})},
      {"mode", "bitflip"},
      {"original_amount", "000000100"},
      {"target_amount", "000900100"},
  };
  auto ab = cli_p.Post("/control/attack", hdrs, arm_bitflip.dump(), "application/json");
  ASSERT_TRUE(ab);
  EXPECT_EQ(200, ab->status);

  const nlohmann::json start_bitflip{
      {"peer", "xyam0321-2"},
      {"transfer", {{"amount", "000000100"}, {"token", "deadbeefcafebabe"}, {"note", "flip"}}},
  };
  auto s3 = cli_a.Post("/control/start", hdrs, start_bitflip.dump(), "application/json");
  ASSERT_TRUE(s3);
  EXPECT_EQ(202, s3->status);
  const std::string sid3 = nlohmann::json::parse(s3->body)["session_id"];

  ASSERT_TRUE(wait_for_substring([&]() { return client_a.logs(); }, sid3 + " | SESSION_CLOSED reason=complete"));
  ASSERT_TRUE(wait_for_substring([&]() { return client_b.logs(); }, sid3 + " | SESSION_CLOSED reason=bye"));
  ASSERT_TRUE(wait_for_substring(
      [&]() { return proxy.logs(); },
      sid3 + " | BITFLIP_APPLIED orig=000000100 target=000900100"));
  EXPECT_EQ(std::string::npos, proxy.logs().find(sid3 + " | MITM_SHARED_KEY"));
  EXPECT_NE(
      client_b.logs().find(sid3 + " | UTALAS osszeg=000900100 token=deadbeefcafebabe"),
      std::string::npos);

  proxy.stop();
  client_a.stop();
  client_b.stop();
  ks.stop();
  th_p.join();
  th_a.join();
  th_b.join();
  ks_srv.thread.join();
}

}
