#include "common.hpp"
#include "cipher_engine.hpp"
#include "sha256.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <httplib.h>
#include <iostream>
#include <memory>
#include <openssl/crypto.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <regex>
#include <stdexcept>

namespace lab3 {

namespace {

constexpr std::string_view kBase64Alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int base64_char_value(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
  if (c >= '0' && c <= '9') return 52 + (c - '0');
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

int hex_char_value(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

std::optional<Mode> parse_mode(std::string_view mode_str) {
  if (mode_str == "ECB") return Mode::ECB;
  if (mode_str == "CBC") return Mode::CBC;
  if (mode_str == "CFB") return Mode::CFB;
  if (mode_str == "OFB") return Mode::OFB;
  if (mode_str == "CTR") return Mode::CTR;
  return std::nullopt;
}

std::optional<Padding> parse_padding(std::string_view pad_str) {
  if (pad_str == "SF") return Padding::SF;
  if (pad_str == "ZERO") return Padding::ZERO;
  if (pad_str == "DES") return Padding::DES;
  return std::nullopt;
}

std::shared_ptr<IBlockCipher> make_block_cipher(
    const AlgorithmSpec& alg,
    const std::vector<uint8_t>& key) {
  ensure_openssl_providers();
  if (alg.cipher == "VIGENERE-BIN") {
    if (alg.blocksize == 0 || alg.blocksize > 255) {
      throw std::invalid_argument("Invalid VIGENERE-BIN blocksize");
    }
    return std::make_shared<BinaryVigenereCipher>(alg.blocksize, key);
  }
  return std::make_shared<OpenSSLCipher>(alg.cipher, key);
}

void configure_client_timeouts(httplib::Client& cli, int timeout_sec) {
  cli.set_connection_timeout(timeout_sec, 0);
  cli.set_read_timeout(timeout_sec, 0);
  cli.set_write_timeout(timeout_sec, 0);
}

}

std::string iso8601_utc_now() {
  const auto now = std::chrono::system_clock::now();
  const std::time_t tt = std::chrono::system_clock::to_time_t(now);
  std::tm utc_tm{};
  gmtime_r(&tt, &utc_tm);
  char buf[80]{};
  std::snprintf(
      buf,
      sizeof(buf),
      "%04d-%02d-%02dT%02d:%02d:%02dZ",
      utc_tm.tm_year + 1900,
      utc_tm.tm_mon + 1,
      utc_tm.tm_mday,
      utc_tm.tm_hour,
      utc_tm.tm_min,
      utc_tm.tm_sec);
  return std::string(buf);
}

std::string sanitize_log_text(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (char c : text) {
    if (c == '\r' || c == '\n') {
      out.push_back(' ');
    } else {
      out.push_back(c);
    }
  }
  return out;
}

Logger::Logger(std::string actor_id) : actor_id_(std::move(actor_id)) {}

void Logger::log(std::string_view session_id, std::string_view event) {
  const std::string sid = session_id.empty() ? "-" : sanitize_log_text(session_id);
  const std::string line = iso8601_utc_now() + " | " + actor_id_ + " | " + sid + " | " +
                           sanitize_log_text(event);
  std::lock_guard<std::mutex> lock(mutex_);
  buffer_.append(line);
  buffer_.push_back('\n');
  std::cout << line << '\n' << std::flush;
}

std::string Logger::dump() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return buffer_;
}

std::string Logger::actor_id() const {
  return actor_id_;
}

std::string base64_encode(const std::vector<uint8_t>& data) {
  if (data.empty()) return "";
  std::string out;
  out.reserve(((data.size() + 2) / 3) * 4);
  std::size_t i = 0;
  while (i + 3 <= data.size()) {
    const uint32_t triple = (static_cast<uint32_t>(data[i]) << 16) |
                            (static_cast<uint32_t>(data[i + 1]) << 8) |
                            static_cast<uint32_t>(data[i + 2]);
    out.push_back(kBase64Alphabet[(triple >> 18) & 0x3fu]);
    out.push_back(kBase64Alphabet[(triple >> 12) & 0x3fu]);
    out.push_back(kBase64Alphabet[(triple >> 6) & 0x3fu]);
    out.push_back(kBase64Alphabet[triple & 0x3fu]);
    i += 3;
  }
  const std::size_t rem = data.size() - i;
  if (rem == 1) {
    const uint32_t triple = static_cast<uint32_t>(data[i]) << 16;
    out.push_back(kBase64Alphabet[(triple >> 18) & 0x3fu]);
    out.push_back(kBase64Alphabet[(triple >> 12) & 0x3fu]);
    out.push_back('=');
    out.push_back('=');
  } else if (rem == 2) {
    const uint32_t triple = (static_cast<uint32_t>(data[i]) << 16) |
                            (static_cast<uint32_t>(data[i + 1]) << 8);
    out.push_back(kBase64Alphabet[(triple >> 18) & 0x3fu]);
    out.push_back(kBase64Alphabet[(triple >> 12) & 0x3fu]);
    out.push_back(kBase64Alphabet[(triple >> 6) & 0x3fu]);
    out.push_back('=');
  }
  return out;
}

std::vector<uint8_t> base64_decode(std::string_view input) {
  if (input.empty()) return {};
  if (input.size() % 4 != 0) {
    throw std::invalid_argument("Invalid base64 length");
  }
  std::vector<uint8_t> out;
  out.reserve((input.size() / 4) * 3);
  for (std::size_t i = 0; i < input.size(); i += 4) {
    const char c0 = input[i];
    const char c1 = input[i + 1];
    const char c2 = input[i + 2];
    const char c3 = input[i + 3];
    const bool is_last = (i + 4 == input.size());
    const int v0 = base64_char_value(c0);
    const int v1 = base64_char_value(c1);
    if (v0 < 0 || v1 < 0) {
      throw std::invalid_argument("Invalid base64 character");
    }
    if (c2 == '=') {
      if (!is_last || c3 != '=') {
        throw std::invalid_argument("Invalid base64 padding");
      }
      if ((v1 & 0x0f) != 0) {
        throw std::invalid_argument("Non-zero base64 trailing bits");
      }
      out.push_back(static_cast<uint8_t>((v0 << 2) | (v1 >> 4)));
    } else if (c3 == '=') {
      if (!is_last) {
        throw std::invalid_argument("Invalid base64 padding position");
      }
      const int v2 = base64_char_value(c2);
      if (v2 < 0) {
        throw std::invalid_argument("Invalid base64 character");
      }
      if ((v2 & 0x03) != 0) {
        throw std::invalid_argument("Non-zero base64 trailing bits");
      }
      const uint32_t triple = (static_cast<uint32_t>(v0) << 18) |
                              (static_cast<uint32_t>(v1) << 12) |
                              (static_cast<uint32_t>(v2) << 6);
      out.push_back(static_cast<uint8_t>((triple >> 16) & 0xffu));
      out.push_back(static_cast<uint8_t>((triple >> 8) & 0xffu));
    } else {
      const int v2 = base64_char_value(c2);
      const int v3 = base64_char_value(c3);
      if (v2 < 0 || v3 < 0) {
        throw std::invalid_argument("Invalid base64 character");
      }
      const uint32_t triple = (static_cast<uint32_t>(v0) << 18) |
                              (static_cast<uint32_t>(v1) << 12) |
                              (static_cast<uint32_t>(v2) << 6) |
                              static_cast<uint32_t>(v3);
      out.push_back(static_cast<uint8_t>((triple >> 16) & 0xffu));
      out.push_back(static_cast<uint8_t>((triple >> 8) & 0xffu));
      out.push_back(static_cast<uint8_t>(triple & 0xffu));
    }
  }
  return out;
}

std::string bytes_to_hex(const std::vector<uint8_t>& data) {
  constexpr std::string_view kHex = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2);
  for (uint8_t b : data) {
    out.push_back(kHex[static_cast<std::size_t>(b >> 4)]);
    out.push_back(kHex[static_cast<std::size_t>(b & 0x0fu)]);
  }
  return out;
}

std::vector<uint8_t> hex_to_bytes(std::string_view hex) {
  if (hex.size() % 2 != 0) {
    throw std::invalid_argument("Invalid hex length");
  }
  std::vector<uint8_t> out;
  out.reserve(hex.size() / 2);
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    const int hi = hex_char_value(hex[i]);
    const int lo = hex_char_value(hex[i + 1]);
    if (hi < 0 || lo < 0) {
      throw std::invalid_argument("Invalid hex character");
    }
    out.push_back(static_cast<uint8_t>((hi << 4) | lo));
  }
  return out;
}

std::vector<uint8_t> generate_random_bytes(std::size_t len) {
  std::vector<uint8_t> buf(len);
  if (len > 0 && RAND_bytes(buf.data(), static_cast<int>(len)) != 1) {
    throw std::runtime_error("RAND_bytes failed");
  }
  return buf;
}

std::string generate_session_id() {
  return bytes_to_hex(generate_random_bytes(8));
}

std::string normalize_url(std::string_view url) {
  std::string out(url);
  while (!out.empty() && out.back() == '/') {
    out.pop_back();
  }
  return out;
}

bool is_valid_http_url(std::string_view url) {
  if (url.empty()) return false;
  for (unsigned char c : url) {
    if (c <= 0x20 || c == 0x7f) return false;
  }
  std::size_t scheme_len = 0;
  if (url.starts_with("http://")) {
    scheme_len = 7;
  } else if (url.starts_with("https://")) {
    scheme_len = 8;
  } else {
    return false;
  }
  const std::string_view rest = url.substr(scheme_len);
  if (rest.empty()) return false;
  const std::size_t slash_pos = rest.find('/');
  const std::string_view authority =
      (slash_pos == std::string_view::npos) ? rest : rest.substr(0, slash_pos);
  if (authority.empty()) return false;
  if (authority.find('?') != std::string_view::npos ||
      authority.find('#') != std::string_view::npos) {
    return false;
  }
  return true;
}

ParsedUrl split_url(std::string_view url) {
  if (!is_valid_http_url(url)) {
    throw std::invalid_argument("Invalid HTTP URL");
  }
  const std::string normalized = normalize_url(url);
  const std::size_t scheme_end = normalized.find("://") + 3;
  const std::size_t path_pos = normalized.find('/', scheme_end);
  if (path_pos == std::string::npos) {
    return {normalized, ""};
  }
  return {normalized.substr(0, path_pos), normalized.substr(path_pos)};
}

bool verify_control_token(std::string_view expected, std::string_view provided) {
  if (expected.empty()) return false;
  const std::vector<uint8_t> exp_bytes(expected.begin(), expected.end());
  const std::vector<uint8_t> prov_bytes(provided.begin(), provided.end());
  const std::vector<uint8_t> h_exp = SHA256(exp_bytes);
  const std::vector<uint8_t> h_prov = SHA256(prov_bytes);
  const int hash_diff = CRYPTO_memcmp(h_exp.data(), h_prov.data(), h_exp.size());
  const bool len_eq = (expected.size() == provided.size());
  return (hash_diff == 0) && len_eq;
}

bool is_valid_client_id(std::string_view id) {
  static const std::regex kPattern(R"(^[a-z]{2}(i|a|k)m[0-9]{4}-[0-9]+$)");
  return std::regex_match(id.begin(), id.end(), kPattern);
}

bool is_valid_amount(std::string_view amount) {
  static const std::regex kPattern(R"(^[0-9]{9}$)");
  return std::regex_match(amount.begin(), amount.end(), kPattern);
}

bool is_valid_transfer_token(std::string_view token) {
  static const std::regex kPattern(R"(^[0-9a-fA-F]{16}$)");
  return std::regex_match(token.begin(), token.end(), kPattern);
}

bool is_valid_session_id(std::string_view session_id) {
  static const std::regex kPattern(R"(^[0-9a-fA-F]{16}$)");
  return std::regex_match(session_id.begin(), session_id.end(), kPattern);
}

bool is_valid_utf8(std::string_view text) {
  const std::size_t n = text.size();
  std::size_t i = 0;
  while (i < n) {
    const uint8_t b0 = static_cast<uint8_t>(text[i]);
    if (b0 <= 0x7fu) {
      ++i;
    } else if (b0 >= 0xc2u && b0 <= 0xdfu) {
      if (i + 1 >= n) return false;
      const uint8_t b1 = static_cast<uint8_t>(text[i + 1]);
      if ((b1 & 0xc0u) != 0x80u) return false;
      i += 2;
    } else if (b0 == 0xe0u) {
      if (i + 2 >= n) return false;
      const uint8_t b1 = static_cast<uint8_t>(text[i + 1]);
      const uint8_t b2 = static_cast<uint8_t>(text[i + 2]);
      if (b1 < 0xa0u || b1 > 0xbfu || (b2 & 0xc0u) != 0x80u) return false;
      i += 3;
    } else if ((b0 >= 0xe1u && b0 <= 0xecu) || (b0 >= 0xeeu && b0 <= 0xefu)) {
      if (i + 2 >= n) return false;
      const uint8_t b1 = static_cast<uint8_t>(text[i + 1]);
      const uint8_t b2 = static_cast<uint8_t>(text[i + 2]);
      if ((b1 & 0xc0u) != 0x80u || (b2 & 0xc0u) != 0x80u) return false;
      i += 3;
    } else if (b0 == 0xedu) {
      if (i + 2 >= n) return false;
      const uint8_t b1 = static_cast<uint8_t>(text[i + 1]);
      const uint8_t b2 = static_cast<uint8_t>(text[i + 2]);
      if (b1 < 0x80u || b1 > 0x9fu || (b2 & 0xc0u) != 0x80u) return false;
      i += 3;
    } else if (b0 == 0xf0u) {
      if (i + 3 >= n) return false;
      const uint8_t b1 = static_cast<uint8_t>(text[i + 1]);
      const uint8_t b2 = static_cast<uint8_t>(text[i + 2]);
      const uint8_t b3 = static_cast<uint8_t>(text[i + 3]);
      if (b1 < 0x90u || b1 > 0xbfu || (b2 & 0xc0u) != 0x80u || (b3 & 0xc0u) != 0x80u) {
        return false;
      }
      i += 4;
    } else if (b0 >= 0xf1u && b0 <= 0xf3u) {
      if (i + 3 >= n) return false;
      const uint8_t b1 = static_cast<uint8_t>(text[i + 1]);
      const uint8_t b2 = static_cast<uint8_t>(text[i + 2]);
      const uint8_t b3 = static_cast<uint8_t>(text[i + 3]);
      if ((b1 & 0xc0u) != 0x80u || (b2 & 0xc0u) != 0x80u || (b3 & 0xc0u) != 0x80u) {
        return false;
      }
      i += 4;
    } else if (b0 == 0xf4u) {
      if (i + 3 >= n) return false;
      const uint8_t b1 = static_cast<uint8_t>(text[i + 1]);
      const uint8_t b2 = static_cast<uint8_t>(text[i + 2]);
      const uint8_t b3 = static_cast<uint8_t>(text[i + 3]);
      if (b1 < 0x80u || b1 > 0x8fu || (b2 & 0xc0u) != 0x80u || (b3 & 0xc0u) != 0x80u) {
        return false;
      }
      i += 4;
    } else {
      return false;
    }
  }
  return true;
}

std::size_t utf8_char_count(std::string_view text) {
  std::size_t count = 0;
  for (char c : text) {
    if ((static_cast<uint8_t>(c) & 0xc0u) != 0x80u) {
      ++count;
    }
  }
  return count;
}

bool validate_pubkey_json(const nlohmann::json& pubkey, RsaPublicKey& out, std::string& err) {
  if (!pubkey.is_object()) {
    err = "pubkey must be an object";
    return false;
  }
  if (!pubkey.contains("n") || !pubkey.contains("e") ||
      !pubkey["n"].is_string() || !pubkey["e"].is_string()) {
    err = "pubkey must contain string n and e";
    return false;
  }
  if (pubkey["e"].get<std::string>() != "AQAB") {
    err = "pubkey.e must be AQAB";
    return false;
  }
  std::vector<uint8_t> n_bytes;
  try {
    n_bytes = base64_decode(pubkey["n"].get<std::string>());
  } catch (const std::exception&) {
    err = "pubkey.n is not valid strict RFC 4648 base64";
    return false;
  }
  if (n_bytes.size() != 256) {
    err = "pubkey.n must decode to exactly 256 bytes";
    return false;
  }
  if ((n_bytes[0] & 0x80u) == 0) {
    err = "pubkey.n must have its most significant bit set";
    return false;
  }
  out.n = bytes_to_bigint(n_bytes);
  out.e = BigInt(65537);
  return true;
}

nlohmann::json pubkey_to_json(const RsaPublicKey& pub) {
  return nlohmann::json{
      {"n", base64_encode(bigint_to_bytes(pub.n, 256))},
      {"e", "AQAB"},
  };
}

AlgorithmSpec mandatory_algorithm() {
  return AlgorithmSpec{"AES-128", 16, "CBC", "SF"};
}

bool is_supported_algorithm(const AlgorithmSpec& alg) {
  if (!parse_mode(alg.mode).has_value()) return false;
  if (!parse_padding(alg.padding).has_value()) return false;
  if (alg.cipher == "AES-128" || alg.cipher == "AES-192" || alg.cipher == "AES-256") {
    return alg.blocksize == 16;
  }
  if (alg.cipher == "DES" || alg.cipher == "3DES") {
    return alg.blocksize == 8;
  }
  if (alg.cipher == "VIGENERE-BIN") {
    return alg.blocksize >= 1 && alg.blocksize <= 255;
  }
  return false;
}

bool contains_mandatory_algorithm(const std::vector<AlgorithmSpec>& list) {
  const AlgorithmSpec req = mandatory_algorithm();
  for (const auto& item : list) {
    if (item == req) return true;
  }
  return false;
}

bool parse_algorithm_spec(const nlohmann::json& j, AlgorithmSpec& out, std::string& err) {
  if (!j.is_object()) {
    err = "algorithm entry must be an object";
    return false;
  }
  if (!j.contains("cipher") || !j["cipher"].is_string() ||
      !j.contains("blocksize") ||
      !j.contains("mode") || !j["mode"].is_string() ||
      !j.contains("padding") || !j["padding"].is_string()) {
    err = "algorithm entry missing required fields";
    return false;
  }
  const auto& bs = j["blocksize"];
  std::size_t blocksize = 0;
  if (bs.is_number_unsigned()) {
    blocksize = bs.get<std::size_t>();
  } else if (bs.is_number_integer()) {
    const int64_t val = bs.get<int64_t>();
    if (val <= 0) {
      err = "algorithm blocksize must be positive";
      return false;
    }
    blocksize = static_cast<std::size_t>(val);
  } else {
    err = "algorithm blocksize must be an integer";
    return false;
  }
  if (blocksize == 0) {
    err = "algorithm blocksize must be positive";
    return false;
  }
  out.cipher = j["cipher"].get<std::string>();
  out.blocksize = blocksize;
  out.mode = j["mode"].get<std::string>();
  out.padding = j["padding"].get<std::string>();
  return true;
}

bool parse_algorithms_list(const nlohmann::json& j, std::vector<AlgorithmSpec>& out, std::string& err) {
  if (!j.is_array()) {
    err = "algorithms must be an array";
    return false;
  }
  out.clear();
  out.reserve(j.size());
  for (const auto& item : j) {
    AlgorithmSpec spec;
    if (!parse_algorithm_spec(item, spec, err)) {
      return false;
    }
    out.push_back(std::move(spec));
  }
  return true;
}

nlohmann::json algorithm_to_json(const AlgorithmSpec& alg) {
  return nlohmann::json{
      {"cipher", alg.cipher},
      {"blocksize", alg.blocksize},
      {"mode", alg.mode},
      {"padding", alg.padding},
  };
}

nlohmann::json algorithms_to_json(const std::vector<AlgorithmSpec>& list) {
  nlohmann::json arr = nlohmann::json::array();
  for (const auto& item : list) {
    arr.push_back(algorithm_to_json(item));
  }
  return arr;
}

std::optional<AlgorithmSpec> choose_algorithm(
    const std::vector<AlgorithmSpec>& initiator_list,
    const std::vector<AlgorithmSpec>& responder_list) {
  for (const auto& cand : initiator_list) {
    for (const auto& owned : responder_list) {
      if (cand == owned) return cand;
    }
  }
  return std::nullopt;
}

std::size_t symmetric_key_length(const std::string& cipher_name) {
  if (cipher_name == "AES-128") return 16;
  if (cipher_name == "AES-192") return 24;
  if (cipher_name == "AES-256") return 32;
  if (cipher_name == "DES") return 8;
  if (cipher_name == "3DES") return 24;
  if (cipher_name == "VIGENERE-BIN") return 32;
  throw std::invalid_argument("Unsupported cipher name: " + cipher_name);
}

std::vector<uint8_t> derive_shared_key(
    const std::vector<uint8_t>& key_a,
    const std::vector<uint8_t>& key_b,
    std::size_t key_len) {
  if (key_len == 0 || key_len > 32) {
    throw std::invalid_argument("Derived key length must be in 1..32");
  }
  std::vector<uint8_t> combined;
  combined.reserve(key_a.size() + key_b.size());
  combined.insert(combined.end(), key_a.begin(), key_a.end());
  combined.insert(combined.end(), key_b.begin(), key_b.end());
  const std::vector<uint8_t> digest = SHA256(combined);
  return std::vector<uint8_t>(digest.begin(), digest.begin() + static_cast<std::ptrdiff_t>(key_len));
}

void ensure_openssl_providers() {
  static std::once_flag once;
  std::call_once(once, []() {
    OSSL_PROVIDER_load(nullptr, "default");
    OSSL_PROVIDER_load(nullptr, "legacy");
  });
}

std::vector<uint8_t> encrypt_message_payload(
    const AlgorithmSpec& alg,
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& plaintext) {
  if (!is_supported_algorithm(alg)) {
    throw std::invalid_argument("Unsupported algorithm specification");
  }
  const Mode mode = *parse_mode(alg.mode);
  const Padding padding = *parse_padding(alg.padding);
  std::vector<uint8_t> iv;
  if (mode != Mode::ECB) {
    iv = generate_random_bytes(alg.blocksize);
  }
  auto cipher = make_block_cipher(alg, key);
  CipherModule module(cipher, mode, padding, iv);
  const std::vector<uint8_t> ct = module.encrypt(plaintext);
  if (mode == Mode::ECB) {
    return ct;
  }
  std::vector<uint8_t> payload;
  payload.reserve(iv.size() + ct.size());
  payload.insert(payload.end(), iv.begin(), iv.end());
  payload.insert(payload.end(), ct.begin(), ct.end());
  return payload;
}

std::vector<uint8_t> decrypt_message_payload(
    const AlgorithmSpec& alg,
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& payload) {
  if (!is_supported_algorithm(alg)) {
    throw std::invalid_argument("Unsupported algorithm specification");
  }
  const Mode mode = *parse_mode(alg.mode);
  const Padding padding = *parse_padding(alg.padding);
  std::vector<uint8_t> iv;
  std::vector<uint8_t> ct;
  if (mode == Mode::ECB) {
    ct = payload;
  } else {
    if (payload.size() < alg.blocksize) {
      throw std::invalid_argument("Payload shorter than IV");
    }
    iv.assign(payload.begin(), payload.begin() + static_cast<std::ptrdiff_t>(alg.blocksize));
    ct.assign(payload.begin() + static_cast<std::ptrdiff_t>(alg.blocksize), payload.end());
  }
  auto cipher = make_block_cipher(alg, key);
  CipherModule module(cipher, mode, padding, iv);
  return module.decrypt(ct);
}

bool parse_envelope(const nlohmann::json& j, Envelope& out, std::string& err) {
  if (!j.is_object()) {
    err = "envelope must be a JSON object";
    return false;
  }
  if (!j.contains("type") || !j["type"].is_string() ||
      !j.contains("from") || !j["from"].is_string() ||
      !j.contains("to") || !j["to"].is_string() ||
      !j.contains("session_id") || !j["session_id"].is_string() ||
      !j.contains("payload") || !j["payload"].is_string()) {
    err = "envelope missing required string fields";
    return false;
  }
  out.type = j["type"].get<std::string>();
  if (out.type != "hello" && out.type != "ack" && out.type != "halfsecret" &&
      out.type != "msg" && out.type != "bye") {
    err = "invalid envelope type";
    return false;
  }
  out.from = j["from"].get<std::string>();
  out.to = j["to"].get<std::string>();
  if (!is_valid_client_id(out.from) || !is_valid_client_id(out.to)) {
    err = "invalid client_id in envelope";
    return false;
  }
  out.session_id = j["session_id"].get<std::string>();
  if (!is_valid_session_id(out.session_id)) {
    err = "invalid session_id in envelope";
    return false;
  }
  out.payload = j["payload"].get<std::string>();
  if (out.type == "bye" && !out.payload.empty()) {
    err = "bye payload must be empty";
    return false;
  }
  return true;
}

nlohmann::json envelope_to_json(const Envelope& env) {
  return nlohmann::json{
      {"type", env.type},
      {"from", env.from},
      {"to", env.to},
      {"session_id", env.session_id},
      {"payload", env.payload},
  };
}

std::string format_transfer_message(const TransferInfo& info) {
  if (!is_valid_amount(info.amount)) {
    throw std::invalid_argument("Invalid transfer amount");
  }
  if (!is_valid_transfer_token(info.token)) {
    throw std::invalid_argument("Invalid transfer token");
  }
  const std::string note = info.note.empty() ? "lab3 utalas" : info.note;
  return "OSSZEG=" + info.amount + "; TOKEN=" + info.token + "; MEGJEGYZES=" + note;
}

bool parse_transfer_message(std::string_view text, TransferInfo& out) {
  constexpr std::string_view kAmountPrefix = "OSSZEG=";
  if (!text.starts_with(kAmountPrefix)) return false;
  if (text.size() < 7 + 9) return false;
  const std::string_view amount = text.substr(7, 9);
  if (!is_valid_amount(amount)) return false;
  std::size_t pos = 16;
  if (pos >= text.size() || text[pos] != ';') return false;
  ++pos;
  while (pos < text.size() && text[pos] == ' ') ++pos;
  constexpr std::string_view kTokenPrefix = "TOKEN=";
  if (!text.substr(pos).starts_with(kTokenPrefix)) return false;
  pos += kTokenPrefix.size();
  if (pos + 16 > text.size()) return false;
  const std::string_view token = text.substr(pos, 16);
  if (!is_valid_transfer_token(token)) return false;
  pos += 16;
  std::string note;
  if (pos < text.size()) {
    if (text[pos] != ';') return false;
    ++pos;
    while (pos < text.size() && text[pos] == ' ') ++pos;
    constexpr std::string_view kNotePrefix = "MEGJEGYZES=";
    if (!text.substr(pos).starts_with(kNotePrefix)) return false;
    pos += kNotePrefix.size();
    note = std::string(text.substr(pos));
  }
  out.amount = std::string(amount);
  out.token = std::string(token);
  out.note = std::move(note);
  return true;
}

std::string format_transfer_log(const TransferInfo& info) {
  return "UTALAS osszeg=" + info.amount + " token=" + info.token;
}

HttpResult http_get(std::string_view base_url, std::string_view path, int timeout_sec) {
  HttpResult res;
  try {
    const ParsedUrl parsed = split_url(base_url);
    httplib::Client cli(parsed.origin);
    configure_client_timeouts(cli, timeout_sec);
    std::string full_path = parsed.base_path;
    if (!path.empty() && path.front() != '/') full_path.push_back('/');
    full_path.append(path);
    auto reply = cli.Get(full_path);
    if (!reply) {
      res.network_ok = false;
      res.error = httplib::to_string(reply.error());
      return res;
    }
    res.network_ok = true;
    res.status = reply->status;
    res.body = reply->body;
    return res;
  } catch (const std::exception& ex) {
    res.network_ok = false;
    res.error = ex.what();
    return res;
  }
}

HttpResult http_post_json(
    std::string_view base_url,
    std::string_view path,
    const std::string& json_body,
    int timeout_sec) {
  HttpResult res;
  try {
    const ParsedUrl parsed = split_url(base_url);
    httplib::Client cli(parsed.origin);
    configure_client_timeouts(cli, timeout_sec);
    std::string full_path = parsed.base_path;
    if (!path.empty() && path.front() != '/') full_path.push_back('/');
    full_path.append(path);
    auto reply = cli.Post(full_path, json_body, "application/json");
    if (!reply) {
      res.network_ok = false;
      res.error = httplib::to_string(reply.error());
      return res;
    }
    res.network_ok = true;
    res.status = reply->status;
    res.body = reply->body;
    return res;
  } catch (const std::exception& ex) {
    res.network_ok = false;
    res.error = ex.what();
    return res;
  }
}

std::string get_env_string(const char* name) {
  const char* val = std::getenv(name);
  return val ? std::string(val) : std::string();
}

int get_env_port(const char* name, int default_port) {
  const char* val = std::getenv(name);
  if (!val || *val == '\0') return default_port;
  char* end = nullptr;
  const long parsed = std::strtol(val, &end, 10);
  if (end == val || *end != '\0' || parsed <= 0 || parsed > 65535) {
    throw std::invalid_argument(std::string("Invalid port env var: ") + name);
  }
  return static_cast<int>(parsed);
}

}
