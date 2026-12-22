#ifndef COMMON_HPP
#define COMMON_HPP

#include "rsa.hpp"

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace lab3 {

struct ParsedUrl {
  std::string origin;
  std::string base_path;
};

struct HttpResult {
  bool network_ok = false;
  int status = 0;
  std::string body;
  std::string error;
};

struct AlgorithmSpec {
  std::string cipher;
  std::size_t blocksize = 0;
  std::string mode;
  std::string padding;
  bool operator==(const AlgorithmSpec&) const = default;
};

struct Envelope {
  std::string type;
  std::string from;
  std::string to;
  std::string session_id;
  std::string payload;
};

struct TransferInfo {
  std::string amount;
  std::string token;
  std::string note;
};

class Logger {
public:
  explicit Logger(std::string actor_id);
  void log(std::string_view session_id, std::string_view event);
  std::string dump() const;
  std::string actor_id() const;

private:
  std::string actor_id_;
  mutable std::mutex mutex_;
  std::string buffer_;
};

std::string base64_encode(const std::vector<uint8_t>& data);
std::vector<uint8_t> base64_decode(std::string_view input);

std::string bytes_to_hex(const std::vector<uint8_t>& data);
std::vector<uint8_t> hex_to_bytes(std::string_view hex);

std::vector<uint8_t> generate_random_bytes(std::size_t len);
std::string generate_session_id();

std::string normalize_url(std::string_view url);
bool is_valid_http_url(std::string_view url);
ParsedUrl split_url(std::string_view url);

bool verify_control_token(std::string_view expected, std::string_view provided);

bool is_valid_client_id(std::string_view id);
bool is_valid_amount(std::string_view amount);
bool is_valid_transfer_token(std::string_view token);
bool is_valid_session_id(std::string_view session_id);
bool is_valid_utf8(std::string_view text);
std::size_t utf8_char_count(std::string_view text);

bool validate_pubkey_json(const nlohmann::json& pubkey, RsaPublicKey& out, std::string& err);
nlohmann::json pubkey_to_json(const RsaPublicKey& pub);

AlgorithmSpec mandatory_algorithm();
bool is_supported_algorithm(const AlgorithmSpec& alg);
bool contains_mandatory_algorithm(const std::vector<AlgorithmSpec>& list);
bool parse_algorithm_spec(const nlohmann::json& j, AlgorithmSpec& out, std::string& err);
bool parse_algorithms_list(const nlohmann::json& j, std::vector<AlgorithmSpec>& out, std::string& err);
nlohmann::json algorithm_to_json(const AlgorithmSpec& alg);
nlohmann::json algorithms_to_json(const std::vector<AlgorithmSpec>& list);
std::optional<AlgorithmSpec> choose_algorithm(
    const std::vector<AlgorithmSpec>& initiator_list,
    const std::vector<AlgorithmSpec>& responder_list);

std::size_t symmetric_key_length(const std::string& cipher_name);
std::vector<uint8_t> derive_shared_key(
    const std::vector<uint8_t>& key_a,
    const std::vector<uint8_t>& key_b,
    std::size_t key_len);

void ensure_openssl_providers();
std::vector<uint8_t> encrypt_message_payload(
    const AlgorithmSpec& alg,
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& plaintext);
std::vector<uint8_t> decrypt_message_payload(
    const AlgorithmSpec& alg,
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& payload);

bool parse_envelope(const nlohmann::json& j, Envelope& out, std::string& err);
nlohmann::json envelope_to_json(const Envelope& env);

std::string format_transfer_message(const TransferInfo& info);
bool parse_transfer_message(std::string_view text, TransferInfo& out);
std::string format_transfer_log(const TransferInfo& info);

std::string sanitize_log_text(std::string_view text);
std::string iso8601_utc_now();

HttpResult http_get(std::string_view base_url, std::string_view path, int timeout_sec = 45);
HttpResult http_post_json(
    std::string_view base_url,
    std::string_view path,
    const std::string& json_body,
    int timeout_sec = 45);

std::string get_env_string(const char* name);
int get_env_port(const char* name, int default_port);

}

#endif
