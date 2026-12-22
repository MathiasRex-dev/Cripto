#ifndef CLIENT_HPP
#define CLIENT_HPP

#include "common.hpp"
#include "rsa.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <httplib.h>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace lab3 {

class ClientNode {
public:
  ClientNode(
      std::string client_id,
      std::string public_url,
      std::string keyserver_url,
      std::string control_token,
      std::vector<AlgorithmSpec> algorithms)
      : client_id_(std::move(client_id)),
        public_url_(std::move(public_url)),
        keyserver_url_(std::move(keyserver_url)),
        control_token_(std::move(control_token)),
        algorithms_(std::move(algorithms)),
        logger_(client_id_) {
    if (!is_valid_client_id(client_id_)) {
      throw std::invalid_argument("Invalid CLIENT_ID");
    }
    if (!is_valid_http_url(public_url_)) {
      throw std::invalid_argument("Invalid PUBLIC_URL");
    }
    if (!is_valid_http_url(keyserver_url_)) {
      throw std::invalid_argument("Invalid KEYSERVER_URL");
    }
    if (control_token_.empty()) {
      throw std::invalid_argument("CONTROL_TOKEN cannot be empty");
    }
    if (!contains_mandatory_algorithm(algorithms_)) {
      throw std::invalid_argument("ALGORITHMS must include AES-128/16/CBC/SF");
    }
    for (const auto& alg : algorithms_) {
      if (!is_supported_algorithm(alg)) {
        throw std::invalid_argument("Unsupported algorithm in ALGORITHMS: " + alg.cipher);
      }
    }
    ensure_openssl_providers();
    keypair_ = generate_rsa_keypair();
    logger_.log("-", "KEYGEN bits=2048 e=65537");
    setup_routes();
  }

  ~ClientNode() {
    stop();
  }

  bool register_self() {
    std::string ks_url;
    RsaPublicKey pub;
    {
      std::lock_guard<std::mutex> lock(config_mutex_);
      ks_url = keyserver_url_;
      pub = keypair_.pub;
    }
    return register_with_keyserver(ks_url, pub);
  }

  bool listen(const std::string& host, int port) {
    logger_.log("-", "START host=" + host + " port=" + std::to_string(port));
    return server_.listen(host, port);
  }

  int bind_to_any_port(const std::string& host) {
    return server_.bind_to_any_port(host);
  }

  bool listen_after_bind() {
    return server_.listen_after_bind();
  }

  void wait_until_ready() {
    server_.wait_until_ready();
  }

  void stop() {
    server_.stop();
    join_all_workers();
  }

  void wait_for_workers() {
    join_all_workers();
  }

  std::string logs() const {
    return logger_.dump();
  }

private:
  enum class Role { Initiator, Responder };
  enum class Phase {
    WaitAck,
    WaitHalfSecret,
    WaitMsgReply,
    WaitBye,
    WaitPeerHalfSecret,
    ActiveResponder,
    Closed
  };

  struct SessionState {
    std::mutex mtx;
    std::string session_id;
    Role role = Role::Initiator;
    Phase phase = Phase::Closed;
    bool closed = false;
    std::string peer_id;
    std::string peer_url;
    RsaPublicKey peer_pub;
    std::string keyserver_url;
    RsaKeyPair local_keypair;
    std::vector<AlgorithmSpec> local_algorithms;
    std::optional<AlgorithmSpec> chosen_alg;
    std::vector<uint8_t> key_a;
    std::vector<uint8_t> key_b;
    std::vector<uint8_t> shared_key;
    std::optional<TransferInfo> transfer;
    std::vector<std::string> pending_texts;
    std::size_t next_msg_index = 0;
    std::size_t reply_counter = 0;
  };

  struct PeerInfo {
    std::string url;
    RsaPublicKey pub;
  };

  static std::string make_long_utf8_message(std::string_view prefix) {
    std::string msg(prefix);
    constexpr std::string_view kFiller =
        " Ez egy legalabb 256 karakter hosszu tesztuzenet a harmadik kriptografiai laborhoz, "
        "amely szekvencialis protokoll szerint, RFC 4648 base64 kodolassal es szimmetrikus "
        "tombtitkositassal kerul tovabbitasra.";
    while (utf8_char_count(msg) < 260) {
      msg.append(kFiller);
    }
    return msg;
  }

  bool check_token(const httplib::Request& req, httplib::Response& res) {
    if (!req.has_header("X-Control-Token")) {
      res.status = 401;
      res.set_content(R"({"error":"unauthorized"})", "application/json");
      return false;
    }
    const std::string provided = req.get_header_value("X-Control-Token");
    if (!verify_control_token(control_token_, provided)) {
      res.status = 401;
      res.set_content(R"({"error":"unauthorized"})", "application/json");
      return false;
    }
    return true;
  }

  void spawn_worker(std::function<void()> fn) {
    std::lock_guard<std::mutex> lock(workers_mutex_);
    auto it = workers_.begin();
    while (it != workers_.end()) {
      if (it->first->load()) {
        if (it->second.joinable()) it->second.join();
        it = workers_.erase(it);
      } else {
        ++it;
      }
    }
    auto done = std::make_shared<std::atomic<bool>>(false);
    workers_.emplace_back(done, std::thread([done, task = std::move(fn)]() {
      try {
        task();
      } catch (...) {
      }
      done->store(true);
    }));
  }

  void join_all_workers() {
    std::vector<std::pair<std::shared_ptr<std::atomic<bool>>, std::thread>> local;
    {
      std::lock_guard<std::mutex> lock(workers_mutex_);
      local.swap(workers_);
    }
    for (auto& entry : local) {
      if (entry.second.joinable()) {
        entry.second.join();
      }
    }
  }

  bool register_with_keyserver(const std::string& ks_url, const RsaPublicKey& pub) {
    const nlohmann::json body{
        {"client_id", client_id_},
        {"url", public_url_},
        {"pubkey", pubkey_to_json(pub)},
    };
    const HttpResult res = http_post_json(normalize_url(ks_url), "/register", body.dump(), 45);
    if (!res.network_ok || res.status != 200) {
      logger_.log(
          "-",
          "REGISTER_FAILED url=" + ks_url + " status=" + std::to_string(res.status) +
              " err=" + res.error);
      return false;
    }
    logger_.log("-", "REGISTER_OK keyserver=" + ks_url + " public_url=" + public_url_);
    return true;
  }

  std::optional<PeerInfo> lookup_peer(
      const std::string& ks_url,
      const std::string& peer_id,
      std::string_view session_id,
      bool& network_failed) {
    network_failed = false;
    const HttpResult res = http_get(normalize_url(ks_url), "/lookup/" + peer_id, 45);
    if (!res.network_ok || res.status >= 500) {
      network_failed = true;
      logger_.log(
          session_id,
          "LOOKUP_FAILED peer=" + peer_id + " status=" + std::to_string(res.status) +
              " err=" + res.error);
      return std::nullopt;
    }
    if (res.status != 200) {
      logger_.log(
          session_id,
          "LOOKUP_FAILED peer=" + peer_id + " status=" + std::to_string(res.status));
      return std::nullopt;
    }
    try {
      const nlohmann::json j = nlohmann::json::parse(res.body);
      if (!j.is_object() || !j.contains("url") || !j["url"].is_string() ||
          !j.contains("pubkey")) {
        logger_.log(session_id, "LOOKUP_INVALID peer=" + peer_id);
        return std::nullopt;
      }
      PeerInfo info;
      info.url = j["url"].get<std::string>();
      if (!is_valid_http_url(info.url)) {
        logger_.log(session_id, "LOOKUP_INVALID_URL peer=" + peer_id);
        return std::nullopt;
      }
      std::string err;
      if (!validate_pubkey_json(j["pubkey"], info.pub, err)) {
        logger_.log(session_id, "LOOKUP_INVALID_PUBKEY peer=" + peer_id + " err=" + err);
        return std::nullopt;
      }
      logger_.log(session_id, "LOOKUP_OK peer=" + peer_id + " url=" + info.url);
      return info;
    } catch (const std::exception& ex) {
      logger_.log(session_id, std::string("LOOKUP_PARSE_ERROR err=") + ex.what());
      return std::nullopt;
    }
  }

  bool send_envelope(const std::string& peer_url, const Envelope& env) {
    const std::string body = envelope_to_json(env).dump();
    logger_.log(
        env.session_id,
        "SEND type=" + env.type + " to=" + env.to + " payload_len=" +
            std::to_string(env.payload.size()));
    const HttpResult res = http_post_json(normalize_url(peer_url), "/inbox", body, 45);
    if (!res.network_ok || (res.status != 200 && res.status != 202)) {
      logger_.log(
          env.session_id,
          "SEND_FAILED type=" + env.type + " to=" + env.to +
              " status=" + std::to_string(res.status) + " err=" + res.error);
      return false;
    }
    return true;
  }

  void close_session(const std::shared_ptr<SessionState>& s, std::string_view reason) {
    std::lock_guard<std::mutex> lock(s->mtx);
    s->closed = true;
    s->phase = Phase::Closed;
    logger_.log(s->session_id, "SESSION_CLOSED reason=" + std::string(reason));
  }

  void process_incoming(const Envelope& env) {
    logger_.log(
        env.session_id,
        "RECV type=" + env.type + " from=" + env.from + " to=" + env.to +
            " payload_len=" + std::to_string(env.payload.size()));

    if (env.to != client_id_) {
      logger_.log(
          env.session_id,
          "IGNORED_WRONG_TO expected=" + client_id_ + " got=" + env.to);
      return;
    }

    if (env.type == "hello") {
      handle_hello(env);
      return;
    }

    std::shared_ptr<SessionState> s;
    {
      std::lock_guard<std::mutex> lock(sessions_mutex_);
      auto it = sessions_.find(env.session_id);
      if (it != sessions_.end()) s = it->second;
    }
    if (!s) {
      logger_.log(env.session_id, "IGNORED_UNKNOWN_SESSION type=" + env.type);
      return;
    }

    {
      std::lock_guard<std::mutex> lock(s->mtx);
      if (s->closed || s->phase == Phase::Closed) {
        logger_.log(env.session_id, "IGNORED_CLOSED_SESSION type=" + env.type);
        return;
      }
      if (env.from != s->peer_id) {
        logger_.log(env.session_id, "IGNORED_WRONG_PEER from=" + env.from);
        return;
      }
    }

    if (env.type == "bye") {
      close_session(s, "bye");
    } else if (env.type == "ack") {
      handle_ack(s, env);
    } else if (env.type == "halfsecret") {
      handle_halfsecret(s, env);
    } else if (env.type == "msg") {
      handle_msg(s, env);
    }
  }

  void handle_hello(const Envelope& env) {
    {
      std::lock_guard<std::mutex> lock(sessions_mutex_);
      if (sessions_.find(env.session_id) != sessions_.end()) {
        logger_.log(env.session_id, "IGNORED_DUPLICATE_HELLO");
        return;
      }
    }

    std::string raw_json;
    std::vector<AlgorithmSpec> peer_algs;
    try {
      const std::vector<uint8_t> decoded = base64_decode(env.payload);
      raw_json.assign(decoded.begin(), decoded.end());
      if (!is_valid_utf8(raw_json)) {
        logger_.log(env.session_id, "ERROR hello invalid utf8");
        return;
      }
      const nlohmann::json j = nlohmann::json::parse(raw_json);
      if (!j.is_object() || !j.contains("algorithms")) {
        logger_.log(env.session_id, "ERROR hello missing algorithms");
        return;
      }
      std::string err;
      if (!parse_algorithms_list(j["algorithms"], peer_algs, err)) {
        logger_.log(env.session_id, "ERROR hello invalid algorithms: " + err);
        return;
      }
    } catch (const std::exception& ex) {
      logger_.log(env.session_id, std::string("ERROR hello decode failed: ") + ex.what());
      return;
    }

    std::string ks_url;
    RsaKeyPair local_kp;
    std::vector<AlgorithmSpec> local_algs;
    {
      std::lock_guard<std::mutex> lock(config_mutex_);
      ks_url = keyserver_url_;
      local_kp = keypair_;
      local_algs = algorithms_;
    }

    bool network_failed = false;
    const auto peer_info = lookup_peer(ks_url, env.from, env.session_id, network_failed);
    if (!peer_info.has_value()) {
      return;
    }

    const std::optional<AlgorithmSpec> chosen = choose_algorithm(peer_algs, local_algs);
    auto s = std::make_shared<SessionState>();
    s->session_id = env.session_id;
    s->role = Role::Responder;
    s->phase = chosen.has_value() ? Phase::WaitPeerHalfSecret : Phase::WaitBye;
    s->peer_id = env.from;
    s->peer_url = peer_info->url;
    s->peer_pub = peer_info->pub;
    s->keyserver_url = ks_url;
    s->local_keypair = std::move(local_kp);
    s->local_algorithms = local_algs;
    s->chosen_alg = chosen;

    {
      std::lock_guard<std::mutex> lock(sessions_mutex_);
      if (!sessions_.emplace(env.session_id, s).second) {
        logger_.log(env.session_id, "IGNORED_DUPLICATE_HELLO");
        return;
      }
    }

    nlohmann::json ack_json{
        {"algorithms", algorithms_to_json(local_algs)},
        {"chosen", chosen.has_value() ? algorithm_to_json(*chosen) : nlohmann::json(nullptr)},
    };
    logger_.log(
        env.session_id,
        "CHOSEN " + (chosen.has_value() ? algorithm_to_json(*chosen).dump() : std::string("null")));
    const std::string ack_str = ack_json.dump();
    const std::vector<uint8_t> ack_bytes(ack_str.begin(), ack_str.end());
    const Envelope ack_env{
        "ack",
        client_id_,
        s->peer_id,
        s->session_id,
        base64_encode(ack_bytes),
    };
    if (!send_envelope(s->peer_url, ack_env)) {
      close_session(s, "send_ack_failed");
    }
  }

  void handle_ack(const std::shared_ptr<SessionState>& s, const Envelope& env) {
    std::vector<AlgorithmSpec> local_algs;
    RsaPublicKey peer_pub;
    std::string peer_url;
    std::string peer_id;
    {
      std::lock_guard<std::mutex> lock(s->mtx);
      if (s->role != Role::Initiator || s->phase != Phase::WaitAck) {
        logger_.log(env.session_id, "IGNORED_UNEXPECTED_ACK");
        return;
      }
      local_algs = s->local_algorithms;
      peer_pub = s->peer_pub;
      peer_url = s->peer_url;
      peer_id = s->peer_id;
    }

    std::vector<AlgorithmSpec> peer_algs;
    std::optional<AlgorithmSpec> chosen;
    try {
      const std::vector<uint8_t> decoded = base64_decode(env.payload);
      const std::string raw_json(decoded.begin(), decoded.end());
      if (!is_valid_utf8(raw_json)) {
        close_session(s, "ack_invalid_utf8");
        return;
      }
      const nlohmann::json j = nlohmann::json::parse(raw_json);
      if (!j.is_object() || !j.contains("algorithms") || !j.contains("chosen")) {
        close_session(s, "ack_missing_fields");
        return;
      }
      std::string err;
      if (!parse_algorithms_list(j["algorithms"], peer_algs, err)) {
        close_session(s, "ack_invalid_algorithms");
        return;
      }
      if (!j["chosen"].is_null()) {
        AlgorithmSpec spec;
        if (!parse_algorithm_spec(j["chosen"], spec, err)) {
          close_session(s, "ack_invalid_chosen");
          return;
        }
        chosen = std::move(spec);
      }
    } catch (const std::exception& ex) {
      logger_.log(env.session_id, std::string("ERROR ack decode failed: ") + ex.what());
      close_session(s, "ack_decode_error");
      return;
    }

    const std::optional<AlgorithmSpec> expected = choose_algorithm(local_algs, peer_algs);
    if (!chosen.has_value() || !expected.has_value() || *chosen != *expected ||
        !is_supported_algorithm(*chosen)) {
      logger_.log(env.session_id, "NO_VALID_COMMON_ALGORITHM sending bye");
      close_session(s, "no_common_algorithm");
      const Envelope bye_env{"bye", client_id_, peer_id, env.session_id, ""};
      send_envelope(peer_url, bye_env);
      return;
    }

    logger_.log(env.session_id, "CHOSEN " + algorithm_to_json(*chosen).dump());
    const std::vector<uint8_t> key_a = generate_random_bytes(32);
    logger_.log(env.session_id, "KEY_A hex=" + bytes_to_hex(key_a));

    std::vector<uint8_t> enc_key_a;
    try {
      enc_key_a = rsa_oaep_encrypt(peer_pub, key_a);
    } catch (const std::exception& ex) {
      logger_.log(env.session_id, std::string("ERROR rsa_oaep_encrypt failed: ") + ex.what());
      close_session(s, "rsa_encrypt_error");
      return;
    }

    {
      std::lock_guard<std::mutex> lock(s->mtx);
      if (s->closed || s->phase != Phase::WaitAck) return;
      s->chosen_alg = chosen;
      s->key_a = key_a;
      s->phase = Phase::WaitHalfSecret;
    }

    const Envelope hs_env{
        "halfsecret",
        client_id_,
        peer_id,
        env.session_id,
        base64_encode(enc_key_a),
    };
    if (!send_envelope(peer_url, hs_env)) {
      close_session(s, "send_halfsecret_failed");
    }
  }

  void handle_halfsecret(const std::shared_ptr<SessionState>& s, const Envelope& env) {
    Role role;
    RsaPrivateKey local_priv;
    RsaPublicKey peer_pub;
    std::string peer_url;
    std::string peer_id;
    std::optional<AlgorithmSpec> chosen;
    std::vector<uint8_t> existing_key_a;
    std::optional<TransferInfo> transfer;
    {
      std::lock_guard<std::mutex> lock(s->mtx);
      role = s->role;
      if (role == Role::Initiator && s->phase != Phase::WaitHalfSecret) {
        logger_.log(env.session_id, "IGNORED_UNEXPECTED_HALFSECRET");
        return;
      }
      if (role == Role::Responder && s->phase != Phase::WaitPeerHalfSecret) {
        logger_.log(env.session_id, "IGNORED_UNEXPECTED_HALFSECRET");
        return;
      }
      local_priv = s->local_keypair.priv;
      peer_pub = s->peer_pub;
      peer_url = s->peer_url;
      peer_id = s->peer_id;
      chosen = s->chosen_alg;
      existing_key_a = s->key_a;
      transfer = s->transfer;
    }

    if (!chosen.has_value()) {
      close_session(s, "missing_chosen_alg");
      return;
    }

    std::vector<uint8_t> peer_secret;
    try {
      const std::vector<uint8_t> ct = base64_decode(env.payload);
      peer_secret = rsa_oaep_decrypt(local_priv, ct);
      if (peer_secret.size() != 32) {
        throw std::runtime_error("halfsecret must decrypt to 32 bytes");
      }
    } catch (const std::exception& ex) {
      logger_.log(env.session_id, std::string("ERROR halfsecret decrypt failed: ") + ex.what());
      close_session(s, "halfsecret_error");
      return;
    }

    const std::size_t key_len = symmetric_key_length(chosen->cipher);

    if (role == Role::Responder) {
      logger_.log(env.session_id, "KEY_A hex=" + bytes_to_hex(peer_secret));
      const std::vector<uint8_t> key_b = generate_random_bytes(32);
      logger_.log(env.session_id, "KEY_B hex=" + bytes_to_hex(key_b));
      const std::vector<uint8_t> shared = derive_shared_key(peer_secret, key_b, key_len);
      logger_.log(env.session_id, "SHARED_KEY K=" + bytes_to_hex(shared));

      std::vector<uint8_t> enc_key_b;
      try {
        enc_key_b = rsa_oaep_encrypt(peer_pub, key_b);
      } catch (const std::exception& ex) {
        logger_.log(env.session_id, std::string("ERROR rsa_oaep_encrypt failed: ") + ex.what());
        close_session(s, "rsa_encrypt_error");
        return;
      }

      {
        std::lock_guard<std::mutex> lock(s->mtx);
        if (s->closed || s->phase != Phase::WaitPeerHalfSecret) return;
        s->key_a = peer_secret;
        s->key_b = key_b;
        s->shared_key = shared;
        s->phase = Phase::ActiveResponder;
      }

      const Envelope hs_env{
          "halfsecret",
          client_id_,
          peer_id,
          env.session_id,
          base64_encode(enc_key_b),
      };
      if (!send_envelope(peer_url, hs_env)) {
        close_session(s, "send_halfsecret_failed");
      }
      return;
    }

    logger_.log(env.session_id, "KEY_B hex=" + bytes_to_hex(peer_secret));
    const std::vector<uint8_t> shared = derive_shared_key(existing_key_a, peer_secret, key_len);
    logger_.log(env.session_id, "SHARED_KEY K=" + bytes_to_hex(shared));

    std::vector<std::string> queue;
    if (transfer.has_value()) {
      queue.push_back(format_transfer_message(*transfer));
    }
    queue.push_back(make_long_utf8_message("[MSG 1]"));
    queue.push_back(make_long_utf8_message("[MSG 2]"));

    const std::string first_msg = queue[0];
    {
      std::lock_guard<std::mutex> lock(s->mtx);
      if (s->closed || s->phase != Phase::WaitHalfSecret) return;
      s->key_b = peer_secret;
      s->shared_key = shared;
      s->pending_texts = std::move(queue);
      s->next_msg_index = 1;
      s->phase = Phase::WaitMsgReply;
    }

    if (!send_encrypted_msg(s, peer_url, peer_id, *chosen, shared, first_msg)) {
      close_session(s, "send_msg_failed");
    }
  }

  bool send_encrypted_msg(
      const std::shared_ptr<SessionState>& s,
      const std::string& peer_url,
      const std::string& peer_id,
      const AlgorithmSpec& chosen,
      const std::vector<uint8_t>& shared_key,
      const std::string& plaintext) {
    try {
      const std::vector<uint8_t> pt_bytes(plaintext.begin(), plaintext.end());
      const std::vector<uint8_t> payload_bytes =
          encrypt_message_payload(chosen, shared_key, pt_bytes);
      const std::string payload_b64 = base64_encode(payload_bytes);
      logger_.log(s->session_id, "SEND_PLAIN text=" + plaintext);
      const Envelope env{"msg", client_id_, peer_id, s->session_id, payload_b64};
      return send_envelope(peer_url, env);
    } catch (const std::exception& ex) {
      logger_.log(s->session_id, std::string("ERROR encrypt msg failed: ") + ex.what());
      return false;
    }
  }

  void handle_msg(const std::shared_ptr<SessionState>& s, const Envelope& env) {
    Role role;
    std::optional<AlgorithmSpec> chosen;
    std::vector<uint8_t> shared_key;
    std::string peer_url;
    std::string peer_id;
    {
      std::lock_guard<std::mutex> lock(s->mtx);
      role = s->role;
      if (role == Role::Initiator && s->phase != Phase::WaitMsgReply) {
        logger_.log(env.session_id, "IGNORED_UNEXPECTED_MSG");
        return;
      }
      if (role == Role::Responder && s->phase != Phase::ActiveResponder) {
        logger_.log(env.session_id, "IGNORED_UNEXPECTED_MSG");
        return;
      }
      chosen = s->chosen_alg;
      shared_key = s->shared_key;
      peer_url = s->peer_url;
      peer_id = s->peer_id;
    }

    if (!chosen.has_value() || shared_key.empty()) {
      close_session(s, "missing_session_key");
      return;
    }

    std::string plaintext;
    try {
      const std::vector<uint8_t> payload_bytes = base64_decode(env.payload);
      const std::vector<uint8_t> pt_bytes =
          decrypt_message_payload(*chosen, shared_key, payload_bytes);
      plaintext.assign(pt_bytes.begin(), pt_bytes.end());
      if (!is_valid_utf8(plaintext)) {
        throw std::invalid_argument("invalid utf8 plaintext");
      }
    } catch (const std::exception& ex) {
      logger_.log(env.session_id, std::string("ERROR msg decrypt/validate failed: ") + ex.what());
      close_session(s, "msg_error");
      return;
    }

    logger_.log(env.session_id, "RECV_PLAIN text=" + plaintext);

    if (role == Role::Responder) {
      TransferInfo info;
      if (parse_transfer_message(plaintext, info)) {
        logger_.log(env.session_id, format_transfer_log(info));
      }
      std::size_t reply_idx = 0;
      {
        std::lock_guard<std::mutex> lock(s->mtx);
        if (s->closed) return;
        reply_idx = ++s->reply_counter;
      }
      const std::string reply_text =
          make_long_utf8_message("[VALASZ " + std::to_string(reply_idx) + "]");
      if (!send_encrypted_msg(s, peer_url, peer_id, *chosen, shared_key, reply_text)) {
        close_session(s, "send_reply_failed");
      }
      return;
    }

    std::optional<std::string> next_text;
    {
      std::lock_guard<std::mutex> lock(s->mtx);
      if (s->closed || s->phase != Phase::WaitMsgReply) return;
      if (s->next_msg_index < s->pending_texts.size()) {
        next_text = s->pending_texts[s->next_msg_index];
        ++s->next_msg_index;
      } else {
        s->closed = true;
        s->phase = Phase::Closed;
      }
    }

    if (next_text.has_value()) {
      if (!send_encrypted_msg(s, peer_url, peer_id, *chosen, shared_key, *next_text)) {
        close_session(s, "send_next_msg_failed");
      }
    } else {
      logger_.log(env.session_id, "SESSION_CLOSED reason=complete");
      const Envelope bye_env{"bye", client_id_, peer_id, env.session_id, ""};
      send_envelope(peer_url, bye_env);
    }
  }

  void setup_routes() {
    server_.Get("/health", [](const httplib::Request&, httplib::Response& res) {
      res.status = 200;
      res.set_content(R"({"status":"ok"})", "application/json");
    });

    server_.Get("/log", [this](const httplib::Request& req, httplib::Response& res) {
      if (!check_token(req, res)) return;
      res.status = 200;
      res.set_content(logger_.dump(), "text/plain; charset=utf-8");
    });

    server_.Post("/inbox", [this](const httplib::Request& req, httplib::Response& res) {
      nlohmann::json body;
      try {
        body = nlohmann::json::parse(req.body);
      } catch (const std::exception&) {
        res.status = 400;
        res.set_content(R"({"error":"invalid json"})", "application/json");
        return;
      }
      Envelope env;
      std::string err;
      if (!parse_envelope(body, env, err)) {
        res.status = 400;
        res.set_content(nlohmann::json{{"error", err}}.dump(), "application/json");
        return;
      }
      res.status = 202;
      res.set_content(R"({"status":"accepted"})", "application/json");
      spawn_worker([this, env = std::move(env)]() {
        process_incoming(env);
      });
    });

    server_.Post("/control/configure", [this](const httplib::Request& req, httplib::Response& res) {
      if (!check_token(req, res)) return;
      nlohmann::json body;
      try {
        body = nlohmann::json::parse(req.body);
      } catch (const std::exception&) {
        res.status = 400;
        res.set_content(R"({"error":"invalid json"})", "application/json");
        return;
      }
      if (!body.is_object() || !body.contains("keyserver") || !body["keyserver"].is_string()) {
        res.status = 400;
        res.set_content(R"({"error":"keyserver is required"})", "application/json");
        return;
      }
      const std::string new_ks = body["keyserver"].get<std::string>();
      if (!is_valid_http_url(new_ks)) {
        res.status = 400;
        res.set_content(R"({"error":"invalid keyserver url"})", "application/json");
        return;
      }

      std::vector<AlgorithmSpec> new_algs;
      bool replace_algs = false;
      if (body.contains("algorithms") && !body["algorithms"].is_null()) {
        std::string err;
        if (!parse_algorithms_list(body["algorithms"], new_algs, err)) {
          res.status = 400;
          res.set_content(nlohmann::json{{"error", err}}.dump(), "application/json");
          return;
        }
        if (!contains_mandatory_algorithm(new_algs)) {
          res.status = 400;
          res.set_content(
              R"({"error":"algorithms must contain AES-128/16/CBC/SF"})",
              "application/json");
          return;
        }
        for (const auto& alg : new_algs) {
          if (!is_supported_algorithm(alg)) {
            res.status = 400;
            res.set_content(
                nlohmann::json{{"error", "unsupported algorithm: " + alg.cipher}}.dump(),
                "application/json");
            return;
          }
        }
        replace_algs = true;
      }

      const RsaKeyPair new_kp = generate_rsa_keypair();
      logger_.log("-", "KEYGEN bits=2048 e=65537 (reconfigure)");

      if (!register_with_keyserver(new_ks, new_kp.pub)) {
        logger_.log("-", "CONFIGURE_FAILED keyserver unreachable, keeping old state");
        res.status = 502;
        res.set_content(R"({"error":"keyserver unreachable"})", "application/json");
        return;
      }

      {
        std::lock_guard<std::mutex> lock(config_mutex_);
        keyserver_url_ = new_ks;
        keypair_ = new_kp;
        if (replace_algs) {
          algorithms_ = std::move(new_algs);
        }
      }
      logger_.log("-", "CONFIGURE_OK keyserver=" + new_ks);
      res.status = 200;
      res.set_content(R"({"status":"ok"})", "application/json");
    });

    server_.Post("/control/start", [this](const httplib::Request& req, httplib::Response& res) {
      if (!check_token(req, res)) return;
      nlohmann::json body;
      try {
        body = nlohmann::json::parse(req.body);
      } catch (const std::exception&) {
        res.status = 400;
        res.set_content(R"({"error":"invalid json"})", "application/json");
        return;
      }
      if (!body.is_object() || !body.contains("peer") || !body["peer"].is_string()) {
        res.status = 400;
        res.set_content(R"({"error":"peer is required"})", "application/json");
        return;
      }
      const std::string peer_id = body["peer"].get<std::string>();
      if (!is_valid_client_id(peer_id)) {
        res.status = 400;
        res.set_content(R"({"error":"invalid peer client_id"})", "application/json");
        return;
      }

      std::optional<TransferInfo> transfer;
      if (body.contains("transfer") && !body["transfer"].is_null()) {
        const auto& tj = body["transfer"];
        if (!tj.is_object() ||
            !tj.contains("amount") || !tj["amount"].is_string() ||
            !tj.contains("token") || !tj["token"].is_string()) {
          res.status = 400;
          res.set_content(R"({"error":"invalid transfer object"})", "application/json");
          return;
        }
        TransferInfo info;
        info.amount = tj["amount"].get<std::string>();
        info.token = tj["token"].get<std::string>();
        if (!is_valid_amount(info.amount) || !is_valid_transfer_token(info.token)) {
          res.status = 400;
          res.set_content(R"({"error":"invalid transfer amount or token"})", "application/json");
          return;
        }
        if (tj.contains("note") && !tj["note"].is_null()) {
          if (!tj["note"].is_string()) {
            res.status = 400;
            res.set_content(R"({"error":"transfer note must be a string"})", "application/json");
            return;
          }
          info.note = tj["note"].get<std::string>();
          if (!is_valid_utf8(info.note)) {
            res.status = 400;
            res.set_content(R"({"error":"transfer note must be valid utf8"})", "application/json");
            return;
          }
        }
        transfer = std::move(info);
      }

      std::string ks_url;
      RsaKeyPair local_kp;
      std::vector<AlgorithmSpec> local_algs;
      {
        std::lock_guard<std::mutex> lock(config_mutex_);
        ks_url = keyserver_url_;
        local_kp = keypair_;
        local_algs = algorithms_;
      }

      const std::string sid = generate_session_id();
      bool network_failed = false;
      const auto peer_info = lookup_peer(ks_url, peer_id, sid, network_failed);
      if (!peer_info.has_value()) {
        res.status = 502;
        res.set_content(
            network_failed ? R"({"error":"keyserver unreachable"})"
                           : R"({"error":"peer lookup failed"})",
            "application/json");
        return;
      }

      auto s = std::make_shared<SessionState>();
      s->session_id = sid;
      s->role = Role::Initiator;
      s->phase = Phase::WaitAck;
      s->peer_id = peer_id;
      s->peer_url = peer_info->url;
      s->peer_pub = peer_info->pub;
      s->keyserver_url = ks_url;
      s->local_keypair = std::move(local_kp);
      s->local_algorithms = local_algs;
      s->transfer = std::move(transfer);

      {
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        sessions_[sid] = s;
      }

      const nlohmann::json hello_json{{"algorithms", algorithms_to_json(local_algs)}};
      const std::string hello_str = hello_json.dump();
      const std::vector<uint8_t> hello_bytes(hello_str.begin(), hello_str.end());
      const Envelope hello_env{
          "hello",
          client_id_,
          peer_id,
          sid,
          base64_encode(hello_bytes),
      };

      const std::string target_url = peer_info->url;
      spawn_worker([this, s, target_url, hello_env]() {
        if (!send_envelope(target_url, hello_env)) {
          close_session(s, "send_hello_failed");
        }
      });

      res.status = 202;
      res.set_content(
          nlohmann::json{{"status", "started"}, {"session_id", sid}}.dump(),
          "application/json");
    });
  }

  std::string client_id_;
  std::string public_url_;
  std::string keyserver_url_;
  std::string control_token_;
  std::vector<AlgorithmSpec> algorithms_;
  RsaKeyPair keypair_;
  Logger logger_;
  httplib::Server server_;

  std::mutex config_mutex_;
  std::mutex sessions_mutex_;
  std::unordered_map<std::string, std::shared_ptr<SessionState>> sessions_;
  std::mutex workers_mutex_;
  std::vector<std::pair<std::shared_ptr<std::atomic<bool>>, std::thread>> workers_;
};

}

#endif
