#ifndef KEYSERVER_HPP
#define KEYSERVER_HPP

#include "common.hpp"

#include <httplib.h>
#include <mutex>
#include <nlohmann/json.hpp>
#include <string>
#include <unordered_map>

namespace lab3 {

class KeyServerApp {
public:
  explicit KeyServerApp(std::string control_token)
      : control_token_(std::move(control_token)), logger_("keyserver") {
    setup_routes();
  }

  ~KeyServerApp() {
    stop();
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
  }

  std::string logs() const {
    return logger_.dump();
  }

private:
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

  void setup_routes() {
    server_.Get("/health", [](const httplib::Request&, httplib::Response& res) {
      res.status = 200;
      res.set_content(R"({"status":"ok"})", "application/json");
    });

    server_.Post("/register", [this](const httplib::Request& req, httplib::Response& res) {
      nlohmann::json body;
      try {
        body = nlohmann::json::parse(req.body);
      } catch (const std::exception&) {
        res.status = 400;
        res.set_content(R"({"error":"invalid json"})", "application/json");
        return;
      }
      if (!body.is_object() ||
          !body.contains("client_id") || !body["client_id"].is_string() ||
          !body.contains("url") || !body["url"].is_string() ||
          !body.contains("pubkey")) {
        res.status = 400;
        res.set_content(R"({"error":"missing required fields"})", "application/json");
        return;
      }
      const std::string client_id = body["client_id"].get<std::string>();
      if (!is_valid_client_id(client_id)) {
        res.status = 400;
        res.set_content(R"({"error":"invalid client_id"})", "application/json");
        return;
      }
      const std::string url = body["url"].get<std::string>();
      if (!is_valid_http_url(url)) {
        res.status = 400;
        res.set_content(R"({"error":"invalid url"})", "application/json");
        return;
      }
      RsaPublicKey pub;
      std::string err;
      if (!validate_pubkey_json(body["pubkey"], pub, err)) {
        res.status = 400;
        res.set_content(nlohmann::json{{"error", err}}.dump(), "application/json");
        return;
      }
      const nlohmann::json record{
          {"client_id", client_id},
          {"url", url},
          {"pubkey", {{"n", body["pubkey"]["n"].get<std::string>()}, {"e", "AQAB"}}},
      };
      {
        std::lock_guard<std::mutex> lock(mutex_);
        records_[client_id] = record;
      }
      logger_.log("-", "REGISTER client_id=" + client_id + " url=" + url);
      res.status = 200;
      res.set_content(R"({"status":"ok"})", "application/json");
    });

    server_.Get(R"(/lookup/([^/]+))", [this](const httplib::Request& req, httplib::Response& res) {
      const std::string client_id = req.matches[1].str();
      nlohmann::json found;
      bool exists = false;
      {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = records_.find(client_id);
        if (it != records_.end()) {
          found = it->second;
          exists = true;
        }
      }
      if (!exists) {
        logger_.log("-", "LOOKUP client_id=" + client_id + " status=404");
        res.status = 404;
        res.set_content(R"({"error":"not found"})", "application/json");
        return;
      }
      logger_.log("-", "LOOKUP client_id=" + client_id + " status=200");
      res.status = 200;
      res.set_content(found.dump(), "application/json");
    });

    server_.Get("/log", [this](const httplib::Request& req, httplib::Response& res) {
      if (!check_token(req, res)) return;
      res.status = 200;
      res.set_content(logger_.dump(), "text/plain; charset=utf-8");
    });
  }

  std::string control_token_;
  Logger logger_;
  httplib::Server server_;
  std::mutex mutex_;
  std::unordered_map<std::string, nlohmann::json> records_;
};

}

#endif
