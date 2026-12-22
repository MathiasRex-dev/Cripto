#include "client.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <iostream>
#include <nlohmann/json.hpp>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {

volatile std::sig_atomic_t g_shutdown = 0;

void handle_signal(int) {
  g_shutdown = 1;
}

}

int main() {
  try {
    const int port = lab3::get_env_port("PORT", 8081);
    const std::string client_id = lab3::get_env_string("CLIENT_ID");
    const std::string public_url = lab3::get_env_string("PUBLIC_URL");
    const std::string keyserver_url = lab3::get_env_string("KEYSERVER_URL");
    const std::string control_token = lab3::get_env_string("CONTROL_TOKEN");
    const std::string alg_env = lab3::get_env_string("ALGORITHMS");

    if (client_id.empty() || public_url.empty() || keyserver_url.empty() ||
        control_token.empty()) {
      std::cerr << "CLIENT_ID, PUBLIC_URL, KEYSERVER_URL and CONTROL_TOKEN are required\n";
      return 1;
    }

    std::vector<lab3::AlgorithmSpec> algorithms;
    if (alg_env.empty()) {
      algorithms.push_back(lab3::mandatory_algorithm());
    } else {
      std::string err;
      const nlohmann::json j = nlohmann::json::parse(alg_env);
      if (!lab3::parse_algorithms_list(j, algorithms, err)) {
        std::cerr << "Invalid ALGORITHMS: " << err << '\n';
        return 1;
      }
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    lab3::ClientNode node(client_id, public_url, keyserver_url, control_token, algorithms);
    node.register_self();

    std::atomic<bool> done{false};
    std::thread watcher([&]() {
      while (!done.load()) {
        if (g_shutdown != 0) {
          node.stop();
          break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
      }
    });

    const bool ok = node.listen("0.0.0.0", port);
    done.store(true);
    watcher.join();
    return ok ? 0 : 1;
  } catch (const std::exception& ex) {
    std::cerr << "client error: " << ex.what() << '\n';
    return 1;
  }
}
