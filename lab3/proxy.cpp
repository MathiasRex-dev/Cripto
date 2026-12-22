#include "proxy.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <iostream>
#include <stdexcept>
#include <thread>

namespace {

volatile std::sig_atomic_t g_shutdown = 0;

void handle_signal(int) {
  g_shutdown = 1;
}

}

int main() {
  try {
    const int port = lab3::get_env_port("PORT", 8083);
    const std::string public_url = lab3::get_env_string("PUBLIC_URL");
    const std::string control_token = lab3::get_env_string("CONTROL_TOKEN");

    if (public_url.empty() || control_token.empty()) {
      std::cerr << "PUBLIC_URL and CONTROL_TOKEN are required\n";
      return 1;
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    lab3::ProxyNode proxy(public_url, control_token);
    std::atomic<bool> done{false};
    std::thread watcher([&]() {
      while (!done.load()) {
        if (g_shutdown != 0) {
          proxy.stop();
          break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
      }
    });

    const bool ok = proxy.listen("0.0.0.0", port);
    done.store(true);
    watcher.join();
    return ok ? 0 : 1;
  } catch (const std::exception& ex) {
    std::cerr << "proxy error: " << ex.what() << '\n';
    return 1;
  }
}
