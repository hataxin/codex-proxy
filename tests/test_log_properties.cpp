#include "core/RuntimeLog.hpp"
#include "Property.hpp"
#include <filesystem>
#include <fstream>
#include <set>
#include <thread>
#include <vector>

using codex_proxy::RuntimeLog;
namespace fs = std::filesystem;

int main() {
    const fs::path dir = RuntimeLog::DirectoryPath();
    // This target has a private output directory and never uses the fallback
    // location to test truncation.
    const fs::path bin = RuntimeLog::CurrentDllDirectory();
    CHECK(dir == bin / "logs" && bin.string().find("log-test-bin") != std::string::npos);
    const auto marker = dir / "proxy-notes.log";
    std::ofstream(marker) << "unrelated";
    RuntimeLog::Info("begin");
    CHECK(fs::exists(marker));
    SYSTEMTIME t{};
    GetLocalTime(&t);
    const auto date = t.wYear * 10000u + t.wMonth * 100u + t.wDay;
    const auto path = dir / ("proxy-" + std::to_string(date) + ".log");
    CHECK(fs::is_regular_file(path));
    constexpr auto limit = 10u * 1024 * 1024;
    fs::resize_file(path, limit - 4);
    RuntimeLog::Info("rotate");
    CHECK(fs::file_size(path) < 200);

    std::vector<std::thread> workers;
    for (int i = 0; i < 6; ++i) workers.emplace_back([i] {
        for (int j = 0; j < 200; ++j)
            RuntimeLog::Info("row=" + std::to_string(i * 200 + j));
    });
    for (auto& worker : workers) worker.join();
    std::ifstream in(path, std::ios::binary);
    std::string line;
    CHECK(std::getline(in, line) && line.find("rotate\r") != line.npos);
    std::set<std::string> rows;
    while (std::getline(in, line)) {
        auto pos = line.find("row=");
        CHECK(pos != line.npos && line.back() == '\r');
        CHECK(rows.insert(line.substr(pos + 4, line.size() - pos - 5)).second);
    }
    CHECK(rows.size() == 1200);
    for (int i = 0; i < 1200; ++i) CHECK(rows.count(std::to_string(i)));
    in.close();
    fs::remove(marker);
}
