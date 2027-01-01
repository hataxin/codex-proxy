#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <cstdint>
#include <string>

#include "core/RuntimeState.hpp"

int main() {
    using codex_proxy::RuntimeState;

    assert(std::string(RuntimeState::kStatusFileName) == "load-status.json");

    const std::string ok = RuntimeState::FormatLoadStatusJson(
        "C:\\codex\\codex_proxy.dll|size=0:1|mtime=2:3", true, 42, "ChatGPT.exe", 1764428000000LL);
    const auto j = nlohmann::json::parse(ok);
    assert(j["v"].get<int>() == 1);
    assert(j["identity"].get<std::string>() == "C:\\codex\\codex_proxy.dll|size=0:1|mtime=2:3");
    assert(j["success"].get<bool>());
    assert(j["pid"].get<unsigned long>() == 42);
    assert(j["process"].get<std::string>() == "ChatGPT.exe");
    assert(j["time"].get<int64_t>() == 1764428000000LL);
    assert(!ok.empty() && ok.back() == '\n');

    const auto jf = nlohmann::json::parse(RuntimeState::FormatLoadStatusJson("id", false, 1, "codex.exe", 0));
    assert(!jf["success"].get<bool>());

    const std::string gbk = std::string("C:\\Users\\") + "\xC4\xE3" + "\\codex_proxy.dll";
    const std::string t1 = RuntimeState::FormatLoadStatusJson(gbk, false, 1, "codex.exe", 0);
    const std::string t2 = RuntimeState::FormatLoadStatusJson(gbk, false, 1, "codex.exe", 0);
    assert(t1 == t2);
    const auto jg = nlohmann::json::parse(t1, nullptr, false);
    assert(!jg.is_discarded() && jg.is_object() && jg["identity"].is_string());

    const std::string st = RuntimeState::FormatLoadStatusJson("id-a", true, 1, "codex.exe", 5);
    assert(RuntimeState::MatchesPreviousSuccess(st, "id-a"));
    assert(!RuntimeState::MatchesPreviousSuccess(st, "id-b"));
    assert(!RuntimeState::MatchesPreviousSuccess(RuntimeState::FormatLoadStatusJson("id-a", false, 1, "codex.exe", 5), "id-a"));
    assert(!RuntimeState::MatchesPreviousSuccess("garbage", "id-a"));
    assert(!RuntimeState::MatchesPreviousSuccess("", "id-a"));
    assert(!RuntimeState::MatchesPreviousSuccess("{\"v\":2,\"success\":true,\"identity\":\"id-a\"}", "id-a"));
    assert(RuntimeState::MatchesPreviousSuccess(RuntimeState::FormatLoadStatusJson(gbk, true, 1, "codex.exe", 0), gbk));
    return 0;
}
