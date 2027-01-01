#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

#include "../core/PolicyEngine.hpp"
#include "../core/RuntimeConfig.hpp"
#include "../core/RuntimeLog.hpp"

namespace codex_proxy {

class VirtualIpPool {
public:
    static VirtualIpPool& Instance() {
        static VirtualIpPool s_pool(RuntimeConfig::Instance().fakeIp.cidr, "Local\\CodexProxy_FakeIP");
        return s_pool;
    }

    VirtualIpPool(std::string cidr, std::string sharedName) : sharedName_(std::move(sharedName)) {
        Ipv4Prefix parsed{};
        if (!PolicyEngine::ParseCidrV4(cidr, &parsed)) {
            RuntimeLog::Error("VirtualIpPool: CIDR 无效(" + cidr + ")，回退 198.18.0.0/15");
            cidr = "198.18.0.0/15";
            PolicyEngine::ParseCidrV4(cidr, &parsed);
        }
        baseHost_ = parsed.networkHostOrder;
        maskHost_ = parsed.maskHostOrder;
        poolSize_ = parsed.AddressCount();
        RuntimeLog::Info("VirtualIpPool: 已就绪 CIDR=" + cidr + ", capacity=" + std::to_string(poolSize_));
    }

    ~VirtualIpPool() {
        if (shmView_) UnmapViewOfFile(shmView_);
        if (shmMapping_) CloseHandle(shmMapping_);
        if (shmMutex_) CloseHandle(shmMutex_);
    }

    bool Contains(uint32_t ipv4NetOrder) const {
        return (ntohl(ipv4NetOrder) & maskHost_) == baseHost_;
    }

    uint32_t AllocateForDomain(const std::string& domain) {
        if (domain.empty() || domain.size() > kMaxDomainBytes || domain.find('\0') != domain.npos) return 0;
        std::lock_guard<std::mutex> guard(mu_);

        if (const auto it = domainToHost_.find(domain); it != domainToHost_.end()) {
            const uint32_t host = it->second;
            if (Cached(host)) return htonl(host);
        }
        if (poolSize_ <= 2) {
            RuntimeLog::Warn("VirtualIpPool: 地址池容量不足, size=" + std::to_string(poolSize_));
            return 0;
        }

        uint32_t ordinal = 0;
        const uint32_t assignedHost = AllocateAndPublish(domain, ordinal);
        Forget(assignedHost);
        hostToDomain_[assignedHost] = {domain, ordinal};
        domainToHost_[domain] = assignedHost;

        if (RuntimeLog::IsLevelEnabled(LogSeverity::Debug)) {
            RuntimeLog::Debug("VirtualIpPool: 分配 " + FormatIpv4(htonl(assignedHost)) + " -> " + domain);
        }
        return htonl(assignedHost);
    }

    std::string LookupDomain(uint32_t ipv4NetOrder) {
        std::lock_guard<std::mutex> guard(mu_);
        const uint32_t hostOrder = ntohl(ipv4NetOrder);
        if (auto* cached = Cached(hostOrder)) return cached->domain;

        uint32_t ordinal = 0;
        std::string shared = QuerySharedEntry(hostOrder, ordinal);
        if (!shared.empty()) {
            hostToDomain_[hostOrder] = {shared, ordinal};
            domainToHost_[shared] = hostOrder;
            return shared;
        }

        if ((hostOrder & maskHost_) == baseHost_) {
            RuntimeLog::Warn("VirtualIpPool: 虚拟地址未命中映射 " + FormatIpv4(ipv4NetOrder));
        }
        return {};
    }

    static std::string FormatIpv4(uint32_t ipv4NetOrder) {
        char buf[INET_ADDRSTRLEN] = {};
        in_addr a{};
        a.s_addr = ipv4NetOrder;
        return inet_ntop(AF_INET, &a, buf, sizeof(buf)) ? std::string(buf) : std::string{};
    }

private:
    static constexpr uint32_t kShmMagic = 0x43584650u; // "CXFP"
    static constexpr uint32_t kShmSlots = 4096u;
    static constexpr size_t kMaxDomainBytes = 255u;
    const std::string sharedName_;

    struct SharedSlot {
        uint32_t ipHostOrder;
        uint64_t timestampMs;
        char domain[kMaxDomainBytes + 1];
    };

    struct SharedDirectory {
        uint32_t magic;
        uint32_t capacity;
        LONG nextIndex;
        uint32_t reserved;
        SharedSlot slots[kShmSlots];
    };

    bool AcquireShmLock() const {
        if (!shmMutex_) return false;
        const DWORD rc = WaitForSingleObject(shmMutex_, INFINITE);
        return rc == WAIT_OBJECT_0 || rc == WAIT_ABANDONED;
    }

    void ReleaseShmLock() const {
        if (shmMutex_) ReleaseMutex(shmMutex_);
    }

    void AttachSharedDirectoryOnce() {
        std::call_once(shmFlag_, [this]() {
            const auto name = sharedName_ + "_Map";
            shmMutex_ = CreateMutexA(nullptr, FALSE, (sharedName_ + "_Mutex").c_str());
            if (!AcquireShmLock()) return;

            shmMapping_ = CreateFileMappingA(
                INVALID_HANDLE_VALUE,
                nullptr,
                PAGE_READWRITE,
                0,
                static_cast<DWORD>(sizeof(SharedDirectory)),
                name.c_str());
            if (!shmMapping_) {
                ReleaseShmLock();
                return;
            }
            const bool existed = (GetLastError() == ERROR_ALREADY_EXISTS);
            shmView_ = static_cast<SharedDirectory*>(
                MapViewOfFile(shmMapping_, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(SharedDirectory)));
            if (!shmView_) {
                CloseHandle(shmMapping_);
                shmMapping_ = nullptr;
                ReleaseShmLock();
                return;
            }

            if (!existed || shmView_->magic != kShmMagic || shmView_->capacity != kShmSlots) {
                std::memset(shmView_, 0, sizeof(SharedDirectory));
                shmView_->magic = kShmMagic;
                shmView_->capacity = kShmSlots;
            }
            ReleaseShmLock();
        });
    }

    struct Entry {
        std::string domain;
        uint32_t ordinal;
    };

    void Forget(uint32_t host) {
        const auto it = hostToDomain_.find(host);
        if (it == hostToDomain_.end()) return;
        const auto reverse = domainToHost_.find(it->second.domain);
        if (reverse != domainToHost_.end() && reverse->second == host) domainToHost_.erase(reverse);
        hostToDomain_.erase(it);
    }

    Entry* Cached(uint32_t host) {
        const auto it = hostToDomain_.find(host);
        if (it == hostToDomain_.end()) return nullptr;
        if (shmView_) {
            // A different writer can reuse this address after one pool cycle.
            const uint32_t next = static_cast<uint32_t>(InterlockedCompareExchange(&shmView_->nextIndex, 0, 0));
            const uint32_t latest = next - 1u;
            const auto issued = it->second.ordinal;
            if (latest < issued || latest - issued >= poolSize_ - 2) {
                Forget(host);
                return nullptr;
            }
        }
        return &it->second;
    }

    uint32_t AllocateAndPublish(std::string_view domain, uint32_t& ordinal) {
        AttachSharedDirectoryOnce();
        const bool shared = shmView_ && AcquireShmLock();
        // Allocate under the same lock as publication. A per-process cursor
        // otherwise assigns the same first address to every process.
        ordinal = shared ? static_cast<uint32_t>(shmView_->nextIndex) : localIndex_++;
        const uint32_t offset = 1u + ordinal % static_cast<uint32_t>(poolSize_ - 2);
        const uint32_t address = baseHost_ | offset;
        if (shared) {
            SharedSlot& slot = shmView_->slots[ordinal % kShmSlots];
            slot.ipHostOrder = address;
            slot.timestampMs = GetTickCount64();
            std::memcpy(slot.domain, domain.data(), domain.size());
            slot.domain[domain.size()] = '\0';
            InterlockedExchange(&shmView_->nextIndex, static_cast<LONG>(ordinal + 1));
            ReleaseShmLock();
        }
        return address;
    }

    std::string QuerySharedEntry(uint32_t ipHostOrder, uint32_t& ordinal) {
        AttachSharedDirectoryOnce();
        if (!shmView_ || !AcquireShmLock()) return {};

        // Traverse the ring in publication order, newest first. Multiple writes
        // can share a GetTickCount64 value, including across the last slot.
        char found[kMaxDomainBytes + 1] = {};
        for (uint32_t i = 0; i < kShmSlots; ++i) {
            ordinal = static_cast<uint32_t>(shmView_->nextIndex) - 1u - i;
            const SharedSlot& slot = shmView_->slots[ordinal % kShmSlots];
            if (slot.ipHostOrder == ipHostOrder && slot.domain[0] != '\0') {
                std::memcpy(found, slot.domain, kMaxDomainBytes);
                break;
            }
        }
        ReleaseShmLock();
        return found;
    }

    std::unordered_map<uint32_t, Entry> hostToDomain_;
    std::unordered_map<std::string, uint32_t> domainToHost_;
    std::mutex mu_;
    uint32_t baseHost_ = 0;
    uint32_t maskHost_ = 0;
    uint64_t poolSize_ = 0;
    uint32_t localIndex_ = 0;

    HANDLE shmMapping_ = nullptr;
    HANDLE shmMutex_ = nullptr;
    SharedDirectory* shmView_ = nullptr;
    std::once_flag shmFlag_;
};

} // namespace codex_proxy
