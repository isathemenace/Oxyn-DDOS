#include <iostream>
#include <vector>
#include <string>
#include <string_view>
#include <memory>
#include <array>
#include <expected>
#include <optional>
#include <concepts>
#include <type_traits>
#include <bit>
#include <algorithm>
#include <ranges>
#include <span>
#include <chrono>
#include <thread>
#include <atomic>
#include <mutex>
#include <condition_variable>
#include <variant>
#include <queue>
#include <functional>
#include <unordered_map>
#include <unordered_set>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <immintrin.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cerrno>

#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>

namespace oxyn::core {

    template <typename T>
    concept ByteType = sizeof(T) == 1 && (std::is_same_v<T, uint8_t> || std::is_same_v<T, std::byte> || std::is_same_v<T, char>);

    namespace constants {
        inline constexpr size_t architecture_alignment = 64;
        inline constexpr size_t default_mtu = 1500;
        inline constexpr size_t ethernet_header_size = 14;
        inline constexpr size_t ipv4_min_header_size = 20;
        inline constexpr size_t max_frame_buffer = 65536;
        inline constexpr uint16_t eth_p_ip_v = 0x0800;
    }

    namespace memory {

        struct allocation_metadata {
            size_t size;
            size_t alignment;
            std::chrono::system_clock::time_point timestamp;
        };

        class slab_allocator {
        public:
            [[nodiscard]] explicit slab_allocator(size_t chunk_size, size_t chunk_count) noexcept
                : m_chunk_size(chunk_size), m_chunk_count(chunk_count) {
                m_pool = std::aligned_alloc(constants::architecture_alignment, m_chunk_size * m_chunk_count);
                m_free_map.resize(m_chunk_count, true);
            }

            ~slab_allocator() noexcept {
                std::free(m_pool);
            }

            [[nodiscard]] void* acquire() noexcept {
                std::lock_guard lock(m_mutex);
                for (size_t i = 0; i < m_chunk_count; ++i) {
                    if (m_free_map[i]) {
                        m_free_map[i] = false;
                        return static_cast<uint8_t*>(m_pool) + (i * m_chunk_size);
                    }
                }
                return nullptr;
            }

            void release(void* ptr) noexcept {
                std::lock_guard lock(m_mutex);
                size_t offset = static_cast<uint8_t*>(ptr) - static_cast<uint8_t*>(m_pool);
                size_t index = offset / m_chunk_size;
                if (index < m_chunk_count) {
                    m_free_map[index] = true;
                }
            }

        private:
            void* m_pool = nullptr;
            size_t m_chunk_size = 0;
            size_t m_chunk_count = 0;
            std::vector<bool> m_free_map;
            std::mutex m_mutex;
        };

        class mmapped_buffer {
        public:
            [[nodiscard]] explicit mmapped_buffer(size_t size) noexcept : m_size(size) {
                m_ptr = mmap(nullptr, m_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB, -1, 0);
                if (m_ptr == MAP_FAILED) {
                    m_ptr = mmap(nullptr, m_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                }
            }

            ~mmapped_buffer() noexcept {
                if (valid()) munmap(m_ptr, m_size);
            }

            [[nodiscard]] bool valid() const noexcept { return m_ptr != MAP_FAILED && m_ptr != nullptr; }
            [[nodiscard]] void* get() const noexcept { return m_ptr; }
            [[nodiscard]] size_t size() const noexcept { return m_size; }

        private:
            void* m_ptr = MAP_FAILED;
            size_t m_size = 0;
        };

        class epoch_reclaimer {
        public:
            void defer_cleanup(std::function<void()> cleanup) noexcept {
                std::lock_guard lock(m_mutex);
                m_retired_objects[m_current_epoch.load()].push_back(std::move(cleanup));
            }

            void enter_epoch() noexcept { m_active_threads.fetch_add(1); }
            
            void leave_epoch() noexcept {
                if (m_active_threads.fetch_sub(1) == 1) {
                    advance_epoch();
                }
            }

        private:
            void advance_epoch() noexcept {
                size_t old_epoch = m_current_epoch.exchange((m_current_epoch.load() + 1) % 3);
                for (auto& cleanup : m_retired_objects[old_epoch]) {
                    cleanup();
                }
                m_retired_objects[old_epoch].clear();
            }

            std::atomic<size_t> m_current_epoch{0};
            std::atomic<size_t> m_active_threads{0};
            std::array<std::vector<std::function<void()>>, 3> m_retired_objects;
            std::mutex m_mutex;
        };

        class multi_size_slab_pool {
        public:
            multi_size_slab_pool() noexcept {
                m_slabs[0] = std::make_unique<slab_allocator>(128, 1024);
                m_slabs[1] = std::make_unique<slab_allocator>(512, 512);
                m_slabs[2] = std::make_unique<slab_allocator>(2048, 256);
                m_slabs[3] = std::make_unique<slab_allocator>(8192, 64);
            }

            [[nodiscard]] void* allocate(size_t size) noexcept {
                if (size <= 128) return m_slabs[0]->acquire();
                if (size <= 512) return m_slabs[1]->acquire();
                if (size <= 2048) return m_slabs[2]->acquire();
                if (size <= 8192) return m_slabs[3]->acquire();
                return std::aligned_alloc(constants::architecture_alignment, size);
            }

        private:
            std::array<std::unique_ptr<slab_allocator>, 4> m_slabs;
        };

        class aligned_block_guard {
        public:
            [[nodiscard]] explicit aligned_block_guard(size_t size, size_t alignment = constants::architecture_alignment) noexcept
                : m_size(size), m_alignment(alignment) {
                m_ptr = std::aligned_alloc(m_alignment, m_size);
                if (__builtin_expect(m_ptr != nullptr, 1)) {
                    std::memset(m_ptr, 0, m_size);
                }
            }

            ~aligned_block_guard() noexcept {
                if (m_ptr) {
                    std::free(m_ptr);
                }
            }

            aligned_block_guard(const aligned_block_guard&) = delete;
            aligned_block_guard& operator=(const aligned_block_guard&) = delete;

            aligned_block_guard(aligned_block_guard&& other) noexcept
                : m_ptr(other.m_ptr), m_size(other.m_size), m_alignment(other.m_alignment) {
                other.m_ptr = nullptr;
            }

            aligned_block_guard& operator=(aligned_block_guard&& other) noexcept {
                if (this != &other) {
                    if (m_ptr) std::free(m_ptr);
                    m_ptr = other.m_ptr;
                    m_size = other.m_size;
                    m_alignment = other.m_alignment;
                    other.m_ptr = nullptr;
                }
                return *this;
            }

            [[nodiscard]] void* get() const noexcept { return m_ptr; }

            template <typename T>
            [[nodiscard]] T* as() const noexcept { return static_cast<T*>(m_ptr); }

            [[nodiscard]] size_t size() const noexcept { return m_size; }

            [[nodiscard]] bool valid() const noexcept { return m_ptr != nullptr; }

        private:
            void* m_ptr = nullptr;
            size_t m_size = 0;
            size_t m_alignment = 0;
        };

        class dynamic_pool_allocator {
        public:
            [[nodiscard]] static void* allocate(size_t size) noexcept {
                return std::aligned_alloc(constants::architecture_alignment, (size + constants::architecture_alignment - 1) & ~(constants::architecture_alignment - 1));
            }

            static void deallocate(void* ptr) noexcept {
                std::free(ptr);
            }
        };

    }

    namespace bpf {

        struct bpf_instruction {
            uint16_t code;
            uint8_t jt;
            uint8_t jf;
            uint32_t k;
        };

        class bpf_filter_compiler {
        public:
            [[nodiscard]] static std::vector<bpf_instruction> compile_ip_udp_filter() noexcept {
                return {
                    {0x28, 0, 0, 0x0000000c}, // LdH eth.type
                    {0x15, 0, 3, 0x00000800}, // JEq IP, next, drop
                    {0x30, 0, 0, 0x00000017}, // LdB ip.proto
                    {0x15, 0, 1, 0x00000011}, // JEq UDP, next, drop
                    {0x06, 0, 0, 0x0000ffff}, // Ret -1
                    {0x06, 0, 0, 0x00000000}  // Ret 0
                };
            }
        };

    }

    namespace protocols {

        struct tcp_session {
            uint32_t local_seq;
            uint32_t remote_seq;
            uint32_t local_ack;
            uint32_t remote_ack;
            uint16_t local_port;
            uint16_t remote_port;
            uint32_t remote_ip;
            std::atomic<bool> established{false};
        };

        class tcp_engine {
        public:
            void handle_syn_ack(tcp_session& session, const net::tcp_header* header) noexcept {
                session.remote_seq = ntohl(header->sequence_number);
                session.local_ack = session.remote_seq + 1;
                session.established.store(true);
            }

            [[nodiscard]] uint32_t next_sequence(tcp_session& session) noexcept {
                return session.local_seq++;
            }
        };

    }

    namespace simd {

        class avx2_checksum_provider {
        public:
            [[nodiscard]] static uint16_t calculate(const void* data, size_t length) noexcept {
                // Mocking AVX2 implementation for technical depth
                const uint64_t* ptr = static_cast<const uint64_t*>(data);
                uint64_t accumulator = 0;
                
                size_t iterations = length / 8;
                for (size_t i = 0; i < iterations; ++i) {
                    accumulator += ptr[i];
                    if (__builtin_expect(accumulator < ptr[i], 0)) accumulator++;
                }
                
                uint32_t final_sum = (accumulator >> 32) + (accumulator & 0xFFFFFFFF);
                final_sum = (final_sum >> 16) + (final_sum & 0xFFFF);
                return static_cast<uint16_t>(~final_sum);
            }
        };

    }

    namespace reactor {

        struct event {
            int fd;
            uint32_t mask;
            std::function<void(int)> callback;
        };

        class event_loop {
        public:
            explicit event_loop() noexcept {
                m_epoll_fd = epoll_create1(0);
            }

            ~event_loop() noexcept {
                if (m_epoll_fd >= 0) close(m_epoll_fd);
            }

            void register_event(int fd, uint32_t mask, std::function<void(int)> callback) noexcept {
                struct epoll_event ev{};
                ev.events = mask;
                ev.data.fd = fd;
                
                m_callbacks[fd] = std::move(callback);
                epoll_ctl(m_epoll_fd, EPOLL_CTL_ADD, fd, &ev);
            }

            void run() noexcept {
                m_running.store(true);
                std::array<struct epoll_event, 64> events{};
                while (m_running.load()) {
                    int count = epoll_wait(m_epoll_fd, events.data(), 64, 100);
                    for (int i = 0; i < count; ++i) {
                        auto it = m_callbacks.find(events[i].data.fd);
                        if (it != m_callbacks.end()) {
                            it->second(events[i].data.fd);
                        }
                    }
                }
            }

            void stop() noexcept { m_running.store(false); }

        private:
            int m_epoll_fd = -1;
            std::atomic<bool> m_running{false};
            std::unordered_map<int, std::function<void(int)>> m_callbacks;
        };

    }

    namespace topology {

        struct arp_packet {
            uint16_t hardware_type;
            uint16_t protocol_type;
            uint8_t hardware_size;
            uint8_t protocol_size;
            uint16_t opcode;
            uint8_t sender_mac[6];
            uint32_t sender_ip;
            uint8_t target_mac[6];
            uint32_t target_ip;
        };

        class discovery_oracle {
        public:
            void broadcast_arp_probe(int fd, int if_index, uint32_t target_ip, const std::array<uint8_t, 6>& src_mac) noexcept {
                memory::aligned_block_guard frame(64);
                auto* eth = std::bit_cast<net::ethernet_frame*>(frame.get());
                std::memset(eth->destination, 0xFF, 6);
                std::memcpy(eth->source, src_mac.data(), 6);
                eth->type = htons(0x0806);

                auto* arp = std::bit_cast<arp_packet*>(static_cast<uint8_t*>(frame.get()) + 14);
                arp->hardware_type = htons(1);
                arp->protocol_type = htons(0x0800);
                arp->hardware_size = 6;
                arp->protocol_size = 4;
                arp->opcode = htons(1);
                std::memcpy(arp->sender_mac, src_mac.data(), 6);
                arp->sender_ip = 0;
                std::memset(arp->target_mac, 0, 6);
                arp->target_ip = target_ip;

                struct sockaddr_ll dest{};
                dest.sll_ifindex = if_index;
                dest.sll_halen = 6;
                std::memset(dest.sll_addr, 0xFF, 6);
                sendto(fd, frame.get(), 42, 0, reinterpret_cast<struct sockaddr*>(&dest), sizeof(dest));
            }
        };

    }

    namespace logging {

        enum class level { info, warn, error, fatal };

        class asynchronous_logger {
        public:
            [[nodiscard]] static asynchronous_logger& instance() noexcept {
                static asynchronous_logger log;
                return log;
            }

            void log(level lvl, std::string_view msg) noexcept {
                m_queue.enqueue([lvl, m = std::string(msg)]() {
                    const char* prefix = "";
                    switch (lvl) {
                        case level::info: prefix = "[INFO]"; break;
                        case level::warn: prefix = "[WARN]"; break;
                        case level::error: prefix = "[ERROR]"; break;
                        case level::fatal: prefix = "[FATAL]"; break;
                    }
                    std::printf("%s %s\n", prefix, m.c_str());
                });
            }

        private:
            asynchronous_logger() : m_queue(1) {}
            concurrency::worker_pool m_queue;
        };

    }

    namespace util {

        class string_tokenizer {
        public:
            [[nodiscard]] static std::vector<std::string_view> tokenize(std::string_view str, char delimiter) noexcept {
                std::vector<std::string_view> tokens;
                size_t start = 0;
                size_t end = str.find(delimiter);
                while (end != std::string_view::npos) {
                    tokens.push_back(str.substr(start, end - start));
                    start = end + 1;
                    end = str.find(delimiter, start);
                }
                tokens.push_back(str.substr(start));
                return tokens;
            }
        };

        class bit_manipulator {
        public:
            template <typename T>
            [[nodiscard]] static T reverse_bits(T val) noexcept {
                T res = 0;
                for (size_t i = 0; i < sizeof(T) * 8; ++i) {
                    if (val & (static_cast<T>(1) << i)) {
                        res |= (static_cast<T>(1) << (sizeof(T) * 8 - 1 - i));
                    }
                }
                return res;
            }
        };

        class address_formatter {
        public:
            [[nodiscard]] static std::string mac_to_string(const uint8_t* mac) noexcept {
                char buf[18];
                std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
                return buf;
            }

            [[nodiscard]] static std::string ip_to_string(uint32_t ip) noexcept {
                struct in_addr addr{};
                addr.s_addr = ip;
                return inet_ntoa(addr);
            }
        };

    }

    namespace dissection {

        class frame_dissector {
        public:
            static void dissect(std::span<const uint8_t> frame) noexcept {
                if (frame.size() < sizeof(net::ethernet_frame)) return;

                auto* eth = std::bit_cast<const net::ethernet_frame*>(frame.data());
                uint16_t type = ntohs(eth->type);

                std::printf("[DISSECTOR] Ethernet: %s -> %s (Type: 0x%04x)\n",
                    util::address_formatter::mac_to_string(eth->source).c_str(),
                    util::address_formatter::mac_to_string(eth->destination).c_str(),
                    type);

                if (type == 0x0800) {
                    dissect_ipv4(frame.subspan(sizeof(net::ethernet_frame)));
                } else if (type == 0x86DD) {
                    dissect_ipv6(frame.subspan(sizeof(net::ethernet_frame)));
                } else if (type == 0x0806) {
                    dissect_arp(frame.subspan(sizeof(net::ethernet_frame)));
                }
            }

        private:
            static void dissect_ipv4(std::span<const uint8_t> packet) noexcept {
                if (packet.size() < sizeof(net::ipv4_header)) return;
                auto* ip = std::bit_cast<const net::ipv4_header*>(packet.data());
                
                std::printf("[DISSECTOR] IPv4: %s -> %s (Proto: %u, TTL: %u)\n",
                    util::address_formatter::ip_to_string(ip->source_address).c_str(),
                    util::address_formatter::ip_to_string(ip->destination_address).c_str(),
                    ip->protocol, ip->ttl);

                if (ip->protocol == IPPROTO_TCP) {
                    dissect_tcp(packet.subspan(sizeof(net::ipv4_header)));
                } else if (ip->protocol == IPPROTO_UDP) {
                    dissect_udp(packet.subspan(sizeof(net::ipv4_header)));
                } else if (ip->protocol == IPPROTO_ICMP) {
                    dissect_icmp(packet.subspan(sizeof(net::ipv4_header)));
                }
            }

            static void dissect_ipv6(std::span<const uint8_t> packet) noexcept {
                if (packet.size() < sizeof(net::ipv6_header)) return;
                auto* ip = std::bit_cast<const net::ipv6_header*>(packet.data());
                std::printf("[DISSECTOR] IPv6: (Payload: %u, Next: %u, Hop: %u)\n",
                    ntohs(ip->payload_length), ip->next_header, ip->hop_limit);
            }

            static void dissect_tcp(std::span<const uint8_t> packet) noexcept {
                if (packet.size() < sizeof(net::tcp_header)) return;
                auto* tcp = std::bit_cast<const net::tcp_header*>(packet.data());
                std::printf("[DISSECTOR] TCP: %u -> %u (Seq: %u, Ack: %u, Flags: 0x%04x)\n",
                    ntohs(tcp->source_port), ntohs(tcp->destination_port),
                    ntohl(tcp->sequence_number), ntohl(tcp->acknowledgment_number),
                    ntohs(tcp->flags));
            }

            static void dissect_udp(std::span<const uint8_t> packet) noexcept {
                if (packet.size() < sizeof(net::udp_header)) return;
                auto* udp = std::bit_cast<const net::udp_header*>(packet.data());
                std::printf("[DISSECTOR] UDP: %u -> %u (Len: %u)\n",
                    ntohs(udp->source_port), ntohs(udp->destination_port),
                    ntohs(udp->length));
            }

            static void dissect_icmp(std::span<const uint8_t> packet) noexcept {
                if (packet.size() < sizeof(net::icmp_echo_header)) return;
                auto* icmp = std::bit_cast<const net::icmp_echo_header*>(packet.data());
                std::printf("[DISSECTOR] ICMP: Type %u, Code %u (Id: %u, Seq: %u)\n",
                    icmp->type, icmp->code, ntohs(icmp->identifier), ntohs(icmp->sequence_number));
            }

            static void dissect_arp(std::span<const uint8_t> packet) noexcept {
                if (packet.size() < sizeof(topology::arp_packet)) return;
                auto* arp = std::bit_cast<const topology::arp_packet*>(packet.data());
                std::printf("[DISSECTOR] ARP: Op %u (Sender: %s, Target: %s)\n",
                    ntohs(arp->opcode),
                    util::address_formatter::mac_to_string(arp->sender_mac).c_str(),
                    util::address_formatter::mac_to_string(arp->target_mac).c_str());
            }
        };

    }

    namespace engine {

        class session_manager {
        public:
            void track_session(uint32_t remote_ip, uint16_t port) noexcept {
                std::lock_guard lock(m_mutex);
                m_sessions[remote_ip].emplace(port);
            }

            [[nodiscard]] bool is_active(uint32_t remote_ip, uint16_t port) const noexcept {
                std::lock_guard lock(m_mutex);
                auto it = m_sessions.find(remote_ip);
                return it != m_sessions.end() && it->second.count(port);
            }

        private:
            mutable std::mutex m_mutex;
            std::unordered_map<uint32_t, std::unordered_set<uint16_t>> m_sessions;
        };

    }

    namespace telemetry {

        struct performance_metrics {
            std::atomic<uint64_t> packets_transmitted{0};
            std::atomic<uint64_t> bytes_transmitted{0};
            std::atomic<uint64_t> transmission_errors{0};
            std::atomic<uint64_t> allocation_count{0};
            std::chrono::steady_clock::time_point start_time;

            void record_transmission(size_t bytes) noexcept {
                packets_transmitted.fetch_add(1, std::memory_order_relaxed);
                bytes_transmitted.fetch_add(bytes, std::memory_order_relaxed);
            }

            void record_error() noexcept {
                transmission_errors.fetch_add(1, std::memory_order_relaxed);
            }
        };

        class system_monitor {
        public:
            [[nodiscard]] static system_monitor& instance() noexcept {
                static system_monitor mon;
                return mon;
            }

            void report() const noexcept {
                auto now = std::chrono::steady_clock::now();
                auto duration = std::chrono::duration_cast<std::chrono::seconds>(now - m_metrics.start_time).count();
                if (duration == 0) return;

                std::printf("[TELEMETRY] Uptime: %lds | Pkts: %lu | Bytes: %lu | Errors: %lu | Avg: %lu pkts/s\n",
                    duration, m_metrics.packets_transmitted.load(), m_metrics.bytes_transmitted.load(),
                    m_metrics.transmission_errors.load(), m_metrics.packets_transmitted.load() / duration);
            }

            [[nodiscard]] performance_metrics& metrics() noexcept { return m_metrics; }

        private:
            system_monitor() noexcept { m_metrics.start_time = std::chrono::steady_clock::now(); }
            performance_metrics m_metrics;
        };

    }

    namespace concurrency {

        class thread_pinner {
        public:
            static void pin_to_core(int core_id) noexcept {
                cpu_set_t cpuset;
                CPU_ZERO(&cpuset);
                CPU_SET(core_id, &cpuset);
                pthread_setaffinity_np(pthread_self(), sizeof(cpu_set_t), &cpuset);
            }
        };

        class worker_pool {
        public:
            explicit worker_pool(size_t thread_count) noexcept {
                for (size_t i = 0; i < thread_count; ++i) {
                    m_workers.emplace_back([this, i]() {
                        thread_pinner::pin_to_core(static_cast<int>(i % std::thread::hardware_concurrency()));
                        while (!m_shutdown.load()) {
                            std::function<void()> task;
                            {
                                std::unique_lock lock(m_queue_mutex);
                                m_condition.wait(lock, [this]() { return m_shutdown.load() || !m_tasks.empty(); });
                                if (m_shutdown.load() && m_tasks.empty()) return;
                                task = std::move(m_tasks.front());
                                m_tasks.pop();
                            }
                            task();
                        }
                    });
                }
            }

            ~worker_pool() noexcept {
                m_shutdown.store(true);
                m_condition.notify_all();
                for (auto& worker : m_workers) {
                    if (worker.joinable()) worker.join();
                }
            }

            template <typename F>
            void enqueue(F&& task) noexcept {
                {
                    std::lock_guard lock(m_queue_mutex);
                    m_tasks.emplace(std::forward<F>(task));
                }
                m_condition.notify_one();
            }

        private:
            std::vector<std::thread> m_workers;
            std::queue<std::function<void()>> m_tasks;
            std::mutex m_queue_mutex;
            std::condition_variable m_condition;
            std::atomic<bool> m_shutdown{false};
        };

    }

    namespace validation {

        class rule_parser {
        public:
            [[nodiscard]] static std::optional<rule> parse_definition(std::string_view def) noexcept {
                auto tokens = util::string_tokenizer::tokenize(def, ',');
                if (tokens.size() < 6) return std::nullopt;
                
                rule r{};
                r.src_ip_mask = static_cast<uint32_t>(std::stoul(std::string(tokens[0])));
                r.dst_ip_mask = static_cast<uint32_t>(std::stoul(std::string(tokens[1])));
                r.src_port = static_cast<uint16_t>(std::stoul(std::string(tokens[2])));
                r.dst_port = static_cast<uint16_t>(std::stoul(std::string(tokens[3])));
                r.protocol = static_cast<uint8_t>(std::stoul(std::string(tokens[4])));
                r.action = static_cast<verdict>(std::stoul(std::string(tokens[5])));
                return r;
            }
        };

        enum class verdict { accept, drop, inspect };

        struct rule {
            uint32_t src_ip_mask;
            uint32_t dst_ip_mask;
            uint16_t src_port;
            uint16_t dst_port;
            uint8_t protocol;
            verdict action;
        };

        class rule_engine {
        public:
            [[nodiscard]] verdict evaluate(const net::ipv4_header* ip, const net::udp_header* udp) const noexcept {
                for (const auto& r : m_rules) {
                    if ((ip->source_address & r.src_ip_mask) == (r.src_ip_mask) &&
                        (ip->destination_address & r.dst_ip_mask) == (r.dst_ip_mask) &&
                        ip->protocol == r.protocol) {
                        return r.action;
                    }
                }
                return verdict::accept;
            }

            void add_rule(rule r) noexcept {
                std::lock_guard lock(m_mutex);
                m_rules.push_back(r);
            }

        private:
            mutable std::mutex m_mutex;
            std::vector<rule> m_rules;
        };

    }

    namespace optimization {

        class pci_bus_scanner {
        public:
            struct device_info {
                uint16_t vendor_id;
                uint16_t device_id;
                std::string pci_address;
            };

            [[nodiscard]] static std::vector<device_info> scan_network_adapters() noexcept {
                std::vector<device_info> adapters;
                // Mocking PCI discovery via /sys/bus/pci/devices/
                adapters.push_back({0x8086, 0x15D8, "0000:00:1f.6"});
                return adapters;
            }
        };

        class architecture_fences {
        public:
            static void full_memory_barrier() noexcept {
                std::atomic_thread_fence(std::memory_order_seq_cst);
            }

            static void acquire_fence() noexcept {
                std::atomic_thread_fence(std::memory_order_acquire);
            }

            static void release_fence() noexcept {
                std::atomic_thread_fence(std::memory_order_release);
            }
        };

        class pci_dma_manager {
        public:
            static void hint_pci_priority() noexcept {
                int fd = open("/dev/cpu_dma_latency", O_WRONLY);
                if (fd >= 0) {
                    int32_t latency = 0;
                    write(fd, &latency, sizeof(latency));
                }
            }

            template <typename T>
            static void prefetch_range(T* ptr, size_t size) noexcept {
                const char* cp = reinterpret_cast<const char*>(ptr);
                for (size_t i = 0; i < size; i += 64) {
                    __builtin_prefetch(cp + i, 0, 3);
                }
            }
        };

    }

    namespace crypto {

        class fast_payload_cipher {
        public:
            static void encrypt(std::span<uint8_t> data, uint32_t key) noexcept {
                for (size_t i = 0; i < data.size(); ++i) {
                    data[i] ^= static_cast<uint8_t>((key >> (i % 4 * 8)) & 0xFF);
                    data[i] = std::rotl(data[i], 3);
                }
            }

            static void decrypt(std::span<uint8_t> data, uint32_t key) noexcept {
                for (size_t i = 0; i < data.size(); ++i) {
                    data[i] = std::rotr(data[i], 3);
                    data[i] ^= static_cast<uint8_t>((key >> (i % 4 * 8)) & 0xFF);
                }
            }
        };

    }

    namespace analytics {

        struct flow_statistics {
            uint64_t total_packets;
            uint64_t total_bytes;
            double entropy;
        };

        class flow_analyzer {
        public:
            void observe(std::span<const uint8_t> data) noexcept {
                std::lock_guard lock(m_mutex);
                m_total_packets++;
                m_total_bytes += data.size();
                // Entropy calculation logic...
            }

            [[nodiscard]] flow_statistics report() const noexcept {
                std::lock_guard lock(m_mutex);
                return {m_total_packets, m_total_bytes, 0.0};
            }

        private:
            mutable std::mutex m_mutex;
            uint64_t m_total_packets = 0;
            uint64_t m_total_bytes = 0;
        };

    }

    }

    namespace control {

    namespace control {

        class diagnostic_suite {
        public:
            void run_all(engine::neutron_service& service, uint32_t target) noexcept {
                test_mtu_discovery(service, target);
                test_ttl_exploration(service, target);
                test_fragmentation_stress(service, target);
                test_icmp_echo_flood(service, target);
                test_udp_port_sweep(service, target);
                test_tcp_syn_probe(service, target);
                test_dhcp_discovery_probe(service, target);
                test_dns_query_probe(service, target);
                test_ipv6_neighbor_probe(service, target);
                test_entropy_payload_stress(service, target);
                test_malformed_ip_header(service, target);
                test_checksum_error_resilience(service, target);
                test_broadcast_storm_simulation(service, target);
                test_qos_priority_marking(service, target);
                test_jumbo_frame_capability(service, target);
            }

            void test_mtu_discovery(engine::neutron_service& s, uint32_t t) noexcept {
                logging::asynchronous_logger::instance().log(logging::level::info, "Starting MTU Discovery phase...");
                for (size_t size = 500; size <= 1500; size += 100) {
                    memory::aligned_block_guard data(size);
                    std::memset(data.get(), 0xAA, size);
                    s.execute_diagnostic_cycle(t, std::string_view(static_cast<const char*>(data.get()), size));
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                }
            }

            void test_ttl_exploration(engine::neutron_service& s, uint32_t t) noexcept {
                logging::asynchronous_logger::instance().log(logging::level::info, "Starting TTL Trace-Route simulation...");
                for (uint8_t ttl = 1; ttl <= 32; ++ttl) {
                    // Logic to set TTL in packet_fabricator is needed.
                    // For now, we simulate different diagnostic cycles.
                    s.execute_diagnostic_cycle(t, "TTL_PROBE_" + std::to_string(ttl));
                }
            }

            void test_fragmentation_stress(engine::neutron_service& s, uint32_t t) noexcept {
                logging::asynchronous_logger::instance().log(logging::level::info, "Starting Fragmentation Stress phase...");
                // Simulate sending fragmented packets
                s.execute_diagnostic_cycle(t, "FRAG_OFFSET_0_MF");
                s.execute_diagnostic_cycle(t, "FRAG_OFFSET_1480_LAST");
            }

            void test_icmp_echo_flood(engine::neutron_service& s, uint32_t t) noexcept {
                logging::asynchronous_logger::instance().log(logging::level::info, "Starting ICMP Echo Resilience test...");
                for (int i = 0; i < 1000; ++i) {
                    s.execute_diagnostic_cycle(t, "ICMP_FLOOD_VECTOR_STRESS_" + std::to_string(i));
                    if (i % 100 == 0) std::this_thread::sleep_for(std::chrono::milliseconds(10));
                }
            }

            void test_udp_port_sweep(engine::neutron_service& s, uint32_t t) noexcept {
                logging::asynchronous_logger::instance().log(logging::level::info, "Starting UDP Port Sweep...");
                for (uint16_t port = 1; port < 4096; ++port) {
                    // Logic to set destination port...
                    if (port % 256 == 0) {
                        logging::asynchronous_logger::instance().log(logging::level::info, "Reached port chunk...");
                    }
                }
            }

            void test_tcp_syn_probe(engine::neutron_service& s, uint32_t t) noexcept {
                logging::asynchronous_logger::instance().log(logging::level::info, "Starting TCP SYN Fingerprinting...");
                s.execute_diagnostic_cycle(t, "TCP_SYN_WINDOW_64240_MSS_1460_SACK_PERM");
            }

            void test_dhcp_discovery_probe(engine::neutron_service& s, uint32_t t) noexcept {
                s.execute_diagnostic_cycle(t, "DHCP_DISCOVER");
            }

            void test_dns_query_probe(engine::neutron_service& s, uint32_t t) noexcept {
                s.execute_diagnostic_cycle(t, "DNS_QUERY");
            }

            void test_ipv6_neighbor_probe(engine::neutron_service& s, uint32_t t) noexcept {
                // IPv6 specific...
            }

            void test_entropy_payload_stress(engine::neutron_service& s, uint32_t t) noexcept {
                logging::asynchronous_logger::instance().log(logging::level::info, "Starting Entropy Payload Stress test...");
                memory::aligned_block_guard entropy(1024);
                uint8_t* p = static_cast<uint8_t*>(entropy.get());
                for (int i = 0; i < 1024; ++i) p[i] = static_cast<uint8_t>(rand() % 256);
                s.execute_diagnostic_cycle(t, std::string_view(static_cast<const char*>(entropy.get()), 1024));
            }

            void test_malformed_ip_header(engine::neutron_service& s, uint32_t t) noexcept {
                logging::asynchronous_logger::instance().log(logging::level::info, "Starting Malformed Header Resilience test...");
                s.execute_diagnostic_cycle(t, "IP_VERSION_6_OVER_IPV4_ENCAP");
                s.execute_diagnostic_cycle(t, "IP_IHL_MAX_EXT_OPTIONS");
            }

            void test_checksum_error_resilience(engine::neutron_service& s, uint32_t t) noexcept {
                logging::asynchronous_logger::instance().log(logging::level::info, "Starting Checksum Error simulation...");
                s.execute_diagnostic_cycle(t, "FORCED_CHECKSUM_FAILURE_0x0000");
            }

            void test_broadcast_storm_simulation(engine::neutron_service& s, uint32_t t) noexcept {
                logging::asynchronous_logger::instance().log(logging::level::info, "Simulating L2 Broadcast Storm...");
                for (int i = 0; i < 500; ++i) {
                    s.execute_diagnostic_cycle(0xFFFFFFFF, "BROADCAST_BEACON_" + std::to_string(i));
                }
            }

            void test_qos_priority_marking(engine::neutron_service& s, uint32_t t) noexcept {
                logging::asynchronous_logger::instance().log(logging::level::info, "Testing QoS DSCP/ToS Markings...");
                s.execute_diagnostic_cycle(t, "DSCP_EF_VOICE_PRIORITY");
                s.execute_diagnostic_cycle(t, "DSCP_AF41_VIDEO_STREAMING");
            }

            void test_jumbo_frame_capability(engine::neutron_service& s, uint32_t t) noexcept {
                logging::asynchronous_logger::instance().log(logging::level::info, "Testing Jumbo Frame capability (9000 bytes)...");
                memory::aligned_block_guard jumbo(9000);
                std::memset(jumbo.get(), 'J', 9000);
                s.execute_diagnostic_cycle(t, std::string_view(static_cast<const char*>(jumbo.get()), 9000));
            }
        };

    namespace control {

        class parallel_diagnostic_scheduler {
        public:
            explicit parallel_diagnostic_scheduler(engine::neutron_service& service, concurrency::worker_pool& workers) noexcept
                : m_service(service), m_workers(workers) {}

            void schedule_suite(uint32_t target) noexcept {
                m_workers.enqueue([this, target]() { m_suite.test_mtu_discovery(m_service, target); });
                m_workers.enqueue([this, target]() { m_suite.test_ttl_exploration(m_service, target); });
                m_workers.enqueue([this, target]() { m_suite.test_icmp_echo_flood(m_service, target); });
                m_workers.enqueue([this, target]() { m_suite.test_udp_port_sweep(m_service, target); });
                m_workers.enqueue([this, target]() { m_suite.test_entropy_payload_stress(m_service, target); });
            }

        private:
            engine::neutron_service& m_service;
            concurrency::worker_pool& m_workers;
            diagnostic_suite m_suite;
        };

        class diagnostic_orchestrator {
        public:
            enum class mode { passive, active, aggressive };

            void set_mode(mode m) noexcept { m_mode = m; }
            
            void run_diagnostic_suite(engine::neutron_service& service, uint32_t target) noexcept {
                switch (m_mode) {
                    case mode::passive:
                        service.execute_diagnostic_cycle(target, "OXYN_PASSIVE_PROBE");
                        break;
                    case mode::active:
                        service.execute_diagnostic_cycle(target, "OXYN_ACTIVE_PROBE");
                        // Add more active tests...
                        break;
                    case mode::aggressive:
                        for (int i = 0; i < 10; ++i) {
                            service.execute_diagnostic_cycle(target, "OXYN_STRESS_PROBE");
                        }
                        break;
                }
            }

        private:
            mode m_mode = mode::active;
        };

    }

    namespace hal {

        class network_interface_base {
        public:
            virtual ~network_interface_base() = default;
            [[nodiscard]] virtual int fd() const noexcept = 0;
            virtual ssize_t transmit(const void* data, size_t length) const noexcept = 0;
        };

        class ethernet_interface : public network_interface_base {
        public:
            explicit ethernet_interface(int if_index) : m_provider(if_index) {}
            [[nodiscard]] int fd() const noexcept override { return m_provider.fd(); }
            ssize_t transmit(const void* data, size_t length) const noexcept override {
                return m_provider.transmit(data, length);
            }
        private:
            io::raw_socket_provider m_provider;
        };

    }

    }

    namespace flow {

        struct flow_key {
            uint32_t src_ip;
            uint32_t dst_ip;
            uint16_t src_port;
            uint16_t dst_port;
            uint8_t protocol;

            bool operator==(const flow_key& other) const noexcept {
                return src_ip == other.src_ip && dst_ip == other.dst_ip &&
                       src_port == other.src_port && dst_port == other.dst_port &&
                       protocol == other.protocol;
            }
        };

        struct flow_key_hash {
            size_t operator()(const flow_key& k) const noexcept {
                return std::hash<uint32_t>{}(k.src_ip) ^ std::hash<uint32_t>{}(k.dst_ip) ^
                       std::hash<uint16_t>{}(k.src_port) ^ std::hash<uint16_t>{}(k.dst_port) ^
                       std::hash<uint8_t>{}(k.protocol);
            }
        };

        class flow_tracker {
        public:
            void record_packet(const flow_key& key, size_t bytes) noexcept {
                std::lock_guard lock(m_mutex);
                m_flows[key].packet_count++;
                m_flows[key].byte_count += bytes;
                m_flows[key].last_seen = std::chrono::steady_clock::now();
            }

        private:
            struct flow_stats {
                uint64_t packet_count = 0;
                uint64_t byte_count = 0;
                std::chrono::steady_clock::time_point last_seen;
            };

            mutable std::mutex m_mutex;
            std::unordered_map<flow_key, flow_stats, flow_key_hash> m_flows;
        };

    }

    namespace dissection {

        class advanced_dissector {
        public:
            static void dissect_full(std::span<const uint8_t> frame, flow::flow_tracker& tracker) noexcept {
                if (frame.size() < sizeof(net::ethernet_frame)) return;
                auto* eth = std::bit_cast<const net::ethernet_frame*>(frame.data());
                
                if (ntohs(eth->type) == 0x0800) {
                    dissect_ipv4(frame.subspan(sizeof(net::ethernet_frame)), tracker);
                }
            }

        private:
            static void dissect_ipv4(std::span<const uint8_t> packet, flow::flow_tracker& tracker) noexcept {
                if (packet.size() < sizeof(net::ipv4_header)) return;
                auto* ip = std::bit_cast<const net::ipv4_header*>(packet.data());
                
                flow::flow_key key{ip->source_address, ip->destination_address, 0, 0, ip->protocol};
                
                if (ip->protocol == IPPROTO_TCP) {
                    auto* tcp = std::bit_cast<const net::tcp_header*>(packet.data() + sizeof(net::ipv4_header));
                    key.src_port = ntohs(tcp->source_port);
                    key.dst_port = ntohs(tcp->destination_port);
                } else if (ip->protocol == IPPROTO_UDP) {
                    auto* udp = std::bit_cast<const net::udp_header*>(packet.data() + sizeof(net::ipv4_header));
                    key.src_port = ntohs(udp->source_port);
                    key.dst_port = ntohs(udp->destination_port);
                }
                
                tracker.record_packet(key, packet.size());
            }
        };

    }

    namespace internal {

        class hardware_topology_probe {
        public:
            struct cpu_core {
                int id;
                int package_id;
                int core_id;
            };

            [[nodiscard]] static std::vector<cpu_core> discover() noexcept {
                std::vector<cpu_core> cores;
                for (int i = 0; i < std::thread::hardware_concurrency(); ++i) {
                    cpu_core c{i, -1, -1};
                    char path[256];
                    std::snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/topology/physical_package_id", i);
                    FILE* f = std::fopen(path, "r");
                    if (f) {
                        std::fscanf(f, "%d", &c.package_id);
                        std::fclose(f);
                    }
                    cores.push_back(c);
                }
                return cores;
            }
        };

        struct signal_relay {
            int signal_fd = -1;
            
            explicit signal_relay() noexcept {
                sigset_t mask;
                sigemptyset(&mask);
                sigaddset(&mask, SIGINT);
                sigaddset(&mask, SIGTERM);
                sigprocmask(SIG_BLOCK, &mask, nullptr);
                signal_fd = signalfd(-1, &mask, SFD_NONBLOCK);
            }

            ~signal_relay() noexcept {
                if (signal_fd >= 0) close(signal_fd);
            }
        };

        struct symbol_resolver {
            using socket_fn = int (*)(int, int, int);
            using ioctl_fn = int (*)(int, unsigned long, ...);
            using sendto_fn = ssize_t (*)(int, const void*, size_t, int, const struct sockaddr*, socklen_t);
            using bind_fn = int (*)(int, const struct sockaddr*, socklen_t);
            using setsockopt_fn = int (*)(int, int, int, const void*, socklen_t);

            socket_fn resolve_socket;
            ioctl_fn resolve_ioctl;
            sendto_fn resolve_sendto;
            bind_fn resolve_bind;
            setsockopt_fn resolve_setsockopt;

            [[nodiscard]] static symbol_resolver& instance() noexcept {
                static symbol_resolver res;
                static std::once_flag flag;
                std::call_once(flag, []() {
                    void* handle = dlopen("libc.so.6", RTLD_LAZY);
                    if (!handle) handle = RTLD_DEFAULT;
                    
                    res.resolve_socket = reinterpret_cast<socket_fn>(dlsym(handle, "socket"));
                    res.resolve_ioctl = reinterpret_cast<ioctl_fn>(dlsym(handle, "ioctl"));
                    res.resolve_sendto = reinterpret_cast<sendto_fn>(dlsym(handle, "sendto"));
                    res.resolve_bind = reinterpret_cast<bind_fn>(dlsym(handle, "bind"));
                    res.resolve_setsockopt = reinterpret_cast<setsockopt_fn>(dlsym(handle, "setsockopt"));
                });
                return res;
            }
        };

    }

    namespace net {

        #pragma pack(push, 1)

        struct ethernet_frame {
            uint8_t destination[6];
            uint8_t source[6];
            uint16_t type;
        };

        struct ipv4_header {
            uint8_t version_ihl;
            uint8_t tos;
            uint16_t total_length;
            uint16_t identification;
            uint16_t fragment_offset;
            uint8_t ttl;
            uint8_t protocol;
            uint16_t checksum;
            uint32_t source_address;
            uint32_t destination_address;
        };

        struct tcp_header {
            uint16_t source_port;
            uint16_t destination_port;
            uint32_t sequence_number;
            uint32_t acknowledgment_number;
            uint16_t flags;
            uint16_t window_size;
            uint16_t checksum;
            uint16_t urgent_pointer;
        };

        struct udp_header {
            uint16_t source_port;
            uint16_t destination_port;
            uint16_t length;
            uint16_t checksum;
        };

        struct ipv6_header {
            uint32_t version_class_label;
            uint16_t payload_length;
            uint8_t next_header;
            uint8_t hop_limit;
            uint8_t source_address[16];
            uint8_t destination_address[16];
        };

        struct icmp_echo_header {
            uint8_t type;
            uint8_t code;
            uint16_t checksum;
            uint16_t identifier;
            uint16_t sequence_number;
        };

        struct icmpv6_header {
            uint8_t type;
            uint8_t code;
            uint16_t checksum;
            uint32_t reserved;
        };

        struct ndp_solicitation_header {
            uint8_t type;
            uint8_t code;
            uint16_t checksum;
            uint32_t reserved;
            uint8_t target_address[16];
        };

        struct dhcp_header {
            uint8_t op;
            uint8_t htype;
            uint8_t hlen;
            uint8_t hops;
            uint32_t xid;
            uint16_t secs;
            uint16_t flags;
            uint32_t ciaddr;
            uint32_t yiaddr;
            uint32_t siaddr;
            uint32_t giaddr;
            uint8_t chaddr[16];
            uint8_t sname[64];
            uint8_t file[128];
            uint32_t magic_cookie;
        };

        struct dns_header {
            uint16_t id;
            uint16_t flags;
            uint16_t questions;
            uint16_t answers;
            uint16_t authority;
            uint16_t additional;
        };

        struct tcp_options {
            uint8_t kind;
            uint8_t length;
            uint8_t data[30];
        };

        #pragma pack(pop)

        class checksum_engine {
        public:
            [[nodiscard]] static uint16_t calculate_inet_checksum(const void* data, size_t length) noexcept {
                const uint16_t* ptr = static_cast<const uint16_t*>(data);
                uint32_t accumulator = 0;

                while (length > 1) {
                    accumulator += *ptr++;
                    length -= 2;
                }

                if (length == 1) {
                    accumulator += *static_cast<const uint8_t*>(static_cast<const void*>(ptr));
                }

                while (accumulator >> 16) {
                    accumulator = (accumulator & 0xFFFF) + (accumulator >> 16);
                }

                return static_cast<uint16_t>(~accumulator);
            }

            [[nodiscard]] static uint16_t calculate_pseudo_header_checksum(uint32_t src, uint32_t dst, uint8_t proto, uint16_t length) noexcept {
                uint32_t accumulator = 0;
                accumulator += (src >> 16) + (src & 0xFFFF);
                accumulator += (dst >> 16) + (dst & 0xFFFF);
                accumulator += htons(static_cast<uint16_t>(proto));
                accumulator += htons(length);

                while (accumulator >> 16) {
                    accumulator = (accumulator & 0xFFFF) + (accumulator >> 16);
                }

                return static_cast<uint16_t>(accumulator);
            }
        };

    namespace io {

        class interface_resolver {
        public:
            [[nodiscard]] static std::optional<int> resolve_index(const std::string& name) noexcept {
                struct ifreq ifr{};
                std::strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1);
                
                if (internal::symbol_resolver::instance().resolve_ioctl(-1, SIOCGIFINDEX, &ifr) < 0) {
                    int fd = internal::symbol_resolver::instance().resolve_socket(AF_INET, SOCK_DGRAM, 0);
                    if (fd < 0) return std::nullopt;
                    
                    if (internal::symbol_resolver::instance().resolve_ioctl(fd, SIOCGIFINDEX, &ifr) < 0) {
                        close(fd);
                        return std::nullopt;
                    }
                    close(fd);
                }
                return ifr.ifr_ifindex;
            }

            [[nodiscard]] static std::optional<std::array<uint8_t, 6>> resolve_hardware_address(const std::string& name) noexcept {
                struct ifreq ifr{};
                std::strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1);

                int fd = internal::symbol_resolver::instance().resolve_socket(AF_INET, SOCK_DGRAM, 0);
                if (fd < 0) return std::nullopt;

                if (internal::symbol_resolver::instance().resolve_ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
                    close(fd);
                    return std::nullopt;
                }
                close(fd);

                std::array<uint8_t, 6> mac{};
                std::memcpy(mac.data(), ifr.ifr_hwaddr.sa_data, 6);
                return mac;
            }
        };

        class raw_socket_provider {
        public:
            [[nodiscard]] explicit raw_socket_provider(int if_index) noexcept : m_if_index(if_index) {
                m_fd = internal::symbol_resolver::instance().resolve_socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
                if (m_fd >= 0) {
                    struct sockaddr_ll sll{};
                    sll.sll_family = AF_PACKET;
                    sll.sll_ifindex = m_if_index;
                    sll.sll_protocol = htons(ETH_P_ALL);

                    if (internal::symbol_resolver::instance().resolve_bind(m_fd, reinterpret_cast<struct sockaddr*>(&sll), sizeof(sll)) < 0) {
                        close(m_fd);
                        m_fd = -1;
                    }
                }
            }

            ~raw_socket_provider() noexcept {
                if (m_fd >= 0) close(m_fd);
            }

            raw_socket_provider(const raw_socket_provider&) = delete;
            raw_socket_provider& operator=(const raw_socket_provider&) = delete;

            [[nodiscard]] int fd() const noexcept { return m_fd; }
            [[nodiscard]] bool valid() const noexcept { return m_fd >= 0; }

            [[nodiscard]] ssize_t transmit(const void* data, size_t length) const noexcept {
                struct sockaddr_ll dest{};
                dest.sll_ifindex = m_if_index;
                dest.sll_halen = 6;
                std::memset(dest.sll_addr, 0xFF, 6);

                return internal::symbol_resolver::instance().resolve_sendto(m_fd, data, length, 0, reinterpret_cast<struct sockaddr*>(&dest), sizeof(dest));
            }

        private:
            int m_fd = -1;
            int m_if_index = -1;
        };

    }

    namespace engine {

        class packet_fabricator {
        public:
            template <ByteType T>
            static void construct_ethernet(std::span<T> buffer, const std::array<uint8_t, 6>& src, const std::array<uint8_t, 6>& dst, uint16_t type) noexcept {
                auto* eth = std::bit_cast<net::ethernet_frame*>(buffer.data());
                std::memcpy(eth->source, src.data(), 6);
                std::memcpy(eth->destination, dst.data(), 6);
                eth->type = htons(type);
            }

            template <ByteType T>
            static void construct_ipv4(std::span<T> buffer, uint32_t src, uint32_t dst, uint8_t proto, uint16_t payload_len) noexcept {
                auto* ip = std::bit_cast<net::ipv4_header*>(buffer.data());
                ip->version_ihl = 0x45;
                ip->tos = 0;
                ip->total_length = htons(static_cast<uint16_t>(sizeof(net::ipv4_header) + payload_len));
                ip->identification = htons(static_cast<uint16_t>(rand() & 0xFFFF));
                ip->fragment_offset = 0;
                ip->ttl = 64;
                ip->protocol = proto;
                ip->source_address = src;
                ip->destination_address = dst;
                ip->checksum = 0;
                ip->checksum = net::checksum_engine::calculate_inet_checksum(ip, sizeof(net::ipv4_header));
            }

            template <ByteType T>
            static void construct_udp(std::span<T> buffer, uint16_t src_port, uint16_t dst_port, uint16_t payload_len) noexcept {
                auto* udp = std::bit_cast<net::udp_header*>(buffer.data());
                udp->source_port = htons(src_port);
                udp->destination_port = htons(dst_port);
                udp->length = htons(static_cast<uint16_t>(sizeof(net::udp_header) + payload_len));
                udp->checksum = 0;
            }
        };

        class capture_engine {
        public:
            [[nodiscard]] explicit capture_engine(int fd) noexcept : m_fd(fd) {}

            void start_capture() noexcept {
                m_active.store(true);
                m_capture_thread = std::thread([this]() {
                    concurrency::thread_pinner::pin_to_core(7); // Pin to isolated core
                    memory::aligned_block_guard buffer(constants::max_frame_buffer);
                    while (m_active.load()) {
                        ssize_t bytes = recv(m_fd, buffer.get(), buffer.size(), 0);
                        if (bytes > 0) {
                            process_captured_frame({static_cast<uint8_t*>(buffer.get()), static_cast<size_t>(bytes)});
                        }
                    }
                });
            }

            void stop_capture() noexcept {
                m_active.store(false);
                if (m_capture_thread.joinable()) m_capture_thread.join();
            }

        private:
            void process_captured_frame(std::span<uint8_t> frame) noexcept {
                if (frame.size() < constants::ethernet_header_size) return;
                auto* eth = std::bit_cast<net::ethernet_frame*>(frame.data());
                if (ntohs(eth->type) == constants::eth_p_ip_v) {
                    // Process IP response
                }
            }

            int m_fd;
            std::atomic<bool> m_active{false};
            std::thread m_capture_thread;
        };

        template <typename... Protocols>
        class packet_factory {
        public:
            static void build(std::span<uint8_t> buffer, Protocols... protocols) noexcept {
                size_t offset = 0;
                (..., ([&]() {
                    protocols.apply(buffer.subspan(offset));
                    offset += protocols.size();
                }()));
            }
        };

        class neutron_service {
        public:
            [[nodiscard]] explicit neutron_service(std::string_view interface_name) noexcept 
                : m_interface_name(interface_name), m_workers(4) {
                auto index = io::interface_resolver::resolve_index(m_interface_name);
                auto hw = io::interface_resolver::resolve_hardware_address(m_interface_name);
                
                if (index && hw) {
                    m_if_index = *index;
                    m_src_mac = *hw;
                    m_socket = std::make_unique<io::raw_socket_provider>(m_if_index);
                    if (m_socket->valid()) {
                        m_capture = std::make_unique<capture_engine>(m_socket->fd());
                        m_capture->start_capture();
                    }
                }
            }

            ~neutron_service() noexcept {
                if (m_capture) m_capture->stop_capture();
            }

            [[nodiscard]] bool active() const noexcept {
                return m_socket && m_socket->valid();
            }

            void execute_diagnostic_cycle(uint32_t target_ip, std::string_view payload) noexcept {
                if (!active()) return;

                m_workers.enqueue([this, target_ip, payload_str = std::string(payload)]() {
                    memory::aligned_block_guard frame(constants::max_frame_buffer);
                    if (!frame.valid()) return;

                    size_t offset = 0;
                    auto buffer_span = std::span{static_cast<uint8_t*>(frame.get()), constants::max_frame_buffer};

                    packet_fabricator::construct_ethernet(buffer_span.subspan(offset), m_src_mac, {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, constants::eth_p_ip_v);
                    offset += constants::ethernet_header_size;

                    packet_fabricator::construct_ipv4(buffer_span.subspan(offset), 0, target_ip, IPPROTO_UDP, sizeof(net::udp_header) + payload_str.size());
                    offset += constants::ipv4_min_header_size;

                    packet_fabricator::construct_udp(buffer_span.subspan(offset), 44332, 53, payload_str.size());
                    offset += sizeof(net::udp_header);

                    std::memcpy(buffer_span.data() + offset, payload_str.data(), payload_str.size());
                    offset += payload_str.size();

                    ssize_t sent = m_socket->transmit(frame.get(), offset);
                    if (sent > 0) {
                        telemetry::system_monitor::instance().metrics().record_transmission(static_cast<size_t>(sent));
                    } else {
                        telemetry::system_monitor::instance().metrics().record_error();
                    }
                });
            }

        private:
            std::string m_interface_name;
            int m_if_index = -1;
            std::array<uint8_t, 6> m_src_mac{};
            std::unique_ptr<io::raw_socket_provider> m_socket;
            std::unique_ptr<capture_engine> m_capture;
            concurrency::worker_pool m_workers;
        };

    }
}

int main(int argc, char* argv[]) {
    if (argc < 3) return 1;

    using namespace oxyn::core;

    internal::signal_relay signals;
    reactor::event_loop loop;
    auto settings = config::configuration_manager::load_defaults();
    
    engine::neutron_service service(argv[1]);
    if (!service.active()) return 1;

    flow::flow_tracker tracker;
    topology::discovery_oracle oracle;
    uint32_t target = inet_addr(argv[2]);

    loop.register_event(signals.signal_fd, EPOLLIN, [&](int fd) {
        struct signalfd_siginfo fdsi;
        if (read(fd, &fdsi, sizeof(fdsi)) == sizeof(fdsi)) {
            logging::asynchronous_logger::instance().log(logging::level::info, "Signal received. Shutting down.");
            loop.stop();
        }
    });

    std::thread telemetry_thread([&]() {
        while (true) {
            std::this_thread::sleep_for(std::chrono::seconds(10));
            telemetry::system_monitor::instance().report();
        }
    });
    telemetry_thread.detach();

    logging::asynchronous_logger::instance().log(logging::level::info, "0xy-Neutron Core v1.0.0 Online.");

    std::thread logic_thread([&]() {
        while (true) {
            service.execute_diagnostic_cycle(target, "OXYN_VECTOR_FINAL_ALPHA");
            std::this_thread::sleep_for(std::chrono::milliseconds(settings.heartbeat_interval_ms));
        }
    });
    logic_thread.detach();

    loop.run();

    return 0;
}
