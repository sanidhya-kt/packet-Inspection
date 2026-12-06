#include "flow.hpp"
#include "packet.hpp"
#include "pcap_reader.hpp"
#include "queue.hpp"
#include "rules.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace {

constexpr std::size_t queue_capacity = 256;

struct Options {
    std::string pcap;
    std::string rules;
    std::string output;
    std::size_t threads = 1;
};

void usage(std::ostream& out) {
    out << "Usage: dpi --pcap capture.pcap [--rules rules.txt] [--threads N]"
           " [--output results.jsonl]\n";
}

Options parse_options(int argc, char* argv[]) {
    Options options;
    bool seen_pcap = false;
    bool seen_rules = false;
    bool seen_threads = false;
    bool seen_output = false;

    for (int i = 1; i < argc; ++i) {
        std::string flag = argv[i];
        if (i + 1 >= argc) {
            throw std::runtime_error("missing value for " + flag);
        }
        std::string value = argv[++i];
        if (value.empty()) {
            throw std::runtime_error("empty value for " + flag);
        }

        if (flag == "--pcap" && !seen_pcap) {
            options.pcap = value;
            seen_pcap = true;
        } else if (flag == "--rules" && !seen_rules) {
            options.rules = value;
            seen_rules = true;
        } else if (flag == "--output" && !seen_output) {
            options.output = value;
            seen_output = true;
        } else if (flag == "--threads" && !seen_threads) {
            if (value.size() > 2 || !std::all_of(value.begin(), value.end(), [](unsigned char c) {
                    return c >= '0' && c <= '9';
                })) {
                throw std::runtime_error("threads must be an integer from 1 to 64");
            }
            options.threads = std::stoul(value);
            if (options.threads < 1 || options.threads > 64) {
                throw std::runtime_error("threads must be an integer from 1 to 64");
            }
            seen_threads = true;
        } else {
            throw std::runtime_error("unknown or repeated option: " + flag);
        }
    }

    if (!seen_pcap) {
        throw std::runtime_error("--pcap is required");
    }
    return options;
}

std::string json_string(const std::string& value) {
    static constexpr char hex[] = "0123456789abcdef";
    std::string out = "\"";
    for (unsigned char c : value) {
        if (c == '"' || c == '\\') {
            out += '\\';
            out += static_cast<char>(c);
        } else if (c < 0x20) {
            out += "\\u00";
            out += hex[c >> 4];
            out += hex[c & 15];
        } else {
            out += static_cast<char>(c);
        }
    }
    return out + '"';
}

void write_flow(std::ostream& out, const Flow& flow, const Rules& rules) {
    Decision decision = rules.evaluate(flow);
    out << "{\"source_ip\":" << json_string(ipv4_text(flow.source.ip))
        << ",\"destination_ip\":" << json_string(ipv4_text(flow.destination.ip))
        << ",\"source_port\":" << flow.source.port
        << ",\"destination_port\":" << flow.destination.port
        << ",\"transport\":" << json_string(flow.protocol == 6 ? "tcp" : "udp")
        << ",\"application\":" << json_string(flow.application)
        << ",\"domain\":" << (flow.domain.empty() ? "null" : json_string(flow.domain))
        << ",\"packet_count\":" << flow.packet_count
        << ",\"captured_bytes\":" << flow.captured_bytes
        << ",\"wire_bytes\":" << flow.wire_bytes
        << ",\"verdict\":" << json_string(decision.verdict)
        << ",\"matched_rule\":" << (decision.matched_rule.empty() ? "null" :
                                        json_string(decision.matched_rule)) << "}\n";
    if (!out) throw std::runtime_error("cannot write result output");
}

struct Counts {
    std::uint64_t parsed = 0, malformed = 0, unsupported = 0, fragmented = 0;
};

int run(const Options& options) {
    Rules rules;
    if (!options.rules.empty()) {
        rules.load(options.rules);
    }
    if (!options.output.empty()) {
        std::error_code error;
        if (std::filesystem::equivalent(options.pcap, options.output, error)) {
            throw std::runtime_error("output path must differ from capture path");
        }
    }
    std::ofstream file;
    if (!options.output.empty()) {
        file.open(options.output);
        if (!file) {
            throw std::runtime_error("cannot open output file: " + options.output);
        }
    }
    std::ostream& out = options.output.empty() ? std::cout : file;
    auto start = std::chrono::steady_clock::now();
    Counts counts;
    std::vector<std::unique_ptr<BoundedQueue<Packet>>> queues;
    for (std::size_t i = 0; i < options.threads; ++i) {
        queues.push_back(std::make_unique<BoundedQueue<Packet>>(queue_capacity));
    }
    BoundedQueue<Flow> results(queue_capacity);
    std::uint64_t flow_count = 0; // Only the writer changes this.
    std::mutex error_mutex;
    std::exception_ptr thread_error;
    auto record_error = [&](std::exception_ptr error) {
        std::lock_guard lock(error_mutex);
        if (!thread_error) {
            thread_error = error;
        }
    };

    std::thread writer([&] {
        try {
            while (auto flow = results.pop()) {
                write_flow(out, *flow, rules);
                ++flow_count;
            }
        } catch (...) {
            record_error(std::current_exception());
            results.close();
        }
    });
    std::vector<std::thread> workers;
    for (std::size_t i = 0; i < options.threads; ++i) {
        workers.emplace_back([&, i] {
            try {
                std::unordered_map<FlowKey, Flow, FlowKeyHash> flows;
                while (auto packet = queues[i]->pop()) {
                    FlowKey key = packet->key();
                    auto it = flows.try_emplace(key, *packet).first;
                    it->second.add(*packet);
                }
                for (auto& entry : flows) {
                    if (!results.push(std::move(entry.second))) {
                        break;
                    }
                }
            } catch (...) {
                record_error(std::current_exception());
                for (auto& queue : queues) {
                    queue->close();
                }
                results.close();
            }
        });
    }

    CaptureSummary capture;
    std::exception_ptr producer_error;
    try {
        capture = read_capture(options.pcap, [&](std::span<const std::uint8_t> bytes,
                                                  std::uint32_t caplen, std::uint32_t wirelen) {
            Packet packet;
            ParseStatus status = parse_packet(bytes, packet);
            if (status == ParseStatus::malformed) {
                ++counts.malformed;
                return;
            }
            if (status == ParseStatus::unsupported) {
                ++counts.unsupported;
                return;
            }
            if (status == ParseStatus::fragmented) {
                ++counts.fragmented;
                return;
            }
            ++counts.parsed;
            packet.captured_bytes = caplen;
            packet.wire_bytes = wirelen;
            std::size_t index = FlowKeyHash{}(packet.key()) % options.threads;
            if (!queues[index]->push(std::move(packet))) {
                throw std::runtime_error("worker queue closed unexpectedly");
            }
        });
    } catch (...) {
        producer_error = std::current_exception();
    }
    for (auto& queue : queues) {
        queue->close();
    }
    for (auto& worker : workers) {
        worker.join();
    }
    results.close();
    writer.join();
    if (producer_error) {
        std::rethrow_exception(producer_error);
    }
    if (thread_error) {
        std::rethrow_exception(thread_error);
    }
    out.flush();
    if (!out) {
        throw std::runtime_error("cannot flush result output");
    }
    double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    std::cerr << "Summary: packets=" << capture.packets
              << " parsed=" << counts.parsed << " malformed=" << counts.malformed
              << " unsupported=" << counts.unsupported << " fragmented=" << counts.fragmented
              << " flows=" << flow_count
              << " captured_bytes=" << capture.captured_bytes
              << " wire_bytes=" << capture.wire_bytes
              << " seconds=" << std::fixed << std::setprecision(6) << seconds
              << " packets_per_second=" << std::setprecision(2)
              << (seconds > 0 ? capture.packets / seconds : 0) << '\n';
    return 0;
}
}

int main(int argc, char* argv[]) {
    if (argc == 2 && std::string(argv[1]) == "--help") {
        usage(std::cout);
        return 0;
    }
    try {
        return run(parse_options(argc, argv));
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        usage(std::cerr);
        return 1;
    }
}
