#include "pcap_reader.hpp"

#include <pcap/pcap.h>

#include <memory>
#include <stdexcept>
#include <string>

namespace {
struct PcapCloser {
    void operator()(pcap_t* handle) const noexcept { if (handle) pcap_close(handle); }
};
using PcapHandle = std::unique_ptr<pcap_t, PcapCloser>;
}

CaptureSummary read_capture(const std::string& path, const PacketCallback& callback) {
    char error_buffer[PCAP_ERRBUF_SIZE] = {};
    PcapHandle handle(pcap_open_offline(path.c_str(), error_buffer));
    if (!handle) throw std::runtime_error("cannot open capture '" + path + "': " + error_buffer);
    if (pcap_datalink(handle.get()) != DLT_EN10MB)
        throw std::runtime_error("unsupported data-link type (expected Ethernet)");

    CaptureSummary summary;
    pcap_pkthdr* header = nullptr;
    const u_char* bytes = nullptr;
    for (;;) {
        int status = pcap_next_ex(handle.get(), &header, &bytes);
        if (status == -2) break;
        if (status != 1) throw std::runtime_error("cannot read capture: " +
                                                  std::string(pcap_geterr(handle.get())));
        ++summary.packets;
        summary.captured_bytes += header->caplen;
        summary.wire_bytes += header->len;
        callback({bytes, header->caplen}, header->caplen, header->len);
    }
    return summary;
}
