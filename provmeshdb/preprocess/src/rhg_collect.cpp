// Collect selected CRE identities directly from per-window binary results.
#include "shared_format.h"
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using provmesh_v2::CausalEdge;

int main(int argc, char** argv) { try {
    if (argc != 2) throw std::runtime_error("usage: rhg_collect RHG_DIR");
    const fs::path rhg = argv[1];
    std::ifstream windows(rhg / "windows.tsv");
    if (!windows) throw std::runtime_error("Cannot open RHG window manifest");

    constexpr size_t RECORD_BYTES = sizeof(CausalEdge) + sizeof(uint32_t);
    std::vector<char> buffer(RECORD_BYTES * 65536);
    std::vector<uint64_t> selected;
    uint64_t window_rows = 0, unique_edges = 0, raw_events = 0;
    std::string line;
    while (std::getline(windows, line)) {
        if (line.empty()) continue;
        const std::string prefix = line.substr(line.rfind('\t') + 1);
        std::ifstream source(prefix + ".selected.bin", std::ios::binary);
        if (!source) throw std::runtime_error("Cannot open selected CREs: " + prefix);
        source.exceptions(std::ios::badbit);
        while (source.read(buffer.data(), buffer.size()) || source.gcount()) {
            const size_t count = size_t(source.gcount()) / RECORD_BYTES;
            for (size_t i = 0; i < count; ++i) {
                CausalEdge edge;
                std::memcpy(&edge, buffer.data() + i * RECORD_BYTES, sizeof(edge));
                const size_t word = uint64_t(edge.uid) >> 6;
                if (word >= selected.size()) selected.resize(word + 1, 0);
                const uint64_t bit = uint64_t(1) << (edge.uid & 63);
                if (!(selected[word] & bit)) {
                    selected[word] |= bit;
                    ++unique_edges;
                    raw_events += edge.count;
                }
                ++window_rows;
            }
        }
    }

    std::ofstream bitmap(rhg / "selected_cre_ids.bits", std::ios::binary | std::ios::trunc);
    bitmap.exceptions(std::ios::badbit | std::ios::failbit);
    if (!selected.empty())
        bitmap.write(reinterpret_cast<const char*>(selected.data()), selected.size() * sizeof(uint64_t));
    bitmap.close();

    std::ofstream report(rhg / "selection_report.json");
    report.exceptions(std::ios::badbit | std::ios::failbit);
    report << "{\"unique_cre_edges\":" << unique_edges
           << ",\"window_cre_rows\":" << window_rows
           << ",\"represented_raw_events\":" << raw_events << "}\n";
    report.close();
    std::cout << "RHG_COLLECT unique_cre_edges=" << unique_edges
              << " window_cre_rows=" << window_rows
              << " represented_raw_events=" << raw_events << '\n';
    return 0;
} catch (const std::exception& error) {
    std::cerr << "RHG_COLLECT_ERROR " << error.what() << '\n';
    return 1;
} }
