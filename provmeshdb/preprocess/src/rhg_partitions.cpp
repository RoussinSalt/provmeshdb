#include "shared_format.h"
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <list>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
using provmesh_v2::CausalEdge;

static std::string json_string(const std::string& value) {
    std::string out = "\"";
    for (char c : value) {
        if (c == '"' || c == '\\') { out += '\\'; out += c; }
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else out += c;
    }
    return out + '"';
}

struct WindowFile {
    fs::path path;
    std::unique_ptr<std::ofstream> handle;
    std::list<int64_t>::iterator position;
    uint64_t count = 0;
    bool created = false;
};

class WindowWriters {
    fs::path directory;
    std::map<int64_t, WindowFile> files;
    std::list<int64_t> lru;
    static constexpr size_t MAX_OPEN = 128;

public:
    explicit WindowWriters(fs::path path) : directory(std::move(path)) {}

    void write(int64_t index, const CausalEdge& edge) {
        auto& file = files[index];
        if (!file.handle) {
            if (lru.size() == MAX_OPEN) {
                auto& old = files[lru.front()];
                old.handle->flush();
                old.handle->close();
                old.handle.reset();
                lru.pop_front();
            }
            file.path = directory / ("window_" + std::to_string(index) + ".bin");
            auto mode = std::ios::binary | (file.created ? std::ios::app : std::ios::trunc);
            file.handle = std::make_unique<std::ofstream>(file.path, mode);
            file.handle->exceptions(std::ios::badbit | std::ios::failbit);
            file.created = true;
            lru.push_back(index);
            file.position = std::prev(lru.end());
        } else if (lru.back() != index) {
            lru.splice(lru.end(), lru, file.position);
        }
        file.handle->write(reinterpret_cast<const char*>(&edge), sizeof(edge));
        ++file.count;
    }

    void finish(int64_t width) {
        for (auto& item : files) if (item.second.handle) {
            item.second.handle->flush();
            item.second.handle->close();
            item.second.handle.reset();
        }
        std::ofstream output(directory / "windows.json");
        output.exceptions(std::ios::badbit | std::ios::failbit);
        output << "[\n";
        bool first = true;
        for (const auto& item : files) {
            if (!first) output << ",\n";
            first = false;
            const int64_t index = item.first;
            output << "  {\"key\":\"window_" << index << "\",\"start_ns\":" << index * width
                   << ",\"end_ns\":" << (index + 1) * width << ",\"file\":"
                   << json_string(item.second.path.string()) << ",\"cre_count\":"
                   << item.second.count << '}';
        }
        output << "\n]\n";
    }
};

int main(int argc, char** argv) {
    try {
        if (argc != 4) throw std::runtime_error("usage: rhg_partitions cre_view.bin output_dir window_size_ns");
        const fs::path directory = fs::absolute(argv[2]);
        const int64_t width = std::stoll(argv[3]);
        fs::create_directories(directory);
        std::ifstream input(argv[1], std::ios::binary);
        if (!input) throw std::runtime_error("Cannot open CRE view");
        input.exceptions(std::ios::badbit);
        WindowWriters writers(directory);
        std::vector<CausalEdge> buffer(65536);
        while (input.read(reinterpret_cast<char*>(buffer.data()), buffer.size() * sizeof(CausalEdge)) || input.gcount()) {
            const size_t count = size_t(input.gcount()) / sizeof(CausalEdge);
            for (size_t i = 0; i < count; ++i) {
                const auto& edge = buffer[i];
                const int64_t last = edge.max_ts / width;
                for (int64_t index = edge.min_ts / width; index <= last; ++index) writers.write(index, edge);
            }
        }
        writers.finish(width);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "RHG_PARTITIONS_ERROR " << error.what() << '\n';
        return 1;
    }
}
