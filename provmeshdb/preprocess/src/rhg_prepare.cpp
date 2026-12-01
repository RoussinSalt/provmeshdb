// Prepare final entity scores and the original type-specific seed cache.
#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;
using View = std::string_view;
constexpr double ANCHOR_THRESHOLD = 4.006029987335205;

struct Mapping {
    int fd = -1;
    size_t size = 0;
    char* data = nullptr;

    explicit Mapping(const fs::path& path, size_t length = 0) {
        fd = open(path.c_str(), length ? O_RDWR | O_CREAT | O_TRUNC : O_RDONLY, 0664);
        if (fd < 0) throw std::runtime_error("Cannot open " + path.string());
        if (length) {
            if (ftruncate(fd, length)) throw std::runtime_error("Cannot size score table");
            size = length;
        } else {
            struct stat info;
            if (fstat(fd, &info)) throw std::runtime_error("Cannot stat " + path.string());
            size = info.st_size;
        }
        if (size) {
            data = static_cast<char*>(mmap(nullptr, size, length ? PROT_READ | PROT_WRITE : PROT_READ,
                                           MAP_SHARED, fd, 0));
            if (data == MAP_FAILED) { data = nullptr; throw std::runtime_error("Cannot map " + path.string()); }
            if (!length) madvise(data, size, MADV_SEQUENTIAL);
        }
    }

    ~Mapping() { if (data) munmap(data, size); if (fd >= 0) close(fd); }
    Mapping(const Mapping&) = delete;

    // Once a sequential entity block has been consumed, release its mapping
    // pages rather than retaining all large entity files in the working set.
    void release(size_t& released, size_t position) const {
        constexpr size_t BLOCK = 64 * 1024 * 1024;
        const size_t end = position / BLOCK * BLOCK;
        if (end > released) {
            madvise(data + released, end - released, MADV_DONTNEED);
            posix_fadvise(fd, off_t(released), off_t(end - released), POSIX_FADV_DONTNEED);
            released = end;
        }
    }
};

// CSV quote parity is even at logical record boundaries, including escaped quotes.
static size_t next_record(const char* data, size_t begin, size_t end) {
    size_t position = begin;
    bool quoted = false;
    while (position < end) {
        const char* newline = static_cast<const char*>(memchr(data + position, '\n', end - position));
        size_t stop = newline ? size_t(newline - data) : end;
        const char* quote = data + position;
        while (quote < data + stop) {
            quote = static_cast<const char*>(memchr(quote, '"', data + stop - quote));
            if (!quote) break;
            quoted = !quoted;
            ++quote;
        }
        if (!quoted) return newline ? stop + 1 : end;
        position = stop + 1;
    }
    return end;
}

static View content(const Mapping& input, size_t begin, size_t end) {
    if (end > begin && input.data[end - 1] == '\n') --end;
    if (end > begin && input.data[end - 1] == '\r') --end;
    return View(input.data + begin, end - begin);
}

static std::string decode(View value) {
    if (value.size() >= 2 && value.front() == '"' && value.back() == '"') {
        std::string out;
        out.reserve(value.size() - 2);
        for (size_t i = 1; i + 1 < value.size(); ++i) {
            out += value[i];
            if (value[i] == '"' && i + 2 < value.size() && value[i + 1] == '"') ++i;
        }
        return out;
    }
    return std::string(value);
}

static size_t field_end(View row, size_t position) {
    if (position < row.size() && row[position] == '"') {
        ++position;
        while (position < row.size()) {
            const char* quote = static_cast<const char*>(memchr(row.data() + position, '"', row.size() - position));
            if (!quote) return row.size();
            position = size_t(quote - row.data()) + 1;
            if (position < row.size() && row[position] == '"') { ++position; continue; }
            return position;
        }
        return row.size();
    }
    const char* comma = static_cast<const char*>(memchr(row.data() + position, ',', row.size() - position));
    return comma ? size_t(comma - row.data()) : row.size();
}

static View field(View row, size_t index) {
    size_t position = 0;
    for (size_t i = 0;; ++i) {
        size_t end = field_end(row, position);
        if (i == index) return row.substr(position, end - position);
        position = end + 1;
    }
}

static size_t column(View header, const std::string& name) {
    size_t position = 0;
    for (size_t index = 0;; ++index) {
        size_t end = field_end(header, position);
        if (decode(header.substr(position, end - position)) == name) return index;
        if (end == header.size()) break;
        position = end + 1;
    }
    throw std::runtime_error("Missing CSV column: " + name);
}

static uint64_t node_id(View value) {
    uint64_t result;
    auto parsed = std::from_chars(value.data(), value.data() + value.size(), result);
    if (parsed.ec == std::errc() && parsed.ptr == value.data() + value.size()) return result;
    return std::stoull(decode(value));
}

int main(int argc, char** argv) { try {
    if (argc != 4 && argc != 7) throw std::runtime_error(
        "usage: rhg_prepare RAW_DIR WORK_DIR RHG_DIR [THRESHOLD FILE_MIN_SCORE NETFLOW_MIN_SCORE]");
    auto started = Clock::now();
    const fs::path raw = argv[1], work = argv[2], rhg = argv[3];
    const double threshold = argc == 7 ? std::stod(argv[4]) : ANCHOR_THRESHOLD;
    const double file_minimum = argc == 7 ? std::stod(argv[5]) : 7.0;
    const double netflow_minimum = argc == 7 ? std::stod(argv[6]) : 6.0;
    fs::create_directories(work);
    fs::create_directories(rhg);
    Mapping input(raw / "node_scores.csv");
    size_t first = next_record(input.data, 0, input.size);
    View header = content(input, 0, first);
    size_t id_column = column(header, "node_id");
    size_t score_column = column(header, "anomaly_score");
    uint64_t max_id = 0;
    bool any_scores = false;
    for (size_t position = first; position < input.size;) {
        size_t end = next_record(input.data, position, input.size);
        max_id = std::max(max_id, node_id(field(content(input, position, end), id_column)));
        any_scores = true;
        position = end;
    }
    const size_t slots = any_scores ? size_t(max_id + 1) : 1;
    Mapping cache(work / "scores.f64", slots * sizeof(double));
    auto* scores = reinterpret_cast<double*>(cache.data);
    std::fill(scores, scores + slots, std::numeric_limits<double>::quiet_NaN());
    uint64_t score_count = 0;
    for (size_t position = first; position < input.size;) {
        size_t end = next_record(input.data, position, input.size);
        View row = content(input, position, end);
        uint64_t id = node_id(field(row, id_column));
        if (std::isnan(scores[id])) ++score_count;
        scores[id] = std::stod(decode(field(row, score_column)));
        position = end;
    }

    const std::array<std::string, 3> kinds = {"subject", "file", "netflow"};
    const std::array<double, 3> minimums = {threshold, file_minimum, netflow_minimum};
    std::array<size_t, 3> counts{};
    std::unordered_set<uint32_t> allowed;
    for (size_t kind = 0; kind < kinds.size(); ++kind) {
        Mapping entities(raw / (kinds[kind] + "_nodes.csv"));
        size_t position = next_record(entities.data, 0, entities.size);
        size_t index = column(content(entities, 0, position), "index_id");
        std::unordered_set<uint32_t> selected;
        size_t released = 0;
        while (position < entities.size) {
            size_t end = next_record(entities.data, position, entities.size);
            uint64_t id = node_id(field(content(entities, position, end), index));
            if (id < slots && scores[id] > threshold && scores[id] >= minimums[kind])
                selected.insert(uint32_t(id));
            position = end;
            entities.release(released, position);
        }
        counts[kind] = selected.size();
        allowed.insert(selected.begin(), selected.end());
    }
    std::vector<uint32_t> ordered(allowed.begin(), allowed.end());
    std::sort(ordered.begin(), ordered.end());
    std::ofstream output(rhg / "seed_ids.txt");
    output.exceptions(std::ios::badbit | std::ios::failbit);
    for (uint32_t id : ordered) output << id << '\n';
    output.close();
    double elapsed = std::chrono::duration<double>(Clock::now() - started).count();
    std::ofstream report(work / "score_report.json");
    report.exceptions(std::ios::badbit | std::ios::failbit);
    report << std::setprecision(17)
           << "{\"score_count\":" << score_count
           << ",\"dense_score_slots\":" << (any_scores ? slots : 0)
           << ",\"seed_filter_count\":" << ordered.size()
           << ",\"seed_type_counts\":{\"subject\":" << counts[0]
           << ",\"file\":" << counts[1] << ",\"netflow\":" << counts[2]
           << "},\"threshold\":" << threshold
           << ",\"file_seed_min_score\":" << file_minimum
           << ",\"netflow_seed_min_score\":" << netflow_minimum
           << ",\"elapsed_seconds\":" << elapsed << "}\n";
    std::cerr << "RHG_PREPARE scores=" << score_count << " seeds=" << ordered.size()
              << " seconds=" << elapsed << '\n';
    return 0;
} catch (const std::exception& error) {
    std::cerr << "RHG_PREPARE_ERROR " << error.what() << '\n';
    return 1;
} }
