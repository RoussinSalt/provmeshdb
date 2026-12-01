// Risk-bucket-guided RHG construction over a materialized CRE view.
#include "shared_format.h"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

using provmesh_v2::CausalEdge;
using Clock = std::chrono::steady_clock;

struct Mapping {
    int fd = -1;
    const char* data = nullptr;
    size_t size = 0;
    explicit Mapping(const std::string& path) {
        fd = open(path.c_str(), O_RDONLY);
        if (fd < 0) throw std::runtime_error("Cannot open " + path);
        struct stat st;
        if (fstat(fd, &st)) throw std::runtime_error("fstat failed");
        size = st.st_size;
        if (size) {
            auto value = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
            if (value == MAP_FAILED) throw std::runtime_error("mmap failed");
            data = static_cast<const char*>(value);
        }
    }
    ~Mapping() {
        if (data) munmap(const_cast<char*>(data), size);
        if (fd >= 0) close(fd);
    }
    Mapping(const Mapping&) = delete;
};

struct Pair {
    uint32_t src, dst;
    int64_t timestamp;
};

struct Neighbor {
    uint32_t node;
    int bucket;
    int64_t timestamp;
};

using Adjacency = std::unordered_map<uint32_t, std::vector<Neighbor>>;

struct Component {
    std::vector<uint32_t> nodes;
    std::vector<uint32_t> seeds;
};

struct ParentLink {
    uint32_t parent;
    uint32_t size;
};

int main(int argc, char** argv) { try {
    if (argc != 12) throw std::runtime_error(
        "usage: rhg_candidates scores.f64 cre_view.bin output_prefix window_start_ns "
        "window_end_ns backward_depth forward_depth neighbor_top_k risk_bounds_csv anchor_threshold seed_ids.txt");
    auto start = Clock::now();
    Mapping scores_file(argv[1]);
    const double* scores = reinterpret_cast<const double*>(scores_file.data);
    size_t score_count = scores_file.size / sizeof(double);
    Mapping cre_file(argv[2]);
    const auto* edges = reinterpret_cast<const CausalEdge*>(cre_file.data);
    size_t edge_count = cre_file.size / sizeof(CausalEdge);
    std::string prefix(argv[3]);
    int64_t window_start = std::stoll(argv[4]);
    int64_t window_end = std::stoll(argv[5]);
    int backward = std::stoi(argv[6]);
    int forward = std::stoi(argv[7]);
    size_t top_k = std::stoull(argv[8]);
    std::vector<double> bounds;
    std::string bound_text(argv[9]);
    size_t pos = 0;
    do {
        size_t end = bound_text.find(',', pos);
        bounds.push_back(std::stod(bound_text.substr(pos, end - pos)));
        if (end == std::string::npos) break;
        pos = end + 1;
    } while (pos < bound_text.size());
    auto bucket = [&](uint32_t node) {
        if (node >= score_count || std::isnan(scores[node])) return -1;
        if (scores[node] == bounds.back()) return int(bounds.size()) - 1;
        return int(std::upper_bound(bounds.begin(), bounds.end(), scores[node]) - bounds.begin());
    };
    double threshold = std::stod(argv[10]);
    std::unordered_set<uint32_t> allowed;
    {
        std::ifstream input(argv[11]);
        uint32_t node;
        while (input >> node) allowed.insert(node);
    }
    auto overlaps = [&](const CausalEdge& edge) {
        return edge.min_ts < window_end && edge.max_ts >= window_start;
    };

    uint64_t rows = 0;
    std::vector<Pair> pairs;
    std::unordered_set<uint32_t> active;
    for (size_t i = 0; i < edge_count; ++i) {
        const auto& edge = edges[i];
        if (!overlaps(edge)) continue;
        ++rows;
        pairs.push_back({edge.src, edge.dst, std::max(edge.min_ts, window_start)});
        active.insert(edge.src);
        active.insert(edge.dst);
    }
    std::sort(pairs.begin(), pairs.end(), [](const Pair& a, const Pair& b) {
        if (a.src != b.src) return a.src < b.src;
        if (a.dst != b.dst) return a.dst < b.dst;
        return a.timestamp < b.timestamp;
    });
    pairs.erase(std::unique(pairs.begin(), pairs.end(), [](const Pair& a, const Pair& b) {
        return a.src == b.src && a.dst == b.dst;
    }), pairs.end());

    std::vector<uint32_t> seeds;
    for (uint32_t node : active)
        if (allowed.count(node) && node < score_count && scores[node] > threshold) seeds.push_back(node);
    std::sort(seeds.begin(), seeds.end());
    Adjacency succ, pred;
    for (const auto& pair : pairs) {
        succ[pair.src].push_back({pair.dst, bucket(pair.dst), pair.timestamp});
        pred[pair.dst].push_back({pair.src, bucket(pair.src), pair.timestamp});
    }
    for (auto* adjacency : {&succ, &pred}) for (auto& entry : *adjacency) {
        auto& neighbors = entry.second;
        std::sort(neighbors.begin(), neighbors.end(), [](const Neighbor& a, const Neighbor& b) {
            if (a.bucket != b.bucket) return a.bucket > b.bucket;
            if (a.timestamp != b.timestamp) return a.timestamp < b.timestamp;
            return a.node < b.node;
        });
        if (neighbors.size() > top_k) neighbors.resize(top_k);
    }

    std::unordered_set<uint32_t> selected_nodes(seeds.begin(), seeds.end());
    for (int direction = 0; direction < 2; ++direction) {
        const auto& adjacency = direction == 0 ? pred : succ;
        int depth_limit = direction == 0 ? backward : forward;
        std::unordered_set<uint32_t> seen(seeds.begin(), seeds.end());
        std::vector<uint32_t> frontier = seeds;
        for (int depth = 0; depth < depth_limit && !frontier.empty(); ++depth) {
            std::vector<uint32_t> next;
            for (uint32_t node : frontier) {
                auto found = adjacency.find(node);
                if (found == adjacency.end()) continue;
                for (const auto& neighbor : found->second) if (seen.insert(neighbor.node).second) {
                    selected_nodes.insert(neighbor.node);
                    next.push_back(neighbor.node);
                }
            }
            frontier = std::move(next);
        }
    }

    std::unordered_map<uint32_t, ParentLink> parents;
    parents.reserve(selected_nodes.size());
    for (uint32_t node : selected_nodes) parents.emplace(node, ParentLink{node, 1});
    auto root = [&](uint32_t node) {
        uint32_t representative = node;
        while (parents.find(representative)->second.parent != representative)
            representative = parents.find(representative)->second.parent;
        while (node != representative) {
            auto entry = parents.find(node);
            uint32_t next = entry->second.parent;
            entry->second.parent = representative;
            node = next;
        }
        return representative;
    };
    // The pairs are already deduplicated from the overlapping CRE records.
    // They give exactly the weak connectivity of the induced CRE subgraph.
    for (const auto& pair : pairs) {
        if (!selected_nodes.count(pair.src) || !selected_nodes.count(pair.dst)) continue;
        uint32_t a = root(pair.src), b = root(pair.dst);
        if (a != b) {
            if (parents.find(a)->second.size < parents.find(b)->second.size) std::swap(a, b);
            parents.find(b)->second.parent = a;
            parents.find(a)->second.size += parents.find(b)->second.size;
        }
    }
    std::vector<Component> components;
    std::unordered_map<uint32_t, uint32_t> component_roots;
    for (uint32_t seed : seeds) {
        uint32_t representative = root(seed);
        auto entry = component_roots.emplace(representative, uint32_t(components.size()));
        if (entry.second) components.emplace_back();
        components[entry.first->second].seeds.push_back(seed);
    }
    std::vector<uint32_t> ordered_nodes(selected_nodes.begin(), selected_nodes.end());
    std::sort(ordered_nodes.begin(), ordered_nodes.end());
    std::unordered_map<uint32_t, uint32_t> node_components;
    node_components.reserve(selected_nodes.size());
    for (uint32_t node : ordered_nodes) {
        uint32_t component = component_roots.at(root(node));
        components[component].nodes.push_back(node);
        node_components.emplace(node, component);
    }

    std::ofstream output(prefix + ".selected.bin", std::ios::binary | std::ios::trunc);
    if (!output) throw std::runtime_error("Cannot create selected edges");
    uint64_t selected = 0;
    for (size_t i = 0; i < edge_count; ++i) {
        const auto& edge = edges[i];
        if (!overlaps(edge) || !selected_nodes.count(edge.src) || !selected_nodes.count(edge.dst)) continue;
        output.write(reinterpret_cast<const char*>(&edge), sizeof(edge));
        uint32_t component = node_components.find(edge.src)->second;
        output.write(reinterpret_cast<const char*>(&component), sizeof(component));
        ++selected;
    }
    output.close();
    if (!output) throw std::runtime_error("Selected-edge write failed");
    double elapsed = std::chrono::duration<double>(Clock::now() - start).count();
    std::ofstream meta(prefix + ".expansion.json");
    meta << std::setprecision(17) << "{\"rows\":" << rows << ",\"selected_edges\":" << selected
         << ",\"native_seconds\":" << elapsed << ",\"nodes\":" << selected_nodes.size()
         << ",\"anchor_threshold\":" << threshold << ",\"seeds\":[";
    for (size_t i = 0; i < seeds.size(); ++i) {
        if (i) meta << ',';
        meta << seeds[i];
    }
    meta << "],\"components\":[";
    for (size_t i = 0; i < components.size(); ++i) {
        if (i) meta << ',';
        meta << "{\"nodes\":[";
        for (size_t j = 0; j < components[i].nodes.size(); ++j) {
            if (j) meta << ',';
            meta << components[i].nodes[j];
        }
        meta << "],\"seeds\":[";
        for (size_t j = 0; j < components[i].seeds.size(); ++j) {
            if (j) meta << ',';
            meta << components[i].seeds[j];
        }
        meta << "]}";
    }
    meta << "]}\n";
    meta.close();
    if (!meta) throw std::runtime_error("Expansion metadata write failed");
    return 0;
} catch (const std::exception& error) {
    std::cerr << "RHG_CANDIDATES_ERROR " << error.what() << '\n';
    return 1;
} }
