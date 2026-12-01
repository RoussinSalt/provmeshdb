#pragma once
#include <cstdint>
namespace provmesh_v2 {
struct RawEdge {
    int64_t ts;
    uint64_t lex;
    uint32_t src, dst, uid;
    uint8_t type;
    uint8_t pad[3];
};
static_assert(sizeof(RawEdge) == 32, "Raw cache ABI");
struct WindowEdge {
    int64_t ts;
    uint32_t src, dst, uid;
    uint16_t operation;
    uint8_t uuid_length;
    uint8_t type;
    char uuid[36];
    uint32_t origin;
};
static_assert(sizeof(WindowEdge) == 64, "Window cache ABI");
struct CausalEdge {
    int64_t min_ts, max_ts;
    uint32_t src, dst, uid, count;
    uint8_t type;
    uint8_t pad[7];
};
static_assert(sizeof(CausalEdge) == 40, "CRE view ABI");
struct CausalMember {
    uint32_t uid, representative_uid;
};
static_assert(sizeof(CausalMember) == 8, "CRE membership ABI");
}
