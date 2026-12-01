// One validated scan feeds both CRE numeric records and RHG binary windows.
#include "shared_format.h"
#include "event_cache_crc.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;
using SV = std::string_view;
using provmesh_v2::RawEdge;
using provmesh_v2::WindowEdge;
using Clock = std::chrono::steady_clock;

static const std::array<std::string,23> TYPES = {
    "READ","WRITE","OPEN","RECVFROM","RECVMSG","SENDTO","SENDMSG",
    "EXECUTE","CLONE","FORK","MMAP_LOAD","CONNECT","ACCEPT",
    "CREATE_OBJECT","RENAME","LINK","UNLINK","TRUNCATE",
    "MODIFY_FILE_ATTRIBUTES","CHANGE_PRINCIPAL","MODIFY_PROCESS","SIGNAL","DEFAULT"
};
static const std::string EXPECTED_HEADER =
    ":START_ID(TraceNode),:END_ID(TraceNode),:TYPE,src_node,src_index_id,operation,"
    "dst_node,dst_index_id,event_uuid,timestamp_rec:long,_id:long";

static std::string json_string(SV text) {
    std::string out = "\"";
    const char hex[] = "0123456789abcdef";
    for (unsigned char c : text) {
        if (c == '"' || c == '\\') { out += '\\'; out += char(c); }
        else if (c < 32) { out += "\\u00"; out += hex[c >> 4]; out += hex[c & 15]; }
        else out += char(c);
    }
    return out + '"';
}
static uint64_t number(SV text, uint64_t maximum, const char* what) {
    if (text.empty() || (text.size() > 1 && text.front() == '0'))
        throw std::runtime_error(std::string("Noncanonical ") + what);
    uint64_t value = 0;
    auto result = std::from_chars(text.data(), text.data()+text.size(), value);
    if (result.ec != std::errc() || result.ptr != text.data()+text.size() || value > maximum)
        throw std::runtime_error(std::string("Invalid ") + what);
    return value;
}
static uint64_t lexical_uid(SV text) {
    uint64_t value = 0;
    for (char c : text) value = (value << 4) + uint64_t(c-'0'+1);
    return value << (4*(10-text.size()));
}
static uint8_t relation_type(SV raw) {
    size_t begin=0, end=raw.size();
    while (begin<end && (unsigned char)raw[begin]<=32) ++begin;
    while (end>begin && (unsigned char)raw[end-1]<=32) --end;
    std::string operation(raw.substr(begin,end-begin));
    for (char& c : operation) if (c>='a' && c<='z') c-=32;
    for (SV prefix : {SV("HM_EVENT_"),SV("EVENT_"),SV("HM_")}) {
        if (operation.rfind(prefix,0)==0) { operation.erase(0,prefix.size()); break; }
    }
    if (operation=="MMAP" || operation=="LOAD" || operation=="MMAP/LOAD") return 10;
    for (unsigned i=0;i<22;++i) if (operation==TYPES[i]) return uint8_t(i);
    return 22;
}
struct Window { std::string key; int64_t start, end; bool target; };
struct ByteChecksum {uint64_t offset,length;uint32_t crc;};
struct Count {
    uint64_t rows=0, assigned=0;
    uint32_t max_node=0, max_uid=0;
    std::vector<uint64_t> windows;
};

// Bounded descriptors, with append-on-reopen preserving each chunk's order.
class WindowWriters {
    fs::path directory;
    const std::vector<Window>& windows;
    int thread;
    std::vector<std::unique_ptr<std::ofstream>> handles;
    std::vector<bool> created;
    std::vector<std::list<int>::iterator> positions;
    std::list<int> lru;
    static constexpr size_t MAX_OPEN=64;
public:
    WindowWriters(fs::path path,const std::vector<Window>& ws,int index)
        : directory(std::move(path)),windows(ws),thread(index),handles(ws.size()),
          created(ws.size(),false),positions(ws.size()) {}
    void write(int index,const WindowEdge& edge) {
        if (!handles[index]) {
            if (lru.size() == MAX_OPEN) {
                int old=lru.front(); lru.pop_front();
                handles[old]->flush();
                if (!*handles[old]) throw std::runtime_error("Window flush failed");
                handles[old].reset();
            }
            fs::path path=directory/(windows[index].key+"."+std::to_string(thread)+".bin");
            auto mode=std::ios::binary | (created[index]?std::ios::app:std::ios::trunc);
            handles[index]=std::make_unique<std::ofstream>(path,mode);
            if (!*handles[index]) throw std::runtime_error("Cannot create window "+path.string());
            created[index]=true;
            lru.push_back(index); positions[index]=std::prev(lru.end());
        } else if (lru.back()!=index) {
            lru.splice(lru.end(),lru,positions[index]);
        }
        handles[index]->write(reinterpret_cast<const char*>(&edge),sizeof(edge));
        if (!*handles[index]) throw std::runtime_error("Window write failed");
    }
    void close() {
        for (auto& handle : handles) if (handle) {
            handle->flush(); if (!*handle) throw std::runtime_error("Window flush failed");
            handle->close(); if (!*handle) throw std::runtime_error("Window close failed");
        }
    }
};

int main(int argc,char** argv) {
    try {
        if (argc<5 || (argc-5)%2) throw std::runtime_error(
            "usage: scan_shared EVENTS WINDOWS_TSV WORKDIR THREADS [--cache-fds FD,FD,...] [--event-cache-fd FD]");
        const auto started=Clock::now();
        const fs::path source_path=fs::absolute(argv[1]);
        const fs::path directory=fs::absolute(argv[3]);
        const int threads=std::stoi(argv[4]);
        if (threads<1 || threads>32) throw std::runtime_error("threads must be 1..32");
        fs::create_directories(directory);
        if (fs::exists(directory/"raw_manifest.tsv"))
            throw std::runtime_error("Refusing to overwrite a completed shared scan");
        std::vector<int> cache_fds;
        int event_cache_fd=-1;
        for (int argument=5;argument<argc;argument+=2) {
            const std::string key=argv[argument];
            if (key=="--cache-fds") {
                std::string text=argv[argument+1];size_t begin=0;
                for(size_t i=0;i<=text.size();++i)if(i==text.size()||text[i]==',') {
                    cache_fds.push_back(std::stoi(text.substr(begin,i-begin)));begin=i+1;
                }
            } else if(key=="--event-cache-fd") event_cache_fd=std::stoi(argv[argument+1]);
            else throw std::runtime_error("Unknown optional argument: "+key);
        }
        if(!cache_fds.empty() && cache_fds.size()!=size_t(threads))
            throw std::runtime_error("One cache FD is required per thread");
        std::vector<Window> windows;
        std::vector<std::vector<int>> sources(2);
        std::ifstream configuration(argv[2]);
        if (!configuration) throw std::runtime_error("Cannot read window configuration");
        std::string line;
        while (std::getline(configuration,line)) {
            std::vector<std::string> fields;size_t begin=0;
            for (size_t i=0;i<=line.size();++i) if (i==line.size() || line[i]=='\t') {
                fields.push_back(line.substr(begin,i-begin));begin=i+1;
            }
            if (fields.size()!=5) throw std::runtime_error("Malformed windows TSV");
            const int source=std::stoi(fields[0]);
            if (source<0 || source>1) throw std::runtime_error("Invalid window source");
            if (fields[1].empty() || fields[1].find_first_not_of(
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")!=std::string::npos)
                throw std::runtime_error("Unsafe window key");
            const int64_t start=std::stoll(fields[2]),end=std::stoll(fields[3]);
            if (start>=end) throw std::runtime_error("Invalid window bounds");
            if (!sources[source].empty() && windows[sources[source].back()].start>start)
                throw std::runtime_error("Windows must be sorted within each source");
            sources[source].push_back(windows.size());
            windows.push_back({fields[1],start,end,fields[4]=="1"});
        }
        const int fd=open(source_path.c_str(),O_RDONLY);
        if (fd<0) throw std::runtime_error("Cannot open source CSV");
        struct stat stat_before{};
        if (fstat(fd,&stat_before)) throw std::runtime_error("Cannot stat source CSV");
        const size_t size=stat_before.st_size;
        if (!size) throw std::runtime_error("Empty source CSV");
        const char* data=(const char*)mmap(nullptr,size,PROT_READ,MAP_SHARED,fd,0);
        if (data==MAP_FAILED) throw std::runtime_error("Source mmap failed");
        const char* first_newline=(const char*)memchr(data,'\n',size);
        if (!first_newline) throw std::runtime_error("CSV header has no newline");
        std::string header(data,first_newline-data);
        if (!header.empty() && header.back()=='\r') header.pop_back();
        if (header!=EXPECTED_HEADER) throw std::runtime_error("Unsupported trace-E3 event schema");
        const size_t data_begin=first_newline-data+1;
        // Only inherited memfd files may be truncated or populated. In
        // particular, never accept an FD alias of the original source.
        auto validate_memfd=[&](int candidate,const char* role) {
            struct stat info{};
            if(candidate<3 || fcntl(candidate,F_GETFD)<0 || fcntl(candidate,F_GET_SEALS)<0 ||
               fstat(candidate,&info) || !S_ISREG(info.st_mode) ||
               (info.st_dev==stat_before.st_dev && info.st_ino==stat_before.st_ino))
                throw std::runtime_error(std::string("Unsafe/non-memfd ")+role);
        };
        std::vector<int> distinct;
        for(int candidate:cache_fds) {
            validate_memfd(candidate,"numeric cache FD");
            if(std::find(distinct.begin(),distinct.end(),candidate)!=distinct.end())
                throw std::runtime_error("Repeated numeric cache FD");
            distinct.push_back(candidate);
        }
        char* event_data=nullptr;
        if(event_cache_fd>=0) {
            validate_memfd(event_cache_fd,"event cache FD");
            if(std::find(distinct.begin(),distinct.end(),event_cache_fd)!=distinct.end())
                throw std::runtime_error("Event and numeric caches must use distinct FDs");
            if(ftruncate(event_cache_fd,size))throw std::runtime_error("Event cache resize failed");
            event_data=(char*)mmap(nullptr,size,PROT_READ|PROT_WRITE,MAP_SHARED,event_cache_fd,0);
            if(event_data==MAP_FAILED)throw std::runtime_error("Event cache mmap failed");
            memcpy(event_data,data,data_begin);
        }
        const size_t page_size=size_t(sysconf(_SC_PAGESIZE));
        auto aligned_after=[&](size_t pos) {
            if(pos>=size)return size;
            if(pos==0 || data[pos-1]=='\n')return pos;
            const char* newline=(const char*)memchr(data+pos,'\n',size-pos);
            return newline?size_t(newline-data)+1:size;
        };
        auto release_source_pages=[&](size_t begin,size_t end) {
            const size_t first=(begin+page_size-1)/page_size*page_size;
            const size_t last=end/page_size*page_size;
            if(last>first) {
                // Parsing uses event_data, so this clean original-file range
                // has no remaining reader in this worker.
                madvise((void*)(data+first),last-first,MADV_DONTNEED);
                posix_fadvise(fd,first,last-first,POSIX_FADV_DONTNEED);
            }
        };
        std::vector<Count> counts(threads);
        std::vector<std::vector<ByteChecksum>> checksums(threads);
        const uint32_t header_crc=event_data?event_cache_crc32c(data,data_begin):0;
        std::vector<std::string> raw_paths(threads);
        std::vector<std::thread> workers;
        std::atomic<bool> failed{false};
        std::atomic<uint64_t> progress{0};
        std::mutex error_mutex,log_mutex;
        std::string error;
        for (int thread=0;thread<threads;++thread) workers.emplace_back([&,thread] {
            try {
                Count& count=counts[thread];count.windows.resize(windows.size());
                WindowWriters writers(directory,windows,thread);
                raw_paths[thread]=cache_fds.empty()
                    ?(directory/("raw_edges."+std::to_string(thread)+".bin")).string()
                    :"/proc/self/fd/"+std::to_string(cache_fds[thread]);
                std::ofstream raw(raw_paths[thread],std::ios::binary|std::ios::trunc);
                if (!raw) throw std::runtime_error("Cannot open numeric cache "+raw_paths[thread]);
                std::vector<RawEdge> buffer;buffer.reserve(65536);
                std::unordered_map<std::string,uint16_t> operation_ids;
                std::vector<std::string> operations;
                size_t begin=data_begin+(size-data_begin)*thread/threads;
                const size_t end=aligned_after(data_begin+(size-data_begin)*(thread+1)/threads);
                if (thread>0) begin=aligned_after(begin);
                const char* parse_data=event_data?event_data:data;
                const char* p=parse_data+begin;const char* limit=parse_data+end;
                size_t copied_until=begin;
                int cached[2]={-1,-1};uint64_t reported=0;
                while (p<limit && !failed.load(std::memory_order_relaxed)) {
                    if(event_data && size_t(p-parse_data)>=copied_until) {
                        const size_t at=p-parse_data;
                        copied_until=aligned_after(std::min(end,at+size_t(64)*1024*1024));
                        memcpy(event_data+at,data+at,copied_until-at);
                        checksums[thread].push_back({at,copied_until-at,event_cache_crc32c(data+at,copied_until-at)});
                        release_source_pages(at,copied_until);
                    }
                    const char* record_limit=event_data?parse_data+copied_until:limit;
                    const char* newline=(const char*)memchr(p,'\n',record_limit-p);
                    const char* next=newline?newline+1:record_limit;
                    const char* finish=newline?newline:record_limit;
                    if (finish>p && finish[-1]=='\r') --finish;
                    if (finish==p) {p=next;continue;}
                    if (memchr(p,'"',finish-p)) throw std::runtime_error("Quoted EVENT CSV is unsupported");
                    std::array<SV,11> row;const char* cursor=p;
                    for (unsigned column=0;column<10;++column) {
                        const char* comma=(const char*)memchr(cursor,',',finish-cursor);
                        if (!comma) throw std::runtime_error("Event row has too few fields");
                        row[column]=SV(cursor,comma-cursor);cursor=comma+1;
                    }
                    if (memchr(cursor,',',finish-cursor)) throw std::runtime_error("Event row has extra fields");
                    row[10]=SV(cursor,finish-cursor);
                    const uint32_t src=number(row[0],UINT32_MAX,"source ID");
                    const uint32_t dst=number(row[1],UINT32_MAX,"destination ID");
                    const uint32_t uid=number(row[10],UINT32_MAX,"edge ID");
                    const int64_t timestamp=number(row[9],INT64_MAX,"timestamp");
                    if (row[8].size()>36) throw std::runtime_error("UUID exceeds 36-byte window cache limit");
                    if (row[5].find_first_of("\r\n")!=SV::npos) throw std::runtime_error("Multiline operation unsupported");
                    const uint8_t type=relation_type(row[5]);
                    buffer.push_back({timestamp,lexical_uid(row[10]),src,dst,uid,type,{0,0,0}});
                    if (buffer.size()==buffer.capacity()) {
                        raw.write((const char*)buffer.data(),buffer.size()*sizeof(RawEdge));
                        if (!raw) throw std::runtime_error("Numeric cache write failed");
                        buffer.clear();
                    }
                    uint16_t operation=0;bool operation_loaded=false;
                    for (unsigned source=0;source<2;++source) {
                        const auto& indices=sources[source];if (indices.empty()) continue;
                        int pos=cached[source];
                        if (pos<0 || windows[indices[pos]].start>timestamp || windows[indices[pos]].end<=timestamp ||
                            (pos+1<int(indices.size()) && windows[indices[pos+1]].start<=timestamp)) {
                            const auto it=std::upper_bound(indices.begin(),indices.end(),timestamp,
                                [&](int64_t value,int index){return value<windows[index].start;});
                            pos=int(it-indices.begin())-1;cached[source]=pos;
                        }
                        if (pos<0) continue;
                        const int index=indices[pos];const Window& window=windows[index];
                        if (timestamp<window.start || timestamp>=window.end || !window.target) continue;
                        if (!operation_loaded) {
                            std::string literal(row[5]);auto found=operation_ids.find(literal);
                            if (found==operation_ids.end()) {
                                if (operations.size()>UINT16_MAX) throw std::runtime_error("Too many operation literals");
                                operation=uint16_t(operations.size());operations.push_back(literal);operation_ids.emplace(literal,operation);
                            } else operation=found->second;
                            operation_loaded=true;
                        }
                        WindowEdge edge{};edge.ts=timestamp;edge.src=src;edge.dst=dst;edge.uid=uid;
                        edge.operation=operation;edge.uuid_length=uint8_t(row[8].size());edge.type=type;
                        memcpy(edge.uuid,row[8].data(),row[8].size());edge.origin=thread;
                        writers.write(index,edge);++count.windows[index];++count.assigned;
                    }
                    ++count.rows;count.max_node=std::max(count.max_node,std::max(src,dst));count.max_uid=std::max(count.max_uid,uid);
                    if (count.rows-reported>=5000000) {
                        progress.fetch_add(count.rows-reported);reported=count.rows;
                        if (thread==0) { std::lock_guard<std::mutex> lock(log_mutex);std::cerr<<"[shared-scan] rows_at_least="<<progress.load()<<'\n'; }
                    }
                    p=next;
                }
                if (!buffer.empty()) raw.write((const char*)buffer.data(),buffer.size()*sizeof(RawEdge));
                raw.flush();if (!raw) throw std::runtime_error("Numeric cache flush failed");
                raw.close();if (!raw) throw std::runtime_error("Numeric cache close failed");
                writers.close();
                std::ofstream operations_file(directory/("operations."+std::to_string(thread)+".txt"),std::ios::binary);
                for (const auto& operation : operations) operations_file<<operation<<'\n';
                operations_file.close();if (!operations_file) throw std::runtime_error("Operation dictionary write failed");
                progress.fetch_add(count.rows-reported);
                std::lock_guard<std::mutex> lock(log_mutex);
                std::cerr<<"[shared-scan] chunk_done="<<thread<<" rows="<<count.rows<<" numeric_bytes="<<count.rows*sizeof(RawEdge)<<'\n';
            } catch (const std::exception& exception) {
                failed=true;std::lock_guard<std::mutex> lock(error_mutex);if (error.empty()) error=exception.what();
            }
        });
        for (auto& worker : workers) worker.join();
        struct stat stat_after{};if (fstat(fd,&stat_after)) throw std::runtime_error("Final source stat failed");
        if(event_data)munmap(event_data,size);
        munmap((void*)data,size);close(fd);
        if (failed) throw std::runtime_error(error);
        if (stat_before.st_size!=stat_after.st_size || stat_before.st_mtim.tv_sec!=stat_after.st_mtim.tv_sec ||
            stat_before.st_mtim.tv_nsec!=stat_after.st_mtim.tv_nsec) throw std::runtime_error("Source changed during scan");
        uint64_t rows=0,assigned=0;uint32_t max_node=0,max_uid=0;
        std::vector<uint64_t> window_counts(windows.size());
        for (const Count& count : counts) {
            rows+=count.rows;assigned+=count.assigned;max_node=std::max(max_node,count.max_node);max_uid=std::max(max_uid,count.max_uid);
            for (size_t i=0;i<window_counts.size();++i) window_counts[i]+=count.windows[i];
        }
        const uint64_t mtime_ns=uint64_t(stat_before.st_mtim.tv_sec)*1000000000ULL+stat_before.st_mtim.tv_nsec;
        fs::path checksum_path=directory/"event_cache_crc.tsv";
        if(event_cache_fd>=0) {
            std::ofstream checksum_file(checksum_path.string()+".tmp");
            checksum_file<<0<<'\t'<<data_begin<<'\t'<<header_crc<<'\n';
            uint64_t covered=data_begin;
            for(const auto&part:checksums)for(const auto&entry:part) {
                if(entry.offset!=covered)throw std::runtime_error("Event byte-cache coverage gap/overlap");
                checksum_file<<entry.offset<<'\t'<<entry.length<<'\t'<<entry.crc<<'\n';
                covered+=entry.length;
            }
            if(covered!=size)throw std::runtime_error("Incomplete event byte-cache coverage");
            checksum_file.close();if(!checksum_file)throw std::runtime_error("Checksum manifest write failed");
            fs::rename(checksum_path.string()+".tmp",checksum_path);
        }
        std::ofstream manifest(directory/"raw_manifest.tsv.tmp");
        manifest<<"format_version\t2\nsource_path\t"<<source_path.string()<<"\nsource_size\t"<<size
            <<"\nsource_mtime_ns\t"<<mtime_ns<<"\nraw_rows\t"<<rows<<"\nmax_node\t"<<max_node
            <<"\nmax_uid\t"<<max_uid<<"\nthreads\t"<<threads<<'\n';
        if(event_cache_fd>=0)manifest<<"event_cache_mode\tmemfd\nevent_cache_path\t/proc/self/fd/"<<event_cache_fd
            <<"\nevent_cache_size\t"<<size<<"\nevent_cache_checksums\t"<<checksum_path.string()<<'\n';
        for (int thread=0;thread<threads;++thread) manifest<<"raw_file\t"<<raw_paths[thread]<<'\t'<<counts[thread].rows<<'\n';
        manifest.close();if (!manifest) throw std::runtime_error("Manifest write failed");
        fs::rename(directory/"raw_manifest.tsv.tmp",directory/"raw_manifest.tsv");
        const double seconds=std::chrono::duration<double>(Clock::now()-started).count();
        std::ofstream report(directory/"scan_report.json.tmp");
        report<<"{\"completed\":true,\"format_version\":2,\"threads\":"<<threads<<",\"rows_read\":"<<rows
            <<",\"assigned_rows\":"<<assigned<<",\"max_node\":"<<max_node<<",\"max_uid\":"<<max_uid
            <<",\"raw_record_bytes\":32,\"window_record_bytes\":64,\"raw_cache_bytes\":"<<rows*sizeof(RawEdge)
            <<",\"window_cache_bytes\":"<<assigned*sizeof(WindowEdge)<<",\"raw_cache_mode\":"<<json_string(cache_fds.empty()?"disk":"memfd")
            <<",\"event_cache_mode\":"<<json_string(event_cache_fd>=0?"memfd":"off")
            <<",\"event_cache_bytes\":"<<(event_cache_fd>=0?size:0)
            <<",\"event_cache_checksum\":"<<json_string(event_cache_fd>=0?"crc32c":"none")
            <<",\"source_size\":"<<size<<",\"source_mtime_ns\":"<<mtime_ns<<",\"elapsed_seconds\":"<<seconds<<",\"window_counts\":{";
        bool first=true;for (size_t i=0;i<windows.size();++i) if (windows[i].target) {
            if (!first) report<<',';first=false;report<<json_string(windows[i].key)<<':'<<window_counts[i];
        }
        report<<"}}\n";report.close();if (!report) throw std::runtime_error("Scan report write failed");
        fs::rename(directory/"scan_report.json.tmp",directory/"scan_report.json");
        std::cerr<<"[shared-scan] completed rows="<<rows<<" assigned="<<assigned<<" seconds="<<seconds<<'\n';
        return 0;
    } catch (const std::exception& exception) {
        std::cerr<<"SHARED_SCAN_ERROR "<<exception.what()<<'\n';return 1;
    }
}
