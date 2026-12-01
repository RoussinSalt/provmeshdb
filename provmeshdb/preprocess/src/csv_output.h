#pragma once
// Exact byte stream output with optional Linux direct I/O. The final aligned
// block is padded only physically; finish() truncates to the logical byte count.
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <limits>
#include <stdexcept>
#include <string>
#include <fcntl.h>
#include <unistd.h>

class CsvOutput {
public:
    static constexpr size_t alignment = 4096;

    explicit CsvOutput(const std::filesystem::path& path, bool direct = true,
                       size_t capacity = 4 * 1024 * 1024)
        : path_(path.string()), direct_(direct) {
        if (capacity > std::numeric_limits<size_t>::max() - (alignment - 1))
            throw std::runtime_error("CSV output buffer size overflow");
        capacity_ = std::max(alignment, (capacity + alignment - 1) / alignment * alignment);
        int flags = O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC;
        if (direct_) flags |= O_DIRECT;
        fd_ = ::open(path_.c_str(), flags, 0664);
        if (fd_ < 0) fail("open (select buffered mode if O_DIRECT is unsupported)");
    }

    CsvOutput(const CsvOutput&) = delete;
    CsvOutput& operator=(const CsvOutput&) = delete;

    ~CsvOutput() {
        if (fd_ >= 0) ::close(fd_);
        std::free(buffer_);
    }

    void write(const char* data, size_t length) {
        if (finished_) throw std::runtime_error("CSV write after finish: " + path_);
        if (!length) return;
        if (length > std::numeric_limits<uint64_t>::max() - logical_)
            throw std::runtime_error("CSV output size overflow: " + path_);
        if (!buffer_ && length <= alignment - prefix_.size()) {
            prefix_.append(data, length);
            logical_ += length;
            return;
        }
        if (!buffer_) {
            allocate(capacity_);
            used_ = prefix_.size();
            if (used_) std::memcpy(buffer_, prefix_.data(), used_);
            prefix_.clear();
        }
        size_t remaining = length;
        while (remaining) {
            const size_t n = std::min(remaining, capacity_ - used_);
            std::memcpy(buffer_ + used_, data, n);
            used_ += n;
            data += n;
            remaining -= n;
            if (used_ == capacity_) {
                put(buffer_, capacity_);
                used_ = 0;
            }
        }
        logical_ += length;
    }

    void finish() {
        if (finished_) return;
        if (!buffer_ && !prefix_.empty()) {
            if (direct_) {
                allocate(alignment);
                used_ = prefix_.size();
                std::memcpy(buffer_, prefix_.data(), used_);
                prefix_.clear();
            } else {
                put(prefix_.data(), prefix_.size());
                prefix_.clear();
            }
        }
        if (buffer_ && used_) {
            size_t n = used_;
            if (direct_) {
                n = (used_ + alignment - 1) / alignment * alignment;
                std::memset(buffer_ + used_, 0, n - used_);
            }
            put(buffer_, n);
            used_ = 0;
        }
        if (logical_ > uint64_t(std::numeric_limits<off_t>::max()))
            throw std::runtime_error("CSV output exceeds off_t: " + path_);
        if (::ftruncate(fd_, off_t(logical_))) fail("ftruncate");
        const int fd = fd_;
        fd_ = -1;
        if (::close(fd)) fail("close");
        finished_ = true;
    }

    bool direct() const noexcept { return direct_; }
    uint64_t bytes() const noexcept { return logical_; }

private:
    [[noreturn]] void fail(const char* operation) const {
        const int code = errno;
        throw std::runtime_error(std::string("CSV ") + operation + " failed: " + path_ +
                                 ": " + std::strerror(code));
    }

    void allocate(size_t size) {
        void* memory = nullptr;
        const int code = ::posix_memalign(&memory, alignment, size);
        if (code) throw std::runtime_error("CSV aligned buffer allocation failed: " + std::string(std::strerror(code)));
        buffer_ = static_cast<char*>(memory);
    }

    void put(const char* data, size_t length) {
        size_t done = 0;
        while (done < length) {
            const ssize_t n = ::pwrite(fd_, data + done, length - done, off_t(physical_ + done));
            if (n < 0) {
                if (errno == EINTR) continue;
                fail("pwrite");
            }
            if (!n) throw std::runtime_error("CSV pwrite made no progress: " + path_);
            if (direct_ && size_t(n) % alignment)
                throw std::runtime_error("Unaligned partial O_DIRECT write: " + path_);
            done += size_t(n);
        }
        physical_ += length;
    }

    std::string path_, prefix_;
    int fd_ = -1;
    bool direct_, finished_ = false;
    char* buffer_ = nullptr;
    size_t capacity_ = 0, used_ = 0;
    uint64_t logical_ = 0, physical_ = 0;
};
