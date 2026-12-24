// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs

#include "windows_os.hpp"

#ifdef _WIN32
#include <windows.h>
#pragma comment(lib, "kernel32.lib")
#endif

#ifndef _WIN32
#include <cstdio>
#include <unistd.h>
#endif

#include <atomic>
#include <cstring>
#include <new>
#include <string>

namespace rdmabuffer {
namespace windows_os {

namespace {
// A name no other save uses, in this process or in another one.
std::string temporary_name(const std::string& path, std::uint64_t process) {
    static std::atomic<std::uint64_t> counter{0};
    return path + "." + std::to_string(process) + "-" + std::to_string(++counter) + ".tmp";
}
} // namespace

#ifdef _WIN32

std::uint64_t page_size() noexcept {
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    return static_cast<std::uint64_t>(si.dwPageSize);
}

void* commit_pages(std::uint64_t length, std::string& err) {
    if (length == 0) {
        err = "commit_pages: zero length";
        return nullptr;
    }
    void* p = VirtualAlloc(nullptr, static_cast<SIZE_T>(length), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (p == nullptr) {
        err = "commit_pages VirtualAlloc failed, error=" + std::to_string(GetLastError());
        return nullptr;
    }
    err.clear();
    return p;
}

bool release_pages(void* p, std::uint64_t length, std::string& err) {
    (void)length;
    if (p == nullptr) return true;
    if (!VirtualFree(p, 0, MEM_RELEASE)) {
        err = "release_pages VirtualFree failed, error=" + std::to_string(GetLastError());
        return false;
    }
    return true;
}

bool virtual_lock(void* p, std::uint64_t length, std::string& err) {
    if (p == nullptr || length == 0) {
        err = "virtual_lock: null pointer or zero length";
        return false;
    }
    if (VirtualLock(p, static_cast<SIZE_T>(length)) != 0) {
        err.clear();
        return true;
    }
    err = "VirtualLock failed, error=" + std::to_string(GetLastError());
    return false;
}

bool virtual_unlock(void* p, std::uint64_t length, std::string& err) {
    if (p == nullptr) return true;
    if (VirtualUnlock(p, static_cast<SIZE_T>(length)) != 0) {
        err.clear();
        return true;
    }
    // VirtualUnlock can fail if the range was never locked; treat as no-op.
    err.clear();
    return true;
}

std::uint64_t touch_range(volatile unsigned char* p, std::uint64_t length) {
    if (p == nullptr) return 0;
    const std::uint64_t ps = page_size();
    const std::uint64_t stride = ps ? ps : 4096;
    std::uint64_t touched = 0;
    for (std::uint64_t off = 0; off < length; off += stride) {
        p[off] = 0;
        ++touched;
    }
    return touched;
}

bool replace_file(const std::string& path, const std::uint8_t* data, std::size_t size, std::string& err) {
    const std::string tmp = temporary_name(path, GetCurrentProcessId());
    HANDLE h = CreateFileA(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { err = "IO_ERROR_OPEN"; return false; }
    bool ok = true;
    for (std::size_t done = 0; ok && done < size;) {
        const std::size_t left = size - done;
        const DWORD chunk = left > (1u << 30) ? (1u << 30) : static_cast<DWORD>(left);
        DWORD written = 0;
        ok = WriteFile(h, data + done, chunk, &written, nullptr) != 0 && written == chunk;
        done += written;
    }
    ok = ok && FlushFileBuffers(h) != 0;
    ok = CloseHandle(h) != 0 && ok;
    for (int attempt = 0; ok; ++attempt) {
        if (MoveFileExA(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0) {
            err.clear();
            return true;
        }
        // Another process that has the file open delays the replacement.
        const DWORD code = GetLastError();
        ok = attempt < 200 && (code == ERROR_SHARING_VIOLATION || code == ERROR_ACCESS_DENIED);
        if (ok) Sleep(10);
    }
    DeleteFileA(tmp.c_str());
    err = "IO_ERROR_WRITE";
    return false;
}

#else // !_WIN32

bool replace_file(const std::string& path, const std::uint8_t* data, std::size_t size, std::string& err) {
    const std::string tmp = temporary_name(path, static_cast<std::uint64_t>(::getpid()));
    std::FILE* f = std::fopen(tmp.c_str(), "wb");
    if (f == nullptr) { err = "IO_ERROR_OPEN"; return false; }
    bool ok = std::fwrite(data, 1, size, f) == size;
    ok = std::fflush(f) == 0 && ok;
    ok = ::fsync(::fileno(f)) == 0 && ok;
    ok = std::fclose(f) == 0 && ok;
    if (ok && std::rename(tmp.c_str(), path.c_str()) == 0) { err.clear(); return true; }
    std::remove(tmp.c_str());
    err = "IO_ERROR_WRITE";
    return false;
}

std::uint64_t page_size() noexcept { return 4096; }

void* commit_pages(std::uint64_t length, std::string& err) {
    void* p = ::operator new[](length, std::nothrow);
    if (p == nullptr) { err = "commit_pages: allocation failed"; return nullptr; }
    std::memset(p, 0, length);
    err.clear();
    return p;
}

bool release_pages(void* p, std::uint64_t /*length*/, std::string& /*err*/) {
    if (p == nullptr) return true;
    ::operator delete[](p);
    return true;
}

bool virtual_lock(void* p, std::uint64_t length, std::string& err) {
    (void)p; (void)length;
    err = "virtual_lock: not supported on this platform";
    return false;
}

bool virtual_unlock(void* p, std::uint64_t length, std::string& err) {
    (void)p; (void)length; err.clear();
    return true;
}

std::uint64_t touch_range(volatile unsigned char* p, std::uint64_t length) {
    if (p == nullptr) return 0;
    const std::uint64_t stride = 4096;
    std::uint64_t touched = 0;
    for (std::uint64_t off = 0; off < length; off += stride) {
        p[off] = 0;
        ++touched;
    }
    return touched;
}

#endif // _WIN32

} // namespace windows_os
} // namespace rdmabuffer
