#include "misc.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <cctype>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string_view>

#include "logging.hpp"

/**
 * @brief Parses an integer from a string_view.
 *
 * This function uses std::from_chars for safe, high-performance conversion.
 * It adheres to the original signature, returning an integer value.
 *
 * @param s The string_view to parse.
 * @return The parsed integer on success. Returns -1 on failure (e.g., invalid
 * format, overflow, or non-numeric characters). Note the ambiguity: a
 * successful parse of "-1" cannot be distinguished from a failure.
 */
int parse_int(std::string_view s) {
    int value{};

    // std::from_chars attempts to parse an integer from the provided character range.
    auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), value);

    // A successful parse must have no error code and consume the entire string.
    if (ec == std::errc() && ptr == s.data() + s.size()) {
        return value;
    }

    // Return the designated error value if parsing fails.
    return -1;
}

bool kernel_keeps_ptrace_message() {
    static const bool keeps = [] {
        utsname uts{};
        if (uname(&uts) == -1) {
            PLOGE("uname");
            return false;
        }
        int major = 0, minor = 0;
        if (sscanf(uts.release, "%d.%d", &major, &minor) != 2) {
            LOGW("cannot read a version out of kernel release %s", uts.release);
            return false;
        }
        bool before_5_3 = major < 5 || (major == 5 && minor < 3);
        LOGV("kernel %s %s the ptrace event message", uts.release, before_5_3 ? "keeps" : "clears");
        return before_5_3;
    }();
    return keeps;
}

extern "C" char *__cxa_demangle(const char *, char *, size_t *, int *status) {
    if (status != nullptr) *status = -2;
    return nullptr;
}

namespace {

bool sensitive_thread_name(const char *name) {
    char lower[16];
    const size_t len = strnlen(name, sizeof(lower) - 1);
    for (size_t i = 0; i < len; ++i) {
        lower[i] = static_cast<char>(tolower(static_cast<unsigned char>(name[i])));
    }
    lower[len] = '\0';
    static constexpr const char *kNeedles[] = {
        "zygisk", "baka", "lsplt", "yuki", "bytehook", "dobby",
        "lsposed", "injector", "runtime-ext", "native-ext",
    };
    for (const char *needle : kNeedles) {
        if (strstr(lower, needle) != nullptr) return true;
    }
    return false;
}

}  // namespace

std::size_t mask_sensitive_thread_names() {
    DIR *dir = opendir("/proc/self/task");
    if (dir == nullptr) return 0;

    const long self_tid = static_cast<long>(syscall(SYS_gettid));
    std::size_t changed = 0;
    while (dirent *entry = readdir(dir)) {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9') continue;
        const long tid = strtol(entry->d_name, nullptr, 10);
        if (tid <= 0 || tid == self_tid) continue;

        char comm_path[64];
        const int path_len = snprintf(comm_path, sizeof(comm_path), "/proc/self/task/%ld/comm", tid);
        if (path_len <= 0 || static_cast<size_t>(path_len) >= sizeof(comm_path)) continue;

        char current[16] = {};
        int fd = open(comm_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) continue;
        const ssize_t n = read(fd, current, sizeof(current) - 1);
        close(fd);
        if (n <= 0) continue;
        current[n] = '\0';
        size_t visible = static_cast<size_t>(n);
        while (visible > 0 && (current[visible - 1] == '\n' || current[visible - 1] == '\r')) {
            current[--visible] = '\0';
        }
        if (!sensitive_thread_name(current)) continue;

        char replacement[16];
        const int replacement_len =
            snprintf(replacement, sizeof(replacement), "Binder:%d_%zu",
                     static_cast<int>(getpid() % 1000), changed + 1);
        if (replacement_len <= 0 || static_cast<size_t>(replacement_len) >= sizeof(replacement)) {
            continue;
        }
        fd = open(comm_path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) continue;
        const ssize_t written = write(fd, replacement, static_cast<size_t>(replacement_len));
        close(fd);
        if (written == replacement_len) ++changed;
    }
    closedir(dir);
    return changed;
}
