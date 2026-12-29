/* Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
 * SPDX-License-Identifier: MIT
 * One Linux task, one trusted provider, one disposable window. The parent
 * selects the sealed library and binds a single loopback renderer address. */
#include "webview_runtime.hpp"
#include "../../common/webview_provider_v1.h"

#include <charconv>
#include <chrono>
#include <cinttypes>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>

namespace {
using ny::webview::Result;
constexpr std::size_t limit = 1024;
constexpr std::size_t max_script_line = 2048;
constexpr std::string_view evaluate = "evaluate_function ";
constexpr std::size_t max_field_bytes = 480;

Result invalid() { return {0, {}, "webview: invalid probe request or order"}; }

bool number(std::string_view token, std::int64_t &n) {
    if (token.empty()) return false;
    const auto end = token.data() + token.size();
    const auto parsed = std::from_chars(token.data(), end, n);
    return parsed.ec == std::errc{} && parsed.ptr == end;
}

bool take_number(std::string_view &args, std::int64_t &n) {
    const auto end = args.find(' ');
    if (end == std::string_view::npos || !number(args.substr(0, end), n)) return false;
    args.remove_prefix(end + 1);
    return true;
}

bool loopback(std::string_view url) {
    constexpr std::string_view prefix = "http://127.0.0.1:";
    if (url.substr(0, prefix.size()) != prefix || url.size() < prefix.size() + 2 ||
        url.size() > prefix.size() + 6 || url.back() != '/') return false;
    const auto digits = url.substr(prefix.size(), url.size() - prefix.size() - 1);
    std::int64_t port;
    return digits.front() != '0' && number(digits, port) && port > 0 && port <= 65535;
}

bool decode_body(std::string_view hex, std::string &body) {
    if (hex.empty() || hex.size() % 2 || hex.size() > max_script_line - evaluate.size()) return false;
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        unsigned byte;
        const auto *end = hex.data() + i + 2;
        const auto result = std::from_chars(end - 2, end, byte, 16);
        if (result.ec != std::errc{} || result.ptr != end || byte == 0) return false;
        body.push_back(static_cast<char>(byte));
    }
    return true;
}

struct Task {
    ny::webview::Context context;
    std::int64_t window = 0;
    std::int64_t snapshot = 0;
    std::int64_t operation = 0;
    enum { readiness, navigation, script } awaiting = readiness;
    std::string smoke_script;
    bool completed = false;
    bool delivered = false, minimum_set = false;
    enum { initial, ready, created, shown, closed } state = initial;

    Result discard(std::int64_t handle, const Result &kind) {
        const bool failed = kind && (kind.number == NILWV_EVENT_INITIALIZATION_FAILED ||
                                     kind.number == NILWV_EVENT_PROVIDER_FAILED);
        Result detail;
        if (failed) detail = context.event_text(handle, "detail");
        auto released = context.release_event(handle);
        if (!kind) return kind;
        if (!released || !failed) return released;
        if (!detail) return detail;
        return {0, {}, "webview: " + detail.text};
    }

    Result await_event() {
        // Keep one SDK snapshot at a time. The operation identifier
        // is distinct from the event handle, even if their numbers coincide.
        using namespace std::chrono;
        const auto deadline = steady_clock::now() + seconds(awaiting == readiness ? 5 : 8);
        const auto success = awaiting == script ? NILWV_EVENT_SCRIPT_COMPLETED : NILWV_EVENT_NAVIGATION_COMPLETED;
        const auto failure = awaiting == script ? NILWV_EVENT_SCRIPT_FAILED : NILWV_EVENT_NAVIGATION_FAILED;
        do {
            auto event = context.poll(window);
            if (!event) return event;
            if (!event.number) {
                std::this_thread::sleep_for(milliseconds(8));
                continue;
            }
            auto kind = context.event_number(event.number, "kind");
            if (kind && awaiting == readiness && kind.number == NILWV_EVENT_READY) return event;
            if (kind && awaiting != readiness && (kind.number == success || kind.number == failure)) {
                auto observed = context.event_number(event.number, "operation");
                if (observed && observed.number == operation) {
                    completed = kind.number == success;
                    return event;
                }
                auto released = context.release_event(event.number);
                if (!released) return released;
                if (!observed) return observed;
                return {0, {}, "webview: unexpected probe operation"};
            }
            auto released = discard(event.number, kind);
            if (!released) return released;
        } while (steady_clock::now() < deadline);
        if (awaiting == script) return {0, {}, "webview: probe timed out awaiting script"};
        return {0, {}, awaiting == navigation ? "webview: probe timed out awaiting navigation"
                                              : "webview: probe timed out awaiting window readiness"};
    }

    Result drain(bool history) {
        // A captured frame needs one paint. A v22 restart must also allow
        // the renderer's eight-second desktop-registration wait to finish.
        // Keep pumping WebKit without issuing scripts or synthetic events.
        using namespace std::chrono;
        const auto deadline = steady_clock::now() + milliseconds(history ? 10000 : 1200);
        while (steady_clock::now() < deadline) {
            auto event = context.poll(window);
            if (!event) return event;
            if (event.number) {
                auto kind = context.event_number(event.number, "kind");
                auto released = discard(event.number, kind);
                if (!released || kind.number == NILWV_EVENT_CLOSE_REQUESTED) return released;
            }
            std::this_thread::sleep_for(milliseconds(8));
        }
        return {};
    }

    Result release() {
        auto reply = context.release_event(snapshot);
        if (reply) snapshot = 0;
        return reply;
    }

    Result close() {
        if (snapshot) {
            auto released = release();
            if (!released) return released;
        }
        auto reply = context.close(window);
        if (reply) state = closed;
        return reply;
    }

    Result request(const char *provider, std::string_view line) {
        if (state == initial && line == "configure") {
            auto reply = context.configure(provider);
            if (reply) state = ready;
            return reply;
        }
        if (state == ready && line.substr(0, 7) == "window ") {
            line.remove_prefix(7);
            std::int64_t width, height;
            if (!take_number(line, width) || !take_number(line, height) || line.empty()) return invalid();
            auto reply = context.window(std::string(line), width, height);
            if (reply) {
                window = reply.number;
                state = created;
                // A guest can stop before polling. Finish initialization here
                // so even that window can be torn down without showing it.
                auto event = await_event();
                if (!event) {
                    close();
                    return event;
                }
                snapshot = event.number;
            }
            return reply;
        }
        const bool can_read = state == created || (state == shown && awaiting == script);
        if (can_read && !delivered && line == "poll") {
            delivered = true;
            if (awaiting != readiness) {
                auto event = await_event();
                if (!event) return event;
                snapshot = event.number;
            }
            if (!snapshot) return invalid();
            return {snapshot, {}, {}};
        }
        if (can_read && delivered && snapshot) {
            const auto split = line.find(' ');
            if (split != std::string_view::npos) {
                const auto op = line.substr(0, split);
                line.remove_prefix(split + 1);
                std::int64_t id;
                if (op == "release_event")
                    return number(line, id) && id == snapshot ? release() : invalid();
                if (!take_number(line, id) || id != snapshot || line.empty()) return invalid();
                if (op == "event_number") return context.event_number(id, std::string(line));
                if (op == "event_text") return context.event_text(id, std::string(line));
                return invalid();
            }
        }
        constexpr std::string_view minimum = "set_minimum_window_size ";
        if (state == created && delivered && !snapshot && !minimum_set &&
            line.substr(0, minimum.size()) == minimum) {
            line.remove_prefix(minimum.size());
            std::int64_t width, height;
            if (!take_number(line, width) || !number(line, height)) return invalid();
            auto reply = context.set_minimum_window_size(window, width, height);
            if (reply) minimum_set = true;
            return reply;
        }
        constexpr std::string_view navigate = "navigate ";
        if (state == created && minimum_set && awaiting == readiness &&
            line.substr(0, navigate.size()) == navigate) {
            line.remove_prefix(navigate.size());
            if (!loopback(line)) return invalid();
            auto reply = context.navigate(window, std::string(line));
            if (reply) {
                operation = reply.number;
                awaiting = navigation;
                delivered = false;
            }
            return reply;
        }
        if (state == created && line == "show") {
            if ((delivered && snapshot) || (awaiting == navigation && !completed)) return invalid();
            auto reply = context.show(window);
            if (reply) state = shown;
            return reply;
        }
        if (state == shown && completed && !snapshot && line.substr(0, evaluate.size()) == evaluate) {
            // The controller admits the edition's exact page check. Only that same
            // function may run again after its successful event has been released.
            std::string body;
            if (!decode_body(line.substr(evaluate.size()), body) ||
                (!smoke_script.empty() && smoke_script != body)) return invalid();
            auto reply = context.evaluate_function(window, body);
            if (reply) {
                smoke_script = body;
                operation = reply.number;
                awaiting = script;
                completed = delivered = false;
            }
            return reply;
        }
        const bool history = line == "close_after_history";
        if ((state == created || state == shown) && (line == "close" || history)) {
            const auto *capture = std::getenv("A2E_CAPTURE_FRAME");
            const bool ready = state == shown && awaiting == script && completed && !snapshot;
            if (history && !ready) return invalid();
            if (ready && (history || (capture && std::string_view(capture) == "1"))) {
                auto drained = drain(history);
                if (!drained) {
                    close();
                    return drained;
                }
            }
            return close();
        }
        return invalid();
    }
};

bool publish(std::FILE *pipe, const Result &reply, bool text) {
    if (reply && text) {
        if (reply.text.size() > max_field_bytes) return false;
        if (std::fputs("ok text:", pipe) < 0) return false;
        for (unsigned char c : reply.text)
            if (std::fprintf(pipe, "%02x", static_cast<unsigned>(c)) < 0) return false;
        if (std::fputc('\n', pipe) == EOF) return false;
    } else if (reply) {
        if (std::fprintf(pipe, "ok %" PRId64 "\n", reply.number) < 0) return false;
    } else {
        const auto &error = reply.error;
        if (error.size() > limit - 7 || error.find_first_of("\r\n\0", 0, 3) != std::string::npos)
            return false;
        if (std::fprintf(pipe, "error %s\n", error.c_str()) < 0) return false;
    }
    return std::fflush(pipe) == 0;
}
} // namespace

int main(int argc, char **argv) try {
    if (argc != 2 || argv[1][0] != '/') return 2;
    // Keep toolkit output and inherited child descriptors out of the protocol.
    const int fd = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
    auto *pipe = fd < 0 ? nullptr : fdopen(fd, "w");
    if (!pipe || !std::freopen("/dev/null", "w", stdout) ||
        !std::freopen("/dev/null", "w", stderr)) return 1;
    std::signal(SIGPIPE, SIG_IGN);
    Task task;
    std::string line;
    bool bad = false;
    int status = 0;
    for (int c; (c = std::getchar()) != EOF;) {
        if (c != '\n') {
            if (!c || c == '\r' || line.size() == max_script_line ||
                (line.size() == limit && line.rfind(evaluate, 0) != 0)) bad = true;
            else if (!bad) line.push_back(static_cast<char>(c));
            continue;
        }
        if (!publish(pipe, bad ? invalid() : task.request(argv[1], line), line.rfind("event_text ", 0) == 0)) {
            status = 1;
            break;
        }
        line.clear();
        bad = false;
    }
    if (bad || !line.empty() || std::ferror(stdin)) status = 1;
    if ((task.state == Task::created || task.state == Task::shown) && !task.close()) status = 1;
    if (std::fclose(pipe)) status = 1;
    return status;
} catch (...) {
    return 1;
}
