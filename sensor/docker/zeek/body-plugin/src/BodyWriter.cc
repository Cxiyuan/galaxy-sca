// Galaxy SCA Zeek body plugin: bounded UDS writer.
//
// Zeek main thread: BIF calls Start/Chunk/End/Abort only enqueue frames.
// Writer thread: non-blocking UDS connect/send/recv, one body on the wire at a
// time, ACK parsing and ACK deadlines.  Terminal results are queued for the
// BodyPump IOSource, which raises Zeek events on the main thread.

#include "BodyWriter.h"

#include <algorithm>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <utility>

namespace zeek::plugin::detail::GalaxyBody {

namespace {

constexpr uint32_t kFrameMagicLen = 4;
constexpr uint32_t kFrameVersion = 1;
constexpr uint32_t kInboundLimit = 2 * (32 + 128 + (1u << 20));

const char* kErrNotConfigured = "not_configured";
const char* kErrTransport = "transport_error";
const char* kErrQueueFull = "queue_full";
const char* kErrOversize = "oversize";
const char* kErrBadBodyId = "bad_body_id";
const char* kErrBadFrame = "bad_frame";
const char* kErrDuplicate = "duplicate_start";
const char* kErrInvalidState = "invalid_state";
const char* kErrSocketPath = "bad_socket_path";

using Clock = std::chrono::steady_clock;

// P3-7: bodies produced before the first uploader connection are queued for
// this bounded startup window instead of failing immediately.
constexpr auto kStartupGrace = std::chrono::seconds(30);

void PutU16(std::string& buf, size_t off, uint16_t value) {
    buf[off] = static_cast<char>((value >> 8) & 0xFF);
    buf[off + 1] = static_cast<char>(value & 0xFF);
}

void PutU32(std::string& buf, size_t off, uint32_t value) {
    buf[off] = static_cast<char>((value >> 24) & 0xFF);
    buf[off + 1] = static_cast<char>((value >> 16) & 0xFF);
    buf[off + 2] = static_cast<char>((value >> 8) & 0xFF);
    buf[off + 3] = static_cast<char>(value & 0xFF);
}

void PutU64(std::string& buf, size_t off, uint64_t value) {
    for (int i = 0; i < 8; ++i)
        buf[off + i] = static_cast<char>((value >> ((7 - i) * 8)) & 0xFF);
}

uint16_t GetU16(const unsigned char* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t GetU32(const unsigned char* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

uint64_t GetU64(const unsigned char* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i)
        v = (v << 8) | p[i];
    return v;
}

std::string BuildFrame(uint8_t type, uint64_t seq, const std::string& body_id,
                       const std::string& payload) {
    if (body_id.size() > BodyWriter::kMaxBodyIdLen || payload.size() > BodyWriter::kMaxPayloadLen)
        return {};

    std::string frame(BodyWriter::kHeaderSize, '\0');
    frame[0] = 'G';
    frame[1] = 'S';
    frame[2] = 'C';
    frame[3] = 'B';
    frame[4] = static_cast<char>(kFrameVersion);
    frame[5] = static_cast<char>(type);
    PutU16(frame, 6, 0); // flags
    PutU16(frame, 8, static_cast<uint16_t>(BodyWriter::kHeaderSize + body_id.size()));
    PutU32(frame, 10, static_cast<uint32_t>(payload.size()));
    PutU64(frame, 14, seq);
    PutU16(frame, 22, static_cast<uint16_t>(body_id.size()));
    PutU16(frame, 24, 0); // reserved
    // bytes 26..31 are already zero (reserved2)
    frame += body_id;
    frame += payload;
    return frame;
}

std::string BuildChunkPayload(uint64_t offset, const std::string& data) {
    std::string payload(BodyWriter::kChunkHeaderLen, '\0');
    PutU64(payload, 0, offset);
    PutU32(payload, 8, static_cast<uint32_t>(data.size()));
    payload += data;
    return payload;
}

void AppendJSONEscaped(std::string& out, const std::string& value) {
    out.push_back('"');
    for (unsigned char c : value) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                }
                else
                    out.push_back(static_cast<char>(c));
                break;
        }
    }
    out.push_back('"');
}

std::string BuildHelloPayload(const std::string& sensor_id, uint64_t queue_bytes) {
    std::string p = "{\"protocol_version\":";
    p += std::to_string(kFrameVersion);
    p += ",\"sensor_id\":";
    AppendJSONEscaped(p, sensor_id);
    p += ",\"agent_version\":\"galaxy-body-zeek/1.0.0\",\"pid\":";
    p += std::to_string(static_cast<long long>(::getpid()));
    p += ",\"max_chunk_bytes\":";
    p += std::to_string(BodyWriter::kMaxPayloadLen - BodyWriter::kChunkHeaderLen);
    p += ",\"queue_bytes\":";
    p += std::to_string(queue_bytes);
    p += "}";
    return p;
}

std::string BuildAbortPayload(const std::string& body_id, const std::string& reason) {
    std::string p = "{\"body_id\":";
    AppendJSONEscaped(p, body_id);
    p += ",\"reason\":";
    AppendJSONEscaped(p, reason.empty() ? std::string("aborted") : reason);
    p += ",\"retryable\":false}";
    return p;
}

// --- Minimal flat-object JSON reader -------------------------------------
// The uploader emits a single flat ACK/ABORT object with string/number/bool
// and an array of strings.  We intentionally avoid a JSON dependency so the
// plugin only needs Zeek's own headers.

void SkipWS(const std::string& s, size_t& i) {
    while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i])))
        ++i;
}

bool ReadHex4(const std::string& s, size_t& i, unsigned& cp) {
    if (i + 4 > s.size())
        return false;
    cp = 0;
    for (int k = 0; k < 4; ++k) {
        char h = s[i++];
        cp <<= 4;
        if (h >= '0' && h <= '9')
            cp |= static_cast<unsigned>(h - '0');
        else if (h >= 'a' && h <= 'f')
            cp |= static_cast<unsigned>(h - 'a' + 10);
        else if (h >= 'A' && h <= 'F')
            cp |= static_cast<unsigned>(h - 'A' + 10);
        else
            return false;
    }
    return true;
}

void AppendUTF8(std::string& out, unsigned cp) {
    if (cp <= 0x7F)
        out.push_back(static_cast<char>(cp));
    else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
    else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
    else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

bool ParseJSONStringAt(const std::string& s, size_t& i, std::string& out) {
    if (i >= s.size() || s[i] != '"')
        return false;
    ++i;
    out.clear();
    while (i < s.size()) {
        unsigned char c = static_cast<unsigned char>(s[i++]);
        if (c == '"')
            return true;
        if (c != '\\') {
            out.push_back(static_cast<char>(c));
            continue;
        }
        if (i >= s.size())
            return false;
        char esc = s[i++];
        switch (esc) {
            case '"': out.push_back('"'); break;
            case '\\': out.push_back('\\'); break;
            case '/': out.push_back('/'); break;
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case 'u': {
                unsigned cp = 0;
                if (!ReadHex4(s, i, cp))
                    return false;
                if (cp >= 0xD800 && cp <= 0xDBFF && i + 6 <= s.size() && s[i] == '\\' &&
                    s[i + 1] == 'u') {
                    size_t save = i;
                    i += 2;
                    unsigned lo = 0;
                    if (ReadHex4(s, i, lo) && lo >= 0xDC00 && lo <= 0xDFFF)
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    else {
                        i = save;
                        cp = 0xFFFD;
                    }
                }
                else if (cp >= 0xDC00 && cp <= 0xDFFF)
                    cp = 0xFFFD;
                AppendUTF8(out, cp);
                break;
            }
            default: out.push_back(esc); break;
        }
    }
    return false;
}

bool SkipJSONValue(const std::string& s, size_t& i) {
    SkipWS(s, i);
    if (i >= s.size())
        return false;
    char c = s[i];
    if (c == '"') {
        std::string ignored;
        return ParseJSONStringAt(s, i, ignored);
    }
    if (c == '{' || c == '[') {
        char open = c;
        char close = (c == '{') ? '}' : ']';
        int depth = 0;
        bool in_string = false;
        bool escaped = false;
        while (i < s.size()) {
            char ch = s[i++];
            if (in_string) {
                if (escaped)
                    escaped = false;
                else if (ch == '\\')
                    escaped = true;
                else if (ch == '"')
                    in_string = false;
                continue;
            }
            if (ch == '"') {
                in_string = true;
                continue;
            }
            if (ch == open)
                ++depth;
            else if (ch == close) {
                --depth;
                if (depth == 0)
                    return true;
            }
        }
        return false;
    }

    size_t start = i;
    while (i < s.size() && s[i] != ',' && s[i] != '}' && s[i] != ']' &&
           !std::isspace(static_cast<unsigned char>(s[i])))
        ++i;
    return i > start;
}

bool FindJSONField(const std::string& json, const std::string& key, std::string& raw) {
    size_t i = 0;
    SkipWS(json, i);
    if (i >= json.size() || json[i] != '{')
        return false;
    ++i;

    for (;;) {
        SkipWS(json, i);
        if (i >= json.size() || json[i] == '}')
            return false;
        std::string name;
        if (!ParseJSONStringAt(json, i, name))
            return false;
        SkipWS(json, i);
        if (i >= json.size() || json[i] != ':')
            return false;
        ++i;
        SkipWS(json, i);
        size_t vstart = i;
        if (!SkipJSONValue(json, i))
            return false;
        if (name == key) {
            raw = json.substr(vstart, i - vstart);
            return true;
        }
        SkipWS(json, i);
        if (i < json.size() && json[i] == ',') {
            ++i;
            continue;
        }
        return false;
    }
}

std::string TrimCopy(const std::string& s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b])))
        ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1])))
        --e;
    return s.substr(b, e - b);
}

std::string JSONStringField(const std::string& json, const std::string& key,
                            const std::string& fallback = "") {
    std::string raw;
    if (!FindJSONField(json, key, raw))
        return fallback;
    std::string out;
    size_t i = 0;
    SkipWS(raw, i);
    if (i < raw.size() && raw[i] == '"') {
        if (ParseJSONStringAt(raw, i, out))
            return out;
        return fallback;
    }
    return TrimCopy(raw);
}

uint64_t JSONUintField(const std::string& json, const std::string& key, uint64_t fallback = 0) {
    std::string raw;
    if (!FindJSONField(json, key, raw))
        return fallback;
    std::string value;
    size_t i = 0;
    SkipWS(raw, i);
    if (i < raw.size() && raw[i] == '"') {
        if (!ParseJSONStringAt(raw, i, value))
            return fallback;
    }
    else
        value = TrimCopy(raw);

    if (value.empty())
        return fallback;
    errno = 0;
    char* end = nullptr;
    unsigned long long parsed = std::strtoull(value.c_str(), &end, 10);
    if (errno != 0 || end == value.c_str())
        return fallback;
    return static_cast<uint64_t>(parsed);
}

bool JSONBoolField(const std::string& json, const std::string& key, bool fallback = false) {
    std::string raw;
    if (!FindJSONField(json, key, raw))
        return fallback;
    std::string value = TrimCopy(raw);
    if (value == "true")
        return true;
    if (value == "false")
        return false;
    return fallback;
}

std::string JSONWarningsField(const std::string& json) {
    std::string raw;
    if (!FindJSONField(json, "warnings", raw))
        return "";
    size_t i = 0;
    SkipWS(raw, i);
    if (i < raw.size() && raw[i] == '"') {
        std::string single;
        if (ParseJSONStringAt(raw, i, single))
            return single;
        return "";
    }
    if (i >= raw.size() || raw[i] != '[')
        return "";

    ++i;
    std::string out;
    for (;;) {
        SkipWS(raw, i);
        if (i >= raw.size() || raw[i] == ']')
            break;
        std::string token;
        size_t before = i;
        if (!SkipJSONValue(raw, i))
            break;
        size_t after = i;
        size_t j = before;
        SkipWS(raw, j);
        if (j < raw.size() && raw[j] == '"')
            ParseJSONStringAt(raw, j, token);
        else
            token = TrimCopy(raw.substr(before, after - before));
        if (!token.empty()) {
            if (!out.empty())
                out += ",";
            out += token;
        }
        SkipWS(raw, i);
        if (i < raw.size() && raw[i] == ',') {
            ++i;
            continue;
        }
        break;
    }
    return out;
}

bool IsLowerHex64(const std::string& s) {
    if (s.size() != 64)
        return false;
    for (unsigned char c : s)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    return true;
}

bool IsValidBodyId(const std::string& id) {
    if (id.empty() || id.size() > 128)
        return false;
    for (unsigned char c : id) {
        if (c < 0x20 || c == 0x7F)
            return false;
    }
    return true;
}

} // namespace

BodyWriter& BodyWriter::Instance() {
    static BodyWriter instance;
    return instance;
}

BodyWriter::~BodyWriter() { Shutdown(); }

bool BodyWriter::Configure(std::string path, std::string sensor_id, uint64_t queue_bytes,
                           uint64_t queue_frames, double ack_timeout_seconds) {
    if (path.empty() || sensor_id.empty() || sensor_id.size() > 1024) {
        std::lock_guard<std::mutex> lk(mu_);
        last_error_ = kErrNotConfigured;
        return false;
    }

    sockaddr_un addr{};
    const size_t max_path = sizeof(addr.sun_path);
    (void)addr;
    if (path.size() + 1 > max_path) {
        std::lock_guard<std::mutex> lk(mu_);
        last_error_ = kErrSocketPath;
        return false;
    }

    if (queue_bytes == 0)
        queue_bytes = 8u << 20;
    if (queue_frames == 0)
        queue_frames = 64;
    if (ack_timeout_seconds <= 0.0)
        ack_timeout_seconds = 660.0;
    ack_timeout_seconds = std::max(1.0, std::min(1800.0, ack_timeout_seconds));

    std::lock_guard<std::mutex> lk(mu_);
    if (configured_) {
        if (path_ != path || sensor_id_ != sensor_id) {
            last_error_ = "already_configured";
            return false;
        }
        queue_bytes_ = queue_bytes;
        queue_frames_ = queue_frames;
        ack_timeout_seconds_ = ack_timeout_seconds;
        last_error_.clear();
        return true;
    }

    path_ = std::move(path);
    sensor_id_ = std::move(sensor_id);
    queue_bytes_ = queue_bytes;
    queue_frames_ = queue_frames;
    ack_timeout_seconds_ = ack_timeout_seconds;

    if (!thread_started_) {
        try {
            stopping_ = false;
            thread_ = std::thread(&BodyWriter::Run, this);
            thread_started_ = true;
        } catch (...) {
            configured_ = false;
            last_error_ = "thread_start_failed";
            return false;
        }
    }

    configured_ = true;
    last_error_.clear();
    next_connect_ = Clock::now();
    return true;
}

bool BodyWriter::Start(const std::string& body_id, const std::string& meta_json) {
    std::lock_guard<std::mutex> lk(mu_);
    last_error_.clear();

    if (!configured_ || !thread_started_) {
        last_error_ = kErrNotConfigured;
        return false;
    }
    if (!IsValidBodyId(body_id)) {
        last_error_ = kErrBadBodyId;
        return false;
    }
    if (meta_json.size() > kMaxPayloadLen) {
        last_error_ = kErrOversize;
        return false;
    }
    const bool preconnect = !connected_;
    if (preconnect && (connected_once_ || stopping_)) {
        // Only the first startup window is buffered; after a successful
        // connection a later disconnect still fails bodies explicitly.
        last_error_ = kErrTransport;
        return false;
    }
    if (bodies_.find(body_id) != bodies_.end()) {
        last_error_ = kErrDuplicate;
        return false;
    }

    const uint64_t wire = kHeaderSize + body_id.size() + meta_json.size();
    if (total_frames_ + 1 > queue_frames_ || total_bytes_ + wire > queue_bytes_) {
        last_error_ = kErrQueueFull;
        return false;
    }

    Runtime rt;
    if (preconnect) {
        rt.preconnect = true;
        rt.deadline = Clock::now() + kStartupGrace;
    }
    rt.frames.push_back(Frame{static_cast<uint8_t>(FRAME_BODY_START), body_id, meta_json});
    bodies_.emplace(body_id, std::move(rt));
    total_bytes_ += wire;
    ++total_frames_;
    ready_.push_back(body_id);
    return true;
}

bool BodyWriter::Chunk(const std::string& body_id, uint64_t offset, const std::string& data) {
    std::lock_guard<std::mutex> lk(mu_);
    last_error_.clear();

    if (!configured_ || !thread_started_) {
        last_error_ = kErrNotConfigured;
        return false;
    }
    if (data.size() > kMaxPayloadLen - kChunkHeaderLen) {
        last_error_ = kErrOversize;
        return false;
    }
    if (data.empty())
        return true;

    auto it = bodies_.find(body_id);
    if (it == bodies_.end()) {
        last_error_ = kErrBadBodyId;
        return false;
    }
    if (!it->second.preconnect && !connected_) {
        last_error_ = kErrTransport;
        return false;
    }
    if (it->second.end_enqueued || it->second.end_sent || it->second.aborting) {
        last_error_ = kErrInvalidState;
        return false;
    }
    if (offset != it->second.expected_offset) {
        last_error_ = kErrBadFrame;
        return false;
    }

    std::string payload = BuildChunkPayload(offset, data);
    const uint64_t wire = kHeaderSize + body_id.size() + payload.size();
    if (total_frames_ + 1 > queue_frames_ || total_bytes_ + wire > queue_bytes_) {
        last_error_ = kErrQueueFull;
        return false;
    }

    it->second.frames.push_back(Frame{static_cast<uint8_t>(FRAME_CHUNK), body_id, std::move(payload)});
    it->second.expected_offset += data.size();
    total_bytes_ += wire;
    ++total_frames_;
    return true;
}

bool BodyWriter::End(const std::string& body_id, const std::string& meta_json) {
    std::lock_guard<std::mutex> lk(mu_);
    last_error_.clear();

    if (!configured_ || !thread_started_) {
        last_error_ = kErrNotConfigured;
        return false;
    }
    if (meta_json.size() > kMaxPayloadLen) {
        last_error_ = kErrOversize;
        return false;
    }

    auto it = bodies_.find(body_id);
    if (it == bodies_.end()) {
        last_error_ = kErrBadBodyId;
        return false;
    }
    if (!it->second.preconnect && !connected_) {
        last_error_ = kErrTransport;
        return false;
    }
    if (it->second.end_enqueued || it->second.end_sent || it->second.aborting) {
        last_error_ = kErrInvalidState;
        return false;
    }

    const uint64_t wire = kHeaderSize + body_id.size() + meta_json.size();
    if (total_frames_ + 1 > queue_frames_ || total_bytes_ + wire > queue_bytes_) {
        last_error_ = kErrQueueFull;
        return false;
    }

    it->second.frames.push_back(Frame{static_cast<uint8_t>(FRAME_BODY_END), body_id, meta_json});
    it->second.end_enqueued = true;
    total_bytes_ += wire;
    ++total_frames_;
    return true;
}

bool BodyWriter::Abort(const std::string& body_id, const std::string& reason) {
    std::lock_guard<std::mutex> lk(mu_);
    last_error_.clear();

    auto it = bodies_.find(body_id);
    if (it == bodies_.end())
        return true; // idempotent

    if (it->second.end_sent) {
        last_error_ = kErrInvalidState;
        return false;
    }

    // Drop every unsent frame for this body and release its queue budget.
    for (const auto& frame : it->second.frames) {
        const uint64_t wire = kHeaderSize + frame.body_id.size() + frame.payload.size();
        total_bytes_ -= std::min(total_bytes_, wire);
        total_frames_ -= std::min<uint64_t>(total_frames_, 1);
    }
    it->second.frames.clear();
    it->second.end_enqueued = false;
    ready_.erase(std::remove(ready_.begin(), ready_.end(), body_id), ready_.end());

    const bool keep_for_abort =
        (active_ == body_id) || it->second.started_sent || it->second.aborting;
    if (!keep_for_abort) {
        bodies_.erase(it);
        return true;
    }

    std::string payload = BuildAbortPayload(body_id, reason);
    const uint64_t wire = kHeaderSize + body_id.size() + payload.size();
    // Abort is tiny and must not be dropped after a queue-full decision.  It
    // may push the accounting one frame over the soft limit; this is bounded.
    it->second.frames.push_back(Frame{static_cast<uint8_t>(FRAME_ABORT), body_id, std::move(payload)});
    it->second.aborting = true;
    if (active_ != body_id)
        ready_.push_back(body_id);
    total_bytes_ += wire;
    ++total_frames_;
    return true;
}

std::string BodyWriter::LastError() {
    std::lock_guard<std::mutex> lk(mu_);
    return last_error_;
}

void BodyWriter::SetNotifyFd(int fd) { notify_fd_.store(fd, std::memory_order_release); }

void BodyWriter::Shutdown() {
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!thread_started_) {
            notify_fd_.store(-1, std::memory_order_release);
            return;
        }
        stopping_ = true;
        if (fd_ >= 0)
            ::shutdown(fd_, SHUT_RDWR);
    }

    if (thread_.joinable())
        thread_.join();

    std::lock_guard<std::mutex> lk(mu_);
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    socket_up_ = connecting_ = connected_ = false;
    hello_sent_ = false;
    bodies_.clear();
    ready_.clear();
    active_.clear();
    total_bytes_ = total_frames_ = 0;
    inbound_.clear();
    outbound_.clear();
    outbound_off_ = 0;
    outbound_account_ = 0;
    outbound_type_ = 0;
    outbound_body_.clear();
    thread_started_ = false;
    configured_ = false;
    notify_fd_.store(-1, std::memory_order_release);
}

std::vector<BodyResult> BodyWriter::DrainResults() {
    // Called by the main-loop IOSource on every iteration: avoid the mutex
    // when the writer thread has not produced anything.
    if (!has_results_.load(std::memory_order_acquire))
        return {};

    std::vector<BodyResult> out;
    std::lock_guard<std::mutex> lk(results_mu_);
    out.reserve(results_.size());
    while (!results_.empty()) {
        out.push_back(std::move(results_.front()));
        results_.pop_front();
    }
    has_results_.store(!results_.empty(), std::memory_order_release);
    return out;
}

BodyResult BodyWriter::MakeFailure(const std::string& body_id, const std::string& error,
                                   bool retryable) {
    BodyResult r;
    r.body_id = body_id;
    r.status = "failed";
    r.error = error;
    r.retryable = retryable;
    return r;
}

void BodyWriter::PushResult(BodyResult&& result) {
    std::lock_guard<std::mutex> lk(results_mu_);
    results_.push_back(std::move(result));
    has_results_.store(true, std::memory_order_release);
    const int notify_fd = notify_fd_.load(std::memory_order_acquire);
    if (notify_fd >= 0) {
        const char byte = 1;
        const ssize_t ignored = ::write(notify_fd, &byte, 1);
        (void)ignored;
    }
}

void BodyWriter::PushResultLocked(BodyResult&& result) {
    std::lock_guard<std::mutex> lk(results_mu_);
    results_.push_back(std::move(result));
    has_results_.store(true, std::memory_order_release);
    const int notify_fd = notify_fd_.load(std::memory_order_acquire);
    if (notify_fd >= 0) {
        const char byte = 1;
        const ssize_t ignored = ::write(notify_fd, &byte, 1);
        (void)ignored;
    }
}

void BodyWriter::Run() {
    try {
        for (;;) {
            {
                std::lock_guard<std::mutex> lk(mu_);
                if (stopping_)
                    break;
                if (!socket_up_ && !connecting_) {
                    const auto now = Clock::now();
                    if (now >= next_connect_)
                        StartConnectLocked();
                }
            }

            if (connecting_) {
                ConnectPoll();
                CheckAckTimeouts();
                continue;
            }
            if (socket_up_) {
                IoPoll();
                CheckAckTimeouts();
                continue;
            }

            CheckAckTimeouts();
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    } catch (...) {
        // Never let an allocation/socket exception escape the thread: an
        // uncaught exception would std::terminate() Zeek.  Best-effort fail
        // all bodies so the script can still produce final body_meta rows.
        try {
            std::lock_guard<std::mutex> lk(mu_);
            DisconnectLocked();
        } catch (...) {
            std::lock_guard<std::mutex> lk(mu_);
            if (fd_ >= 0) {
                ::close(fd_);
                fd_ = -1;
            }
            socket_up_ = connecting_ = connected_ = false;
            stopping_ = true;
        }
    }

    std::lock_guard<std::mutex> lk(mu_);
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    socket_up_ = connecting_ = connected_ = false;
}

void BodyWriter::StartConnectLocked() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }

    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        next_connect_ = Clock::now() + backoff_;
        backoff_ = std::min(std::chrono::milliseconds(5000), backoff_ * 2);
        return;
    }
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0)
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    ::fcntl(fd, F_SETFD, FD_CLOEXEC);

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, path_.c_str(), path_.size() + 1);
    const int rc = ::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
    if (rc == 0) {
        fd_ = fd;
        socket_up_ = true;
        connected_ = true;
        connected_once_ = true;
        for (auto& entry : bodies_) {
            entry.second.preconnect = false;
            entry.second.deadline = {};
        }
        hello_sent_ = false;
        seq_ = 0;
        last_in_seq_ = 0;
        inbound_.clear();
        backoff_ = std::chrono::milliseconds(100);
    }
    else if (errno == EINPROGRESS) {
        fd_ = fd;
        connecting_ = true;
        connect_deadline_ = Clock::now() + std::chrono::seconds(5);
    }
    else {
        ::close(fd);
        next_connect_ = Clock::now() + backoff_;
        backoff_ = std::min(std::chrono::milliseconds(5000), backoff_ * 2);
    }
}

void BodyWriter::ConnectPoll() {
    int fd = -1;
    {
        std::lock_guard<std::mutex> lk(mu_);
        fd = fd_;
    }
    if (fd < 0)
        return;

    pollfd pfd{fd, POLLOUT, 0};
    const int rc = ::poll(&pfd, 1, 20);
    if (rc < 0) {
        if (errno == EINTR)
            return;
        std::lock_guard<std::mutex> lk(mu_);
        DisconnectLocked();
        return;
    }
    if (rc == 0) {
        std::lock_guard<std::mutex> lk(mu_);
        if (connecting_ && Clock::now() >= connect_deadline_) {
            ::close(fd_);
            fd_ = -1;
            connecting_ = false;
            next_connect_ = Clock::now() + backoff_;
            backoff_ = std::min(std::chrono::milliseconds(5000), backoff_ * 2);
        }
        return;
    }

    int err = 0;
    socklen_t len = sizeof(err);
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0)
        err = errno;

    std::lock_guard<std::mutex> lk(mu_);
    if (err == 0) {
        connecting_ = false;
        socket_up_ = true;
        connected_ = true;
        connected_once_ = true;
        for (auto& entry : bodies_) {
            entry.second.preconnect = false;
            entry.second.deadline = {};
        }
        hello_sent_ = false;
        seq_ = 0;
        last_in_seq_ = 0;
        inbound_.clear();
        backoff_ = std::chrono::milliseconds(100);
    }
    else {
        ::close(fd_);
        fd_ = -1;
        connecting_ = false;
        next_connect_ = Clock::now() + backoff_;
        backoff_ = std::min(std::chrono::milliseconds(5000), backoff_ * 2);
    }
}

void BodyWriter::IoPoll() {
    int fd = -1;
    short events = POLLIN;
    {
        std::lock_guard<std::mutex> lk(mu_);
        fd = fd_;
        if (outbound_off_ < outbound_.size() || HasSendableLocked())
            events |= POLLOUT;
    }
    if (fd < 0)
        return;

    pollfd pfd{fd, events, 0};
    const int rc = ::poll(&pfd, 1, 20);
    if (rc < 0) {
        if (errno == EINTR)
            return;
        std::lock_guard<std::mutex> lk(mu_);
        DisconnectLocked();
        return;
    }
    if (rc == 0)
        return;

    if (pfd.revents & (POLLERR | POLLNVAL)) {
        std::lock_guard<std::mutex> lk(mu_);
        DisconnectLocked();
        return;
    }

    if (pfd.revents & POLLIN)
        RecvLoop();

    bool still_up = false;
    {
        std::lock_guard<std::mutex> lk(mu_);
        still_up = socket_up_;
    }
    if (still_up && (pfd.revents & POLLOUT))
        SendLoop();

    if (pfd.revents & POLLHUP) {
        std::lock_guard<std::mutex> lk(mu_);
        if (socket_up_)
            DisconnectLocked();
    }
}

void BodyWriter::SendLoop() {
    for (;;) {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (!socket_up_)
                return;
            if (outbound_off_ >= outbound_.size()) {
                outbound_.clear();
                outbound_off_ = 0;
                if (!BuildNextFrameLocked(&outbound_)) {
                    outbound_.clear();
                    return;
                }
                outbound_off_ = 0;
            }
        }

        const ssize_t n =
            ::send(fd_, outbound_.data() + outbound_off_, outbound_.size() - outbound_off_,
                   MSG_NOSIGNAL);
        if (n > 0) {
            outbound_off_ += static_cast<size_t>(n);
            if (outbound_off_ == outbound_.size()) {
                std::lock_guard<std::mutex> lk(mu_);
                FrameSentLocked();
                outbound_.clear();
                outbound_off_ = 0;
            }
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return;
        if (n < 0 && errno == EINTR)
            continue;

        std::lock_guard<std::mutex> lk(mu_);
        DisconnectLocked();
        return;
    }
}

void BodyWriter::RecvLoop() {
    for (;;) {
        char buf[65536];
        const ssize_t n = ::recv(fd_, buf, sizeof(buf), 0);
        if (n > 0) {
            std::vector<std::string> frames;
            {
                std::lock_guard<std::mutex> lk(mu_);
                inbound_.append(buf, static_cast<size_t>(n));
                if (inbound_.size() > kInboundLimit) {
                    DisconnectLocked();
                    return;
                }

                while (inbound_.size() >= kHeaderSize) {
                    const auto* p = reinterpret_cast<const unsigned char*>(inbound_.data());
                    if (std::memcmp(p, "GSCB", kFrameMagicLen) != 0 || p[4] != kFrameVersion) {
                        DisconnectLocked();
                        return;
                    }
                    const uint16_t header_len = GetU16(p + 8);
                    const uint32_t payload_len = GetU32(p + 10);
                    const uint16_t body_id_len = GetU16(p + 22);
                    if (body_id_len > kMaxBodyIdLen || payload_len > kMaxPayloadLen ||
                        header_len != kHeaderSize + body_id_len) {
                        DisconnectLocked();
                        return;
                    }
                    const uint64_t total = static_cast<uint64_t>(kHeaderSize) + body_id_len + payload_len;
                    if (inbound_.size() < total)
                        break;
                    frames.emplace_back(inbound_.data(), static_cast<size_t>(total));
                    inbound_.erase(0, static_cast<size_t>(total));
                }
            }
            for (const auto& frame : frames) {
                ProcessInboundFrame(frame);
                bool up = false;
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    up = socket_up_;
                }
                if (!up)
                    return;
            }
            continue;
        }
        if (n == 0) {
            std::lock_guard<std::mutex> lk(mu_);
            DisconnectLocked();
            return;
        }
        if (errno == EINTR)
            continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return;

        std::lock_guard<std::mutex> lk(mu_);
        DisconnectLocked();
        return;
    }
}

void BodyWriter::ProcessInboundFrame(const std::string& frame) {
    const auto* p = reinterpret_cast<const unsigned char*>(frame.data());
    const uint8_t type = p[5];
    const uint32_t payload_len = GetU32(p + 10);
    const uint64_t seq = GetU64(p + 14);
    const uint16_t body_id_len = GetU16(p + 22);
    const std::string body_id(frame.data() + kHeaderSize, body_id_len);
    const std::string payload(frame.data() + kHeaderSize + body_id_len, payload_len);

    {
        std::lock_guard<std::mutex> lk(mu_);
        const uint64_t expected = last_in_seq_ == 0 ? 1 : last_in_seq_ + 1;
        if (seq != expected) {
            DisconnectLocked();
            return;
        }
        last_in_seq_ = seq;
    }

    if (type == FRAME_HEARTBEAT)
        return;

    if (type == FRAME_ACK) {
        std::string id = body_id;
        const std::string payload_id = JSONStringField(payload, "body_id");
        if (id.empty())
            id = payload_id;
        if (id.empty())
            return;

        std::string status = JSONStringField(payload, "status");
        std::string body_ref = JSONStringField(payload, "body_ref");
        std::string sha = JSONStringField(payload, "sha256");
        std::string error = JSONStringField(payload, "error");
        std::string warnings = JSONWarningsField(payload);
        bool retryable = JSONBoolField(payload, "retryable", false);
        bool bad = false;

        if (!payload_id.empty() && !body_id.empty() && payload_id != body_id) {
            bad = true;
            status = "failed";
            error = "bad_ack_body_id";
            retryable = false;
            if (!warnings.empty())
                warnings += ",";
            warnings += "body_id_mismatch";
        }

        if (status != "stored" && status != "partial" && status != "failed" &&
            status != "dropped") {
            bad = true;
            status = "failed";
            error = "bad_ack_status";
            retryable = false;
        }
        if ((status == "stored" || status == "partial") && !IsLowerHex64(sha)) {
            bad = true;
            status = "failed";
            error = "bad_ack_sha256";
            retryable = false;
        }
        if ((status == "stored" || status == "partial") && body_ref.empty()) {
            bad = true;
            status = "failed";
            error = "bad_ack_body_ref";
            retryable = false;
        }

        BodyResult r;
        r.body_id = id;
        r.status = status;
        r.body_ref = body_ref;
        if (status != "stored" && status != "partial")
            r.body_ref.clear();
        r.sha256 = sha;
        r.size = JSONUintField(payload, "size", 0);
        r.error = error;
        r.retryable = retryable;
        r.warnings = warnings;
        r.has_ext = true;
        r.body_bucket = JSONStringField(payload, "body_bucket");
        r.body_key = JSONStringField(payload, "body_key");
        r.body_version = JSONStringField(payload, "body_version");
        r.body_etag = JSONStringField(payload, "etag");
        r.manifest_bucket = JSONStringField(payload, "manifest_bucket");
        r.manifest_key = JSONStringField(payload, "manifest_key");
        r.upload_attempts = JSONUintField(payload, "upload_attempts", 0);
        r.upload_ts = JSONStringField(payload, "upload_ts");
        r.encryption = JSONStringField(payload, "encryption");
        r.retention_class = JSONStringField(payload, "retention_class");
        (void)bad;

        std::lock_guard<std::mutex> lk(mu_);
        auto it = bodies_.find(id);
        if (it == bodies_.end())
            return; // unknown or already timed out

        if (!it->second.end_sent) {
            // The uploader ACKs only after BODY_END; an early ACK is a peer
            // protocol violation.  Fail the body rather than trusting it.
            r.status = "failed";
            r.error = "unexpected_ack";
            r.retryable = false;
            r.body_ref.clear();
            r.has_ext = false;
        }

        for (const auto& queued : it->second.frames) {
            const uint64_t wire = kHeaderSize + queued.body_id.size() + queued.payload.size();
            total_bytes_ -= std::min(total_bytes_, wire);
            total_frames_ -= std::min<uint64_t>(total_frames_, 1);
        }
        it->second.frames.clear();
        if (active_ == id)
            active_.clear();
        bodies_.erase(it);
        PushResultLocked(std::move(r));
        return;
    }

    if (type == FRAME_ABORT) {
        std::string id = body_id;
        const std::string payload_id = JSONStringField(payload, "body_id");
        if (id.empty())
            id = payload_id;
        if (id.empty())
            id = body_id;

        const std::string reason = JSONStringField(payload, "reason");
        const std::string detail = JSONStringField(payload, "error");
        const bool retryable = JSONBoolField(payload, "retryable", false);
        std::string error = reason.empty() ? std::string("server_abort") : reason;
        if (!detail.empty())
            error += ": " + detail;

        BodyResult r;
        r.body_id = id;
        r.status = "failed";
        r.error = error;
        r.retryable = retryable;
        r.has_ext = false;

        std::lock_guard<std::mutex> lk(mu_);
        auto it = bodies_.find(id);
        if (it == bodies_.end())
            return;

        for (const auto& queued : it->second.frames) {
            const uint64_t wire = kHeaderSize + queued.body_id.size() + queued.payload.size();
            total_bytes_ -= std::min(total_bytes_, wire);
            total_frames_ -= std::min<uint64_t>(total_frames_, 1);
        }
        it->second.frames.clear();
        if (active_ == id)
            active_.clear();
        bodies_.erase(it);
        PushResultLocked(std::move(r));
        return;
    }

    // Unknown frame type: the agreement requires ABORT then close.
    std::lock_guard<std::mutex> lk(mu_);
    DisconnectLocked();
}

bool BodyWriter::BuildNextFrameLocked(std::string* out) {
    if (!hello_sent_) {
        const std::string payload = BuildHelloPayload(sensor_id_, queue_bytes_);
        if (payload.size() > kMaxPayloadLen) {
            last_error_ = kErrOversize;
            return false;
        }
        *out = BuildFrame(FRAME_HELLO, ++seq_, "", payload);
        if (out->empty()) {
            last_error_ = kErrBadFrame;
            return false;
        }
        outbound_type_ = FRAME_HELLO;
        outbound_body_.clear();
        outbound_account_ = 0;
        hello_sent_ = true;
        return true;
    }

    if (!connected_)
        return false;

    for (;;) {
        if (active_.empty()) {
            bool found = false;
            while (!ready_.empty()) {
                const std::string id = ready_.front();
                ready_.pop_front();
                auto it = bodies_.find(id);
                if (it != bodies_.end() && !it->second.frames.empty()) {
                    active_ = id;
                    found = true;
                    break;
                }
            }
            if (!found)
                return false;
        }

        auto it = bodies_.find(active_);
        if (it == bodies_.end()) {
            active_.clear();
            continue;
        }
        if (it->second.frames.empty()) {
            if (it->second.aborting) {
                bodies_.erase(it);
                active_.clear();
                continue;
            }
            if (it->second.end_sent) {
                // Keep the wire slot until the uploader ACKs.  The uploader
                // holds its session until its S3 work (and ACK) finishes and
                // rejects a new BODY_START with body_in_progress; sending the
                // next body here would abort the whole connection.
                return false;
            }
            // START already went out; wait for more CHUNK/BODY_END frames of
            // this body rather than starting another body on the wire.
            return false;
        }

        Frame frame = std::move(it->second.frames.front());
        it->second.frames.pop_front();

        *out = BuildFrame(frame.type, ++seq_, frame.body_id, frame.payload);
        if (out->empty()) {
            last_error_ = kErrBadFrame;
            bodies_.erase(it);
            active_.clear();
            return false;
        }
        outbound_type_ = frame.type;
        outbound_body_ = frame.body_id;
        outbound_account_ = kHeaderSize + frame.body_id.size() + frame.payload.size();
        return true;
    }
}

void BodyWriter::FrameSentLocked() {
    if (outbound_account_ > 0) {
        total_bytes_ -= std::min(total_bytes_, outbound_account_);
        total_frames_ -= std::min<uint64_t>(total_frames_, 1);
        outbound_account_ = 0;
    }

    const uint8_t type = outbound_type_;
    const std::string id = outbound_body_;
    outbound_type_ = 0;
    outbound_body_.clear();

    if (type == FRAME_HELLO)
        return;

    auto it = bodies_.find(id);
    if (it == bodies_.end())
        return;

    switch (type) {
        case FRAME_BODY_START: it->second.started_sent = true; break;

        case FRAME_BODY_END: {
            it->second.end_sent = true;
            it->second.end_enqueued = true;
            it->second.deadline =
                Clock::now() +
                std::chrono::milliseconds(static_cast<int64_t>(ack_timeout_seconds_ * 1000.0));
            // Nothing may follow BODY_END for this body.  Drop any accidental
            // later frames instead of emitting them after the terminator.
            for (const auto& queued : it->second.frames) {
                const uint64_t wire = kHeaderSize + queued.body_id.size() + queued.payload.size();
                total_bytes_ -= std::min(total_bytes_, wire);
                total_frames_ -= std::min<uint64_t>(total_frames_, 1);
            }
            it->second.frames.clear();
            // Do NOT release active_ here: the uploader still owns the
            // session until it ACKs.  The ACK handler (or CheckAckTimeouts,
            // which drops the connection) clears it.
            break;
        }

        case FRAME_ABORT:
            if (active_ == id)
                active_.clear();
            bodies_.erase(it);
            break;

        default: break;
    }
}

bool BodyWriter::HasSendableLocked() const {
    if (!hello_sent_)
        return true;
    if (!connected_)
        return false;
    if (!active_.empty()) {
        auto it = bodies_.find(active_);
        if (it == bodies_.end())
            return true; // BuildNextFrameLocked will drop the stale active id
        return !it->second.frames.empty();
    }
    for (const auto& id : ready_) {
        auto it = bodies_.find(id);
        if (it != bodies_.end() && !it->second.frames.empty())
            return true;
    }
    return false;
}

void BodyWriter::CheckAckTimeouts() {
    std::vector<BodyResult> expired;
    bool close_conn = false;
    {
        std::lock_guard<std::mutex> lk(mu_);
        const auto now = Clock::now();
        for (auto it = bodies_.begin(); it != bodies_.end();) {
            auto& rt = it->second;
            if (!rt.end_sent && rt.preconnect && now >= rt.deadline) {
                // P3-7: bounded startup grace expired before the first
                // connection.  Fail explicitly and release the slot.
                for (const auto& frame : rt.frames) {
                    const uint64_t wire =
                        kHeaderSize + frame.body_id.size() + frame.payload.size();
                    total_bytes_ -= std::min(total_bytes_, wire);
                    total_frames_ -= std::min<uint64_t>(total_frames_, 1);
                }
                expired.push_back(MakeFailure(it->first, "transport_error", true));
                ready_.erase(std::remove(ready_.begin(), ready_.end(), it->first),
                             ready_.end());
                if (active_ == it->first)
                    active_.clear();
                it = bodies_.erase(it);
                continue;
            }
            if (rt.end_sent && now >= rt.deadline) {
                close_conn = true;
                break;
            }
            ++it;
        }

        if (close_conn) {
            // A timed-out BODY_END does not mean the uploader released its
            // session: it may still be blocked in the S3 upload/finish path.
            // Close the socket instead: uploader EOF cleanup aborts/releases
            // the old session, and DisconnectLocked reports every affected
            // body exactly once.
            DisconnectLocked();
        }
    }

    for (auto& result : expired)
        PushResult(std::move(result));
}

void BodyWriter::DisconnectLocked() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    socket_up_ = false;
    connecting_ = false;
    connected_ = false;
    hello_sent_ = false;
    seq_ = 0;
    last_in_seq_ = 0;
    inbound_.clear();
    outbound_.clear();
    outbound_off_ = 0;
    outbound_account_ = 0;
    outbound_type_ = 0;
    outbound_body_.clear();

    const auto now = Clock::now();
    for (auto& entry : bodies_) {
        const bool end_was_sent = entry.second.end_sent;
        PushResultLocked(MakeFailure(entry.first, end_was_sent ? "ack_timeout" : "transport_error",
                                     true));
    }
    bodies_.clear();
    ready_.clear();
    active_.clear();
    total_bytes_ = total_frames_ = 0;

    next_connect_ = now + backoff_;
    backoff_ = std::min(std::chrono::milliseconds(5000), backoff_ * 2);
}

} // namespace zeek::plugin::detail::GalaxyBody
