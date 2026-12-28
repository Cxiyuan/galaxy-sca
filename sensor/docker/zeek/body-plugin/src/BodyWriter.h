// Galaxy SCA Zeek body plugin: UDS writer owned by one background thread.
//
// The Zeek main thread only ever enqueues frames here (BIF calls).  Socket
// connection management, framing, ACK parsing and ACK deadlines all run on the
// dedicated writer thread.  Results are handed back to the main thread through
// DrainResults(), which an IOSource (BodyPump) consumes to raise Zeek events.
//
// M1 wire contract (frozen, see doc/开发/2026-12-27-Body上传契约.md):
//   32-byte big-endian header, magic "GSCB", version 1, big-endian integers.
//   body_id <= 128 bytes, payload <= 1 MiB, seq starts at 1 on every
//   connection.  One body may be streaming on a connection at a time; bodies
//   that arrive concurrently stay in the bounded per-body queues.  The wire
//   slot is released only after the uploader ACKs the BODY_END, because the
//   uploader keeps its session (and rejects a new BODY_START) until its S3
//   work finishes.
//
// This class never writes body bytes to disk and never parses S3 credentials.

#pragma once

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace zeek::plugin::detail::GalaxyBody {

// One terminal outcome for a body, delivered to the Zeek main thread.
struct BodyResult {
    std::string body_id;
    // stored | partial | failed | dropped
    std::string status;
    std::string body_ref;
    std::string sha256;
    uint64_t size = 0;
    std::string error;
    bool retryable = false;
    std::string warnings; // comma-separated warning tokens

    // Extra fields from a real uploader ACK (not present for local timeout /
    // transport failures).  BodyPump emits these first in
    // galaxy_body_ack_ext, then galaxy_body_ack.
    bool has_ext = false;
    std::string body_bucket;
    std::string body_key;
    std::string body_version;
    std::string body_etag;
    std::string manifest_bucket;
    std::string manifest_key;
    uint64_t upload_attempts = 0;
    std::string upload_ts;
    std::string encryption;
    std::string retention_class;
};

class BodyWriter {
public:
    static BodyWriter& Instance();

    // Configure and start the writer thread.  Returns false for invalid
    // arguments or if the thread cannot be started.  The reason is available
    // through LastError().
    bool Configure(std::string path, std::string sensor_id, uint64_t queue_bytes,
                   uint64_t queue_frames, double ack_timeout_seconds);

    // All of these only enqueue (or remove) frames and never block on I/O.
    // They return false if the body is unknown, the queue is full, the writer
    // is not connected, or a frame limit is exceeded; LastError() then carries
    // a stable error token.
    bool Start(const std::string& body_id, const std::string& meta_json);
    bool Chunk(const std::string& body_id, uint64_t offset, const std::string& data);
    bool End(const std::string& body_id, const std::string& meta_json);
    bool Abort(const std::string& body_id, const std::string& reason);

    std::string LastError();

    // Wakeup pipe write end owned by BodyPump.  Called once before Configure;
    // the writer thread writes one byte after queueing a result.
    void SetNotifyFd(int fd);

    // Called by the plugin at shutdown.  Idempotent.
    void Shutdown();

    // Called on the Zeek main thread by BodyPump.  Thread-safe.
    std::vector<BodyResult> DrainResults();

    // Wire limits shared with the free helpers in BodyWriter.cc.
    static constexpr uint16_t kHeaderSize = 32;
    static constexpr uint16_t kMaxBodyIdLen = 128;
    static constexpr uint32_t kMaxPayloadLen = 1u << 20;
    static constexpr uint32_t kChunkHeaderLen = 12;

private:
    BodyWriter() = default;
    ~BodyWriter();
    BodyWriter(const BodyWriter&) = delete;
    BodyWriter& operator=(const BodyWriter&) = delete;

#ifdef GALAXY_BODY_TEST
    friend struct BodyWriterTestAccess;
#endif

    enum FrameType : uint8_t {
        FRAME_HELLO = 1,
        FRAME_BODY_START = 2,
        FRAME_CHUNK = 3,
        FRAME_BODY_END = 4,
        FRAME_ABORT = 5,
        FRAME_ACK = 6,
        FRAME_HEARTBEAT = 7,
    };

    struct Frame {
        uint8_t type = 0;
        std::string body_id;
        std::string payload;
    };

    struct Runtime {
        std::deque<Frame> frames;
        uint64_t expected_offset = 0; // enqueue-side CHUNK offset check
        bool started_sent = false;    // BODY_START fully written to the socket
        bool end_enqueued = false;
        bool end_sent = false;
        bool aborting = false;
        // P3-7: queued before the first successful connect; deadline bounds
        // the startup grace so a missing uploader still fails explicitly.
        bool preconnect = false;
        std::chrono::steady_clock::time_point deadline{};
    };

    void Run();
    void StartConnectLocked();
    void ConnectPoll();
    void IoPoll();
    void SendLoop();
    void RecvLoop();
    void ProcessInboundFrame(const std::string& frame);
    void CheckAckTimeouts();

    bool BuildNextFrameLocked(std::string* out);
    void FrameSentLocked();
    bool HasSendableLocked() const;
    void DisconnectLocked();
    void PushResultLocked(BodyResult&& result);
    void PushResult(BodyResult&& result);

    static BodyResult MakeFailure(const std::string& body_id, const std::string& error,
                                  bool retryable);

    std::mutex mu_;
    std::mutex results_mu_;
    std::deque<BodyResult> results_;
    std::atomic<bool> has_results_{false};

    std::unordered_map<std::string, Runtime> bodies_;
    std::deque<std::string> ready_; // bodies with frames, start order
    std::string active_;            // body currently owning the wire
    uint64_t total_bytes_ = 0;      // queued + in-flight frame bytes
    uint64_t total_frames_ = 0;

    uint64_t queue_bytes_ = 8u << 20;
    uint64_t queue_frames_ = 64;
    double ack_timeout_seconds_ = 660.0;

    std::string path_;
    std::string sensor_id_;
    std::string last_error_;
    std::atomic<int> notify_fd_{-1};
    bool configured_ = false;
    bool stopping_ = false;

    bool socket_up_ = false;
    bool connecting_ = false;
    bool connected_ = false; // socket is up and body frames may be queued
    bool connected_once_ = false; // P3-7: startup grace only before first connect
    bool hello_sent_ = false;
    int fd_ = -1;
    uint64_t seq_ = 0;
    uint64_t last_in_seq_ = 0;
    std::string inbound_;
    std::string outbound_;
    size_t outbound_off_ = 0;
    uint8_t outbound_type_ = 0;
    std::string outbound_body_;
    uint64_t outbound_account_ = 0;
    std::chrono::steady_clock::time_point next_connect_{};
    std::chrono::steady_clock::time_point connect_deadline_{};
    std::chrono::milliseconds backoff_{100};

    std::thread thread_;
    bool thread_started_ = false;
};

} // namespace zeek::plugin::detail::GalaxyBody
