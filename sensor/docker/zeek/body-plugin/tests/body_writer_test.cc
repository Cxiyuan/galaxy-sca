// Behavior tests for BodyWriter queue/startup accounting (P3-7/P2-16).
//
// Standalone: no Zeek headers, no Docker, no real uploader.  Configure() uses
// a nonexistent UNIX socket so bodies stay in the preconnect grace path.

#include "BodyWriter.h"

#include <chrono>
#include <cstdio>
#include <string>
#include <vector>

#include <unistd.h>

using GalaxyBodyWriter = zeek::plugin::detail::GalaxyBody::BodyWriter;

namespace zeek::plugin::detail::GalaxyBody {

struct BodyWriterTestAccess {
    static BodyWriter* Create() { return new BodyWriter(); }
    static void Destroy(BodyWriter* writer) { delete writer; }

    static std::size_t Frames(BodyWriter& writer) { return writer.total_frames_; }
    static std::size_t Bytes(BodyWriter& writer) { return writer.total_bytes_; }
    static std::size_t Bodies(BodyWriter& writer) { return writer.bodies_.size(); }

    // Force every preconnect deadline into the past and run the timeout path.
    static void Expire(BodyWriter& writer) {
        auto past = std::chrono::steady_clock::now() - std::chrono::seconds(5);
        for (auto& entry : writer.bodies_)
            entry.second.deadline = past;
        writer.CheckAckTimeouts();
    }

    static void SetConnectedOnce(BodyWriter& writer, bool value) {
        writer.connected_once_ = value;
    }
};

} // namespace zeek::plugin::detail::GalaxyBody

using TestAccess = zeek::plugin::detail::GalaxyBody::BodyWriterTestAccess;

static int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++failures;                                                          \
        }                                                                        \
    } while (0)

int main() {
    const std::string path = "/tmp/galaxy-body-writer-test-" +
                             std::to_string(static_cast<long long>(::getpid())) +
                             ".sock";
    GalaxyBodyWriter* writer = TestAccess::Create();
    CHECK(writer->Configure(path, "test-sensor", 1u << 20, 4, 1.0));

    const std::string body_a(64, 'a');
    const std::string body_b(64, 'b');
    const std::string body_c(64, 'c');
    const std::string body_d(64, 'd');
    const std::string meta = "{}";

    // P3-7: START/CHUNK/END all queue before the first connection.
    CHECK(writer->Start(body_a, meta));
    CHECK(writer->Chunk(body_a, 0, "abc"));
    CHECK(writer->End(body_a, meta));
    CHECK(TestAccess::Frames(*writer) == 3);
    CHECK(TestAccess::Bytes(*writer) > 0);

    // Queue budget is shared with preconnect frames.
    CHECK(writer->Start(body_b, meta));
    CHECK(!writer->Chunk(body_b, 0, "x"));
    CHECK(writer->LastError() == "queue_full");

    // P2-16: expiration releases every frame's budget and reports transport_error.
    TestAccess::Expire(*writer);
    auto results = writer->DrainResults();
    CHECK(results.size() == 2);
    for (const auto& result : results) {
        CHECK(result.status == "failed");
        CHECK(result.error == "transport_error");
        CHECK(result.retryable);
    }
    CHECK(TestAccess::Frames(*writer) == 0);
    CHECK(TestAccess::Bytes(*writer) == 0);
    CHECK(TestAccess::Bodies(*writer) == 0);

    // Budget must be reusable after expiry.
    CHECK(writer->Start(body_c, meta));
    CHECK(writer->Chunk(body_c, 0, "xy"));
    CHECK(writer->End(body_c, meta));
    CHECK(TestAccess::Frames(*writer) == 3);
    TestAccess::Expire(*writer);
    results = writer->DrainResults();
    CHECK(results.size() == 1);
    CHECK(TestAccess::Frames(*writer) == 0);
    CHECK(TestAccess::Bytes(*writer) == 0);

    // After the first successful connect, a disconnect still fails bodies
    // explicitly (no replay); connected_once_ is the guard.
    TestAccess::SetConnectedOnce(*writer, true);
    CHECK(!writer->Start(body_d, meta));
    CHECK(writer->LastError() == "transport_error");

    TestAccess::Destroy(writer);

    if (failures != 0)
        return 1;
    std::printf("body_writer_test: OK\n");
    return 0;
}
