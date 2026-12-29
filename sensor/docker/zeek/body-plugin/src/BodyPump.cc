#include "BodyPump.h"

#include <cerrno>
#include <fcntl.h>
#include <unistd.h>

#include "zeek/Event.h"
#include "zeek/Val.h"
#include "zeek/iosource/Manager.h"

#include "BodyWriter.h"
#include "body.bif.h"

namespace zeek::plugin::detail::GalaxyBody {

namespace {

zeek::ValPtr MakeString(const std::string& value) {
    return zeek::make_intrusive<zeek::StringVal>(value);
}

} // namespace

BodyPump::BodyPump() : IOSource(true) { OpenWakeupPipe(); }

BodyPump::~BodyPump() { CloseWakeup(); }

void BodyPump::OpenWakeupPipe() {
    if (read_fd_ >= 0)
        return;

    int fds[2] = {-1, -1};
    if (::pipe(fds) != 0)
        return;

    // Both ends must be non-blocking: the writer never blocks on a full pipe,
    // and the main thread never blocks when draining it.
    const int rflags = ::fcntl(fds[0], F_GETFL, 0);
    const int wflags = ::fcntl(fds[1], F_GETFL, 0);
    if (rflags < 0 || wflags < 0 ||
        ::fcntl(fds[0], F_SETFL, rflags | O_NONBLOCK) < 0 ||
        ::fcntl(fds[1], F_SETFL, wflags | O_NONBLOCK) < 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        return;
    }
    ::fcntl(fds[0], F_SETFD, FD_CLOEXEC);
    ::fcntl(fds[1], F_SETFD, FD_CLOEXEC);
    read_fd_ = fds[0];
    write_fd_ = fds[1];
}

void BodyPump::CloseWakeup() {
    if (read_fd_ >= 0) {
        ::close(read_fd_);
        read_fd_ = -1;
    }
    if (write_fd_ >= 0) {
        ::close(write_fd_);
        write_fd_ = -1;
    }
}

void BodyPump::Register() {
    if (source_registered_ || !zeek::iosource_mgr)
        return;

    zeek::iosource_mgr->Register(this, true, false);
    source_registered_ = true;

    if (read_fd_ >= 0)
        fd_registered_ = zeek::iosource_mgr->RegisterFd(read_fd_, this, zeek::iosource::IOSource::READ);
}

void BodyPump::Stop() {
    SetClosed(true);

    if (fd_registered_ && zeek::iosource_mgr && read_fd_ >= 0) {
        zeek::iosource_mgr->UnregisterFd(read_fd_, this, zeek::iosource::IOSource::READ);
        fd_registered_ = false;
    }

    CloseWakeup();
}

void BodyPump::Done() {
    SetClosed(true);
    CloseWakeup();
}

void BodyPump::DrainWakeupPipe() {
    if (read_fd_ < 0)
        return;

    // Drain the wakeup bytes; EAGAIN is the normal exit.
    char buf[256];
    for (;;) {
        const ssize_t n = ::read(read_fd_, buf, sizeof(buf));
        if (n > 0)
            continue;
        if (n < 0 && errno == EINTR)
            continue;
        break;
    }
}

void BodyPump::ProcessFd(int fd, int flags) {
    (void)flags;
    if (fd != read_fd_)
        return;

    DrainWakeupPipe();
    DrainResultsAndEmit();
}

void BodyPump::Process() {
    // Process() is used if the fd could not be registered (GetNextTimeout=0
    // fallback) and may also be called as a timeout source.
    DrainWakeupPipe();
    DrainResultsAndEmit();
}

void BodyPump::DrainResultsAndEmit() {
    auto results = BodyWriter::Instance().DrainResults();
    if (results.empty())
        return;

    for (const auto& r : results) {
        if (r.has_ext && galaxy_body_ack_ext != nullptr) {
            zeek::event_mgr.Enqueue(galaxy_body_ack_ext, MakeString(r.body_id),
                                    MakeString(r.body_bucket), MakeString(r.body_key),
                                    MakeString(r.body_version), MakeString(r.body_etag),
                                    MakeString(r.manifest_bucket), MakeString(r.manifest_key),
                                    zeek::val_mgr->Count(r.upload_attempts),
                                    MakeString(r.upload_ts), MakeString(r.encryption),
                                    MakeString(r.retention_class));
        }

        if (galaxy_body_ack != nullptr) {
            zeek::event_mgr.Enqueue(galaxy_body_ack, MakeString(r.body_id),
                                    MakeString(r.status), MakeString(r.body_ref),
                                    MakeString(r.sha256), zeek::val_mgr->Count(r.size),
                                    MakeString(r.error), zeek::val_mgr->Bool(r.retryable),
                                    MakeString(r.warnings));
        }
    }
}

} // namespace zeek::plugin::detail::GalaxyBody
