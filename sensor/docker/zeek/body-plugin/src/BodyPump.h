// Main-thread bridge between the body writer thread and Zeek events.
//
// The writer thread never touches event_mgr.  It only appends BodyResult
// objects and writes a byte to a wakeup pipe.  BodyPump runs on the Zeek main
// thread, drains the pipe plus the result queue and raises
// galaxy_body_ack_ext / galaxy_body_ack.

#pragma once

#include "zeek/iosource/IOSource.h"

namespace zeek::plugin::detail::GalaxyBody {

class BodyPump final : public zeek::iosource::IOSource {
public:
    BodyPump();
    ~BodyPump() override;

    // Register the source and its wakeup fd with Zeek's IOSource manager.
    // Must run after iosource_mgr exists (Plugin::InitPostScript).
    void Register();

    const char* Tag() override { return "GalaxyBody"; }
    // The writer wakes us through the pipe.  If the pipe could not be
    // registered, fall back to a zero timeout so Process() still runs (at the
    // cost of a busier main loop) instead of losing ACK events.
    double GetNextTimeout() override {
        return (read_fd_ >= 0 && fd_registered_) ? -1.0 : 0.0;
    }

    void Process() override;
    void ProcessFd(int fd, int flags) override;

    void Done() override;
    void Stop();

    int WakeupReadFd() const { return read_fd_; }
    int WakeupWriteFd() const { return write_fd_; }

private:
    void OpenWakeupPipe();
    void CloseWakeup();
    void DrainWakeupPipe();
    void DrainResultsAndEmit();

    int read_fd_ = -1;
    int write_fd_ = -1;
    bool source_registered_ = false;
    bool fd_registered_ = false;
};

} // namespace zeek::plugin::detail::GalaxyBody
