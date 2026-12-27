// Galaxy SCA Zeek body plugin entry point.
//
// The BIF functions live in src/body.bif; the generated init code registers
// them with the plugin manager.  This class only wires up the main-thread
// IOSource pump and arranges an orderly writer shutdown.

#include "zeek/plugin/Plugin.h"

#include "zeek/iosource/Manager.h"

#include "BodyPump.h"
#include "BodyWriter.h"

namespace zeek::plugin::detail::GalaxyBody {

class Plugin final : public zeek::plugin::Plugin {
public:
    zeek::plugin::Configuration Configure() override {
        zeek::plugin::Configuration config;
        config.name = "Galaxy::Body";
        config.description = "Galaxy SCA full-body UDS writer (M1)";
        config.version.major = 1;
        config.version.minor = 0;
        config.version.patch = 0;
        return config;
    }

    void InitPostScript() override {
        // event_mgr and iosource_mgr are initialized before plugin
        // InitPostScript(); the pump must not be registered any earlier.
        pump_.Register();
        BodyWriter::Instance().SetNotifyFd(pump_.WakeupWriteFd());
    }

    void Done() override {
        BodyWriter::Instance().Shutdown();
        pump_.Stop();
    }

private:
    BodyPump pump_;
};

// Keep the instantiation inside the plugin namespace so the exported symbol
// cannot collide with other dynamic plugins loaded with RTLD_GLOBAL.
Plugin plugin;

} // namespace zeek::plugin::detail::GalaxyBody
