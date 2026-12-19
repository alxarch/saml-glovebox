#include "mode.hpp"

#include <algorithm>
#include <stdexcept>

std::string_view mode_text(Mode mode) {
    switch (mode) {
    case Mode::SP:
        return "sp";
    case Mode::IDP:
        return "idp";
    case Mode::PEERS:
        return "peers";
    case Mode::FEED:
        return "feed";
    case Mode::PUBLISH:
        return "publish";
    }
    return "";
}

const std::vector<Mode> &role_modes() {
    static const std::vector<Mode> modes = {Mode::SP, Mode::IDP, Mode::PEERS, Mode::FEED,
                                            Mode::PUBLISH};
    return modes;
}

bool mode_reads_clock(Mode mode) {
    return mode == Mode::SP || mode == Mode::IDP || mode == Mode::PEERS;
}

static const std::vector<std::string> &sp_methods() {
    static const std::vector<std::string> names = {
        "rpc.discover",          "process.describe",       "response.verify",
        "authn_request.create",  "logout_request.verify",  "logout_response.verify",
        "logout_request.create", "logout_response.create", "metadata.describe",
        "metadata.sign",
    };
    return names;
}

static const std::vector<std::string> &idp_methods() {
    static const std::vector<std::string> names = {
        "rpc.discover",          "process.describe",       "authn_request.decode",
        "response.create",       "logout_request.verify",  "logout_response.verify",
        "logout_request.create", "logout_response.create", "metadata.describe",
        "metadata.sign",
    };
    return names;
}

static const std::vector<std::string> &peers_methods() {
    static const std::vector<std::string> names = {
        "rpc.discover",
        "process.describe",
        "metadata.describe",
    };
    return names;
}

static const std::vector<std::string> &feed_methods() {
    static const std::vector<std::string> names = {
        "rpc.discover",
        "process.describe",
        "feed.verify",
    };
    return names;
}

static const std::vector<std::string> &publish_methods() {
    static const std::vector<std::string> names = {
        "rpc.discover",
        "process.describe",
        "descriptor.sign",
    };
    return names;
}

static const std::vector<std::string> &methods_of(Mode mode) {
    switch (mode) {
    case Mode::SP:
        return sp_methods();
    case Mode::IDP:
        return idp_methods();
    case Mode::PEERS:
        return peers_methods();
    case Mode::FEED:
        return feed_methods();
    case Mode::PUBLISH:
        return publish_methods();
    }
    throw std::logic_error("a Mode with no methods");
}

bool mode_has_method(Mode mode, std::string_view method, bool self_metadata) {
    if (method == "metadata.sign" && !self_metadata) {
        return false;
    }
    const std::vector<std::string> &names = methods_of(mode);
    return std::ranges::contains(names, method);
}

std::vector<std::string> mode_method_names(Mode mode, bool self_metadata) {
    std::vector<std::string> names;
    for (const std::string &name : methods_of(mode)) {
        if (mode_has_method(mode, name, self_metadata)) {
            names.push_back(name);
        }
    }
    return names;
}
