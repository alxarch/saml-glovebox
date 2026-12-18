#include "mode.hpp"

#include <algorithm>

std::string_view mode_text(Mode mode) {
    switch (mode) {
    case Mode::SP:
        return "sp";
    case Mode::IDP:
        return "idp";
    case Mode::METADATA:
        return "metadata";
    case Mode::PUBLISH:
        return "publish";
    case Mode::LEGACY:
        return "legacy";
    }
    return "";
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

static const std::vector<std::string> &metadata_methods() {
    static const std::vector<std::string> names = {
        "rpc.discover",
        "process.describe",
        "metadata.describe",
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

static const std::vector<std::string> &legacy_methods() {
    static const std::vector<std::string> names = {
        "rpc.discover",          "process.describe",
        "response.verify",       "authn_request.decode",
        "logout_request.verify", "logout_response.verify",
        "authn_request.create",  "response.create",
        "logout_request.create", "logout_response.create",
        "metadata.describe",     "metadata.sign",
        "feed.verify",           "descriptor.sign",
    };
    return names;
}

static const std::vector<std::string> &methods_of(Mode mode) {
    switch (mode) {
    case Mode::SP:
        return sp_methods();
    case Mode::IDP:
        return idp_methods();
    case Mode::METADATA:
        return metadata_methods();
    case Mode::PUBLISH:
        return publish_methods();
    case Mode::LEGACY:
        return legacy_methods();
    }
    return legacy_methods();
}

bool mode_has_method(Mode mode, std::string_view method, bool self_metadata) {
    if (method == "metadata.sign" && !self_metadata) {
        return false;
    }
    const std::vector<std::string> &names = methods_of(mode);
    return std::find(names.begin(), names.end(), method) != names.end();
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
