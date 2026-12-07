#include "descriptor_model.hpp"

const std::vector<profiles::Profile> &conforms_to_of(const SamlForm &form) {
    switch (role_of(form)) {
    case SpDescriptor::role:
        return std::get<SpDescriptor>(form).conforms_to;
    case IdpDescriptor::role:
        return std::get<IdpDescriptor>(form).conforms_to;
    }
}

const std::string &entity_id_of(const SamlForm &form) {
    switch (role_of(form)) {
    case SpDescriptor::role:
        return std::get<SpDescriptor>(form).entity_id.text;
    case IdpDescriptor::role:
        return std::get<IdpDescriptor>(form).entity_id.text;
    }
}

const std::vector<DescriptorKey> &keys_of(const SamlForm &form) {
    switch (role_of(form)) {
    case SpDescriptor::role:
        return std::get<SpDescriptor>(form).keys.items;
    case IdpDescriptor::role:
        return std::get<IdpDescriptor>(form).keys.items;
    }
}

const std::optional<std::vector<SingleLogoutService>> &
single_logout_services_of(const SamlForm &form) {
    switch (role_of(form)) {
    case SpDescriptor::role:
        return std::get<SpDescriptor>(form).single_logout_services;
    case IdpDescriptor::role:
        return std::get<IdpDescriptor>(form).single_logout_services;
    }
}

const std::optional<std::vector<std::string>> &name_id_formats_of(const SamlForm &form) {
    switch (role_of(form)) {
    case SpDescriptor::role:
        return std::get<SpDescriptor>(form).name_id_formats;
    case IdpDescriptor::role:
        return std::get<IdpDescriptor>(form).name_id_formats;
    }
}

const std::optional<UiInfo> &ui_info_of(const SamlForm &form) {
    switch (role_of(form)) {
    case SpDescriptor::role:
        return std::get<SpDescriptor>(form).ui_info;
    case IdpDescriptor::role:
        return std::get<IdpDescriptor>(form).ui_info;
    }
}

const std::optional<std::vector<ExtensionElement1>> &role_extensions_of(const SamlForm &form) {
    switch (role_of(form)) {
    case SpDescriptor::role:
        return std::get<SpDescriptor>(form).role_extensions;
    case IdpDescriptor::role:
        return std::get<IdpDescriptor>(form).role_extensions;
    }
}

const std::optional<Organization> &organization_of(const SamlForm &form) {
    switch (role_of(form)) {
    case SpDescriptor::role:
        return std::get<SpDescriptor>(form).organization;
    case IdpDescriptor::role:
        return std::get<IdpDescriptor>(form).organization;
    }
}

const std::optional<std::vector<Contact>> &contacts_of(const SamlForm &form) {
    switch (role_of(form)) {
    case SpDescriptor::role:
        return std::get<SpDescriptor>(form).contacts;
    case IdpDescriptor::role:
        return std::get<IdpDescriptor>(form).contacts;
    }
}

const std::optional<Registration> &registration_of(const SamlForm &form) {
    switch (role_of(form)) {
    case SpDescriptor::role:
        return std::get<SpDescriptor>(form).registration;
    case IdpDescriptor::role:
        return std::get<IdpDescriptor>(form).registration;
    }
}

const std::optional<std::vector<DescriptorAttribute>> &entity_attributes_of(const SamlForm &form) {
    switch (role_of(form)) {
    case SpDescriptor::role:
        return std::get<SpDescriptor>(form).entity_attributes;
    case IdpDescriptor::role:
        return std::get<IdpDescriptor>(form).entity_attributes;
    }
}

const std::optional<AlgorithmSupport> &algorithm_support_of(const SamlForm &form) {
    switch (role_of(form)) {
    case SpDescriptor::role:
        return std::get<SpDescriptor>(form).algorithm_support;
    case IdpDescriptor::role:
        return std::get<IdpDescriptor>(form).algorithm_support;
    }
}

const std::optional<std::vector<ExtensionElement1>> &entity_extensions_of(const SamlForm &form) {
    switch (role_of(form)) {
    case SpDescriptor::role:
        return std::get<SpDescriptor>(form).entity_extensions;
    case IdpDescriptor::role:
        return std::get<IdpDescriptor>(form).entity_extensions;
    }
}

const DescriptorCertificate &key_certificate(const DescriptorKey &key) {
    switch (use_of(key)) {
    case SigningKey::use:
        return std::get<SigningKey>(key).certificate;
    case EncryptionKey::use:
        return std::get<EncryptionKey>(key).certificate;
    case SigningAndEncryptionKey::use:
        return std::get<SigningAndEncryptionKey>(key).certificate;
    }
}

bool key_signs(const DescriptorKey &key) {
    switch (use_of(key)) {
    case SigningKey::use:
        return true;
    case EncryptionKey::use:
        return false;
    case SigningAndEncryptionKey::use:
        return true;
    }
}

bool key_encrypts(const DescriptorKey &key) {
    switch (use_of(key)) {
    case SigningKey::use:
        return false;
    case EncryptionKey::use:
    case SigningAndEncryptionKey::use:
        return true;
    }
}

std::vector<EncryptionMethod> key_content_encryption_methods(const DescriptorKey &key) {
    switch (use_of(key)) {
    case SigningKey::use:
        return {};
    case EncryptionKey::use:
        return std::get<EncryptionKey>(key).content_encryption_methods.value_or(
            std::vector<EncryptionMethod>{});
    case SigningAndEncryptionKey::use:
        return std::get<SigningAndEncryptionKey>(key).content_encryption_methods.value_or(
            std::vector<EncryptionMethod>{});
    }
}

std::vector<KeyTransportAlgorithm> key_transport_methods(const DescriptorKey &key) {
    switch (use_of(key)) {
    case SigningKey::use:
        return {};
    case EncryptionKey::use:
        return std::get<EncryptionKey>(key).key_transport_methods.value_or(
            std::vector<KeyTransportAlgorithm>{});
    case SigningAndEncryptionKey::use:
        return std::get<SigningAndEncryptionKey>(key).key_transport_methods.value_or(
            std::vector<KeyTransportAlgorithm>{});
    }
}
