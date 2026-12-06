#include "descriptor_model.hpp"

const CertificateSource &key_certificate(const DescriptorKey &key) {
    if (const SigningKey *signing = std::get_if<SigningKey>(&key)) {
        return signing->certificate;
    }
    if (const EncryptionKey *encryption = std::get_if<EncryptionKey>(&key)) {
        return encryption->certificate;
    }
    return std::get<SigningAndEncryptionKey>(key).certificate;
}

bool key_signs(const DescriptorKey &key) {
    return !std::holds_alternative<EncryptionKey>(key);
}

bool key_encrypts(const DescriptorKey &key) {
    return !std::holds_alternative<SigningKey>(key);
}

std::vector<EncryptionMethod> key_content_encryption_methods(const DescriptorKey &key) {
    if (const EncryptionKey *encryption = std::get_if<EncryptionKey>(&key)) {
        return encryption->content_encryption_methods;
    }
    if (const SigningAndEncryptionKey *both = std::get_if<SigningAndEncryptionKey>(&key)) {
        return both->content_encryption_methods;
    }
    return {};
}

std::vector<KeyTransportAlgorithm> key_transport_methods(const DescriptorKey &key) {
    if (const EncryptionKey *encryption = std::get_if<EncryptionKey>(&key)) {
        return encryption->key_transport_methods;
    }
    if (const SigningAndEncryptionKey *both = std::get_if<SigningAndEncryptionKey>(&key)) {
        return both->key_transport_methods;
    }
    return {};
}

Role descriptor_role(const SamlDescriptor &descriptor) {
    if (std::holds_alternative<SpRole>(descriptor.role)) {
        return Role::SP;
    }
    return Role::IDP;
}
