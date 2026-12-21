#include "descriptor_xml.hpp"
#include "descriptor_xml_parts.hpp"

#include <cstdint>
#include <filesystem>

#include <fcntl.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "base64.hpp"
#include "descriptor.hpp"
#include "descriptor_forms.hpp"
#include "files.hpp"
#include "handles.hpp"
#include "limits.hpp"
#include "metadata_file.hpp"
#include "refusal.hpp"
#include "xml/writer.hpp"
#include "xml/xml.hpp"

// The largest certificate file that resolve_descriptor reads.
static const size_t MAX_CERTIFICATE_FILE_BYTES = size_t{64} * 1024;

// ---- resolve ----

static DescriptorError certificate_error(const std::string &pointer, const std::string &message) {
    return DescriptorError{{.code = "descriptor-CERT-01", .pointer = pointer, .message = message}};
}

// The DER bytes of the one certificate of a PEM text. Nothing if the text does not have
// exactly one certificate.
static std::optional<std::string> der_of_pem(const std::string &pem) {
    Bio input(BIO_new_mem_buf(pem.data(), static_cast<int32_t>(pem.size())));
    if (input == nullptr) {
        return std::nullopt;
    }
    X509Certificate certificate(PEM_read_bio_X509(input.get(), nullptr, nullptr, nullptr));
    if (certificate == nullptr) {
        return std::nullopt;
    }
    X509Certificate second(PEM_read_bio_X509(input.get(), nullptr, nullptr, nullptr));
    if (second != nullptr) {
        return std::nullopt;
    }
    int32_t size = i2d_X509(certificate.get(), nullptr);
    if (size <= 0) {
        return std::nullopt;
    }
    std::string der(static_cast<size_t>(size), '\0');
    uint8_t *position = reinterpret_cast<uint8_t *>(der.data());
    if (i2d_X509(certificate.get(), &position) != size) {
        return std::nullopt;
    }
    return der;
}

// The base64 text of the DER bytes of the certificate file `name` beneath `folder`: PEM with
// one certificate, or DER.
static std::string certificate_base64_of_file(const std::string &name,
                                              const CertificateFolder &folder,
                                              const std::string &pointer) {
    const std::string path_text = (folder.path / name).string();
    // O_PATH: the folder only names the place of the file, so the process needs no permission
    // to list its names.
    FileDescriptor directory(open(folder.path.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
    if (directory.value < 0) {
        throw certificate_error(pointer,
                                folder.name + " cannot be opened: " + folder.path.string());
    }
    MetadataFile file = read_metadata_file(directory.value, name, MAX_CERTIFICATE_FILE_BYTES);
    if (file.status == MetadataFileStatus::TOO_LARGE) {
        throw certificate_error(pointer, "the certificate file is too large: " + path_text);
    }
    if (file.status != MetadataFileStatus::OK) {
        throw certificate_error(pointer, "the certificate file cannot be read: " + path_text);
    }
    const std::string &bytes = file.bytes;
    std::string der;
    if (bytes.find("-----BEGIN") != std::string::npos) {
        std::optional<std::string> converted = der_of_pem(bytes);
        if (!converted.has_value()) {
            throw certificate_error(pointer, "the file " + path_text +
                                                 " does not have exactly one PEM certificate");
        }
        der = converted.value();
    } else {
        der = bytes;
    }
    try {
        certificate_from_der(der);
    } catch (const Refusal &) {
        throw certificate_error(pointer, "the file " + path_text + " is not one X.509 certificate");
    }
    return encode_base64(der);
}

// The certificate of an inline source: the base64 text must be one X.509 certificate.
static void expect_inline_certificate(const CertificateInline &source, const std::string &pointer) {
    std::optional<std::string> der = decode_base64(source.der_base64.text);
    if (!der.has_value()) {
        throw certificate_error(pointer, "the certificate is not base64 text");
    }
    try {
        certificate_from_der(der.value());
    } catch (const Refusal &) {
        throw certificate_error(pointer, "the certificate is not one X.509 certificate");
    }
}

static DescriptorCertificate resolve_certificate(const DescriptorCertificate &certificate,
                                                 const CertificateFolder &folder,
                                                 const std::string &pointer) {
    switch (source_of(certificate)) {
    case CertificateInline::source:
        expect_inline_certificate(std::get<CertificateInline>(certificate), pointer);
        return certificate;
    case CertificateFile::source: {
        const std::string &path = std::get<CertificateFile>(certificate).path.text;
        // The process knows each file that it reads from its command line alone, so a
        // certificate file is beneath the folder. The open is beneath the folder too: a
        // change between the check and the open cannot give a file outside the folder.
        std::optional<std::string> name = name_beneath(folder.path, path);
        if (!name.has_value()) {
            throw certificate_error(pointer, "the file " + path + " is not beneath " + folder.name +
                                                 ": " + folder.path.string());
        }
        return CertificateInline{
            .der_base64 = {.text = certificate_base64_of_file(name.value(), folder, pointer)}};
    }
    }
}

// The keys with each certificate resolved.
static std::vector<DescriptorKey> resolve_keys(const std::vector<DescriptorKey> &keys,
                                               const CertificateFolder &folder) {
    std::vector<DescriptorKey> resolved = keys;
    for (size_t i = 0; i < resolved.size(); i++) {
        std::string pointer = "/keys/" + std::to_string(i) + "/certificate";
        DescriptorKey &key = resolved[i];
        switch (use_of(key)) {
        case SigningKey::use: {
            SigningKey &signing = std::get<SigningKey>(key);
            signing.certificate = resolve_certificate(signing.certificate, folder, pointer);
            break;
        }
        case EncryptionKey::use: {
            EncryptionKey &encryption = std::get<EncryptionKey>(key);
            encryption.certificate = resolve_certificate(encryption.certificate, folder, pointer);
            break;
        }
        case SigningAndEncryptionKey::use: {
            SigningAndEncryptionKey &both = std::get<SigningAndEncryptionKey>(key);
            both.certificate = resolve_certificate(both.certificate, folder, pointer);
            break;
        }
        }
    }
    return resolved;
}

SamlDescriptor resolve_descriptor(const SamlDescriptor &descriptor,
                                  const CertificateFolder &folder) {
    SamlDescriptor resolved = descriptor;
    switch (role_of(resolved.form)) {
    case SpDescriptor::role: {
        SpDescriptor &sp = std::get<SpDescriptor>(resolved.form);
        sp.keys.items = resolve_keys(sp.keys.items, folder);
        break;
    }
    case IdpDescriptor::role: {
        IdpDescriptor &idp = std::get<IdpDescriptor>(resolved.form);
        idp.keys.items = resolve_keys(idp.keys.items, folder);
        break;
    }
    }
    return resolved;
}

// ---- write ----

std::optional<std::string> optional_text(const std::optional<Text> &value) {
    if (!value.has_value()) {
        return std::nullopt;
    }
    return value.value().text;
}

std::optional<std::string> optional_text(const std::optional<UtcTime> &value) {
    if (!value.has_value()) {
        return std::nullopt;
    }
    return value.value().text;
}

std::optional<std::string> optional_text(const std::optional<Uri> &value) {
    if (!value.has_value()) {
        return std::nullopt;
    }
    return value.value().text;
}

std::optional<std::string> optional_text(const std::optional<HttpUrl> &value) {
    if (!value.has_value()) {
        return std::nullopt;
    }
    return value.value().text;
}

std::optional<std::string> optional_text(const std::optional<Lang> &value) {
    if (!value.has_value()) {
        return std::nullopt;
    }
    return value.value().text;
}

xml::Element localized_text_element(const xml::Name &name, const LocalizedText &text) {
    return {
        .name = name,
        .attributes = {{xml::XML.lang, text.lang.text}},
        .text = text.text.text,
    };
}

xml::Element localized_url_element(const xml::Name &name, const LocalizedUrl &url) {
    return {
        .name = name,
        .attributes = {{xml::XML.lang, url.lang.text}},
        .text = url.url.text,
    };
}

std::optional<std::string> default_attribute(int64_t index, int64_t default_index) {
    if (index == default_index) {
        return "true";
    }
    return std::nullopt;
}

xml::Element attribute_value_element(const DescriptorAttributeValue &value) {
    switch (type_of(value)) {
    case TextValue::type:
        return {.name = xml::SAML.AttributeValue, .text = std::get<TextValue>(value).text.text};
    case TypedTextValue::type: {
        const TypedTextValue &typed = std::get<TypedTextValue>(value);
        return {
            .name = xml::SAML.AttributeValue,
            .attributes = {{xml::XSI.type,
                            "xs:" + std::string(xsi_type_name(typed.xsi_type.name))}},
            .text = typed.text.text,
        };
    }
    }
}

xml::Element attribute_element(const Text &name, const std::optional<Uri> &name_format,
                               const std::optional<Text> &friendly_name,
                               const std::vector<DescriptorAttributeValue> &values) {
    xml::Element element = {
        .name = xml::SAML.Attribute,
        .attributes =
            {
                {{"Name"}, name.text},
                {{"NameFormat"}, optional_text(name_format)},
                {{"FriendlyName"}, optional_text(friendly_name)},
            },
    };
    for (const DescriptorAttributeValue &value : values) {
        element.children.push_back(attribute_value_element(value));
    }
    return element;
}

bool has_content(const xml::Element &element) {
    return !element.children.empty() || !element.caller_content.empty();
}

// The declarations of the root, from the same table that the predicate of an extension
// value uses.
static std::vector<xml::Namespace> root_namespaces() {
    std::vector<xml::Namespace> namespaces;
    for (const WriterNamespace &item : descriptor_root_namespaces()) {
        namespaces.push_back(
            xml::Namespace{.prefix = std::string(item.prefix), .uri = std::string(item.uri)});
    }
    return namespaces;
}

// The decimal text of a key size, or nothing.
static std::optional<std::string> key_bits_text(const std::optional<KeyBits> &bits) {
    if (!bits.has_value()) {
        return std::nullopt;
    }
    return number_text(bits.value().number);
}

// The eidas:SPType of a service provider, or nothing.
static std::optional<SpType> sp_type_of(const SamlForm &form) {
    switch (role_of(form)) {
    case SpDescriptor::role: {
        const std::optional<SpEidas> &eidas = std::get<SpDescriptor>(form).eidas;
        if (eidas.has_value()) {
            return eidas.value().sp_type;
        }
        return std::nullopt;
    }
    case IdpDescriptor::role:
        return std::nullopt;
    }
}

// md:Extensions of the entity descriptor.
static xml::Element entity_extensions_element(const SamlForm &form) {
    xml::Element extensions = {.name = xml::MD.Extensions};
    const std::optional<Registration> &registration_member = registration_of(form);
    if (registration_member.has_value()) {
        const Registration &registration = registration_member.value();
        xml::Element element = {
            .name = xml::MDRPI.RegistrationInfo,
            .attributes =
                {
                    {{"registrationAuthority"}, registration.authority.text},
                    {{"registrationInstant"}, optional_text(registration.instant)},
                },
        };
        for (const LocalizedUrl &policy : registration.policies.value_or(LocalizedUrls{}).items) {
            element.children.push_back(
                localized_url_element(xml::MDRPI.RegistrationPolicy, policy));
        }
        extensions.children.push_back(element);
    }
    std::optional<SpType> sp_type = sp_type_of(form);
    if (sp_type.has_value()) {
        extensions.children.push_back({
            .name = xml::EIDAS.SPType,
            .text = std::string(sp_type_text(sp_type.value())),
        });
    }
    const std::optional<EntityAttributes> &entity_attributes = entity_attributes_of(form);
    if (entity_attributes.has_value()) {
        xml::Element attributes = {.name = xml::MDATTR.EntityAttributes};
        for (const DescriptorAttribute &attribute : entity_attributes.value().items) {
            attributes.children.push_back(attribute_element(attribute.name, attribute.name_format,
                                                            attribute.friendly_name,
                                                            attribute.values.items));
        }
        extensions.children.push_back(attributes);
    }
    const std::optional<AlgorithmSupport> &algorithm_support = algorithm_support_of(form);
    if (algorithm_support.has_value()) {
        const AlgorithmSupport &support = algorithm_support.value();
        for (DigestMethod method : support.digest_methods.value_or(DigestMethods{}).items) {
            extensions.children.push_back({
                .name = xml::ALG.DigestMethod,
                .attributes = {{{"Algorithm"}, std::string(digest_method_uri(method))}},
            });
        }
        for (const SigningMethodSupport &method :
             support.signing_methods.value_or(SigningMethods{}).items) {
            extensions.children.push_back({
                .name = xml::ALG.SigningMethod,
                .attributes =
                    {
                        {{"Algorithm"}, std::string(signature_method_uri(method.method))},
                        {{"MinKeySize"}, key_bits_text(method.min_key_bits)},
                        {{"MaxKeySize"}, key_bits_text(method.max_key_bits)},
                    },
            });
        }
    }
    add_extensions(extensions, entity_extensions_of(form));
    return extensions;
}

static xml::Element contact_element(const Contact &contact) {
    xml::Element element = {
        .name = xml::MD.ContactPerson,
        .attributes = {{{"contactType"}, std::string(contact_type_text(contact.type))}},
    };
    if (contact.company.has_value()) {
        element.children.push_back(
            {.name = xml::MD.Company, .text = optional_text(contact.company)});
    }
    if (contact.given_name.has_value()) {
        element.children.push_back(
            {.name = xml::MD.GivenName, .text = optional_text(contact.given_name)});
    }
    if (contact.sur_name.has_value()) {
        element.children.push_back(
            {.name = xml::MD.SurName, .text = optional_text(contact.sur_name)});
    }
    for (const EmailAddress &address : contact.email_addresses.value_or(EmailAddresses{}).items) {
        element.children.push_back({.name = xml::MD.EmailAddress, .text = address.text});
    }
    for (const Text &number : contact.telephone_numbers.value_or(TelephoneNumbers{}).items) {
        element.children.push_back({.name = xml::MD.TelephoneNumber, .text = number.text});
    }
    return element;
}

xml::Doc write_descriptor(const SamlDescriptor &descriptor, const DescriptorIssuance &issuance,
                          const Limits &limits) {
    const SamlForm &form = descriptor.form;
    xml::Element root = {
        .name = xml::MD.EntityDescriptor,
        .attributes =
            {
                {{"entityID"}, entity_id_of(form)},
                {{"validUntil"}, issuance.valid_until},
            },
        // The fixed prefixes. xs is for the value of xsi:type: the signature names it in
        // its PrefixList.
        .namespaces = root_namespaces(),
    };
    xml::Element extensions = entity_extensions_element(form);
    if (has_content(extensions)) {
        root.children.push_back(extensions);
    }
    root.children.push_back(role_element(form));
    const std::optional<Organization> &organization_member = organization_of(form);
    if (organization_member.has_value()) {
        const Organization &organization = organization_member.value();
        xml::Element element = {.name = xml::MD.Organization};
        for (const LocalizedText &text : organization.names.items) {
            element.children.push_back(localized_text_element(xml::MD.OrganizationName, text));
        }
        for (const LocalizedText &text : organization.display_names.items) {
            element.children.push_back(
                localized_text_element(xml::MD.OrganizationDisplayName, text));
        }
        for (const LocalizedUrl &url : organization.urls.items) {
            element.children.push_back(localized_url_element(xml::MD.OrganizationURL, url));
        }
        root.children.push_back(element);
    }
    for (const Contact &contact : contacts_of(form).value_or(Contacts{}).items) {
        root.children.push_back(contact_element(contact));
    }
    return xml::build_document(root, limits);
}

// ---- the check of the start and of metadata.sign ----

std::optional<std::string> descriptor_self_problem(const std::string &xml,
                                                   const SamlDescriptor &resolved,
                                                   const DescriptorIssuance &issuance) {
    ReadDescriptor read;
    try {
        xml::Doc document = xml::parse_own(xml, MAX_METADATA_BYTES);
        read = read_descriptor(xml::root_of(document.get()), conforms_to_of(resolved.form));
    } catch (const DescriptorError &error) {
        return "the strict reader refuses the XML of the descriptor: " + error.problem.code + ": " +
               error.problem.message;
    } catch (const Refusal &refusal) {
        return "the XML of the descriptor cannot be parsed: " + refusal.message;
    }
    if (read.descriptor != resolved) {
        return std::string("the strict reader gives a different descriptor from the XML of the "
                           "descriptor");
    }
    bool same_issuance = read.issuance.valid_until == issuance.valid_until &&
                         read.issuance.cache_duration == issuance.cache_duration &&
                         read.issuance.id == issuance.id &&
                         read.issuance.signed_root == issuance.signed_root;
    if (!same_issuance) {
        return std::string("the strict reader gives different issuance data from the XML of the "
                           "descriptor");
    }
    return std::nullopt;
}
