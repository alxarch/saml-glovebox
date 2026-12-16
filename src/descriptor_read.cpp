// The strict reader of the descriptor: read_descriptor of descriptor_xml.hpp.
// SPECIFICATION.md, section 13.1.5, rule 3.
//
// The reader uses each node of the document. For each element it takes the parts
// (xml::element_parts): each attribute is marked when the reader takes it, and an attribute
// with no mark at the end refuses the document. Each child element is one that the reader
// reads, in the order of the XML schema, or the cause of a refusal. So the reader needs no
// list of the things that it does not know: a construct that a later standard adds is
// refused, and never lost.
#include "descriptor_read_parts.hpp"

#include "descriptor.hpp"
#include "descriptor_forms.hpp"
#include "descriptor_rules.hpp"
#include "descriptor_xml.hpp"
#include "text.hpp"
#include "json/descriptor.hpp"

// A time in the form 2026-12-06T10:00:00Z (descriptor-XML-07).
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
static std::string read_time(const std::string &text, const std::string &where) {
    std::string value(trim(text));
    std::string_view form = "0000-00-00T00:00:00Z";
    bool correct = value.size() == form.size();
    for (size_t i = 0; correct && i < form.size(); i++) {
        if (form[i] == '0') {
            correct = value[i] >= '0' && value[i] <= '9';
        } else {
            correct = value[i] == form[i];
        }
    }
    if (!correct) {
        throw xml_error("07", "the time of " + where +
                                  " does not have the form "
                                  "2026-12-06T10:00:00Z");
    }
    return value;
}

// ---- The entity descriptor ----

static void read_entity_extensions(xml::Node element, CommonParts &common,
                                   std::optional<SpType> &sp_type) {
    Marked marked = marked_parts(element);
    expect_all_taken(marked);
    expect_no_text(marked);
    if (marked.parts.elements.empty()) {
        throw xml_error("01", "md:Extensions of the entity has no child element");
    }
    size_t count = 0;
    bool registration = false;
    bool entity_attributes = false;
    for (xml::Node child : marked.parts.elements) {
        xml::Name name = child.name();
        std::string where = name_text(name);
        if (name == xml::MDRPI.RegistrationInfo && !registration) {
            registration = true;
            Marked info = marked_parts(child);
            Registration value = {
                .authority = {.text =
                                  collapsed_text(take_necessary(info, {"registrationAuthority"}),
                                                 "registrationAuthority")},
            };
            std::optional<std::string> instant = take(info, {"registrationInstant"});
            if (instant.has_value()) {
                value.instant = UtcTime{.text = read_time(instant.value(), "registrationInstant")};
            }
            expect_all_taken(info);
            expect_no_text(info);
            std::vector<LocalizedUrl> policies;
            for (xml::Node policy : info.parts.elements) {
                if (policy.name() != xml::MDRPI.RegistrationPolicy) {
                    throw xml_error("01", "mdrpi:RegistrationInfo has the element " +
                                              name_text(policy.name()));
                }
                policies.push_back(localized_url(policy));
            }
            if (!policies.empty()) {
                value.policies = LocalizedUrls{.items = policies};
            }
            common.registration = value;
        } else if (name == xml::EIDAS.SPType && !sp_type.has_value()) {
            std::string text(trim(plain_text_element(child)));
            sp_type = sp_type_from_text(text);
            if (!sp_type.has_value()) {
                throw xml_error("16", "eidas:SPType is not public or private");
            }
        } else if (name == xml::MDATTR.EntityAttributes && !entity_attributes) {
            entity_attributes = true;
            Marked attributes = marked_parts(child);
            expect_all_taken(attributes);
            expect_no_text(attributes);
            // The model has the attributes and not the empty container: an empty
            // mdattr:EntityAttributes would be dropped by the write, which rule 1 forbids.
            if (attributes.parts.elements.empty()) {
                throw xml_error("01", "mdattr:EntityAttributes has no child element");
            }
            for (xml::Node item : attributes.parts.elements) {
                if (item.name() != xml::SAML.Attribute) {
                    throw xml_error("01", "mdattr:EntityAttributes has the element " +
                                              name_text(item.name()));
                }
                common.entity_attributes.push_back(read_attribute(item));
            }
        } else if (name == xml::ALG.DigestMethod || name == xml::ALG.SigningMethod) {
            Marked method = marked_parts(child);
            std::string uri = collapsed_text(take_necessary(method, {"Algorithm"}), "Algorithm");
            if (name == xml::ALG.DigestMethod) {
                std::optional<DigestMethod> digest = digest_method_from_uri(uri);
                if (!digest.has_value()) {
                    throw xml_error("01", "alg:DigestMethod has an algorithm that the "
                                          "descriptor does not have");
                }
                common.digest_methods.push_back(digest.value());
            } else {
                std::optional<SignatureMethod> signature = signature_method_from_uri(uri);
                if (!signature.has_value()) {
                    throw xml_error("01", "alg:SigningMethod has an algorithm that the "
                                          "descriptor does not have");
                }
                SigningMethodSupport entry = {.method = signature.value()};
                std::optional<std::string> minimum = take(method, {"MinKeySize"});
                if (minimum.has_value()) {
                    entry.min_key_bits =
                        KeyBits{.number = read_number(minimum.value(), "MinKeySize")};
                }
                std::optional<std::string> maximum = take(method, {"MaxKeySize"});
                if (maximum.has_value()) {
                    entry.max_key_bits =
                        KeyBits{.number = read_number(maximum.value(), "MaxKeySize")};
                }
                common.signing_methods.push_back(entry);
            }
            expect_all_taken(method);
            expect_no_text(method);
            if (!method.parts.elements.empty()) {
                throw xml_error("01", "an element of algorithm support has a child element");
            }
        } else if (is_reserved_namespace(name.namespace_uri)) {
            throw xml_error("10", "md:Extensions of the entity has the element " + where +
                                      ", which the descriptor has no type for at that place");
        } else {
            common.entity_extensions.push_back(read_extension_element_1(child, count));
        }
    }
}

static Organization read_organization(xml::Node element) {
    Marked marked = marked_parts(element);
    expect_all_taken(marked);
    expect_no_text(marked);
    Organization organization;
    Children children = {.elements = marked.parts.elements};
    while (next_is(children, xml::MD.OrganizationName)) {
        organization.names.items.push_back(localized_text(take_child(children)));
    }
    while (next_is(children, xml::MD.OrganizationDisplayName)) {
        organization.display_names.items.push_back(localized_text(take_child(children)));
    }
    while (next_is(children, xml::MD.OrganizationURL)) {
        organization.urls.items.push_back(localized_url(take_child(children)));
    }
    expect_all_children_taken(children, marked.where);
    return organization;
}

static Contact read_contact(xml::Node element) {
    Marked marked = marked_parts(element);
    std::string type = collapsed_text(take_necessary(marked, {"contactType"}), "contactType");
    std::optional<ContactType> contact_type = contact_type_from_text(type);
    if (!contact_type.has_value()) {
        throw xml_error("01", "an md:ContactPerson has the contactType " + type);
    }
    expect_all_taken(marked);
    expect_no_text(marked);
    Contact contact = {.type = contact_type.value()};
    Children children = {.elements = marked.parts.elements};
    if (next_is(children, xml::MD.Company)) {
        contact.company =
            Text{.text = exact_text(plain_text_element(take_child(children)), "md:Company")};
    }
    if (next_is(children, xml::MD.GivenName)) {
        contact.given_name =
            Text{.text = exact_text(plain_text_element(take_child(children)), "md:GivenName")};
    }
    if (next_is(children, xml::MD.SurName)) {
        contact.sur_name =
            Text{.text = exact_text(plain_text_element(take_child(children)), "md:SurName")};
    }
    EmailAddresses email_addresses;
    while (next_is(children, xml::MD.EmailAddress)) {
        email_addresses.items.push_back(
            {.text = collapsed_text(plain_text_element(take_child(children)), "md:EmailAddress")});
    }
    if (!email_addresses.items.empty()) {
        contact.email_addresses = email_addresses;
    }
    TelephoneNumbers telephone_numbers;
    while (next_is(children, xml::MD.TelephoneNumber)) {
        telephone_numbers.items.push_back(
            {.text = exact_text(plain_text_element(take_child(children)), "md:TelephoneNumber")});
    }
    if (!telephone_numbers.items.empty()) {
        contact.telephone_numbers = telephone_numbers;
    }
    expect_all_children_taken(children, marked.where);
    return contact;
}

// True for a role descriptor of SAML metadata, of each type.
static bool is_role_descriptor(const xml::Name &name) {
    return name == xml::MD.SPSSODescriptor || name == xml::MD.IDPSSODescriptor ||
           (name.namespace_uri == xml::NS_METADATA &&
            (name.local_name == "AuthnAuthorityDescriptor" ||
             name.local_name == "AttributeAuthorityDescriptor" ||
             name.local_name == "PDPDescriptor" || name.local_name == "RoleDescriptor" ||
             name.local_name == "AffiliationDescriptor"));
}

// The descriptor must agree with the schema and with the rules with a code
// (descriptor-XML-16): the decoder reads the JSON that the encoder gives for it.
static void expect_valid(const SamlDescriptor &descriptor) {
    std::vector<DescriptorProblem> problems;
    try {
        json::decode_descriptor(json::encode_descriptor(Descriptor{descriptor}));
        problems = descriptor_rule_problems(descriptor);
        for (const DescriptorProblem &problem : descriptor_certificate_problems(descriptor)) {
            problems.push_back(problem);
        }
        for (const DescriptorProblem &problem : descriptor_profile_problems(descriptor)) {
            problems.push_back(problem);
        }
    } catch (const DescriptorError &error) {
        problems.push_back(error.problem);
    }
    if (!problems.empty()) {
        throw DescriptorError{{.code = "descriptor-XML-16",
                               .pointer = problems[0].pointer,
                               .message = problems[0].code + ": " + problems[0].message,
                               .origin_code = problems[0].code}};
    }
}

// The algorithm support of the entity, or nothing if no list has an item.
static std::optional<AlgorithmSupport> algorithm_support_of_parts(const CommonParts &common) {
    if (common.digest_methods.empty() && common.signing_methods.empty()) {
        return std::nullopt;
    }
    AlgorithmSupport support;
    if (!common.digest_methods.empty()) {
        support.digest_methods = DigestMethods{.items = common.digest_methods};
    }
    if (!common.signing_methods.empty()) {
        support.signing_methods = SigningMethods{.items = common.signing_methods};
    }
    return support;
}

// The SAML form of a service provider with the common members. A list with no item is not
// there.
static SpDescriptor with_common_parts(SpDescriptor sp, const CommonParts &common,
                                      const std::vector<profiles::Profile> &conforms_to,
                                      const std::string &entity_id) {
    sp.conforms_to = conforms_to;
    sp.entity_id = {.text = entity_id};
    sp.keys = {.items = common.keys};
    if (!common.single_logout_services.empty()) {
        sp.single_logout_services = SingleLogoutServices{.items = common.single_logout_services};
    }
    if (!common.name_id_formats.empty()) {
        sp.name_id_formats = NameIdFormats{.items = common.name_id_formats};
    }
    sp.ui_info = common.ui_info;
    if (!common.role_extensions.empty()) {
        sp.role_extensions = ExtensionList1{.items = common.role_extensions};
    }
    sp.organization = common.organization;
    if (!common.contacts.empty()) {
        sp.contacts = Contacts{.items = common.contacts};
    }
    sp.registration = common.registration;
    if (!common.entity_attributes.empty()) {
        sp.entity_attributes = EntityAttributes{.items = common.entity_attributes};
    }
    sp.algorithm_support = algorithm_support_of_parts(common);
    if (!common.entity_extensions.empty()) {
        sp.entity_extensions = ExtensionList1{.items = common.entity_extensions};
    }
    return sp;
}

// The SAML form of an identity provider with the common members, as for a service provider.
static IdpDescriptor with_common_parts(IdpDescriptor idp, const CommonParts &common,
                                       const std::vector<profiles::Profile> &conforms_to,
                                       const std::string &entity_id) {
    idp.conforms_to = conforms_to;
    idp.entity_id = {.text = entity_id};
    idp.keys = {.items = common.keys};
    if (!common.single_logout_services.empty()) {
        idp.single_logout_services = SingleLogoutServices{.items = common.single_logout_services};
    }
    if (!common.name_id_formats.empty()) {
        idp.name_id_formats = NameIdFormats{.items = common.name_id_formats};
    }
    idp.ui_info = common.ui_info;
    if (!common.role_extensions.empty()) {
        idp.role_extensions = ExtensionList1{.items = common.role_extensions};
    }
    idp.organization = common.organization;
    if (!common.contacts.empty()) {
        idp.contacts = Contacts{.items = common.contacts};
    }
    idp.registration = common.registration;
    if (!common.entity_attributes.empty()) {
        idp.entity_attributes = EntityAttributes{.items = common.entity_attributes};
    }
    idp.algorithm_support = algorithm_support_of_parts(common);
    if (!common.entity_extensions.empty()) {
        idp.entity_extensions = ExtensionList1{.items = common.entity_extensions};
    }
    return idp;
}

ReadDescriptor read_descriptor(xml::Node root, const std::vector<profiles::Profile> &conforms_to) {
    XmlPath root_path(root);
    if (root.name() != xml::MD.EntityDescriptor) {
        throw xml_error("02", "the root is not md:EntityDescriptor");
    }
    Marked marked = marked_parts(root);
    ReadDescriptor result;
    std::string entity_id = collapsed_text(take_necessary(marked, {"entityID"}), "entityID");
    std::optional<std::string> valid_until = take(marked, {"validUntil"});
    if (valid_until.has_value()) {
        result.issuance.valid_until = read_time(valid_until.value(), "validUntil");
    }
    result.issuance.cache_duration = take_uri(marked, {"cacheDuration"});
    result.issuance.id = take_uri(marked, {"ID"});
    expect_all_taken(marked);
    expect_no_text(marked);

    Children children = {.elements = marked.parts.elements};
    // The signature of the root is issuance data: the reader says only that it is there.
    if (next_is(children, xml::DSIG.Signature)) {
        take_child(children);
        result.issuance.signed_root = true;
    }
    CommonParts common;
    std::optional<SpType> sp_type;
    if (next_is(children, xml::MD.Extensions)) {
        read_entity_extensions(take_child(children), common, sp_type);
    }
    size_t first_role = children.next;
    while (children.next < children.elements.size() &&
           is_role_descriptor(children.elements[children.next].name())) {
        children.next = children.next + 1;
    }
    if (children.next - first_role != 1) {
        throw xml_error("03", "the entity descriptor does not have exactly one role descriptor");
    }
    xml::Node role = children.elements[first_role];
    if (role.name() != xml::MD.SPSSODescriptor && role.name() != xml::MD.IDPSSODescriptor) {
        throw xml_error("03", "the role descriptor is not md:SPSSODescriptor or "
                              "md:IDPSSODescriptor");
    }
    SamlForm form = read_role(role, common);
    if (next_is(children, xml::MD.Organization)) {
        common.organization = read_organization(take_child(children));
    }
    while (next_is(children, xml::MD.ContactPerson)) {
        common.contacts.push_back(read_contact(take_child(children)));
    }
    expect_all_children_taken(children, marked.where);

    switch (role_of(form)) {
    case SpDescriptor::role: {
        SpDescriptor sp =
            with_common_parts(std::get<SpDescriptor>(form), common, conforms_to, entity_id);
        if (sp_type.has_value()) {
            if (!sp.eidas.has_value()) {
                sp.eidas = SpEidas{};
            }
            sp.eidas.value().sp_type = sp_type;
        }
        result.descriptor = SamlDescriptor{.form = sp};
        break;
    }
    case IdpDescriptor::role:
        if (sp_type.has_value()) {
            throw xml_error("01", "the entity descriptor of an identity provider has "
                                  "eidas:SPType");
        }
        result.descriptor = SamlDescriptor{
            .form =
                with_common_parts(std::get<IdpDescriptor>(form), common, conforms_to, entity_id),
        };
        break;
    }
    expect_valid(result.descriptor);
    return result;
}
