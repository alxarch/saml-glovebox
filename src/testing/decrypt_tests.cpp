// The C++ tests of the decryption of one encrypted element: SPECIFICATION.md, section 6.7.
//
// A test of a refused shape starts with a message that the keys decrypt, and changes one
// thing in it: the cause of the refusal is then that change. The count of the private key
// operations tells when the process refused it. With 0 operations, the examination refused
// the element before xmlsec got it.
#include <doctest/doctest.h>

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "../algorithms.hpp"
#include "../base64.hpp"
#include "../build.hpp"
#include "../decrypt.hpp"
#include "../limits.hpp"
#include "../process.hpp"
#include "../refusal.hpp"
#include "../xml/names.hpp"
#include "../xml/xml.hpp"
#include "decrypt_support.hpp"
#include "signature_support.hpp"
#include "xml_test_support.hpp"

// The message templates that more than one test encrypts (decrypt_support.hpp).
static const char TEMPLATE_RSA_OAEP[] = {
#embed "fixtures/decrypt/template_rsa_oaep.xml" suffix(, '\0')
};
static const char TEMPLATE_KEY_BESIDE_DATA[] = {
#embed "fixtures/decrypt/template_key_beside_data.xml" suffix(, '\0')
};
static const char TEMPLATE_RSA_OAEP_SHA256[] = {
#embed "fixtures/decrypt/template_rsa_oaep_sha256.xml" suffix(, '\0')
};
static const char TEMPLATE_ECDH_ES[] = {
#embed "fixtures/decrypt/template_ecdh_es.xml" suffix(, '\0')
};

static const std::string ASSERTION = "<saml:Assertion ID=\"_a1\"><saml:Issuer/></saml:Assertion>";

// The XPath of the elements that the tests change.
static const std::string DATA = "//xenc:EncryptedData";
static const std::string KEY = "//xenc:EncryptedKey";
static const std::string AGREEMENT = "//xenc:AgreementMethod";

static XmlMutation set_algorithm(const std::string &xpath, const std::string &uri) {
    return {
        .action = XmlMutation::Action::SET_ATTRIBUTE,
        .xpath = {xpath},
        .name = "Algorithm",
        .value = uri,
    };
}

static XmlMutation set_attribute(const std::string &xpath, const std::string &name,
                                 const std::string &value) {
    return {
        .action = XmlMutation::Action::SET_ATTRIBUTE,
        .xpath = {xpath},
        .name = name,
        .value = value,
    };
}

static XmlMutation remove_element(const std::string &xpath) {
    return {.action = XmlMutation::Action::REMOVE, .xpath = {xpath}};
}

static XmlMutation duplicate(const std::string &xpath) {
    return {.action = XmlMutation::Action::DUPLICATE, .xpath = {xpath}};
}

static XmlMutation append(const std::string &xpath, const std::string &fragment) {
    return {
        .action = XmlMutation::Action::APPEND_FRAGMENT,
        .xpath = {xpath},
        .fragment = fragment,
    };
}

static XmlMutation replace_children(const std::string &xpath, const std::string &fragment) {
    return {
        .action = XmlMutation::Action::REPLACE_CHILDREN_FRAGMENT,
        .xpath = {xpath},
        .fragment = fragment,
    };
}

// What one call of decrypt_element did.
struct DecryptionRun {
    bool decrypted = false;
    int64_t key_operations = 0;
    // The counts of the decrypted data.
    xml::Counts counts;
    // The document before and after the call.
    std::string before;
    std::string after;
};

// Decrypts the first child element of the root of `message`.
static DecryptionRun run_decryption(const std::string &message, const DecryptionKeys &keys,
                                    profiles::Profile profile = profiles::WEB_SSO,
                                    bool unauthenticated = false, int64_t key_operations = 0) {
    const Limits limits;
    xml::Doc document = xml::parse(message, MAX_MESSAGE_BYTES, limits);
    xml::register_ids(document.get());
    std::optional<xml::Node> encrypted;
    for (xml::Node child : xml::root_of(document.get()).children()) {
        if (!encrypted.has_value()) {
            encrypted = child;
        }
    }
    if (!encrypted.has_value()) {
        throw std::runtime_error("a test message has no element in its root");
    }
    DecryptionRun run;
    run.key_operations = key_operations;
    run.before = serialize(document.get());
    run.decrypted =
        decrypt_element(encrypted.value(), run.counts, run.key_operations, keys,
                        {.limits = limits, .profile = profile, .unauthenticated = unauthenticated});
    run.after = serialize(document.get());
    return run;
}

// Checks that the examination refuses `message`: no private key operation, and the document
// is as it was.
static void expect_refused_before_key(const std::string &message, const DecryptionKeys &keys,
                                      profiles::Profile profile = profiles::WEB_SSO) {
    const DecryptionRun run = run_decryption(message, keys, profile);
    CHECK_FALSE(run.decrypted);
    CHECK_EQ(run.key_operations, 0);
    CHECK_EQ(run.after, run.before);
}

// Checks that `message` was decrypted: the assertion is in the place of the encrypted data,
// and no encrypted key stays beside it.
static void expect_decrypted(const DecryptionRun &run) {
    CHECK(run.decrypted);
    CHECK(xml_has_element(run.after, {"//saml:EncryptedAssertion/saml:Assertion"}));
    CHECK_FALSE(xml_has_element(run.after, {DATA}));
    CHECK_FALSE(xml_has_element(run.after, {KEY}));
}

// One change of an encrypted message.
struct ChangeCase {
    const char *name;
    XmlMutation mutation;
};

TEST_CASE("decryption contract") {
    static const char failed_encrypted_assertion[] = {
#embed "fixtures/decrypt/failed_encrypted_assertion.xml" suffix(, '\0')
    };
    static const char nested_encrypted_key[] = {
#embed "fixtures/decrypt/nested_encrypted_key.xml" suffix(, '\0')
    };
    prepare_signature_environment();
    start_process(fixture_settings(), Mode::SP);

    SUBCASE("a failed decryption leaves the encrypted element as it was") {
        xml::Doc document = xml::parse(failed_encrypted_assertion, MAX_MESSAGE_BYTES, Limits{});
        xml::register_ids(document.get());
        xml::Node root = xml::root_of(document.get());
        std::optional<xml::Node> encrypted = root.find_child(xml::SAML.EncryptedAssertion);
        CHECK(encrypted.has_value());
        if (!encrypted.has_value()) {
            return;
        }
        const std::string before = serialize(document.get());
        xml::Counts counts;
        int64_t key_operations = 0;
        const bool decrypted = decrypt_element(encrypted.value(), counts, key_operations,
                                               process_state().decryption, {.limits = Limits{}});
        CHECK(!decrypted);
        CHECK_EQ(serialize(document.get()), before);
    }

    SUBCASE("an encrypted key in an encrypted key is refused before the sanitizing") {
        // The sanitizing removes the ds:KeyInfo of the outer key, and the inner key with
        // it: the examination must refuse the element first.
        xml::Doc document = xml::parse(nested_encrypted_key, MAX_MESSAGE_BYTES, Limits{});
        xml::register_ids(document.get());
        xml::Node root = xml::root_of(document.get());
        std::optional<xml::Node> encrypted = root.find_child(xml::SAML.EncryptedAssertion);
        CHECK(encrypted.has_value());
        if (!encrypted.has_value()) {
            return;
        }
        const std::string before = serialize(document.get());
        xml::Counts counts;
        int64_t key_operations = 0;
        const bool decrypted = decrypt_element(encrypted.value(), counts, key_operations,
                                               process_state().decryption, {.limits = Limits{}});
        CHECK(!decrypted);
        CHECK_EQ(key_operations, 0);
        CHECK_EQ(serialize(document.get()), before);
    }

    SUBCASE("a replacement with a duplicate ID leaves the tree as it was") {
        xml::Doc document =
            xml::parse("<root ID=\"_x\"><target/></root>", MAX_MESSAGE_BYTES, Limits{});
        xml::register_ids(document.get());
        xml::Node root = xml::root_of(document.get());
        std::optional<xml::Node> target = root.find_child({"target"});
        CHECK(target.has_value());
        if (!target.has_value()) {
            return;
        }
        const std::string before = serialize(document.get());
        xmlNode *replacement =
            xmlNewDocNode(document.get(), nullptr, BAD_CAST "replacement", nullptr);
        if (replacement == nullptr) {
            throw std::runtime_error("cannot make the replacement element");
        }
        if (xmlNewProp(replacement, BAD_CAST "ID", BAD_CAST "_x") == nullptr) {
            xmlFreeNode(replacement);
            throw std::runtime_error("cannot make the replacement ID");
        }
        xml::DetachedNodes content(replacement);
        bool refused = false;
        try {
            xml::replace_with_content(target.value().raw, std::move(content));
        } catch (const Refusal &refusal) {
            refused = true;
            CHECK_EQ(static_cast<int32_t>(error_code(refusal.reason)), CODE_MALFORMED);
            CHECK_EQ(std::string(refusal_detail_text(refusal.detail)), "duplicate_id");
        }
        CHECK(refused);
        CHECK_EQ(serialize(document.get()), before);
    }
}

TEST_CASE("the names of the encrypted elements") {
    struct NameCase {
        const char *name;
        const char *xml;
        bool encrypted;
    };
    const std::vector<NameCase> cases = {
        {"EncryptedAssertion",
         R"XML(<EncryptedAssertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion"/>)XML", true},
        {"EncryptedID", R"XML(<EncryptedID xmlns="urn:oasis:names:tc:SAML:2.0:assertion"/>)XML",
         true},
        {"EncryptedAttribute",
         R"XML(<EncryptedAttribute xmlns="urn:oasis:names:tc:SAML:2.0:assertion"/>)XML", true},
        {"NewEncryptedID",
         R"XML(<NewEncryptedID xmlns="urn:oasis:names:tc:SAML:2.0:protocol"/>)XML", true},
        {"EncryptedAssertion of the protocol namespace",
         R"XML(<EncryptedAssertion xmlns="urn:oasis:names:tc:SAML:2.0:protocol"/>)XML", false},
        {"NewEncryptedID of the assertion namespace",
         R"XML(<NewEncryptedID xmlns="urn:oasis:names:tc:SAML:2.0:assertion"/>)XML", false},
        {"no namespace", "<EncryptedAssertion/>", false},
        {"a plain assertion", R"XML(<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion"/>)XML",
         false},
    };
    for (const NameCase &row : cases) {
        INFO("case: " << std::string(row.name));
        xml::Doc document = parse_test_xml(row.xml);
        CHECK_EQ(is_encrypted_element(xml::root_of(document.get())), row.encrypted);
    }
}

TEST_CASE("decryption with each permitted algorithm") {
    const DecryptionTestKeys &test_keys = decryption_test_keys();
    const DecryptionKeys keys = decryption_keys_of({&test_keys.rsa_2048});
    struct DataCase {
        const char *name;
        EncryptionMethod method;
        // True if the algorithm protects the integrity of the data.
        bool integrity;
    };
    const std::vector<DataCase> data_cases = {
        {"AES-128-GCM", EncryptionMethod::AES128_GCM, true},
        {"AES-192-GCM", EncryptionMethod::AES192_GCM, true},
        {"AES-256-GCM", EncryptionMethod::AES256_GCM, true},
        {"AES-128-CBC", EncryptionMethod::AES128_CBC, false},
        {"AES-192-CBC", EncryptionMethod::AES192_CBC, false},
        {"AES-256-CBC", EncryptionMethod::AES256_CBC, false},
        {"3DES-CBC", EncryptionMethod::TRIPLE_DES_CBC, false},
    };
    CHECK_EQ(data_cases.size(), ALL_ENCRYPTION_METHODS.size());
    for (const DataCase &row : data_cases) {
        SUBCASE(row.name) {
            const std::string message =
                encrypt_template(TEMPLATE_RSA_OAEP, test_keys.rsa_2048, ASSERTION,
                                 {set_algorithm(DATA + "/xenc:EncryptionMethod",
                                                std::string(encryption_method_uri(row.method)))});
            const DecryptionRun covered = run_decryption(message, keys);
            expect_decrypted(covered);
            CHECK_EQ(covered.key_operations, 1);
            CHECK_EQ(covered.counts.elements, 2);

            // With no verified signature around it, data with no integrity is not
            // decrypted, and the private key is not used.
            const DecryptionRun unauthenticated =
                run_decryption(message, keys, profiles::WEB_SSO, true);
            CHECK_EQ(unauthenticated.decrypted, row.integrity);
            CHECK_EQ(unauthenticated.key_operations, row.integrity ? 1 : 0);
            CHECK_EQ(unauthenticated.after == unauthenticated.before, !row.integrity);
        }
    }
    SUBCASE("RSA PKCS #1 v1.5") {
        expect_decrypted(run_decryption(
            encrypt_template(TEMPLATE_RSA_OAEP, test_keys.rsa_2048, ASSERTION,
                             {set_algorithm(KEY + "/xenc:EncryptionMethod",
                                            "http://www.w3.org/2001/04/xmlenc#rsa-1_5")}),
            keys));
    }
    SUBCASE("unauthenticated data with no algorithm uses no private key") {
        const std::string message =
            mutate_test_xml(encrypt_template(TEMPLATE_RSA_OAEP, test_keys.rsa_2048, ASSERTION),
                            {remove_element(DATA + "/xenc:EncryptionMethod")});
        const DecryptionRun run = run_decryption(message, keys, profiles::WEB_SSO, true);
        CHECK_FALSE(run.decrypted);
        CHECK_EQ(run.key_operations, 0);
    }
}

TEST_CASE("decryption of each encrypted element gives only its own element") {
    const DecryptionTestKeys &test_keys = decryption_test_keys();
    const DecryptionKeys keys = decryption_keys_of({&test_keys.rsa_2048});
    struct ElementCase {
        const char *name;
        // The children of the root, with the encrypted data in the first one.
        const char *open;
        const char *close;
        const char *content;
        const char *result;
    };
    const std::vector<ElementCase> cases = {
        {"EncryptedID", "<saml:EncryptedID>", "</saml:EncryptedID>",
         "<saml:NameID>user</saml:NameID>", "//saml:EncryptedID/saml:NameID"},
        {"EncryptedAttribute", "<saml:EncryptedAttribute>", "</saml:EncryptedAttribute>",
         "<saml:Attribute Name=\"a\"/>", "//saml:EncryptedAttribute/saml:Attribute"},
        {"NewEncryptedID", "<samlp:NewEncryptedID>", "</samlp:NewEncryptedID>",
         "<samlp:NewID>user</samlp:NewID>", "//samlp:NewEncryptedID/samlp:NewID"},
    };
    for (const ElementCase &row : cases) {
        SUBCASE(row.name) {
            // The template with a different element around the encrypted data.
            std::string message = TEMPLATE_RSA_OAEP;
            const std::string open = "<saml:EncryptedAssertion>";
            const std::string close = "</saml:EncryptedAssertion>";
            message.replace(message.find(open), open.size(), row.open);
            message.replace(message.find(close), close.size(), row.close);

            const DecryptionRun own =
                run_decryption(encrypt_template(message, test_keys.rsa_2048, row.content), keys);
            CHECK(own.decrypted);
            CHECK(xml_has_element(own.after, {row.result}));

            const DecryptionRun other =
                run_decryption(encrypt_template(message, test_keys.rsa_2048, ASSERTION), keys);
            CHECK_FALSE(other.decrypted);
            CHECK_EQ(other.after, other.before);
        }
    }
}

TEST_CASE("decrypted data that breaks a rule stays encrypted") {
    const DecryptionTestKeys &test_keys = decryption_test_keys();
    const DecryptionKeys keys = decryption_keys_of({&test_keys.rsa_2048});
    struct ContentCase {
        const char *name;
        std::string content;
    };
    std::string deep = "<saml:Issuer/>";
    std::string wide;
    for (int number = 0; number < 100; number++) {
        deep = "<saml:Advice>" + deep + "</saml:Advice>";
    }
    for (int number = 0; number < 10001; number++) {
        wide += "<a/>";
    }
    const std::vector<ContentCase> cases = {
        {"no data", ""},
        {"text", "not XML"},
        {"a cut element", "<saml:Assertion ID=\"_a1\">"},
        {"two elements", ASSERTION + "<saml:Assertion ID=\"_a2\"/>"},
        {"a different element", "<saml:NameID>user</saml:NameID>"},
        {"an assertion with no namespace", "<Assertion ID=\"_a1\"/>"},
        {"an assertion of a different namespace", "<x:Assertion xmlns:x=\"urn:x\" ID=\"_a1\"/>"},
        {"a prefix with no declaration", "<saml:Assertion ID=\"_a1\"><x:a/></saml:Assertion>"},
        {"a prefix with no declaration before a warning of the parser",
         "<saml:Assertion ID=\"_a1\"><x:a/><a xml:space=\"other\"/></saml:Assertion>"},
        {"an ID that is in the document", "<saml:Assertion ID=\"_r1\"/>"},
        {"one ID on two elements",
         "<saml:Assertion ID=\"_a1\"><saml:Assertion ID=\"_a1\"/></saml:Assertion>"},
        {"too many levels", "<saml:Assertion ID=\"_a1\">" + deep + "</saml:Assertion>"},
        {"too many elements", "<saml:Assertion ID=\"_a1\">" + wide + "</saml:Assertion>"},
    };
    for (const ContentCase &row : cases) {
        for (bool unauthenticated : {false, true}) {
            INFO("case: " << std::string(row.name) << ", unauthenticated: " << unauthenticated);
            // Each cause has the same answer and the same count as a wrong key.
            const DecryptionRun run =
                run_decryption(encrypt_template(TEMPLATE_RSA_OAEP, test_keys.rsa_2048, row.content),
                               keys, profiles::WEB_SSO, unauthenticated);
            CHECK_FALSE(run.decrypted);
            CHECK_EQ(run.key_operations, 1);
            CHECK_EQ(run.after, run.before);
        }
    }
    SUBCASE("changed GCM data") {
        const std::string message =
            mutate_test_xml(encrypt_template(TEMPLATE_RSA_OAEP, test_keys.rsa_2048, ASSERTION),
                            {{
                                .action = XmlMutation::Action::SET_TEXT,
                                .xpath = {DATA + "/xenc:CipherData/xenc:CipherValue"},
                                .value = std::string(80, 'A'),
                            }});
        const DecryptionRun run = run_decryption(message, keys);
        CHECK_FALSE(run.decrypted);
        CHECK_EQ(run.key_operations, 1);
        CHECK_EQ(run.after, run.before);
    }
}

TEST_CASE("permitted shapes of an encrypted element") {
    const DecryptionTestKeys &test_keys = decryption_test_keys();
    const DecryptionKeys keys = decryption_keys_of({&test_keys.rsa_2048});
    SUBCASE("the key is beside the data") {
        const DecryptionRun run = run_decryption(
            encrypt_template(TEMPLATE_KEY_BESIDE_DATA, test_keys.rsa_2048, ASSERTION), keys);
        expect_decrypted(run);
        CHECK_EQ(run.key_operations, 1);
    }
    // The content of the ds:KeyInfo of an encrypted key does not select a key.
    const std::vector<ChangeCase> cases = {
        {"a key name in the encrypted key",
         append(KEY, "<ds:KeyInfo><ds:KeyName>attacker</ds:KeyName></ds:KeyInfo>")},
        {"a certificate in the encrypted key",
         append(KEY, "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>AAAA</ds:X509Certificate>"
                     "</ds:X509Data></ds:KeyInfo>")},
        {"an RSA key value in the encrypted key",
         append(KEY, "<ds:KeyInfo><ds:KeyValue><ds:RSAKeyValue><ds:Modulus>AAAA</ds:Modulus>"
                     "<ds:Exponent>AQAB</ds:Exponent></ds:RSAKeyValue></ds:KeyValue>"
                     "</ds:KeyInfo>")},
        {"a carried key name", append(KEY, "<xenc:CarriedKeyName>k</xenc:CarriedKeyName>")},
    };
    for (const ChangeCase &row : cases) {
        SUBCASE(row.name) {
            expect_decrypted(run_decryption(
                mutate_test_xml(encrypt_template(TEMPLATE_RSA_OAEP, test_keys.rsa_2048, ASSERTION),
                                {row.mutation}),
                keys));
        }
    }
}

TEST_CASE("refused shapes of an encrypted element") {
    const DecryptionTestKeys &test_keys = decryption_test_keys();
    const DecryptionKeys keys = decryption_keys_of({&test_keys.rsa_2048});
    const std::string data_method = DATA + "/xenc:EncryptionMethod";
    const std::string key_method = KEY + "/xenc:EncryptionMethod";
    const std::string wrapper = "//saml:EncryptedAssertion";
    const std::vector<ChangeCase> cases = {
        {"no encrypted data", remove_element(DATA)},
        {"a plain assertion beside the data", append(wrapper, "<saml:Assertion ID=\"_p1\"/>")},
        {"a signature beside the data", append(wrapper, "<ds:Signature/>")},
        {"no encrypted key", remove_element(KEY)},
        {"an element that is not in the list", append(DATA, "<xenc:EncryptionProperties/>")},
        {"a cipher reference in the place of the value",
         replace_children(DATA + "/xenc:CipherData", "<xenc:CipherReference URI=\"#_r1\"/>")},
        {"a cipher reference in the encrypted key",
         replace_children(KEY + "/xenc:CipherData", "<xenc:CipherReference URI=\"#_r1\"/>")},
        {"a data algorithm that is not known", set_algorithm(data_method, "urn:unknown")},
        {"a key algorithm for the data",
         set_algorithm(data_method, "http://www.w3.org/2001/04/xmlenc#kw-aes128")},
        {"a key transport that is not known", set_algorithm(key_method, "urn:unknown")},
        {"a key transport with no algorithm",
         {
             .action = XmlMutation::Action::REMOVE_ATTRIBUTE,
             .xpath = {key_method},
             .name = "Algorithm",
         }},
        {"3DES key wrapping",
         set_algorithm(key_method, "http://www.w3.org/2001/04/xmlenc#kw-tripledes")},
        {"a key wrapping with no key agreement",
         set_algorithm(key_method, "http://www.w3.org/2001/04/xmlenc#kw-aes128")},
        {"no algorithm element in the encrypted key", remove_element(key_method)},
        {"two algorithm elements in the encrypted key", duplicate(key_method)},
        {"an MGF in the legacy key transport",
         append(key_method,
                "<xenc11:MGF Algorithm=\"http://www.w3.org/2009/xmlenc11#mgf1sha1\"/>")},
        {"an OAEP label in the data algorithm",
         append(data_method, "<xenc:OAEPparams>AAAA</xenc:OAEPparams>")},
        {"a digest in the data algorithm",
         append(data_method, "<ds:DigestMethod "
                             "Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>")},
        {"an MGF in the data algorithm",
         append(data_method,
                "<xenc11:MGF Algorithm=\"http://www.w3.org/2009/xmlenc11#mgf1sha256\"/>")},
        {"two key information elements", duplicate(DATA + "/ds:KeyInfo")},
        {"a key name in the key information of the data",
         append(DATA + "/ds:KeyInfo", "<ds:KeyName>main</ds:KeyName>")},
    };
    for (const ChangeCase &row : cases) {
        SUBCASE(row.name) {
            expect_refused_before_key(
                mutate_test_xml(encrypt_template(TEMPLATE_RSA_OAEP, test_keys.rsa_2048, ASSERTION),
                                {row.mutation}),
                keys);
        }
    }
    SUBCASE("two encrypted data") {
        expect_refused_before_key(
            mutate_test_xml(encrypt_template(TEMPLATE_RSA_OAEP, test_keys.rsa_2048, ASSERTION),
                            {
                                {
                                    .action = XmlMutation::Action::REMOVE_ATTRIBUTE,
                                    .xpath = {DATA},
                                    .name = "Id",
                                },
                                duplicate(DATA),
                            }),
            keys);
    }
    SUBCASE("a parameter of RSA PKCS #1 v1.5") {
        expect_refused_before_key(
            mutate_test_xml(
                encrypt_template(
                    TEMPLATE_RSA_OAEP, test_keys.rsa_2048, ASSERTION,
                    {set_algorithm(key_method, "http://www.w3.org/2001/04/xmlenc#rsa-1_5")}),
                {append(key_method, "<xenc:OAEPparams>AAAA</xenc:OAEPparams>")}),
            keys);
    }
}

TEST_CASE("references of an encrypted element") {
    const DecryptionTestKeys &test_keys = decryption_test_keys();
    const DecryptionKeys keys = decryption_keys_of({&test_keys.rsa_2048});
    const std::string retrieval = "//ds:RetrievalMethod";
    const std::string data_reference = "//xenc:DataReference";
    const std::vector<ChangeCase> cases = {
        {"a retrieval method to a file", set_attribute(retrieval, "URI", "file:///etc/passwd")},
        {"a retrieval method to a URL", set_attribute(retrieval, "URI", "https://example.org/k")},
        {"a retrieval method to the whole document", set_attribute(retrieval, "URI", "")},
        {"a retrieval method with no ID", set_attribute(retrieval, "URI", "#")},
        {"a retrieval method with an XPointer",
         set_attribute(retrieval, "URI", "#xpointer(id('_key'))")},
        {"a retrieval method to an element outside the encrypted element",
         set_attribute(retrieval, "URI", "#_r1")},
        {"a retrieval method to the data", set_attribute(retrieval, "URI", "#_data")},
        {"a retrieval method with transforms", append(retrieval, "<ds:Transforms/>")},
        {"a retrieval method with a permitted child",
         append(retrieval, "<ds:KeyName>main</ds:KeyName>")},
        {"two retrieval methods", duplicate(retrieval)},
        {"a data reference to the key", set_attribute(data_reference, "URI", "#_key")},
        {"a data reference to an unknown ID", set_attribute(data_reference, "URI", "#_other")},
        {"a key reference to the data",
         append("//xenc:ReferenceList", "<xenc:KeyReference URI=\"#_data\"/>")},
    };
    for (const ChangeCase &row : cases) {
        SUBCASE(row.name) {
            expect_refused_before_key(
                mutate_test_xml(
                    encrypt_template(TEMPLATE_KEY_BESIDE_DATA, test_keys.rsa_2048, ASSERTION),
                    {row.mutation}),
                keys);
        }
    }
    SUBCASE("a key reference to the key") {
        expect_decrypted(run_decryption(
            mutate_test_xml(
                encrypt_template(TEMPLATE_KEY_BESIDE_DATA, test_keys.rsa_2048, ASSERTION),
                {append("//xenc:ReferenceList", "<xenc:KeyReference URI=\"#_key\"/>")}),
            keys));
    }
}

TEST_CASE("the parameters of the rsa-oaep-mgf1p key transport") {
    const DecryptionTestKeys &test_keys = decryption_test_keys();
    const DecryptionKeys keys = decryption_keys_of({&test_keys.rsa_2048});
    const std::string key_method = KEY + "/xenc:EncryptionMethod";
    const std::string digest = key_method + "/ds:DigestMethod";
    const std::string label = "<xenc:OAEPparams>9lWu3Q==</xenc:OAEPparams>";
    const std::string mgf = "<xenc11:MGF Algorithm=\"http://www.w3.org/2009/xmlenc11#mgf1sha1\"/>";
    const auto digest_element = [](const std::string &uri) {
        return "<ds:DigestMethod Algorithm=\"" + uri + "\"/>";
    };
    const std::string sha1 = digest_element(std::string(digest_method_uri(DigestMethod::SHA1)));
    const std::string sha256 = digest_element(std::string(digest_method_uri(DigestMethod::SHA256)));

    for (DigestMethod method : ALL_DIGEST_METHODS) {
        const std::string uri(digest_method_uri(method));
        SUBCASE(uri.c_str()) {
            const std::string message =
                encrypt_template(TEMPLATE_RSA_OAEP, test_keys.rsa_2048, ASSERTION,
                                 {append(key_method, digest_element(uri))});
            for (profiles::Profile profile : {profiles::WEB_SSO, profiles::SAML2INT}) {
                const DecryptionRun run = run_decryption(message, keys, profile);
                expect_decrypted(run);
                CHECK_EQ(run.key_operations, 1);
            }
            expect_refused_before_key(message, keys, profiles::EIDAS);
        }
    }
    struct PermittedCase {
        const char *name;
        std::string children;
    };
    const std::vector<PermittedCase> permitted = {
        {"a label", label},
        {"a label before the digest", label + sha1},
        {"a label after the digest", sha256 + label},
    };
    for (const PermittedCase &row : permitted) {
        SUBCASE(row.name) {
            expect_decrypted(
                run_decryption(encrypt_template(TEMPLATE_RSA_OAEP, test_keys.rsa_2048, ASSERTION,
                                                {append(key_method, row.children)}),
                               keys));
        }
    }
    SUBCASE("SHA-1 named after the encryption is the default digest") {
        expect_decrypted(run_decryption(
            mutate_test_xml(encrypt_template(TEMPLATE_RSA_OAEP, test_keys.rsa_2048, ASSERTION),
                            {append(key_method, sha1)}),
            keys));
    }
    SUBCASE("a digest that is not the one of the encryption") {
        // The form is permitted, so the key is tried.
        const DecryptionRun run = run_decryption(
            mutate_test_xml(encrypt_template(TEMPLATE_RSA_OAEP, test_keys.rsa_2048, ASSERTION),
                            {append(key_method, sha256)}),
            keys);
        CHECK_FALSE(run.decrypted);
        CHECK_EQ(run.key_operations, 1);
        CHECK_EQ(run.after, run.before);
    }
    const std::vector<ChangeCase> refused = {
        {"two digests", duplicate(digest)},
        {"two labels", append(key_method, label + label)},
        {"a digest with a child", append(digest, "<ds:KeyName>a</ds:KeyName>")},
        {"a label with a child",
         append(key_method, "<xenc:OAEPparams><ds:KeyName>a</ds:KeyName></xenc:OAEPparams>")},
        {"a digest that is not known", set_algorithm(digest, "urn:unknown")},
        {"MD5", set_algorithm(digest, "http://www.w3.org/2001/04/xmldsig-more#md5")},
        {"a digest with no algorithm",
         {
             .action = XmlMutation::Action::REMOVE_ATTRIBUTE,
             .xpath = {digest},
             .name = "Algorithm",
         }},
        {"a digest and an MGF", append(key_method, mgf)},
        {"a key size", append(key_method, "<xenc:KeySize>128</xenc:KeySize>")},
    };
    for (const ChangeCase &row : refused) {
        SUBCASE(row.name) {
            expect_refused_before_key(
                mutate_test_xml(encrypt_template(TEMPLATE_RSA_OAEP, test_keys.rsa_2048, ASSERTION,
                                                 {append(key_method, sha1)}),
                                {row.mutation}),
                keys);
        }
    }
}

TEST_CASE("the xmlenc11 RSA-OAEP key transport") {
    const DecryptionTestKeys &test_keys = decryption_test_keys();
    const DecryptionKeys keys = decryption_keys_of({&test_keys.rsa_3072});
    const std::string data_method = DATA + "/xenc:EncryptionMethod";
    const std::string key_method = KEY + "/xenc:EncryptionMethod";
    const std::string digest = key_method + "/ds:DigestMethod";
    const std::string mgf = key_method + "/xenc11:MGF";
    struct HashCase {
        const char *name;
        DigestMethod digest;
        MGFMethod mgf;
    };
    const std::vector<HashCase> hashes = {
        {"SHA-256", DigestMethod::SHA256, MGFMethod::SHA256},
        {"SHA-384", DigestMethod::SHA384, MGFMethod::SHA384},
        {"SHA-512", DigestMethod::SHA512, MGFMethod::SHA512},
    };
    for (const HashCase &row : hashes) {
        SUBCASE(row.name) {
            const DecryptionRun run = run_decryption(
                encrypt_template(TEMPLATE_RSA_OAEP_SHA256, test_keys.rsa_3072, ASSERTION,
                                 {set_algorithm(digest, std::string(digest_method_uri(row.digest))),
                                  set_algorithm(mgf, std::string(mgf_method_uri(row.mgf)))}),
                keys, profiles::EIDAS);
            expect_decrypted(run);
            CHECK_EQ(run.key_operations, 1);
        }
    }
    const std::vector<ChangeCase> cases = {
        {"no digest", remove_element(digest)},
        {"no MGF", remove_element(mgf)},
        {"a third parameter", append(key_method, "<xenc:OAEPparams>AAAA</xenc:OAEPparams>")},
        {"a digest with a child", append(digest, "<ds:KeyName>a</ds:KeyName>")},
        {"an MGF that is not known", set_algorithm(mgf, "urn:unknown")},
        {"a digest and an MGF that do not agree",
         set_algorithm(mgf, std::string(mgf_method_uri(MGFMethod::SHA384)))},
        {"AES-192-GCM content", set_algorithm(data_method, std::string(encryption_method_uri(
                                                               EncryptionMethod::AES192_GCM)))},
        {"AES-CBC content", set_algorithm(data_method, std::string(encryption_method_uri(
                                                           EncryptionMethod::AES256_CBC)))},
        {"content with no algorithm", remove_element(data_method)},
    };
    for (const ChangeCase &row : cases) {
        SUBCASE(row.name) {
            expect_refused_before_key(
                mutate_test_xml(
                    encrypt_template(TEMPLATE_RSA_OAEP_SHA256, test_keys.rsa_3072, ASSERTION),
                    {row.mutation}),
                keys);
        }
    }
    const std::vector<HashCase> weak_hashes = {
        {"SHA-1", DigestMethod::SHA1, MGFMethod::SHA1},
        {"SHA-224", DigestMethod::SHA224, MGFMethod::SHA224},
    };
    for (const HashCase &row : weak_hashes) {
        SUBCASE(row.name) {
            // The message is correct for this hash: only the rule refuses it.
            expect_refused_before_key(
                encrypt_template(TEMPLATE_RSA_OAEP_SHA256, test_keys.rsa_3072, ASSERTION,
                                 {set_algorithm(digest, std::string(digest_method_uri(row.digest))),
                                  set_algorithm(mgf, std::string(mgf_method_uri(row.mgf)))}),
                keys);
        }
    }
    SUBCASE("a key of 2048 bits is not tried") {
        const std::string small =
            encrypt_template(TEMPLATE_RSA_OAEP_SHA256, test_keys.rsa_2048, ASSERTION);
        expect_refused_before_key(small, decryption_keys_of({&test_keys.rsa_2048}));

        // It does not count, also where each key counts before the first try.
        const DecryptionKeys both = decryption_keys_of({&test_keys.rsa_2048, &test_keys.rsa_3072});
        const std::string large =
            encrypt_template(TEMPLATE_RSA_OAEP_SHA256, test_keys.rsa_3072, ASSERTION);
        for (bool unauthenticated : {false, true}) {
            INFO("unauthenticated: " << unauthenticated);
            const DecryptionRun run =
                run_decryption(large, both, profiles::WEB_SSO, unauthenticated);
            expect_decrypted(run);
            CHECK_EQ(run.key_operations, 1);
            both.last_used = 0;
        }
    }
}

TEST_CASE("the ECDH-ES key agreement") {
    const DecryptionTestKeys &test_keys = decryption_test_keys();
    const std::string data_method = DATA + "/xenc:EncryptionMethod";
    const std::string key_method = KEY + "/xenc:EncryptionMethod";
    const std::string params = "//xenc11:ConcatKDFParams";
    const std::string originator = "//xenc:OriginatorKeyInfo";
    const std::string recipient = "//xenc:RecipientKeyInfo";
    const std::string curve = "//dsig11:NamedCurve";
    const std::string point = "//dsig11:PublicKey";
    const std::string wrap_256 = "http://www.w3.org/2001/04/xmlenc#kw-aes256";

    struct CurveCase {
        const char *name;
        const Pkey &key;
        const char *uri;
    };
    const std::vector<CurveCase> curves = {
        {"P-256", test_keys.p256, "urn:oid:1.2.840.10045.3.1.7"},
        {"P-384", test_keys.p384, "urn:oid:1.3.132.0.34"},
        {"P-521", test_keys.p521, "urn:oid:1.3.132.0.35"},
    };
    for (const CurveCase &row : curves) {
        SUBCASE(row.name) {
            const DecryptionRun run =
                run_decryption(encrypt_template(TEMPLATE_ECDH_ES, row.key, ASSERTION,
                                                {set_attribute(curve, "URI", row.uri)}),
                               decryption_keys_of({&row.key}), profiles::EIDAS);
            expect_decrypted(run);
            CHECK_EQ(run.key_operations, 1);
        }
    }

    const DecryptionKeys keys = decryption_keys_of({&test_keys.p256});
    SUBCASE("AES-256 key wrapping and content") {
        expect_decrypted(run_decryption(
            encrypt_template(TEMPLATE_ECDH_ES, test_keys.p256, ASSERTION,
                             {set_algorithm(key_method, wrap_256),
                              set_algorithm(data_method, std::string(encryption_method_uri(
                                                             EncryptionMethod::AES256_GCM)))}),
            keys));
    }
    SUBCASE("the second local key") {
        // The process names its own key in the agreement for each try.
        const DecryptionKeys two = decryption_keys_of({&test_keys.p384, &test_keys.p256});
        const DecryptionRun run =
            run_decryption(encrypt_template(TEMPLATE_ECDH_ES, test_keys.p256, ASSERTION), two);
        expect_decrypted(run);
        CHECK_EQ(run.key_operations, 2);
    }

    const std::vector<ChangeCase> permitted = {
        {"no recipient information",
         {.action = XmlMutation::Action::CLEAR_CHILDREN, .xpath = {recipient}}},
        {"a recipient certificate",
         replace_children(recipient, "<ds:X509Data><ds:X509Certificate>AAAA</ds:X509Certificate>"
                                     "</ds:X509Data>")},
        {"an originator key name", append(originator, "<ds:KeyName>key0</ds:KeyName>")},
    };
    for (const ChangeCase &row : permitted) {
        SUBCASE(row.name) {
            expect_decrypted(run_decryption(
                mutate_test_xml(encrypt_template(TEMPLATE_ECDH_ES, test_keys.p256, ASSERTION),
                                {row.mutation}),
                keys));
        }
    }

    const std::vector<ChangeCase> refused = {
        {"a different agreement",
         set_algorithm(AGREEMENT, "http://www.w3.org/2009/xmlenc11#dh-es")},
        {"a nonce", append(AGREEMENT, "<xenc:KA-Nonce>AAAA</xenc:KA-Nonce>")},
        {"an attribute of the agreement", set_attribute(AGREEMENT, "Id", "_x")},
        {"no key derivation", remove_element("//xenc11:KeyDerivationMethod")},
        {"a different key derivation",
         set_algorithm("//xenc11:KeyDerivationMethod", "http://www.w3.org/2009/xmlenc11#pbkdf2")},
        {"no derivation parameters", remove_element(params)},
        {"no derivation digest", remove_element(params + "/ds:DigestMethod")},
        {"a SHA-1 derivation digest",
         set_algorithm(params + "/ds:DigestMethod",
                       std::string(digest_method_uri(DigestMethod::SHA1)))},
        {"a derivation attribute that is not known", set_attribute(params, "Other", "00")},
        {"party information with half a byte", set_attribute(params, "PartyUInfo", "000")},
        {"party information that is not hexadecimal", set_attribute(params, "PartyUInfo", "0g")},
        {"party information of 65 bytes",
         set_attribute(params, "PartyUInfo", std::string(130, '0'))},
        {"no originator", remove_element(originator)},
        {"an originator with no key value", remove_element(originator + "/ds:KeyValue")},
        {"an originator with a certificate",
         append(originator, "<ds:X509Data><ds:X509Certificate>AAAA</ds:X509Certificate>"
                            "</ds:X509Data>")},
        {"an originator key name of 257 bytes",
         append(originator, "<ds:KeyName>" + std::string(257, 'k') + "</ds:KeyName>")},
        {"a curve that is not permitted", set_attribute(curve, "URI", "urn:oid:1.3.132.0.10")},
        {"a point of a different curve", set_attribute(curve, "URI", "urn:oid:1.3.132.0.34")},
        {"a point that is not base64",
         {.action = XmlMutation::Action::SET_TEXT, .xpath = {point}, .value = "!"}},
        {"a compressed point",
         {
             .action = XmlMutation::Action::SET_TEXT,
             .xpath = {point},
             .value = encode_base64("\x02" + std::string(64, 'x')),
         }},
        {"no recipient element", remove_element(recipient)},
        {"two recipient names", append(recipient, "<ds:KeyName>b</ds:KeyName>")},
        {"a recipient key value", replace_children(recipient, "<ds:KeyValue/>")},
        {"a recipient certificate that is not base64",
         replace_children(recipient, "<ds:X509Data><ds:X509Certificate>!</ds:X509Certificate>"
                                     "</ds:X509Data>")},
        {"a key name beside the agreement",
         append(KEY + "/ds:KeyInfo", "<ds:KeyName>key0</ds:KeyName>")},
        {"a parameter of the key wrapping", append(key_method, "<xenc:KeySize>128</xenc:KeySize>")},
        {"a wrapping key that is longer than the content key", set_algorithm(key_method, wrap_256)},
        {"AES-CBC content", set_algorithm(data_method, std::string(encryption_method_uri(
                                                           EncryptionMethod::AES128_CBC)))},
    };
    for (const ChangeCase &row : refused) {
        SUBCASE(row.name) {
            expect_refused_before_key(
                mutate_test_xml(encrypt_template(TEMPLATE_ECDH_ES, test_keys.p256, ASSERTION),
                                {row.mutation}),
                keys);
        }
    }
}

TEST_CASE("the encryption algorithms of each profile") {
    const DecryptionTestKeys &test_keys = decryption_test_keys();
    const DecryptionKeys keys = decryption_keys_of({&test_keys.rsa_3072, &test_keys.p256});
    const std::string gcm = encrypt_template(TEMPLATE_RSA_OAEP, test_keys.rsa_3072, ASSERTION);
    const std::string cbc = encrypt_template(
        TEMPLATE_RSA_OAEP, test_keys.rsa_3072, ASSERTION,
        {set_algorithm(DATA + "/xenc:EncryptionMethod",
                       std::string(encryption_method_uri(EncryptionMethod::AES128_CBC)))});
    const std::string pkcs1 =
        encrypt_template(TEMPLATE_RSA_OAEP, test_keys.rsa_3072, ASSERTION,
                         {set_algorithm(KEY + "/xenc:EncryptionMethod",
                                        "http://www.w3.org/2001/04/xmlenc#rsa-1_5")});
    const std::string oaep_sha256 =
        encrypt_template(TEMPLATE_RSA_OAEP_SHA256, test_keys.rsa_3072, ASSERTION);
    const std::string ecdh = encrypt_template(TEMPLATE_ECDH_ES, test_keys.p256, ASSERTION);
    struct ProfileCase {
        const char *name;
        const std::string &message;
        bool saml2int;
        bool eidas;
    };
    const std::vector<ProfileCase> cases = {
        {"RSA-OAEP-MGF1P with AES-GCM", gcm, true, false},
        {"RSA-OAEP-MGF1P with AES-CBC", cbc, false, false},
        {"RSA PKCS #1 v1.5 with AES-GCM", pkcs1, false, false},
        {"RSA-OAEP with SHA-256", oaep_sha256, true, true},
        {"ECDH-ES", ecdh, false, true},
    };
    for (const ProfileCase &row : cases) {
        SUBCASE(row.name) {
            expect_decrypted(run_decryption(row.message, keys, profiles::WEB_SSO));
            for (const auto &[profile, permitted] : {std::pair(profiles::SAML2INT, row.saml2int),
                                                     std::pair(profiles::EIDAS, row.eidas)}) {
                INFO("profile: " << std::string(profiles::name(profile)));
                if (permitted) {
                    expect_decrypted(run_decryption(row.message, keys, profile));
                } else {
                    expect_refused_before_key(row.message, keys, profile);
                }
            }
        }
    }
}

TEST_CASE("the keys that the process tries") {
    const DecryptionTestKeys &test_keys = decryption_test_keys();
    const DecryptionKeys keys =
        decryption_keys_of({&test_keys.rsa_2048, &test_keys.other_rsa_2048});
    const std::string first = encrypt_template(TEMPLATE_RSA_OAEP, test_keys.rsa_2048, ASSERTION);
    const std::string second =
        encrypt_template(TEMPLATE_RSA_OAEP, test_keys.other_rsa_2048, ASSERTION);

    SUBCASE("the key of the last element is tried first") {
        CHECK_EQ(run_decryption(first, keys).key_operations, 1);
        CHECK_EQ(keys.last_used, 0);
        const DecryptionRun run = run_decryption(second, keys);
        expect_decrypted(run);
        CHECK_EQ(run.key_operations, 2);
        CHECK_EQ(keys.last_used, 1);
        CHECK_EQ(run_decryption(second, keys).key_operations, 1);
        // The search starts with the last key and goes on with the first.
        const DecryptionRun wrapped = run_decryption(first, keys);
        expect_decrypted(wrapped);
        CHECK_EQ(wrapped.key_operations, 2);
        CHECK_EQ(keys.last_used, 0);
    }
    SUBCASE("a key of a different recipient") {
        const DecryptionRun run = run_decryption(
            encrypt_template(TEMPLATE_RSA_OAEP, test_keys.rsa_3072, ASSERTION), keys);
        CHECK_FALSE(run.decrypted);
        CHECK_EQ(run.key_operations, 2);
        CHECK_EQ(run.after, run.before);
        CHECK_EQ(keys.last_used, 0);
    }
    SUBCASE("no local key") {
        const DecryptionRun run = run_decryption(first, decryption_keys_of({}));
        CHECK_FALSE(run.decrypted);
        CHECK_EQ(run.key_operations, 0);
        CHECK_EQ(run.after, run.before);
    }
    SUBCASE("unauthenticated data counts each key before the first try") {
        // The count is the same for data that the first key decrypts, that the second key
        // decrypts and that no key decrypts.
        for (const Pkey *recipient :
             {&test_keys.rsa_2048, &test_keys.other_rsa_2048, &test_keys.rsa_3072}) {
            const DecryptionRun run =
                run_decryption(encrypt_template(TEMPLATE_RSA_OAEP, *recipient, ASSERTION), keys,
                               profiles::WEB_SSO, true);
            CHECK_EQ(run.decrypted, recipient != &test_keys.rsa_3072);
            CHECK_EQ(run.key_operations, 2);
        }
    }
}

TEST_CASE("the limits of the encrypted keys and the private key operations") {
    const DecryptionTestKeys &test_keys = decryption_test_keys();
    const DecryptionKeys keys =
        decryption_keys_of({&test_keys.rsa_2048, &test_keys.other_rsa_2048});
    const std::string message = encrypt_template(TEMPLATE_RSA_OAEP, test_keys.rsa_2048, ASSERTION);

    SUBCASE("the number of encrypted keys") {
        std::vector<XmlMutation> copies;
        for (int64_t number = 1; number < MAX_ENCRYPTED_KEYS; number++) {
            copies.push_back(duplicate("(" + KEY + ")[1]"));
        }
        const DecryptionRun run = run_decryption(mutate_test_xml(message, copies), keys);
        expect_decrypted(run);
        CHECK_EQ(run.key_operations, MAX_ENCRYPTED_KEYS);
        copies.push_back(duplicate("(" + KEY + ")[1]"));
        expect_refused_before_key(mutate_test_xml(message, copies), keys);
    }

    // True if the decryption is refused because of the private key operations, with
    // `used` operations before it.
    auto over_limit = [&](int64_t used, bool unauthenticated) {
        try {
            (void)run_decryption(message, keys, profiles::WEB_SSO, unauthenticated, used);
        } catch (const Refusal &refusal) {
            CHECK_EQ(static_cast<int32_t>(error_code(refusal.reason)), CODE_LIMIT);
            CHECK_EQ(std::string(refusal_detail_text(refusal.detail)), "key_operations");
            return true;
        }
        return false;
    };
    SUBCASE("the last operation for data under a signature") {
        CHECK_FALSE(over_limit(MAX_KEY_OPERATIONS - 1, false));
        CHECK(over_limit(MAX_KEY_OPERATIONS, false));
    }
    SUBCASE("the last operations for unauthenticated data") {
        // The first key decrypts the data, and the second key counts also.
        CHECK_FALSE(over_limit(MAX_KEY_OPERATIONS - 2, true));
        CHECK(over_limit(MAX_KEY_OPERATIONS - 1, true));
    }
}
