// The information for a user interface, the discovery hints and eIDAS: their read and write
// functions (descriptor_parts.hpp).
#include "descriptor_parts.hpp"

#include <optional>

#include "../descriptor_forms.hpp"

namespace json {

// ---- The logos ----

static Pixels read_pixels(yyjson_val *value, const std::string &context) {
    return Pixels{.number = read_number(value, 1, 100000, context)};
}

static LogoUrl read_logo_url(yyjson_val *value, const std::string &context) {
    std::string text = read_string_of(value, 1, 65536, context);
    if (!is_logo_url(text)) {
        throw wrong_form(context, text, "an http or https URL, or a data URL of an image");
    }
    return LogoUrl{.text = text};
}

static Logo read_logo(yyjson_val *value, const std::string &context) {
    Logo logo;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "url") {
            logo.url = read_logo_url(member, member_context(context, name));
        } else if (name == "width_pixels") {
            logo.width_pixels = read_pixels(member, member_context(context, name));
        } else if (name == "height_pixels") {
            logo.height_pixels = read_pixels(member, member_context(context, name));
        } else if (name == "lang") {
            logo.lang = read_lang(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "url", context);
    expect_member(value, "width_pixels", context);
    expect_member(value, "height_pixels", context);
    return logo;
}

static Logos read_logos(yyjson_val *value, const std::string &context) {
    Logos logos;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        logos.items.push_back(read_logo(items[index], item_context(context, index)));
    }
    expect_item_count(logos.items.size(), Logos::min_items, Logos::max_items, context);
    return logos;
}

static yyjson_mut_val *logos_value(yyjson_mut_doc *doc, const Logos &logos) {
    yyjson_mut_val *list = yyjson_mut_arr(doc);
    for (const Logo &logo : logos.items) {
        yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, list);
        put_text(doc, object, "url", logo.url.text);
        put_integer(doc, object, "width_pixels", logo.width_pixels.number);
        put_integer(doc, object, "height_pixels", logo.height_pixels.number);
        if (logo.lang.has_value()) {
            put_text(doc, object, "lang", logo.lang.value().text);
        }
    }
    return list;
}

// ---- The keywords ----

static KeywordTexts read_keyword_texts(yyjson_val *value, const std::string &context) {
    KeywordTexts words;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        const std::string inner = item_context(context, index);
        std::string text = read_string_of(items[index], 1, 256, inner);
        if (!is_keyword(text)) {
            throw wrong_form(inner, text, "a keyword");
        }
        words.items.push_back(Keyword{.text = text});
    }
    expect_item_count(words.items.size(), KeywordTexts::min_items, KeywordTexts::max_items,
                      context);
    return words;
}

static Keywords read_keywords(yyjson_val *value, const std::string &context) {
    Keywords keywords;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "lang") {
            keywords.lang = read_lang(member, member_context(context, name));
        } else if (name == "words") {
            keywords.words = read_keyword_texts(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "lang", context);
    expect_member(value, "words", context);
    return keywords;
}

static KeywordLists read_keyword_lists(yyjson_val *value, const std::string &context) {
    KeywordLists lists;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        lists.items.push_back(read_keywords(items[index], item_context(context, index)));
    }
    expect_item_count(lists.items.size(), KeywordLists::min_items, KeywordLists::max_items,
                      context);
    return lists;
}

static yyjson_mut_val *keyword_lists_value(yyjson_mut_doc *doc, const KeywordLists &lists) {
    yyjson_mut_val *list = yyjson_mut_arr(doc);
    for (const Keywords &keywords : lists.items) {
        yyjson_mut_val *words = yyjson_mut_arr(doc);
        for (const Keyword &word : keywords.words.items) {
            yyjson_mut_arr_append(words, text_value(doc, word.text));
        }
        yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, list);
        put_text(doc, object, "lang", keywords.lang.text);
        put_list(doc, object, "words", words);
    }
    return list;
}

// ---- mdui:UIInfo ----

UiInfo read_ui_info(yyjson_val *value, const std::string &context) {
    UiInfo ui_info;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "display_names") {
            ui_info.display_names = read_localized_texts(member, member_context(context, name));
        } else if (name == "descriptions") {
            ui_info.descriptions = read_localized_texts(member, member_context(context, name));
        } else if (name == "keywords") {
            ui_info.keywords = read_keyword_lists(member, member_context(context, name));
        } else if (name == "information_urls") {
            ui_info.information_urls = read_localized_urls(member, member_context(context, name));
        } else if (name == "privacy_statement_urls") {
            ui_info.privacy_statement_urls =
                read_localized_urls(member, member_context(context, name));
        } else if (name == "logos") {
            ui_info.logos = read_logos(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    return ui_info;
}

yyjson_mut_val *ui_info_value(yyjson_mut_doc *doc, const UiInfo &ui_info) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    if (ui_info.display_names.has_value()) {
        put_list(doc, object, "display_names",
                 localized_texts_value(doc, ui_info.display_names.value()));
    }
    if (ui_info.descriptions.has_value()) {
        put_list(doc, object, "descriptions",
                 localized_texts_value(doc, ui_info.descriptions.value()));
    }
    if (ui_info.keywords.has_value()) {
        put_list(doc, object, "keywords", keyword_lists_value(doc, ui_info.keywords.value()));
    }
    if (ui_info.information_urls.has_value()) {
        put_list(doc, object, "information_urls",
                 localized_urls_value(doc, ui_info.information_urls.value()));
    }
    if (ui_info.privacy_statement_urls.has_value()) {
        put_list(doc, object, "privacy_statement_urls",
                 localized_urls_value(doc, ui_info.privacy_statement_urls.value()));
    }
    if (ui_info.logos.has_value()) {
        put_list(doc, object, "logos", logos_value(doc, ui_info.logos.value()));
    }
    return object;
}

// ---- mdui:DiscoHints ----

static IpHints read_ip_hints(yyjson_val *value, const std::string &context) {
    IpHints hints;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        const std::string inner = item_context(context, index);
        std::string text = read_string_of(items[index], 1, 64, inner);
        if (!is_token(text)) {
            throw wrong_form(inner, text, "a text with no white space");
        }
        hints.items.push_back(IpHint{.text = text});
    }
    expect_item_count(hints.items.size(), IpHints::min_items, IpHints::max_items, context);
    return hints;
}

static DomainHints read_domain_hints(yyjson_val *value, const std::string &context) {
    DomainHints hints;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        const std::string inner = item_context(context, index);
        std::string text = read_string_of(items[index], 1, 255, inner);
        if (!is_token(text)) {
            throw wrong_form(inner, text, "a text with no white space");
        }
        hints.items.push_back(DomainHint{.text = text});
    }
    expect_item_count(hints.items.size(), DomainHints::min_items, DomainHints::max_items, context);
    return hints;
}

static GeolocationHints read_geolocation_hints(yyjson_val *value, const std::string &context) {
    GeolocationHints hints;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        const std::string inner = item_context(context, index);
        std::string text = read_string_of(items[index], 1, 255, inner);
        if (!is_uri(text)) {
            throw wrong_form(inner, text, "an absolute URI");
        }
        hints.items.push_back(GeolocationHint{.text = text});
    }
    expect_item_count(hints.items.size(), GeolocationHints::min_items, GeolocationHints::max_items,
                      context);
    return hints;
}

DiscoHints read_disco_hints(yyjson_val *value, const std::string &context) {
    DiscoHints hints;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "ip_hints") {
            hints.ip_hints = read_ip_hints(member, member_context(context, name));
        } else if (name == "domain_hints") {
            hints.domain_hints = read_domain_hints(member, member_context(context, name));
        } else if (name == "geolocation_hints") {
            hints.geolocation_hints = read_geolocation_hints(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    return hints;
}

yyjson_mut_val *disco_hints_value(yyjson_mut_doc *doc, const DiscoHints &hints) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    if (hints.ip_hints.has_value()) {
        yyjson_mut_val *list = yyjson_mut_arr(doc);
        for (const IpHint &hint : hints.ip_hints.value().items) {
            yyjson_mut_arr_append(list, text_value(doc, hint.text));
        }
        put_list(doc, object, "ip_hints", list);
    }
    if (hints.domain_hints.has_value()) {
        yyjson_mut_val *list = yyjson_mut_arr(doc);
        for (const DomainHint &hint : hints.domain_hints.value().items) {
            yyjson_mut_arr_append(list, text_value(doc, hint.text));
        }
        put_list(doc, object, "domain_hints", list);
    }
    if (hints.geolocation_hints.has_value()) {
        yyjson_mut_val *list = yyjson_mut_arr(doc);
        for (const GeolocationHint &hint : hints.geolocation_hints.value().items) {
            yyjson_mut_arr_append(list, text_value(doc, hint.text));
        }
        put_list(doc, object, "geolocation_hints", list);
    }
    return object;
}

// ---- eIDAS ----

// eidas:NodeCountry: two capital letters.
static NodeCountry read_node_country(yyjson_val *value, const std::string &context) {
    std::string text = read_string_of(value, 1, 2, context);
    if (!is_node_country(text)) {
        throw wrong_form(context, text, "an ISO 3166-1 alpha-2 code");
    }
    return NodeCountry{.text = text};
}

static SpType read_sp_type(yyjson_val *value, const std::string &context) {
    std::optional<SpType> type = sp_type_from_text(read_string(value, context));
    if (!type.has_value()) {
        throw not_a_word(context);
    }
    return type.value();
}

SpEidas read_sp_eidas(yyjson_val *value, const std::string &context) {
    SpEidas eidas;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "node_country") {
            eidas.node_country = read_node_country(member, member_context(context, name));
        } else if (name == "sp_type") {
            eidas.sp_type = read_sp_type(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    return eidas;
}

yyjson_mut_val *sp_eidas_value(yyjson_mut_doc *doc, const SpEidas &eidas) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    if (eidas.node_country.has_value()) {
        put_text(doc, object, "node_country", eidas.node_country.value().text);
    }
    if (eidas.sp_type.has_value()) {
        put_text(doc, object, "sp_type", sp_type_text(eidas.sp_type.value()));
    }
    return object;
}

IdpEidas read_idp_eidas(yyjson_val *value, const std::string &context) {
    IdpEidas eidas;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "node_country") {
            eidas.node_country = read_node_country(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "node_country", context);
    return eidas;
}

yyjson_mut_val *idp_eidas_value(yyjson_mut_doc *doc, const IdpEidas &eidas) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "node_country", eidas.node_country.text);
    return object;
}

} // namespace json
