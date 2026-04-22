/**
 * utils.cpp
 * Small helper functions.
 * UUID conversion and text cleanup.
 * Doron Wolinsky
 * March 2026
 */

#include "utils.hpp"

std::string trim_cr(std::string s) {
    if (!s.empty() && s[s.length() - 1] == '\r')
        s.pop_back();
    return s;
}

bool is_hex_char(char c) {
    return (c >= '0' && c <= '9') ||
        (c >= 'a' && c <= 'f') ||
        (c >= 'A' && c <= 'F');
}

uint8_t hex_val(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return 0;
}

std::array<uint8_t, 16> hex_32_to_uuid_bytes(const std::string& s) {
    if (s.length() != UUID_STRING_LENGTH)
        throw std::invalid_argument("Invalid UUID string length");

    std::array<uint8_t, 16> uuid{};
    for (size_t i = 0; i < UUID_STRING_LENGTH; i += 2) {
        if (!is_hex_char(s[i]) || !is_hex_char(s[i + 1]))
            throw std::invalid_argument("Invalid UUID string format");

        uuid[i / 2] = static_cast<uint8_t>((hex_val(s[i]) << 4) | hex_val(s[i + 1]));
    }
    return uuid;
}

std::string uuid_bytes_to_hex(const std::array<uint8_t, UUID_BYTES_LENGTH>& uuid_bytes) {
    std::string uuid_hex;
    uuid_hex.reserve(uuid_bytes.size() * 2);

    for (size_t i = 0; i < uuid_bytes.size(); i++) {
        uuid_hex += HEX_CHARS[(uuid_bytes[i] >> 4) & 0xF];
        uuid_hex += HEX_CHARS[uuid_bytes[i] & 0xF];
    }

    return uuid_hex;
}