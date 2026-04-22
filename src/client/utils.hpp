/**
 * utils.hpp
 * Helper functions.
 * Includes UUID conversion helpers and string utilities.
 * Doron Wolinsky
 * March 2026
 */

#ifndef UTILS_HPP
#define UTILS_HPP

#include <string>
#include <array>
#include <cstdint>
#include <cstddef>
#include <stdexcept>
#include <cstring>

#define UUID_STRING_LENGTH 32
#define UUID_BYTES_LENGTH 16
#define HEX_CHARS "0123456789abcdef"

 // Remove '\r' from end of line (used when reading files)
std::string trim_cr(std::string s);

// Check if character is a valid hex digit
bool is_hex_char(char c);

// Convert hex character to value (0-15)
uint8_t hex_val(char c);

// Convert 32-hex string to 16 UUID bytes
std::array<uint8_t, 16> hex_32_to_uuid_bytes(const std::string& s);

// Convert UUID bytes to 32-hex string
std::string uuid_bytes_to_hex(const std::array<uint8_t, UUID_BYTES_LENGTH>& bytes);

#endif