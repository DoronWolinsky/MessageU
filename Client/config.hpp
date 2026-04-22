/**
 * config.hpp
 * Declarations for reading and writing the client files:
 * me.info and server.info.
 * Doron Wolinsky
 * March 2026
 */

#ifndef CONFIG_HPP
#define CONFIG_HPP

#include <string>
#include <array>
#include <vector>
#include <cstdint>
#include <fstream>
#include <stdexcept>
#include "crypto.hpp"
#include "utils.hpp"
#include "protocol.hpp"

 // Data stored in me.info
struct MeInfo {
    std::string name;
    std::array<uint8_t, UUID_BYTES_SIZE> uuid;
    std::string private_key_base64;
};

// Server address and port loaded from server.info
struct ServerInfo {
    uint16_t port;
    std::string host;
};

// Check if file can be opened
bool file_exists(const std::string& filename);

// Create me.info after successful registration
MeInfo create_me_info(const std::string& path, const std::string& name,
    const ClientId& uuid, const std::string& private_key_base64);

// Load me.info and validate its format
MeInfo load_me_info(const std::string& path);

// Load server address and port from server.info
ServerInfo load_server_info(const std::string& path);

// Read all lines from text file stream
std::vector<std::string> read_all_lines(std::istream& in);

#endif // CONFIG_HPP