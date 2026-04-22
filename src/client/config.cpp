/**
 * config.cpp
 * Implementation for reading and writing the client configuration files:
 * me.info and server.info.
 * Doron Wolinsky
 * March 2026
 */

#include "config.hpp"

std::vector<std::string> read_all_lines(std::istream& in) {
    std::vector<std::string> lines;
    std::string line;

    while (std::getline(in, line)) {
        line = trim_cr(line);
        lines.push_back(line);
    }

    return lines;
}

bool file_exists(const std::string& path) {
    std::ifstream file(path);
    return file.is_open();
}

MeInfo create_me_info(const std::string& path, const std::string& name,
    const ClientId& uuid, const std::string& private_key_base64) {

    if (name.empty())
        throw std::invalid_argument("Name must contain characters");

    if (name.find('\n') != std::string::npos)
        throw std::invalid_argument("Name cannot contain newline characters");

    MeInfo me;
    me.name = name;
    me.uuid = uuid;
    me.private_key_base64 = private_key_base64;

    std::ofstream file(path);
    if (!file.is_open())
        throw std::runtime_error("Failed to create me.info file");

    file << me.name << std::endl;
    file << uuid_bytes_to_hex(me.uuid) << std::endl;
    file << me.private_key_base64;

    return me;
}

MeInfo load_me_info(const std::string& path) {
    std::ifstream me_info_file(path);

    if (!me_info_file.is_open())
        throw std::runtime_error("Failed to open me.info file");

    auto lines = read_all_lines(me_info_file);

    if (lines.size() != 3 || lines[0].empty() || lines[1].empty() || lines[2].empty())
        throw std::invalid_argument("Invalid me.info file format");

    return MeInfo{ lines[0], hex_32_to_uuid_bytes(lines[1]), lines[2] };
}

ServerInfo load_server_info(const std::string& path) {
    std::ifstream server_info_file(path);

    if (!server_info_file.is_open())
        throw std::runtime_error("Failed to open server.info file");

    auto lines = read_all_lines(server_info_file);

    if (lines.size() != 1 || lines[0].empty())
        throw std::invalid_argument("Invalid server.info format");

    const std::string& line = lines[0];
    size_t colon_pos = line.find(':');

    if (colon_pos == std::string::npos || colon_pos == 0 || colon_pos == line.size() - 1)
        throw std::invalid_argument("Invalid server.info format");

    if (line.find(':', colon_pos + 1) != std::string::npos)
        throw std::invalid_argument("Invalid server.info format");

    ServerInfo info;
    info.host = line.substr(0, colon_pos);

    std::string port_str = line.substr(colon_pos + 1);

    while (!port_str.empty() && (port_str[0] == ' ' || port_str[0] == '\t'))
        port_str.erase(0, 1);

    for (char c : port_str)
        if (!std::isdigit((unsigned char)c))
            throw std::invalid_argument("Invalid port format");

    int port_int = std::stoi(port_str);

    if (port_int < 1 || port_int > 65535)
        throw std::out_of_range("Port out of range");

    info.port = (uint16_t)port_int;

    return info;
}