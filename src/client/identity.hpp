/**
 * identity.hpp
 * Functions for loading the client's identity from me.info.
 * Used when the client needs its UUID or private key.
 * Doron Wolinsky
 * March 2026
 */

#ifndef IDENTITY_HPP
#define IDENTITY_HPP

#include <string>
#include <array>
#include "crypto.hpp"
#include "config.hpp"

 // Public identity of the client (name + UUID)
struct Identity {
	std::string name;
	std::array<uint8_t, UUID_BYTES_SIZE> uuid;
};

// Load the public identity (name + uuid) from me.info
Identity load_identity_public(const std::string& me_info_path);

// Load private key from me.info for decrypting messages
PrivateKey load_private_key_for_use(const std::string& me_info_path);

#endif // IDENTITY_HPP
