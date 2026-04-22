/**
 * crypto.hpp
 * Crypto helpers.
 * Includes RSA key generation, public/private key conversion
 * and the encryption functions.
 * Doron Wolinsky
 * March 2026
 */

#ifndef CRYPTO_HPP
#define CRYPTO_HPP

#include <cryptopp/osrng.h>
#include <cryptopp/rsa.h>
#include <cryptopp/queue.h>
#include <cryptopp/base64.h>
#include <cryptopp/filters.h>
#include <cryptopp/modes.h>
#include <cryptopp/aes.h>
#include <stdexcept>
#include <string>
#include <array>
#include <vector>
#include <cstdint>

#define UUID_BYTES_SIZE 16
#define PUBLIC_KEY_SIZE 160
#define PRIVATE_KEY_SIZE 160
#define RSA_KEYS_BIT_SIZE 1024
#define RSA_VALIDATION_LEVEL 3
#define SYMMETRIC_KEY_SIZE 16

typedef CryptoPP::RSA::PublicKey Publickey;
typedef CryptoPP::RSA::PrivateKey PrivateKey;

struct KeyPair {
	Publickey pubkey;
	PrivateKey privkey;
};

// Generate RSA key pair for the client
KeyPair generate_rsa_keypair();

// Convert private key to base64 for me.info
std::string private_key_to_base64(const PrivateKey& privkey);

// Convert public key to the 160-byte format used in the protocol
std::array<uint8_t, PUBLIC_KEY_SIZE> public_key_to_bytes(const Publickey& pubkey);

// Generate 16-byte symmetric key
std::array<uint8_t, SYMMETRIC_KEY_SIZE> generate_symmetric_key();

// Restore public key object from protocol bytes
Publickey public_key_from_bytes(const std::array<uint8_t, PUBLIC_KEY_SIZE>& pubkey_bytes);

// Encrypt content with target public key
std::vector<uint8_t> rsa_encrypt_with_public_key(
	const std::array<uint8_t, PUBLIC_KEY_SIZE>& pubkey_bytes,
	const std::vector<uint8_t>& plaintext);

// Decrypt content with local private key
std::vector<uint8_t> rsa_decrypt_with_private_key(
	const PrivateKey& privkey,
	const std::vector<uint8_t>& ciphertext);

// Encrypt text with the symmetric key
std::vector<uint8_t> aes_encrypt(
	const std::array<uint8_t, SYMMETRIC_KEY_SIZE>& key,
	const std::vector<uint8_t>& plaintext);

// Decrypt text with the symmetric key
std::vector<uint8_t> aes_decrypt(
	const std::array<uint8_t, SYMMETRIC_KEY_SIZE>& key,
	const std::vector<uint8_t>& ciphertext);

#endif // CRYPTO_HPP