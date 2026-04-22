/**
 * crypto.cpp
 * Crypto functions.
 * Includes RSA key generation and the encrypt/decrypt functions
 * Doron Wolinsky
 * March 2026
 */

#include "crypto.hpp"

std::array<uint8_t, UUID_BYTES_SIZE> generate_uuid_bytes() {
	std::array<uint8_t, UUID_BYTES_SIZE> uuid{};
	CryptoPP::AutoSeededRandomPool rng;
	bool all_zeros = true;

	while (all_zeros) {
		rng.GenerateBlock(uuid.data(), uuid.size());
		for (uint8_t byte : uuid) {
			if (byte != 0) {
				all_zeros = false;
				break;
			}
		}
	}

	return uuid;
}

KeyPair generate_rsa_keypair() {
	CryptoPP::AutoSeededRandomPool rng;

	PrivateKey priv;
	priv.GenerateRandomWithKeySize(rng, RSA_KEYS_BIT_SIZE);
	if (!priv.Validate(rng, RSA_VALIDATION_LEVEL))
		throw std::runtime_error("Failed to create private key");

	Publickey pub(priv);
	if (!pub.Validate(rng, RSA_VALIDATION_LEVEL))
		throw std::runtime_error("Failed to create public key");

	return KeyPair{ pub, priv };
}

std::string private_key_to_base64(const PrivateKey& privkey) {
	CryptoPP::ByteQueue queue;
	privkey.Save(queue);

	std::string encoded;
	CryptoPP::Base64Encoder encoder(new CryptoPP::StringSink(encoded), false);
	queue.CopyTo(encoder);
	encoder.MessageEnd();

	if (encoded.empty())
		throw std::runtime_error("Failed to convert key to base64");

	return encoded;
}

std::array<uint8_t, PUBLIC_KEY_SIZE> public_key_to_bytes(const Publickey& pubkey) {
	CryptoPP::ByteQueue queue;
	pubkey.Save(queue);

	if (queue.MaxRetrievable() < PUBLIC_KEY_SIZE)
		throw std::runtime_error("Failed retrieving public key bytes");

	std::array<uint8_t, PUBLIC_KEY_SIZE> key_bytes{};
	queue.Get(key_bytes.data(), key_bytes.size());

	return key_bytes;
}

std::array<uint8_t, SYMMETRIC_KEY_SIZE> generate_symmetric_key() {
	std::array<uint8_t, SYMMETRIC_KEY_SIZE> symkey{};
	CryptoPP::AutoSeededRandomPool rng;
	bool all_zeros = true;

	while (all_zeros) {
		rng.GenerateBlock(symkey.data(), symkey.size());
		for (uint8_t byte : symkey) {
			if (byte != 0) {
				all_zeros = false;
				break;
			}
		}
	}

	return symkey;
}

Publickey public_key_from_bytes(const std::array<uint8_t, PUBLIC_KEY_SIZE>& pubkey_bytes) {
	CryptoPP::ByteQueue queue;
	queue.Put(pubkey_bytes.data(), pubkey_bytes.size());
	queue.MessageEnd();

	Publickey pubkey;
	CryptoPP::AutoSeededRandomPool rng;

	try {
		pubkey.Load(queue);
	}
	catch (const CryptoPP::Exception& e) {
		throw std::runtime_error("Failed to load public key: " + std::string(e.what()));
	}

	if (!pubkey.Validate(rng, RSA_VALIDATION_LEVEL))
		throw std::runtime_error("Invalid public key");

	return pubkey;
}

std::vector<uint8_t> rsa_encrypt_with_public_key(
	const std::array<uint8_t, PUBLIC_KEY_SIZE>& pubkey_bytes,
	const std::vector<uint8_t>& plaintext) {

	CryptoPP::AutoSeededRandomPool rng;
	Publickey pubkey = public_key_from_bytes(pubkey_bytes);
	CryptoPP::RSAES_OAEP_SHA_Encryptor encryptor(pubkey);

	std::string encoded;
	CryptoPP::StringSource ss(
		plaintext.data(),
		plaintext.size(),
		true,
		new CryptoPP::PK_EncryptorFilter(
			rng,
			encryptor,
			new CryptoPP::StringSink(encoded)
		)
	);

	return std::vector<uint8_t>(encoded.begin(), encoded.end());
}

std::vector<uint8_t> rsa_decrypt_with_private_key(
	const PrivateKey& privkey,
	const std::vector<uint8_t>& ciphertext) {

	CryptoPP::AutoSeededRandomPool rng;

	if (!privkey.Validate(rng, RSA_VALIDATION_LEVEL))
		throw std::runtime_error("Invalid private key");

	CryptoPP::RSAES_OAEP_SHA_Decryptor decryptor(privkey);

	std::string recovered;
	CryptoPP::StringSource ss(
		ciphertext.data(),
		ciphertext.size(),
		true,
		new CryptoPP::PK_DecryptorFilter(
			rng,
			decryptor,
			new CryptoPP::StringSink(recovered)
		)
	);

	return std::vector<uint8_t>(recovered.begin(), recovered.end());
}

std::vector<uint8_t> aes_encrypt(
	const std::array<uint8_t, SYMMETRIC_KEY_SIZE>& key,
	const std::vector<uint8_t>& plaintext) {

	uint8_t iv[CryptoPP::AES::BLOCKSIZE] = { 0 };

	CryptoPP::CBC_Mode<CryptoPP::AES>::Encryption enc;
	enc.SetKeyWithIV(key.data(), key.size(), iv);

	std::string cipher;
	CryptoPP::StringSource ss(
		plaintext.data(),
		plaintext.size(),
		true,
		new CryptoPP::StreamTransformationFilter(
			enc,
			new CryptoPP::StringSink(cipher)
		)
	);

	return std::vector<uint8_t>(cipher.begin(), cipher.end());
}

std::vector<uint8_t> aes_decrypt(
	const std::array<uint8_t, SYMMETRIC_KEY_SIZE>& key,
	const std::vector<uint8_t>& ciphertext) {

	uint8_t iv[CryptoPP::AES::BLOCKSIZE] = { 0 };

	CryptoPP::CBC_Mode<CryptoPP::AES>::Decryption dec;
	dec.SetKeyWithIV(key.data(), key.size(), iv);

	std::string recovered;
	CryptoPP::StringSource ss(
		ciphertext.data(),
		ciphertext.size(),
		true,
		new CryptoPP::StreamTransformationFilter(
			dec,
			new CryptoPP::StringSink(recovered)
		)
	);

	return std::vector<uint8_t>(recovered.begin(), recovered.end());
}