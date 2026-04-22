/**
 * identity.cpp
 * Functions for loading the client identity from me.info.
 * Used when the client needs its UUID or private key.
 * Doron Wolinsky
 * March 2026
 */

#include "identity.hpp"

Identity load_identity_public(const std::string& me_info_path) {
	MeInfo me = load_me_info(me_info_path);

	Identity id;
	id.name = me.name;
	id.uuid = me.uuid;

	return id;
}

PrivateKey load_private_key_for_use(const std::string& me_info_path) {
	MeInfo me = load_me_info(me_info_path);
	std::string encoded = me.private_key_base64;

	try {
		CryptoPP::ByteQueue queue;

		// Decode base64 private key from me.info
		CryptoPP::Base64Decoder decoder;
		decoder.Put((const CryptoPP::byte*)encoded.data(), encoded.size());
		decoder.MessageEnd();

		decoder.TransferTo(queue);
		queue.MessageEnd();

		PrivateKey privkey;
		privkey.Load(queue);

		return privkey;
	}
	catch (const CryptoPP::Exception& e) {
		throw std::runtime_error("Failed to decode private key: " + std::string(e.what()));
	}
}