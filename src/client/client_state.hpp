/**
 * client_state.hpp
 * In-memory state of the client during runtime.
 * Keeps the identity and the list of known clients
 * including public keys and symmetric keys.
 * Doron Wolinsky
 * March 2026
 */

#ifndef CLIENT_STATE_HPP
#define CLIENT_STATE_HPP

#include "protocol.hpp"
#include "identity.hpp"
#include "crypto.hpp"
#include <vector>
#include <array>
#include <cstdint>
#include <cstring>
#include <algorithm>

 /*
 Symmetric key handling:

 For each known client the local client can have up to two symmetric keys, one it sent and one it received.
 Most of the time only one key is actually needed, I keep both only to handle cases where both clients send a key at the same time before receiving each other's messages.
 Once the local client receives a key from the other client it will usually prefer using it.
 The local client does not send a new key if any key already exists for that client.
 */

 // Data kept for another client during runtime
struct KnownClient {
	ClientId id;
	char name[NAME_SIZE];
	std::array<uint8_t, PUBLIC_KEY_SIZE> pubkey_bytes;
	// Symmetric key that the local client received from the other client, this is usually the key used for communication.
	std::array<uint8_t, SYMMETRIC_KEY_SIZE> symkey_from_other;
	// Symmetric key that the local client created and sent to the other client, used mainly until a key is received from them.
	std::array<uint8_t, SYMMETRIC_KEY_SIZE> symkey_to_other;
	bool has_pubkey;
	bool has_symkey_from_other;
	bool has_symkey_to_other;
};

typedef std::vector<KnownClient> KnownClients;

// Local client state
struct SelfState {
	Identity self_identity;
	KnownClients known_clients;
};

// Find client by id
KnownClient* find_client_by_id(SelfState& state, const ClientId& id);

// Const version of find by id
const KnownClient* find_client_by_id(const SelfState& state, const ClientId& id);

// Find client by name
KnownClient* find_client_by_name(SelfState& state, const std::string& name);

// Update basic client data or add new client from 2101
void update_client_basic(SelfState& state, const ClientId& id, const char* name);

// Merge all entries returned by response 2101
void merge_clients_list_2101(SelfState& state, const std::vector<ClientListEntry>& entries);

// Save a symmetric key that was received from another client, this will usually be the key used from now on.
void set_client_symkey_from_other(SelfState& state, const ClientId& id,
	const std::array<uint8_t, SYMMETRIC_KEY_SIZE>& symkey);

// Save a symmetric key that the local client created and sent, used until a key is received from the other side.
void set_client_symkey_to_other(SelfState& state, const ClientId& id,
	const std::array<uint8_t, SYMMETRIC_KEY_SIZE>& symkey);

// Store public key for a client
void update_client_pubkey(SelfState& state, const ClientId& id,
	const std::array<uint8_t, PUBLIC_KEY_SIZE>& pubkey);

#endif // CLIENT_STATE_HPP