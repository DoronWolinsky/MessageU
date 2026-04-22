/**
 * @file client_state.cpp
 * @brief Client state helpers: find/update known clients and manage keys.
 *
 * Author: Doron Wolinsky
 * Version: 12th of March 2026
 * Project: MessageU (client)
 */

#include "client_state.hpp"

KnownClient* find_client_by_id(SelfState& state, const ClientId& id) {
	for (KnownClient& client : state.known_clients) {
		if (client.id == id) {
			return &client;
		}
	}
	return nullptr;
}

const KnownClient* find_client_by_id(const SelfState& state, const ClientId& id) {
	for (const KnownClient& client : state.known_clients) {
		if (client.id == id) {
			return &client;
		}
	}
	return nullptr;
}

KnownClient* find_client_by_name(SelfState& state, const std::string& name) {
	for (KnownClient& client : state.known_clients) {
		if (std::string(client.name) == name) {
			return &client;
		}
	}
	return nullptr;
}

void update_client_basic(SelfState& state, const ClientId& id, const char* name) {
	if (name == nullptr)
		throw std::invalid_argument("Name cannot be null");

	KnownClient* client = find_client_by_id(state, id);
	if (client) {
		size_t name_len = std::min(std::strlen(name), (size_t)NAME_SIZE - 1);
		std::copy_n(name, name_len, client->name);
		client->name[name_len] = '\0';
		return;
	}
	
	KnownClient new_client{};
	new_client.id = id;
	size_t name_len = std::min(std::strlen(name), (size_t)NAME_SIZE - 1);
	std::copy_n(name, name_len, new_client.name);
	new_client.name[name_len] = '\0';
	new_client.has_pubkey = false;
	new_client.has_symkey_from_other = false;
	new_client.has_symkey_to_other = false;
	state.known_clients.push_back(new_client);
}

void update_client_pubkey(SelfState& state, const ClientId& id, 
	const std::array<uint8_t, PUBLIC_KEY_SIZE>& pubkey) {
	if (std::all_of(id.begin(), id.end(), [](uint8_t b) { return b == 0; }))
		throw std::invalid_argument("Invalid client id");
	KnownClient* client = find_client_by_id(state, id);
	if (!client)
		throw std::invalid_argument("Unknown client or invalid target id");
	client->pubkey_bytes = pubkey;
	client->has_pubkey = true;
}

void merge_clients_list_2101(SelfState& state, const std::vector<ClientListEntry>& entries) {
	for (const ClientListEntry& entry : entries) {
		update_client_basic(state, entry.id, entry.name);
	}
}

void set_client_symkey_from_other(SelfState& state, const ClientId& id,
	const std::array<uint8_t, SYMMETRIC_KEY_SIZE>& symkey) {
	if (std::all_of(id.begin(), id.end(), [](uint8_t b) { return b == 0; }))
		throw std::invalid_argument("Invalid client id");
	KnownClient* client = find_client_by_id(state, id);
	if (!client)
		throw std::invalid_argument("Unknown client or invalid target id");
	client->symkey_from_other = symkey;
	client->has_symkey_from_other = true;
}

void set_client_symkey_to_other(SelfState& state, const ClientId& id,
	const std::array<uint8_t, SYMMETRIC_KEY_SIZE>& symkey) {
	if (std::all_of(id.begin(), id.end(), [](uint8_t b) { return b == 0; }))
		throw std::invalid_argument("Invalid client id");
	KnownClient* client = find_client_by_id(state, id);
	if (!client)
		throw std::invalid_argument("Unknown client or invalid target id");
	client->symkey_to_other = symkey;
	client->has_symkey_to_other = true;
}