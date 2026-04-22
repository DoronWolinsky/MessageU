/**
 * protocol.cpp
 * MessageU protocol helpers.
 * Includes header packing and parsing of the protocol payloads.
 * Doron Wolinsky
 * March 2026
 */

#include "protocol.hpp"

void append_u16_le(std::vector<uint8_t>& buffer, uint16_t value) {
	buffer.push_back(static_cast<uint8_t>(value & 0xFF));
	buffer.push_back(static_cast<uint8_t>((value >> BYTE_SIZE) & 0xFF));
}

void append_u32_le(std::vector<uint8_t>& buffer, uint32_t value) {
	buffer.push_back(static_cast<uint8_t>(value & 0xFF));
	buffer.push_back(static_cast<uint8_t>((value >> BYTE_SIZE) & 0xFF));
	buffer.push_back(static_cast<uint8_t>((value >> (2 * BYTE_SIZE)) & 0xFF));
	buffer.push_back(static_cast<uint8_t>((value >> (3 * BYTE_SIZE)) & 0xFF));
}

uint16_t read_u16_le(const std::vector<uint8_t>& buffer, size_t& offset) {
	if (offset + 2 > buffer.size())
		throw std::runtime_error("buffer too small");

	uint16_t value = static_cast<uint16_t>(buffer[offset]) |
		static_cast<uint16_t>(buffer[offset + 1] << BYTE_SIZE);

	offset += 2;
	return value;
}

uint32_t read_u32_le(const std::vector<uint8_t>& buffer, size_t& offset) {
	if (offset + 4 > buffer.size())
		throw std::runtime_error("buffer too small");

	uint32_t value = buffer[offset];
	for (int i = 1; i <= 3; i++)
		value |= static_cast<uint32_t>(buffer[offset + i]) << (i * BYTE_SIZE);

	offset += 4;
	return value;
}

std::vector<uint8_t> pack_request_header(const RequestHeader& req_header) {
	std::vector<uint8_t> buffer;

	for (int i = 0; i < CLIENT_ID_SIZE; i++)
		buffer.push_back(req_header.client_id[i]);

	buffer.push_back(req_header.version);
	append_u16_le(buffer, req_header.code);
	append_u32_le(buffer, req_header.payload_size);

	if (buffer.size() != REQ_HEADER_SIZE)
		throw std::runtime_error("Request header packing failed");

	return buffer;
}

ResponseHeader unpack_response_header(const std::vector<uint8_t>& res_header) {
	if (res_header.size() != RES_HEADER_SIZE)
		throw std::invalid_argument("Response header size is not valid");

	ResponseHeader rh{};
	size_t offset = 0;

	rh.version = res_header[offset];
	offset++;
	rh.code = read_u16_le(res_header, offset);
	rh.payload_size = read_u32_le(res_header, offset);

	return rh;
}

std::vector<ClientListEntry> parse_clients_list_2101(const std::vector<uint8_t>& payload) {
	if (payload.empty())
		return std::vector<ClientListEntry>();

	if (payload.size() % CLIENT_ENTRY_SIZE != 0)
		throw std::invalid_argument("Invalid payload");

	std::vector<ClientListEntry> clients;
	size_t entry_num = payload.size() / CLIENT_ENTRY_SIZE;

	for (size_t i = 0; i < entry_num; i++) {
		size_t offset = i * CLIENT_ENTRY_SIZE;
		size_t id_offset = offset;
		size_t name_offset = offset + CLIENT_ID_SIZE;

		ClientListEntry client_entry{};
		std::vector<uint8_t> name_bytes(
			payload.begin() + name_offset,
			payload.begin() + name_offset + NAME_SIZE
		);

		std::copy(
			payload.begin() + id_offset,
			payload.begin() + id_offset + CLIENT_ID_SIZE,
			client_entry.id.begin()
		);

		auto it = std::find(name_bytes.begin(), name_bytes.end(), '\0');
		if (it == name_bytes.end())
			throw std::invalid_argument("Name must end with null terminator");

		size_t length = std::distance(name_bytes.begin(), it);
		if (length > NAME_SIZE - 1)
			throw std::invalid_argument("Name too long");

		std::copy(name_bytes.begin(), name_bytes.begin() + length, client_entry.name);
		client_entry.name[length] = '\0';

		clients.push_back(client_entry);
	}

	return clients;
}

GetPubkeyResponse parse_get_pubkey_2102(const std::vector<uint8_t>& payload) {
	GetPubkeyResponse res{};

	if (payload.size() != CLIENT_ID_SIZE + PUBLIC_KEY_SIZE)
		throw std::invalid_argument("Payload size mismatch");

	std::copy(payload.begin(), payload.begin() + CLIENT_ID_SIZE, res.id.begin());

	size_t pubkey_offset = CLIENT_ID_SIZE;
	std::copy(payload.begin() + pubkey_offset, payload.end(), res.pubkey_bytes.begin());

	return res;
}

std::vector<uint8_t> build_get_pubkey_payload_702(const ClientId& target_id) {
	std::vector<uint8_t> payload;

	for (size_t i = 0; i < CLIENT_ID_SIZE; i++)
		payload.push_back(target_id[i]);

	return payload;
}

std::vector<uint8_t> build_register_payload_700(
	const std::string& name,
	const std::array<uint8_t, PUBLIC_KEY_SIZE>& pubkey_bytes) {

	if (name.size() > NAME_SIZE - 1)
		throw std::invalid_argument("Failed building 700 payload: name too long");

	std::vector<uint8_t> payload(NAME_SIZE + PUBLIC_KEY_SIZE);

	for (size_t i = 0; i < name.size(); i++)
		payload[i] = name[i];

	payload[name.size()] = '\0';

	std::copy(
		pubkey_bytes.begin(),
		pubkey_bytes.end(),
		payload.end() - PUBLIC_KEY_SIZE
	);

	return payload;
}

ClientId parse_register_success_2100(const std::vector<uint8_t>& payload) {
	if (payload.size() != CLIENT_ID_SIZE)
		throw std::invalid_argument("Invalid client id payload size");

	ClientId client_id{};
	std::copy(payload.begin(), payload.end(), client_id.begin());

	return client_id;
}

std::vector<uint8_t> build_send_message_payload_703(
	const ClientId& target_id,
	uint8_t message_type,
	const std::vector<uint8_t>& content) {

	std::vector<uint8_t> payload;
	payload.assign(target_id.begin(), target_id.end());
	payload.push_back(message_type);
	append_u32_le(payload, (uint32_t)content.size());
	payload.insert(payload.end(), content.begin(), content.end());

	return payload;
}

MessageSentResponse parse_message_sent_2103(const std::vector<uint8_t>& payload) {
	if (payload.size() != CLIENT_ID_SIZE + MESSAGE_ID_SIZE)
		throw std::invalid_argument("Invalid message sent payload size");

	MessageSentResponse response{};
	size_t offset = 0;

	std::copy(payload.begin(), payload.begin() + CLIENT_ID_SIZE, response.id.begin());
	offset += CLIENT_ID_SIZE;
	response.msg_id = read_u32_le(payload, offset);

	return response;
}

std::vector<MessageEntry> parse_waiting_messages_2104(const std::vector<uint8_t>& payload) {
	std::vector<MessageEntry> messages;
	size_t offset = 0;

	while (offset < payload.size()) {
		if (std::distance(payload.begin() + offset, payload.end()) <
			CLIENT_ID_SIZE + MESSAGE_ID_SIZE + MESSAGE_TYPE_SIZE + CONTENT_SIZE_SIZE)
			throw std::invalid_argument("Size mismatch between message info and payload content");

		MessageEntry msg_entry{};

		std::copy(
			payload.begin() + offset,
			payload.begin() + offset + CLIENT_ID_SIZE,
			msg_entry.from.begin()
		);
		offset += CLIENT_ID_SIZE;

		msg_entry.msg_id = read_u32_le(payload, offset);

		msg_entry.type = payload[offset];
		offset += MESSAGE_TYPE_SIZE;

		uint32_t content_size = read_u32_le(payload, offset);

		if (content_size > std::distance(payload.begin() + offset, payload.end()))
			throw std::invalid_argument("Size mismatch between content size and actual content");

		msg_entry.content.assign(
			payload.begin() + offset,
			payload.begin() + offset + content_size
		);
		offset += content_size;

		messages.push_back(msg_entry);
	}

	return messages;
}