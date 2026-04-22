/**
 * client_flow.cpp
 *
 * High-level client operations built on top of the protocol layer.
 * Each function handles one request/response flow used by the client.
 *
 * Part of MessageU client (Maman 15).
 *
 * Doron Wolinsky
 * March 2026
 */

#include "client_flow.hpp"

Response send_request(TcpClient& client, const RequestHeader& req_header,
	const std::vector<uint8_t>& payload) {

	if (payload.size() != (size_t)req_header.payload_size)
		throw std::invalid_argument("payload size mismatch");

	std::vector<uint8_t> req_bytes = pack_request_header(req_header);
	client.write_to_socket(req_bytes);

	if (!payload.empty())
		client.write_to_socket(payload);

	auto res_header_bytes = client.read_n_bytes(RES_HEADER_SIZE);
	auto res_header = unpack_response_header(res_header_bytes);

	if (res_header.payload_size > RES_MAX_SIZE)
		throw std::runtime_error("response payload too large");

	std::vector<uint8_t> res_payload;
	if (res_header.payload_size > 0)
		res_payload = client.read_n_bytes(res_header.payload_size);

	return Response{ res_header, std::move(res_payload) };
}

ClientId register_client(TcpClient& client, const std::string& user_name,
	const std::array<uint8_t, PUBLIC_KEY_SIZE>& pubkey_bytes) {

	std::vector<uint8_t> payload = build_register_payload_700(user_name, pubkey_bytes);

	RequestHeader req{};
	req.client_id.fill(0);
	req.version = PROTOCOL_VERSION;
	req.code = REQ_REGISTER;
	req.payload_size = payload.size();

	Response res = send_request(client, req, payload);

	if (res.header.code == RES_REGISTER_OK)
		return parse_register_success_2100(res.payload);

	if (res.header.code == RES_ERROR)
		throw std::runtime_error("server responded with an error");

	throw std::runtime_error("Unexpected response from server");
}

std::vector<ClientListEntry> request_clients_list(TcpClient& client, const Identity& self) {
	std::vector<uint8_t> payload{};

	RequestHeader req{};
	req.client_id = self.uuid;
	req.version = PROTOCOL_VERSION;
	req.code = REQ_CLIENTS_LIST;
	req.payload_size = 0;

	Response res = send_request(client, req, payload);

	if (res.header.code == RES_CLIENTS_LIST)
		return parse_clients_list_2101(res.payload);

	if (res.header.code == RES_ERROR)
		throw std::runtime_error("server responded with an error");

	throw std::runtime_error("Unexpected response from server");
}

GetPubkeyResponse request_public_key(TcpClient& client, const Identity& self,
	const ClientId& target_id) {

	std::vector<uint8_t> payload = build_get_pubkey_payload_702(target_id);

	RequestHeader req{};
	req.client_id = self.uuid;
	req.version = PROTOCOL_VERSION;
	req.code = REQ_GET_PUBKEY;
	req.payload_size = payload.size();

	Response res = send_request(client, req, payload);

	if (res.header.code == RES_PUBKEY)
		return parse_get_pubkey_2102(res.payload);

	if (res.header.code == RES_ERROR)
		throw std::runtime_error("server responded with an error");

	throw std::runtime_error("Unexpected response from server");
}

std::vector<MessageEntry> request_waiting_messages(TcpClient& client, const Identity& self) {
	std::vector<uint8_t> payload{};

	RequestHeader req{};
	req.client_id = self.uuid;
	req.version = PROTOCOL_VERSION;
	req.code = REQ_PULL_MESSAGES;
	req.payload_size = 0;

	Response res = send_request(client, req, payload);

	if (res.header.code == RES_PULL_MESSAGES)
		return parse_waiting_messages_2104(res.payload);

	if (res.header.code == RES_ERROR)
		throw std::runtime_error("server responded with an error");

	throw std::runtime_error("Unexpected response from server");
}

MessageSentResponse send_symkey_request(TcpClient& client, const Identity& self,
	const ClientId& target_id) {

	std::vector<uint8_t> content{};
	std::vector<uint8_t> payload =
		build_send_message_payload_703(target_id, MSGTYPE_REQ_SYMKEY, content);

	RequestHeader req{};
	req.client_id = self.uuid;
	req.version = PROTOCOL_VERSION;
	req.code = REQ_SEND_MESSAGE;
	req.payload_size = payload.size();

	Response res = send_request(client, req, payload);

	if (res.header.code == RES_MSG_SENT)
		return parse_message_sent_2103(res.payload);

	if (res.header.code == RES_ERROR)
		throw std::runtime_error("server responded with an error");

	throw std::runtime_error("Unexpected response from server");
}

MessageSentResponse send_symkey_message(TcpClient& client, const Identity& self,
	SelfState& state, const ClientId& target_id) {

	const KnownClient* known = find_client_by_id(state, target_id);
	if (known == nullptr)
		throw std::runtime_error("Couldn't find target client");

	if (!known->has_pubkey)
		throw std::invalid_argument("The target client doesn't have public key");

	if (known->has_symkey_to_other || known->has_symkey_from_other)
		throw std::invalid_argument("The target client already has symmetric key");

	std::array<uint8_t, SYMMETRIC_KEY_SIZE> symkey = generate_symmetric_key();

	std::vector<uint8_t> symkey_vec(symkey.begin(), symkey.end());
	std::vector<uint8_t> cipher = rsa_encrypt_with_public_key(known->pubkey_bytes, symkey_vec);

	std::vector<uint8_t> payload =
		build_send_message_payload_703(target_id, MSGTYPE_SEND_SYMKEY, cipher);
	RequestHeader req{};
	req.client_id = self.uuid;
	req.version = PROTOCOL_VERSION;
	req.code = REQ_SEND_MESSAGE;
	req.payload_size = payload.size();

	Response res = send_request(client, req, payload);

	if (res.header.code == RES_MSG_SENT) {
		set_client_symkey_to_other(state, target_id, symkey);
		return parse_message_sent_2103(res.payload);
	}

	if (res.header.code == RES_ERROR)
		throw std::runtime_error("server responded with an error");

	throw std::runtime_error("Unexpected response from server");
}

MessageSentResponse send_text_message(TcpClient& client, const Identity& self,
	SelfState& state, const ClientId& target_id, const std::string& text) {

	const KnownClient* known = find_client_by_id(state, target_id);
	if (known == nullptr)
		throw std::runtime_error("Couldn't find target client");

	if (!known->has_symkey_from_other && !known->has_symkey_to_other)
		throw std::invalid_argument("No symmetric key with this client. Exchange keys first.");

	std::vector<uint8_t> text_vec(text.begin(), text.end());
	std::vector<uint8_t> cipher;
	if (known->has_symkey_to_other)
		cipher = aes_encrypt(known->symkey_to_other, text_vec);
	else if (known->has_symkey_from_other)
		cipher = aes_encrypt(known->symkey_from_other, text_vec);
	std::vector<uint8_t> payload =
		build_send_message_payload_703(target_id, MSGTYPE_TEXT, cipher);

	RequestHeader req{};
	req.client_id = self.uuid;
	req.version = PROTOCOL_VERSION;
	req.code = REQ_SEND_MESSAGE;
	req.payload_size = payload.size();

	Response res = send_request(client, req, payload);

	if (res.header.code == RES_MSG_SENT)
		return parse_message_sent_2103(res.payload);

	if (res.header.code == RES_ERROR)
		throw std::runtime_error("server responded with an error");

	throw std::runtime_error("Unexpected response from server");
}

std::string process_waiting_message(const MessageEntry& msg, const std::string& me_info_path,
	SelfState& state) {

	if (msg.type == MSGTYPE_REQ_SYMKEY)
		return "Request for symmetric key";

	if (msg.type == MSGTYPE_SEND_SYMKEY) {
		PrivateKey privkey = load_private_key_for_use(me_info_path);
		std::vector<uint8_t> symkey_vec = rsa_decrypt_with_private_key(privkey, msg.content);

		if (symkey_vec.size() != SYMMETRIC_KEY_SIZE)
			return "can't decrypt message";

		std::array<uint8_t, SYMMETRIC_KEY_SIZE> symkey{};
		std::copy(symkey_vec.begin(), symkey_vec.end(), symkey.begin());
		try {
			set_client_symkey_from_other(state, msg.from, symkey);
			return "received symmetric key";
		}
		catch (const std::invalid_argument& e) {
			return "can't decrypt message";
		}
	}

	if (msg.type == MSGTYPE_TEXT) {
		const KnownClient* sender = find_client_by_id(state, msg.from);
		if (sender == nullptr || (!sender->has_symkey_from_other && !sender->has_symkey_to_other))
			return "can't decrypt message";
		
		std::vector<uint8_t> text_vec;
		try {
			if (sender->has_symkey_from_other)
				text_vec = aes_decrypt(sender->symkey_from_other, msg.content);
			else if (sender->has_symkey_to_other)
				text_vec = aes_decrypt(sender->symkey_to_other, msg.content);

		}catch (const std::exception& e) {
			return "can't decrypt message";
		}
		return std::string(text_vec.begin(), text_vec.end());
	}

	return "can't decrypt message";
}