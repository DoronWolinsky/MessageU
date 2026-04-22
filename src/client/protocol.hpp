/**
 * protocol.hpp
 * Definitions for the client-server protocol.
 * Includes message codes, header structures and helpers
 * for packing and parsing protocol messages.
 * Doron Wolinsky
 * March 2026
 */

#ifndef PROTOCOL_HPP
#define PROTOCOL_HPP

#include <cstdint>
#include <vector>
#include <array>
#include <stdexcept>
#include <algorithm>
#include "crypto.hpp"

#define PROTOCOL_VERSION 1

#define REQ_HEADER_SIZE 23
#define RES_HEADER_SIZE 7

#define CLIENT_ID_SIZE 16
#define VERSION_SIZE 1
#define CODE_SIZE 2
#define PAYLOAD_SIZE_SIZE 4

#define NAME_SIZE 255
#define MESSAGE_TYPE_SIZE 1
#define MESSAGE_ID_SIZE 4
#define CONTENT_SIZE_SIZE 4

#define REQ_REGISTER 700
#define REQ_CLIENTS_LIST 701
#define REQ_GET_PUBKEY 702
#define REQ_SEND_MESSAGE 703
#define REQ_PULL_MESSAGES 704

#define RES_REGISTER_OK 2100
#define RES_CLIENTS_LIST 2101
#define RES_PUBKEY 2102
#define RES_MSG_SENT 2103
#define RES_PULL_MESSAGES 2104
#define RES_ERROR 9000

#define MSGTYPE_REQ_SYMKEY 1
#define MSGTYPE_SEND_SYMKEY 2
#define MSGTYPE_TEXT 3

#define BYTE_SIZE 8
#define CLIENT_ENTRY_SIZE 271

typedef std::array<uint8_t, CLIENT_ID_SIZE> ClientId;


// Header sent by the client
struct RequestHeader {
	ClientId client_id;
	uint8_t version;
	uint16_t code;
	uint32_t payload_size;
};

// Header received from the server
struct ResponseHeader {
	uint8_t version;
	uint16_t code;
	uint32_t payload_size;
};

// Entry in the clients list (response 2101)
struct ClientListEntry {
	ClientId id;
	char name[NAME_SIZE];
};

// Entry in the waiting messages list (response 2104)
struct MessageEntry {
	ClientId from;
	uint32_t msg_id;
	uint8_t type;
	std::vector<uint8_t> content;
};

// Response payload for public key request (2102)
struct GetPubkeyResponse {
	ClientId id;
	std::array<uint8_t, PUBLIC_KEY_SIZE> pubkey_bytes;
};

// Response payload for message sent confirmation (2103)
struct MessageSentResponse {
	ClientId id;
	uint32_t msg_id;
};


// Write 16-bit value in little endian
void append_u16_le(std::vector<uint8_t>& buffer, uint16_t value);

// Write 32-bit value in little endian
void append_u32_le(std::vector<uint8_t>& buffer, uint32_t value);

// Read 16-bit little endian value
uint16_t read_u16_le(const std::vector<uint8_t>& buffer, size_t& offset);

// Read 32-bit little endian value
uint32_t read_u32_le(const std::vector<uint8_t>& buffer, size_t& offset);

// Convert RequestHeader to bytes
std::vector<uint8_t> pack_request_header(const RequestHeader& req_header);

// Parse ResponseHeader from bytes
ResponseHeader unpack_response_header(const std::vector<uint8_t>& res_header);

// Parse clients list response (2101)
std::vector<ClientListEntry> parse_clients_list_2101(const std::vector<uint8_t>& payload);

// Parse public key response (2102)
GetPubkeyResponse parse_get_pubkey_2102(const std::vector<uint8_t>& payload);

// Build payload for request 702
std::vector<uint8_t> build_get_pubkey_payload_702(const ClientId& target_id);

// Build payload for register request (700)
std::vector<uint8_t> build_register_payload_700(
	const std::string& name,
	const std::array<uint8_t, PUBLIC_KEY_SIZE>& pubkey_bytes);

// Parse register success response (2100)
ClientId parse_register_success_2100(const std::vector<uint8_t>& payload);

// Build payload for message sending (703)
std::vector<uint8_t> build_send_message_payload_703(
	const ClientId& target_id,
	uint8_t message_type,
	const std::vector<uint8_t>& content);

// Parse message sent response (2103)
MessageSentResponse parse_message_sent_2103(const std::vector<uint8_t>& payload);

// Parse waiting messages response (2104)
std::vector<MessageEntry> parse_waiting_messages_2104(const std::vector<uint8_t>& payload);

#endif // PROTOCOL_HPP