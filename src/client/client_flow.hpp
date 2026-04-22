/**
 * client_flow.hpp
 * Sending requests and handling responses for the MessageU client.
 * Doron Wolinsky
 * March 2026
 */

#ifndef CLIENT_FLOW_HPP
#define CLIENT_FLOW_HPP

#include <cstdint>
#include <vector>
#include <stdexcept>
#include "protocol.hpp"
#include "tcp_client.hpp"
#include "identity.hpp"
#include "client_state.hpp"

#define RES_MAX_SIZE 5242880 /* 5 MB limit
I added this limit to avoid reading very large payloads that could allocate too much memory.
The program can technically work without it because it uses dynamic buffers,
but having a fixed upper bound is a safer defensive approach. */
 
 // Full server response after reading header and payload
struct Response {
    ResponseHeader header;
    std::vector<uint8_t> payload;
};

// Send one request and read the matching response
Response send_request(TcpClient& client, const RequestHeader& req_header,
    const std::vector<uint8_t>& payload);

// Register a new client and return the UUID assigned by the server
ClientId register_client(TcpClient& client, const std::string& user_name,
    const std::array<uint8_t, PUBLIC_KEY_SIZE>& public_key_bytes);

// Request clients list (120 -> 701 -> 2101)
std::vector<ClientListEntry> request_clients_list(TcpClient& client, const Identity& self);

// Request public key of another client (130 -> 702 -> 2102)
GetPubkeyResponse request_public_key(TcpClient& client, const Identity& self,
    const ClientId& target_id);

// Pull waiting messages (140 -> 704 -> 2104)
std::vector<MessageEntry> request_waiting_messages(TcpClient& client, const Identity& self);

// Send message type 1: request for symmetric key
MessageSentResponse send_symkey_request(TcpClient& client, const Identity& self,
    const ClientId& target_id);

// Send message type 2: encrypted symmetric key
MessageSentResponse send_symkey_message(TcpClient& client, const Identity& self,
    SelfState& state, const ClientId& target_id);

// Send message type 3: encrypted text
MessageSentResponse send_text_message(TcpClient& client, const Identity& self,
    SelfState& state, const ClientId& target_id, const std::string& text);

// Process one waiting message according to its type
std::string process_waiting_message(const MessageEntry& msg, const std::string& me_info_path,
    SelfState& state);

#endif // CLIENT_FLOW_HPP