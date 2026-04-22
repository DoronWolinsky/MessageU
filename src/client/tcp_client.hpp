/**
 * tcp_client.hpp
 * TCP client using Boost.Asio.
 * Used for sending and receiving protocol messages.
 * Doron Wolinsky
 * March 2026
 */

#ifndef TCP_CLIENT_HPP
#define TCP_CLIENT_HPP

#include <boost/asio.hpp>
#include <stdexcept>
#include <vector>
#include <string>

class TcpClient {

	boost::asio::io_context io_context;
	boost::asio::ip::tcp::socket sock;
	boost::asio::ip::tcp::resolver resolver;

public:

	TcpClient() : sock(io_context), resolver(io_context) {}

	// Connect to server
	void connect_to_server(const std::string& address, uint16_t port);

	// Send bytes to socket
	void write_to_socket(const std::vector<uint8_t>& request);

	// Read exactly n bytes
	std::vector<uint8_t> read_n_bytes(size_t n);

	// Close socket
	void safe_close_socket();
};

#endif