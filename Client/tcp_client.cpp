/**
 * tcp_client.cpp
 * TcpClient using Boost.Asio.
 * Doron Wolinsky
 * March 2026
 */

#include "tcp_client.hpp"

using boost::asio::ip::tcp;

void TcpClient::connect_to_server(const std::string& address, uint16_t port) {
	auto port_str = std::to_string(port);

	tcp::resolver::results_type res = resolver.resolve(address, port_str);

	boost::asio::connect(sock, res);
}

void TcpClient::write_to_socket(const std::vector<uint8_t>& request) {
	if (request.empty())
		return;

	boost::asio::write(sock, boost::asio::buffer(request.data(), request.size()));
}

std::vector<uint8_t> TcpClient::read_n_bytes(size_t n) {
	std::vector<uint8_t> reply(n);

	boost::asio::read(sock, boost::asio::buffer(reply.data(), reply.size()));

	return reply;
}

void TcpClient::safe_close_socket() {

	if (sock.is_open()) {

		boost::system::error_code ec;

		sock.shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
		sock.close(ec);

		if (ec)
			// ignore errors during shutdown
			return;
	}
}