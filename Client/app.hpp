/**
 * app.hpp
 *
 * Main client application class.
 * Handles the menu loop and connects menu actions to the client flow functions.
 *
 *
 * Doron Wolinsky
 * March 2026
 */

#ifndef APP_HPP
#define APP_HPP

#include "config.hpp"
#include "tcp_client.hpp"
#include "client_state.hpp"
#include "protocol.hpp"
#include "client_flow.hpp"
#include <string>
#include <thread>
#include <mutex>
#include <chrono>
#include <condition_variable>

#define TRY_AGAIN_VALUE -1

class ClientApp {
	ServerInfo server_;
	SelfState state_;
	std::string me_info_path_;
	std::string server_info_path_;
	TcpClient client_;
	bool connected_;
	std::vector<MessageEntry> cached_messages_;
	std::mutex messages_mutex_;
	std::mutex socket_mutex_;
	std::mutex state_mutex_;
	std::thread pull_thread_;
	bool running_ = false;
	std::condition_variable pull_cv_;
	std::mutex pull_mutex_;


	// Load files, connect to server and load identity if me.info exists
	void initialize();

	// Connect only if not already connected
	void connect_to_server();

	// Print the client menu
	void print_menu() const;

	// Read one menu choice from the user
	int read_menu_choice();

	// Make sure the client is already registered
	void ensure_registered() const;

	// Validate user name before sending it to the server
	void ensure_name_validity(const std::string& name) const;

	// Menu option 110
	void handle_register();

	// Menu option 120
	void handle_clients_list();

	// Menu option 130
	void handle_request_public_key();

	// Menu option 140
	void handle_waiting_messages();

	// Menu option 150
	void handle_send_text_message();

	// Menu option 151
	void handle_send_symkey_request();

	// Menu option 152
	void handle_send_symkey_message();

	// Close socket and exit
	void handle_exit();

	// Pull waiting messages in the background once a minute and keep them locally
	void pull_messages_loop();


public:
	ClientApp();
	void run();
};

#endif // APP_HPP