/**
 * app.cpp
 * Main client application.
 * Handles the menu loop and connects each menu option
 * to the matching client flow.
 * Doron Wolinsky
 * March 2026
 */

#include "app.hpp"

ClientApp::ClientApp() {
	me_info_path_ = "me.info";
	server_info_path_ = "server.info";
	connected_ = false;
}

void ClientApp::connect_to_server() {
	if (!connected_) {
		client_.connect_to_server(server_.host, server_.port);
		connected_ = true;
	}
}

void ClientApp::initialize() {
	server_ = load_server_info(server_info_path_);
	connect_to_server();

	if (file_exists(me_info_path_))
		state_.self_identity = load_identity_public(me_info_path_);
}

void ClientApp::print_menu() const {
	std::cout << "MessageU client at your service.\n" << std::endl;
	std::cout << "110) Register" << std::endl;
	std::cout << "120) Request for clients list" << std::endl;
	std::cout << "130) Request for public key" << std::endl;
	std::cout << "140) Request for waiting messages" << std::endl;
	std::cout << "150) Send a text message" << std::endl;
	std::cout << "151) Send a request for symmetric key" << std::endl;
	std::cout << "152) Send your symmetric key" << std::endl;
	std::cout << "0) Exit client" << std::endl;
	std::cout << "?" << std::endl;
}

int ClientApp::read_menu_choice() {
	std::string line;
	std::getline(std::cin, line);

	if (line.empty())
		return TRY_AGAIN_VALUE;

	if (line.size() > 3 || line.size() == 2)
		return TRY_AGAIN_VALUE;
	for (char c : line) {
		if (!std::isdigit((unsigned char)c))
			return TRY_AGAIN_VALUE;
	}

	int choice = std::stoi(line);

	std::cout << std::endl;
	return choice;
}

void ClientApp::ensure_registered() const {
	if (state_.self_identity.name.empty())
		throw std::invalid_argument("Client is not registered");
}

void ClientApp::ensure_name_validity(const std::string& name) const {
	if (name.empty())
		throw std::invalid_argument("Name cannot be empty");
	if (name.size() > NAME_SIZE)
		throw std::invalid_argument("Name cannot be longer than " + std::to_string(NAME_SIZE) + " characters");
	if (name.find('\n') != std::string::npos)
		throw std::invalid_argument("Name cannot contain new line characters");
	if (std::all_of(name.begin(), name.end(), [](char c){ return std::isspace((unsigned char)c); }))
		throw std::invalid_argument("Name cannot contain only whitespace characters");
	if (std::any_of(name.begin(), name.end(), [](char c){ return static_cast<unsigned char>(c) > 127; }))
		throw std::invalid_argument("Name cannot contain non-ASCII characters");
}

void ClientApp::handle_register() {
	if (file_exists(me_info_path_)) {
		std::cout << "You are already a registered user." << std::endl;
		return;
	}

	std::cout << "Please enter a user name:" << std::endl;
	std::string user_name;
	std::getline(std::cin, user_name);

	try {
		ensure_name_validity(user_name);
	} catch (const std::invalid_argument& e) {
		std::cout << "Invalid name: " << e.what() << std::endl;
		return;
	}
	

	KeyPair keys = generate_rsa_keypair();
	std::array<uint8_t, PUBLIC_KEY_SIZE> pubkey_bytes = public_key_to_bytes(keys.pubkey);
	std::string private_key_base64 = private_key_to_base64(keys.privkey);

	ClientId uuid;
	{
		std::lock_guard<std::mutex> socket_lock(socket_mutex_);
		uuid = register_client(client_, user_name, pubkey_bytes);
	}
	create_me_info(me_info_path_, user_name, uuid, private_key_base64);

	{
		std::lock_guard<std::mutex> state_lock(state_mutex_);
		state_.self_identity = load_identity_public(me_info_path_);
	}

	std::cout << "The user was successfully registered" << std::endl;
}

void ClientApp::handle_clients_list() {
	ensure_registered();

	std::vector<ClientListEntry> entries;
	{
		std::lock_guard<std::mutex> socket_lock(socket_mutex_);
		entries = request_clients_list(client_, state_.self_identity);
	}

	if (entries.empty()) {
		std::cout << "No other registered users were found." << std::endl;
		return;
	}

	{
		std::lock_guard<std::mutex> state_lock(state_mutex_);
		merge_clients_list_2101(state_, entries);
	}

	std::cout << "The registered clients are:" << std::endl;
	for (const ClientListEntry& entry : entries)
		std::cout << entry.name << std::endl;

	std::cout << std::endl;
}

void ClientApp::handle_request_public_key() {
	ensure_registered();

	std::cout << "Please enter the target user name:" << std::endl;
	std::string target_name;
	std::getline(std::cin, target_name);

	try {
		ensure_name_validity(target_name);
	}
	catch (const std::invalid_argument& e) {
		std::cout << "Invalid name: " << e.what() << std::endl;
		return;
	}

	ClientId target_id;
	{
		std::lock_guard<std::mutex> state_lock(state_mutex_);
		KnownClient* target = find_client_by_name(state_, target_name);
		if (target == nullptr) {
			std::cout << "The user " << target_name
				<< " is not known. Please request the clients list first." << std::endl;
			return;
		}
		target_id = target->id;
	}

	GetPubkeyResponse res;
	{
		std::lock_guard<std::mutex> socket_lock(socket_mutex_);
		res = request_public_key(client_, state_.self_identity, target_id);
	}
	{
		std::lock_guard<std::mutex> state_lock(state_mutex_);
		update_client_pubkey(state_, res.id, res.pubkey_bytes);
	}

	std::cout << "Public key for " << target_name << " received successfully." << std::endl;
}

void ClientApp::handle_waiting_messages() {
	ensure_registered();

	std::vector<MessageEntry> messages;
	{
		std::lock_guard<std::mutex> lock(messages_mutex_);
		messages = cached_messages_;
		cached_messages_.clear();
	}
	try { // pull fresh messages from server and add to cached messages
		std::vector<MessageEntry> fresh_messages;
		{
			std::lock_guard<std::mutex> socket_lock(socket_mutex_);
			fresh_messages = request_waiting_messages(client_, state_.self_identity);
		}

		messages.insert(messages.end(), fresh_messages.begin(), fresh_messages.end());
	}
	catch (const std::exception& e) {
		// server unavailable - ignore
	}

	if (messages.empty()) {
		std::cout << "No waiting messages." << std::endl;
		return;
	}

	for (const MessageEntry& msg : messages) {
		std::string sender_name;
		std::string content_text;
		{
			std::lock_guard<std::mutex> state_lock(state_mutex_);
			KnownClient* sender = find_client_by_id(state_, msg.from);
			sender_name = (sender != nullptr) ? sender->name : "<unknown>";
			content_text = process_waiting_message(msg, me_info_path_, state_);
		}

		std::cout << "From: " << sender_name << std::endl;
		std::cout << "Content:" << std::endl;
		std::cout << content_text << std::endl;
		std::cout << "-----<EOM>-----" << std::endl;
	}
	messages.clear();
}

void ClientApp::handle_send_text_message() {
	ensure_registered();

	std::cout << "Please enter the target user name:" << std::endl;
	std::string target_name;
	std::getline(std::cin, target_name);
	try {
		ensure_name_validity(target_name);
	}
	catch (const std::invalid_argument& e) {
		std::cout << "Invalid name: " << e.what() << std::endl;
		return;
	}

	std::cout << "Please enter the message text:" << std::endl;
	std::string text;
	std::getline(std::cin, text);

	ClientId text_target_id;
	{
		std::lock_guard<std::mutex> state_lock(state_mutex_);
		KnownClient* target = find_client_by_name(state_, target_name);
		if (target == nullptr) {
			std::cout << "The user " << target_name << " is not known locally. Please request the clients list first." << std::endl;
			return;
		}
		text_target_id = target->id;
	}

	{
		std::lock_guard<std::mutex> socket_lock(socket_mutex_);
		send_text_message(client_, state_.self_identity, state_, text_target_id, text);
	}
	std::cout << "Message sent successfully." << std::endl;
}

void ClientApp::handle_send_symkey_request() {
	ensure_registered();

	std::cout << "Please enter the target user name:" << std::endl;
	std::string target_name;
	std::getline(std::cin, target_name);
	try {
		ensure_name_validity(target_name);
	}
	catch (const std::invalid_argument& e) {
		std::cout << "Invalid name: " << e.what() << std::endl;
		return;
	}

	ClientId symreq_target_id;
	{
		std::lock_guard<std::mutex> state_lock(state_mutex_);
		KnownClient* target = find_client_by_name(state_, target_name);
		if (target == nullptr) {
			std::cout << "The user " << target_name << " is not known locally. Please request the clients list first." << std::endl;
			return;
		}
		symreq_target_id = target->id;
	}

	{
		std::lock_guard<std::mutex> socket_lock(socket_mutex_);
		send_symkey_request(client_, state_.self_identity, symreq_target_id);
	}
	std::cout << "Symmetric key request sent successfully.\n" << 
		"Wait for your target to reply before sending text messages." << std::endl;
}

void ClientApp::handle_send_symkey_message() {
	ensure_registered();

	std::cout << "Please enter the target user name:" << std::endl;
	std::string target_name;
	std::getline(std::cin, target_name);
	try {
		ensure_name_validity(target_name);
	}
	catch (const std::invalid_argument& e) {
		std::cout << "Invalid name: " << e.what() << std::endl;
		return;
	}

	ClientId symsend_target_id;
	{
		std::lock_guard<std::mutex> state_lock(state_mutex_);
		KnownClient* target = find_client_by_name(state_, target_name);
		if (target == nullptr) {
			std::cout << "The user " << target_name << " is not known locally. Please request the clients list first." << std::endl;
			return;
		}
		symsend_target_id = target->id;
	}

	{
		std::lock_guard<std::mutex> socket_lock(socket_mutex_);
		send_symkey_message(client_, state_.self_identity, state_, symsend_target_id);
	}
	std::cout << "Symmetric key sent successfully." << std::endl;
}

void ClientApp::handle_exit() {
	client_.safe_close_socket();
}

void ClientApp::pull_messages_loop() {
	while (running_) {
		try {
			Identity self;
			bool registered;
			{
				std::lock_guard<std::mutex> state_lock(state_mutex_);
				registered = !state_.self_identity.name.empty();
				if (registered)
					self = state_.self_identity;
			}

			if (registered) {
				std::vector<ClientListEntry> entries;
				std::vector<MessageEntry> msgs;

				{
					std::lock_guard<std::mutex> socket_lock(socket_mutex_);
					entries = request_clients_list(client_, self);
					msgs = request_waiting_messages(client_, self);
				}

				if (!entries.empty()) {
					std::lock_guard<std::mutex> state_lock(state_mutex_);
					merge_clients_list_2101(state_, entries);
				}

				if (!msgs.empty()) {
					std::lock_guard<std::mutex> lock(messages_mutex_);
					cached_messages_.insert(cached_messages_.end(), msgs.begin(), msgs.end());
				}
			}
		} catch (const std::exception& e) {
			// Ignore - try again after 1 minute.
		}
		std::unique_lock<std::mutex> lock(pull_mutex_);
		pull_cv_.wait_for(lock, std::chrono::minutes(1), [this]() {
			return !running_;
			});
	}
}



void ClientApp::run() {
	try {
		initialize();
	}
	catch (const std::exception& e) {
		std::cout << "Problem with initialization: " << e.what() << std::endl;
		handle_exit();
		return;
	}
	running_ = true;
	pull_thread_ = std::thread(&ClientApp::pull_messages_loop, this);
	while (true) {
		print_menu();

		int choice = read_menu_choice();
		if (choice == TRY_AGAIN_VALUE) {
			std::cout << "Enter a valid number from the menu please." << std::endl;
			continue;
		}

		try {
			if (choice == 110)
				handle_register();
			else if (choice == 120)
				handle_clients_list();
			else if (choice == 130)
				handle_request_public_key();
			else if (choice == 140)
				handle_waiting_messages();
			else if (choice == 150)
				handle_send_text_message();
			else if (choice == 151)
				handle_send_symkey_request();
			else if (choice == 152)
				handle_send_symkey_message();
			else if (choice == 0) {
				running_ = false;
				pull_cv_.notify_one();

				if (pull_thread_.joinable())
					pull_thread_.join();

				handle_exit();
				break;
			}
			else
				std::cout << "Enter a valid number from the menu please." << std::endl;
		}
		catch (const std::invalid_argument& e) {
			std::cout << e.what() << std::endl;
		}
		catch (const std::runtime_error& e) {
			std::string msg = e.what();
			if (msg == "server responded with an error")
				std::cout << msg << std::endl;
			else
				std::cout << "Operation failed: " << msg << std::endl;
		}
		catch (const std::exception& e) {
			std::cout << "Unexpected error: " << e.what() << std::endl;
		}
	}
}

