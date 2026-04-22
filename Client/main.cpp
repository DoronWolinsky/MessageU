/**
 * main.cpp
 * Entry point of MessageU client.
 * Doron Wolinsky
 * March 2026
 */

#include <iostream>
#include <exception>
#include "app.hpp"

int main() {
	std::cout << "MessageU Client Starting..." << std::endl;

	try {
		ClientApp messageu_app;
		messageu_app.run();
		return 0;
	}
	catch (const std::exception& e) {
		std::cerr << "The problem was: " << e.what() << std::endl;
		return 1;
	}
}