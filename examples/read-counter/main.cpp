//
// main.cpp
//
// Read DB_NestedTest.counter from the sample program in tests/data/plc/verify.
//
// Copyright (c) 2026, Aleph ONE Software Engineering LLC.
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#include "s7cp/Client.h"
#include <charconv>
#include <cstdint>
#include <iostream>
#include <string_view>


int main(int argc, char** argv)
{
	const bool help = argc == 2 && std::string_view(argv[1]) == "--help";
	if (help || argc < 3 || argc > 4)
	{
		std::cout << "Read DB_NestedTest.counter from a test PLC.\n"
			"Usage: read-counter <host> <certificate-sha256> [port]\n";
		return help ? 0 : 2;
	}

	const std::string_view pin(argv[2]);
	if (pin.size() != 64 || pin.find_first_not_of("0123456789abcdefABCDEF") != std::string_view::npos)
	{
		std::cerr << "Provide the trusted certificate fingerprint as 64 hex digits.\n";
		return 2;
	}

	std::uint16_t port = 102;
	if (argc == 4)
	{
		const std::string_view text(argv[3]);
		const auto end = text.data() + text.size();
		const auto result = std::from_chars(text.data(), end, port);
		if (result.ec != std::errc{} || result.ptr != end || port == 0)
		{
			std::cerr << "Port must be between 1 and 65535.\n";
			return 2;
		}
	}

	try
	{
		s7cp::Client client;
		client.connect(argv[1], port, 5000, "", "", argv[2]);
		const auto counter = client.read("DB_NestedTest.counter");
		if (counter.type != s7cp::ValueType::Int16)
		{
			std::cerr << "Expected DB_NestedTest.counter to be an INT.\n";
			return 1;
		}
		std::cout << "DB_NestedTest.counter = " << counter.i << '\n';
	}
	catch (const s7cp::S7cpException& exc)
	{
		std::cerr << exc.what() << '\n';
		return 1;
	}
	return 0;
}
