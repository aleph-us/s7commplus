// SPDX-License-Identifier: LGPL-3.0-or-later
//
// s7cp-cli: manual diagnostic tool for a live PLC or a PLCSIM Advanced instance.
// Without arguments it lists its commands.

#include <cstdio>
#include <charconv>
#include <string_view>
#include <cstdlib>
#include <cstring>
#include <string>

#include "s7cp/Client.h"

namespace {

const char* certificateEnv() {
    const char* pin = std::getenv("S7CP_CERT_SHA256");
    return pin ? pin : "";
}

// Credentials for legitimation, taken from env vars so they stay off the
// command line / process list. Empty password means no legitimation; a
// username selects the new-method user login (firmware >= V3.1).
const char* passwordEnv() {
    const char* p = std::getenv("S7CP_PASSWORD");
    return p ? p : "";
}
const char* usernameEnv() {
    const char* p = std::getenv("S7CP_USERNAME");
    return p ? p : "";
}

int cmdConnect(int argc, char** argv) {
    if (argc < 1) {
        std::fprintf(stderr, "usage: s7cp-cli connect <host> [port]\n");
        return 2;
    }
    std::string host = argv[0];
    uint16_t port = (argc >= 2) ? static_cast<uint16_t>(std::atoi(argv[1])) : 102;

    s7cp::Client client;
    try {
        std::printf("Connecting to %s:%u ...\n", host.c_str(), port);
        client.connect(host, port, 5000, passwordEnv(), usernameEnv(), certificateEnv());
        std::printf("TLS 1.3 handshake OK.\n");
        client.disconnect();
        return 0;
    } catch (const s7cp::S7cpException& e) {
        std::fprintf(stderr, "error [%s]: %s\n", s7cp::toString(e.error()), e.what());
        return 1;
    }
}

int cmdListDb(int argc, char** argv) {
    if (argc < 1) {
        std::fprintf(stderr, "usage: s7cp-cli listdb <host> [port]\n");
        return 2;
    }
    std::string host = argv[0];
    uint16_t port = (argc >= 2) ? static_cast<uint16_t>(std::atoi(argv[1])) : 102;

    s7cp::Client client;
    try {
        client.connect(host, port, 5000, passwordEnv(), usernameEnv(), certificateEnv());
        std::printf("Connected (sessionId=0x%08x). Datablocks:\n", client.sessionId());
        auto dbs = client.listDatablocks();
        if (dbs.empty())
            std::printf("  (none)\n");
        for (const auto& db : dbs)
            std::printf("  relId=0x%08x  tiRelId=0x%08x  %s\n",
                        db.relationId, db.typeInfoRelId, db.name.c_str());
        client.disconnect();
        return 0;
    } catch (const s7cp::S7cpException& e) {
        std::fprintf(stderr, "error [%s]: %s\n", s7cp::toString(e.error()), e.what());
        return 1;
    }
}

int cmdBrowse(int argc, char** argv) {
    if (argc < 1) {
        std::fprintf(stderr, "usage: s7cp-cli browse <host> [port]\n");
        return 2;
    }
    std::string host = argv[0];
    uint16_t port = (argc >= 2) ? static_cast<uint16_t>(std::atoi(argv[1])) : 102;

    s7cp::Client client;
    try {
        client.connect(host, port, 5000, passwordEnv(), usernameEnv(), certificateEnv());
        std::printf("Connected (sessionId=0x%08x). Symbols:\n", client.sessionId());
        bool truncated = false;
        auto vars = client.browse(&truncated);
        if (vars.empty()) std::printf("  (none)\n");
        for (const auto& v : vars) {
            std::printf("  %-24s  area=0x%08x lid=", v.symbol.c_str(), v.relationId);
            for (size_t i = 0; i < v.lids.size(); ++i)
                std::printf("%s%u", i ? "." : "", v.lids[i]);
            std::printf("  sdt=%u\n", v.softdataType);
        }
        if (truncated)
            std::fprintf(stderr, "The list is not complete: the PLC has too many symbols. "
                                 "The others can still be read by name.\n");
        client.disconnect();
        return 0;
    } catch (const s7cp::S7cpException& e) {
        std::fprintf(stderr, "error [%s]: %s\n", s7cp::toString(e.error()), e.what());
        return 1;
    }
}

int cmdRead(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: s7cp-cli read <host> <symbol> [port]\n");
        return 2;
    }
    std::string host = argv[0];
    std::string symbol = argv[1];
    uint16_t port = (argc >= 3) ? static_cast<uint16_t>(std::atoi(argv[2])) : 102;

    s7cp::Client client;
    try {
        client.connect(host, port, 5000, passwordEnv(), usernameEnv(), certificateEnv());
        s7cp::Value v = client.read(symbol);
        std::printf("%s = ", symbol.c_str());
        switch (v.type) {
            case s7cp::ValueType::Float:  std::printf("%.9g\n", v.d); break;
            case s7cp::ValueType::Double: std::printf("%.17g\n", v.d); break;
            case s7cp::ValueType::UInt64: std::printf("%llu\n", static_cast<unsigned long long>(v.i)); break;
            case s7cp::ValueType::String: std::printf("\"%s\"\n", v.s.c_str()); break;
            case s7cp::ValueType::Bool:   std::printf("%s\n", v.i ? "true" : "false"); break;
            default:                      std::printf("%lld\n", static_cast<long long>(v.i)); break;
        }
        client.disconnect();
        return 0;
    } catch (const s7cp::S7cpException& e) {
        std::fprintf(stderr, "error [%s]: %s\n", s7cp::toString(e.error()), e.what());
        return 1;
    }
}

int cmdWrite(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: s7cp-cli write <host> <symbol> <value> [port]\n");
        return 2;
    }
    std::string host = argv[0];
    std::string symbol = argv[1];
    uint16_t port = (argc >= 4) ? static_cast<uint16_t>(std::atoi(argv[3])) : 102;

    s7cp::Client client;
    try {
        client.connect(host, port, 5000, passwordEnv(), usernameEnv(), certificateEnv());
		s7cp::Value v;
		using Type = s7cp::ValueType;
		v.type = client.valueType(symbol);
		const std::string_view text(argv[2]);
		auto parse = [&](auto& dest)
		{
			const auto end = text.data() + text.size();
			const auto result = std::from_chars(text.data(), end, dest);
			if (result.ec != std::errc{} || result.ptr != end)
				throw s7cp::S7cpException(s7cp::Error::Unsupported, "Invalid value for " + symbol);
		};
		if (v.type == Type::String) v.s = text;
		else if (v.type == Type::Bool && (text == "true" || text == "false")) v.i = text == "true";
		else if (v.type == Type::Float || v.type == Type::Double) parse(v.d);
		else if (v.type == Type::UInt64)
		{
			uint64_t n;
			parse(n);
			v.i = static_cast<int64_t>(n);
		}
		else parse(v.i);
		client.write(symbol, v);
        std::printf("%s written\n", symbol.c_str());
        client.disconnect();
        return 0;
    } catch (const s7cp::S7cpException& e) {
        std::fprintf(stderr, "error [%s]: %s\n", s7cp::toString(e.error()), e.what());
        return 1;
    }
}

int cmdPing(int argc, char** argv) {
    if (argc < 1) {
        std::fprintf(stderr, "usage: s7cp-cli ping <host> [port]\n");
        return 2;
    }
    std::string host = argv[0];
    uint16_t port = (argc >= 2) ? static_cast<uint16_t>(std::atoi(argv[1])) : 102;

    s7cp::Client client;
    try {
        client.connect(host, port, 5000, passwordEnv(), usernameEnv(), certificateEnv());
        uint32_t level = client.protectionLevel();
        std::printf("Connected (sessionId=0x%08x). protectionLevel=%u (%s)\n",
                    client.sessionId(), level,
                    level == 1 ? "full access" : "restricted");
        client.disconnect();
        return 0;
    } catch (const s7cp::S7cpException& e) {
        std::fprintf(stderr, "error [%s]: %s\n", s7cp::toString(e.error()), e.what());
        return 1;
    }
}

int cmdTypeInfo(int argc, char** argv) {
    if (argc < 1) {
        std::fprintf(stderr, "usage: s7cp-cli typeinfo <host> [port] [outfile]\n");
        return 2;
    }
    std::string host = argv[0];
    uint16_t port = (argc >= 2) ? static_cast<uint16_t>(std::atoi(argv[1])) : 102;
    const char* outfile = (argc >= 3) ? argv[2] : nullptr;

    s7cp::Client client;
    try {
        client.connect(host, port, 5000, passwordEnv(), usernameEnv(), certificateEnv());
        auto raw = client.debugFetchTypeInfoContainer();
        std::printf("type-info container: %zu bytes\n", raw.size());
        if (outfile) {
            std::FILE* f = std::fopen(outfile, "wb");
            bool written = f && std::fwrite(raw.data(), 1, raw.size(), f) == raw.size();
            if (f && std::fclose(f) != 0) written = false;
            if (!written) {
                std::perror(outfile);
                return 1;
            }
            std::printf("written to %s\n", outfile);
        }
        client.disconnect();
        return 0;
    } catch (const s7cp::S7cpException& e) {
        std::fprintf(stderr, "error [%s]: %s\n", s7cp::toString(e.error()), e.what());
        return 1;
    }
}

} // namespace

int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0); // unbuffered so diagnostics survive
    if (argc < 2) {
        std::fprintf(stderr, "usage: s7cp-cli <command> [args]\n"
                             "commands:\n"
                             "  connect  <host> [port]                   bring up transport + TLS\n"
                             "  listdb   <host> [port]                   list datablocks\n"
                             "  browse   <host> [port]                   list symbols\n"
                             "  read     <host> <symbol> [port]          read one symbol\n"
                             "  write    <host> <symbol> <value> [port]  write one symbol\n"
                             "  ping     <host> [port]                   show the protection level\n"
                             "  typeinfo <host> [port] [outfile]         fetch the raw type information\n");
        return 2;
    }
    std::string cmd = argv[1];
    if (cmd == "connect") return cmdConnect(argc - 2, argv + 2);
    if (cmd == "listdb") return cmdListDb(argc - 2, argv + 2);
    if (cmd == "browse") return cmdBrowse(argc - 2, argv + 2);
    if (cmd == "read") return cmdRead(argc - 2, argv + 2);
    if (cmd == "write") return cmdWrite(argc - 2, argv + 2);
    if (cmd == "ping") return cmdPing(argc - 2, argv + 2);
    if (cmd == "typeinfo") return cmdTypeInfo(argc - 2, argv + 2);

    std::fprintf(stderr, "unknown command: %s\n", cmd.c_str());
    return 2;
}
