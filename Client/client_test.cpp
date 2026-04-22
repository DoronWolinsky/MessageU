#include "client_test.hpp"

static void expect(bool cond, const char* msg) {
    if (!cond) {
        ++failures;
        std::cerr << "[FAIL] " << msg << "\n";
    }
    else {
        std::cout << "[OK] " << msg << "\n";
    }
}

template <typename Fn>
static void expect_throw(Fn fn, const char* msg) {
    try {
        fn();
        ++failures;
        std::cerr << "[FAIL] " << msg << " (expected throw)\n";
    }
    catch (...) {
        std::cout << "[OK] " << msg << "\n";
    }
}

static void write_file(const char* path, const std::string& content) {
    std::ofstream out(path, std::ios::binary);
    out << content;
}

static void test_le_helpers() {
    std::vector<uint8_t> buf;

    append_u16_le(buf, 0x1234);
    append_u32_le(buf, 0x11223344);

    expect(buf.size() == 6, "LE: buffer size after appends");

    expect(buf[0] == 0x34 && buf[1] == 0x12, "LE: u16 little-endian order");
    expect(buf[2] == 0x44 && buf[3] == 0x33 &&
        buf[4] == 0x22 && buf[5] == 0x11, "LE: u32 little-endian order");

    size_t offset = 0;
    uint16_t v16 = read_u16_le(buf, offset);
    uint32_t v32 = read_u32_le(buf, offset);

    expect(v16 == 0x1234, "LE: read_u16_le restores value");
    expect(v32 == 0x11223344, "LE: read_u32_le restores value");
}

static void test_pack_request_header() {
    RequestHeader h{};

    for (int i = 0; i < CLIENT_ID_SIZE; ++i)
        h.client_id[i] = static_cast<uint8_t>(i);

    h.version = PROTOCOL_VERSION;
    h.code = REQ_REGISTER;
    h.payload_size = 0x11223344;

    auto buf = pack_request_header(h);

    expect(buf.size() == REQ_HEADER_SIZE, "Request header: size is 23 bytes");

    // client_id bytes
    for (int i = 0; i < CLIENT_ID_SIZE; ++i) {
        expect(buf[i] == i, "Request header: client_id byte");
    }

    expect(buf[16] == PROTOCOL_VERSION, "Request header: version");

    expect(buf[17] == (REQ_REGISTER & 0xFF) &&
        buf[18] == ((REQ_REGISTER >> 8) & 0xFF),
        "Request header: code little-endian");

    expect(buf[19] == 0x44 && buf[20] == 0x33 &&
        buf[21] == 0x22 && buf[22] == 0x11,
        "Request header: payload_size little-endian");
}

static void test_unpack_response_header_ok() {
    std::vector<uint8_t> buf;

    buf.push_back(PROTOCOL_VERSION);        // version
    append_u16_le(buf, RES_REGISTER_OK);     // code
    append_u32_le(buf, 0xAABBCCDD);          // payload_size

    expect(buf.size() == RES_HEADER_SIZE, "Response header buffer size");

    ResponseHeader rh = unpack_response_header(buf);

    expect(rh.version == PROTOCOL_VERSION, "Response header: version parsed");
    expect(rh.code == RES_REGISTER_OK, "Response header: code parsed");
    expect(rh.payload_size == 0xAABBCCDD, "Response header: payload_size parsed");
}

static void test_unpack_response_header_bad_size() {
    std::vector<uint8_t> buf = { 1, 2, 3 }; 

    expect_throw([&] {
        unpack_response_header(buf);
        }, "Response header: invalid size throws");
}

static void test_smoke_701_clients_list() {
    std::cout << "=== Smoke: TCP + 701 header/response ===\n";

    
    write_file("server_test.info", "127.0.0.1:1357\n");

    ServerInfo s = load_server_info("server_test.info");

    TcpClient c;
    try {
        c.connect_to_server(s.host, s.port);
    }
    catch (const std::exception& e) {
        
        std::cout << "[SKIP] smoke: cannot connect to server (" << e.what() << ")\n";
        std::remove("server_test.info");
        return;
    }

    RequestHeader h{};
    for (int i = 0; i < CLIENT_ID_SIZE; ++i) h.client_id[i] = 0;

    h.version = PROTOCOL_VERSION;
    h.code = REQ_CLIENTS_LIST;      // 701
    h.payload_size = 0;

    auto req = pack_request_header(h);
    expect(req.size() == REQ_HEADER_SIZE, "smoke: request header size 23");

    try {
        c.write_to_socket(req);

        auto hdr_bytes = c.read_n_bytes(RES_HEADER_SIZE);
        expect(hdr_bytes.size() == RES_HEADER_SIZE, "smoke: read response header 7");

        ResponseHeader rh = unpack_response_header(hdr_bytes);

        // basic sanity
        expect(rh.version == PROTOCOL_VERSION, "smoke: response version");
        expect(rh.payload_size <= RES_MAX_SIZE, "smoke: payload_size under cap");

        std::vector<uint8_t> payload;
        if (rh.payload_size > 0) {
            payload = c.read_n_bytes(rh.payload_size);
            expect(payload.size() == rh.payload_size, "smoke: payload size matches header");
        }
        else {
            expect(true, "smoke: payload_size == 0");
        }

        // Accept either OK list or server error; both prove the pipeline works.
        bool code_ok = (rh.code == RES_CLIENTS_LIST) || (rh.code == RES_ERROR);
        expect(code_ok, "smoke: response code is 2101 or 9000");

        std::cout << "smoke: code=" << rh.code
            << " payload_size=" << rh.payload_size << "\n";
    }
    catch (const std::exception& e) {
        expect(false, "smoke: exception during request/response");
        std::cout << "smoke exception: " << e.what() << "\n";
    }

    std::remove("server_test.info");
}

static void test_client_flow_701() {
    std::cout << "=== ClientFlow: 701 round-trip ===\n";

    write_file("server_test.info", "127.0.0.1:1357\n");
    ServerInfo s = load_server_info("server_test.info");

    TcpClient c;
    try {
        c.connect_to_server(s.host, s.port);
    }
    catch (const std::exception& e) {
        std::cout << "[SKIP] client_flow: cannot connect (" << e.what() << ")\n";
        std::remove("server_test.info");
        return;
    }

    RequestHeader h{};
    for (int i = 0; i < CLIENT_ID_SIZE; ++i) h.client_id[i] = 0;
    h.version = PROTOCOL_VERSION;
    h.code = REQ_CLIENTS_LIST;
    h.payload_size = 0;

    std::vector<uint8_t> payload;

    try {
        Response r = send_request(c, h, payload);

        bool code_ok = (r.header.code == RES_CLIENTS_LIST) || (r.header.code == RES_ERROR);
        expect(code_ok, "client_flow: code is 2101 or 9000");
        expect(r.payload.size() == r.header.payload_size, "client_flow: payload size matches header");
        std::cout << "client_flow: code=" << r.header.code
            << " payload_size=" << r.header.payload_size << "\n";
    }
    catch (const std::exception& e) {
        expect(false, "client_flow: exception during send_request");
        std::cout << "client_flow exception: " << e.what() << "\n";
    }

    std::remove("server_test.info");
}

static void test_read_u32_le_high_bits() {
    std::vector<uint8_t> buf;
    append_u32_le(buf, 0xFF000001u); 

    size_t off = 0;
    uint32_t v = read_u32_le(buf, off);

    expect(v == 0xFF000001u, "LE: read_u32_le handles high bits (0xFF000001)");
    expect(off == 4, "LE: read_u32_le advances offset by 4");
}


static std::vector<uint8_t> make_2101_entry(uint8_t id_seed, const std::string& name) {
    std::vector<uint8_t> out;

    // Client ID (16)
    for (int i = 0; i < CLIENT_ID_SIZE; ++i)
        out.push_back(static_cast<uint8_t>(id_seed + i));

    
    std::vector<uint8_t> namebuf(NAME_SIZE, 0);
    
    size_t n = std::min(name.size(), static_cast<size_t>(NAME_SIZE - 1));
    for (size_t i = 0; i < n; ++i)
        namebuf[i] = static_cast<uint8_t>(name[i]);
    namebuf[n] = 0; // null terminator

    out.insert(out.end(), namebuf.begin(), namebuf.end());
    return out;
}

static void test_parse_2101_empty_payload() {
    std::vector<uint8_t> payload;
    auto v = parse_clients_list_2101(payload);
    expect(v.size() == 0, "2101: empty payload -> empty list");
}

static void test_parse_2101_one_entry_ok() {
    auto payload = make_2101_entry(10, "Alice");

    auto v = parse_clients_list_2101(payload);
    expect(v.size() == 1, "2101: one entry parsed");

    
    expect(v[0].id[0] == 10 && v[0].id[15] == 25, "2101: client id bytes parsed");

    
    expect(std::string(v[0].name) == "Alice", "2101: client name parsed until null terminator");
}

static void test_parse_2101_many_entries_ok() {
    std::vector<uint8_t> payload;
    auto e1 = make_2101_entry(1, "A");
    auto e2 = make_2101_entry(50, "Bob");
    auto e3 = make_2101_entry(100, "Charlie");

    payload.insert(payload.end(), e1.begin(), e1.end());
    payload.insert(payload.end(), e2.begin(), e2.end());
    payload.insert(payload.end(), e3.begin(), e3.end());

    auto v = parse_clients_list_2101(payload);
    expect(v.size() == 3, "2101: three entries parsed");
    expect(std::string(v[1].name) == "Bob", "2101: middle entry name");
    expect(v[2].id[0] == 100, "2101: third entry id[0]");
}

static void test_parse_2101_bad_size_throws() {
    
    std::vector<uint8_t> payload(1, 0x00);

    expect_throw([&] {
        parse_clients_list_2101(payload);
        }, "2101: payload size not multiple of 271 -> throws");
}

static void test_parse_2101_missing_null_throws() {
    
    std::vector<uint8_t> payload;
    // ID
    for (int i = 0; i < CLIENT_ID_SIZE; ++i) payload.push_back(static_cast<uint8_t>(i));
    
    for (int i = 0; i < NAME_SIZE; ++i) payload.push_back(static_cast<uint8_t>('X'));

    expect_throw([&] {
        parse_clients_list_2101(payload);
        }, "2101: name field missing null terminator -> throws");
}

static void test_702_payload_is_target_id() {
    ClientId target{};
    for (int i = 0; i < CLIENT_ID_SIZE; ++i) target[i] = static_cast<uint8_t>(i + 1);

    auto payload = build_get_pubkey_payload_702(target);

    expect(payload.size() == CLIENT_ID_SIZE, "702: payload size is 16");
    expect(std::equal(payload.begin(), payload.end(), target.begin()), "702: payload equals target id bytes");
}

static void test_parse_2102_ok() {
    ClientId id{};
    for (int i = 0; i < CLIENT_ID_SIZE; ++i) id[i] = static_cast<uint8_t>(100 + i);

    std::array<uint8_t, PUBLIC_KEY_SIZE> key{};
    for (int i = 0; i < PUBLIC_KEY_SIZE; ++i) key[i] = static_cast<uint8_t>(i);

    std::vector<uint8_t> payload;
    payload.insert(payload.end(), id.begin(), id.end());
    payload.insert(payload.end(), key.begin(), key.end());

    auto res = parse_get_pubkey_2102(payload);

    expect(res.id[0] == id[0] && res.id[15] == id[15], "2102: id parsed");
    expect(res.pubkey_bytes[0] == key[0] && res.pubkey_bytes[159] == key[159], "2102: pubkey parsed");
}

static void test_parse_2102_bad_size_throws() {
    std::vector<uint8_t> payload(1, 0x00); 
    expect_throw([&] { parse_get_pubkey_2102(payload); }, "2102: bad payload size throws");
}

static ClientId make_client_id(uint8_t seed) {
    ClientId id{};
    for (int i = 0; i < CLIENT_ID_SIZE; ++i)
        id[i] = static_cast<uint8_t>(seed + i);
    return id;
}

static void test_state_find_client_by_id_empty() {
    SelfState state{};
    ClientId id = make_client_id(1);

    KnownClient* p = find_client_by_id(state, id);
    expect(p == nullptr, "state: find_client_by_id on empty state returns nullptr");
}

static void test_state_find_client_by_id_found() {
    SelfState state{};
    ClientId id = make_client_id(10);

    update_client_basic(state, id, "Alice");

    KnownClient* p = find_client_by_id(state, id);
    expect(p != nullptr, "state: find_client_by_id finds existing client");
    expect(p && std::string(p->name) == "Alice", "state: found client has correct name");
}

static void test_state_find_client_by_id_const_found() {
    SelfState state{};
    ClientId id = make_client_id(20);

    update_client_basic(state, id, "Bob");

    const SelfState& cstate = state;
    const KnownClient* p = find_client_by_id(cstate, id);

    expect(p != nullptr, "state: const find_client_by_id finds existing client");
    expect(p && std::string(p->name) == "Bob", "state: const found client has correct name");
}

static void test_state_find_client_by_name_found() {
    SelfState state{};
    ClientId id = make_client_id(30);

    update_client_basic(state, id, "Charlie");

    KnownClient* p = find_client_by_name(state, "Charlie");
    expect(p != nullptr, "state: find_client_by_name finds existing client");
    expect(p->id == id, "state: find_client_by_name returns correct client");
}

static void test_state_find_client_by_name_missing() {
    SelfState state{};
    ClientId id = make_client_id(40);

    update_client_basic(state, id, "Dana");

    KnownClient* p = find_client_by_name(state, "Eli");
    expect(p == nullptr, "state: find_client_by_name returns nullptr when missing");
}

static void test_state_update_client_basic_adds_new() {
    SelfState state{};
    ClientId id = make_client_id(50);

    update_client_basic(state, id, "Eve");

    expect(state.known_clients.size() == 1, "state: update_client_basic adds new client");
    expect(state.known_clients[0].id == id, "state: new client id stored");
    expect(std::string(state.known_clients[0].name) == "Eve", "state: new client name stored");
    expect(state.known_clients[0].has_pubkey == false, "state: new client has_pubkey false");
    expect(state.known_clients[0].has_symkey == false, "state: new client has_symkey false");
}

static void test_state_update_client_basic_updates_existing() {
    SelfState state{};
    ClientId id = make_client_id(60);

    update_client_basic(state, id, "First");
    update_client_basic(state, id, "Second");

    expect(state.known_clients.size() == 1, "state: update_client_basic does not duplicate existing client");
    expect(std::string(state.known_clients[0].name) == "Second", "state: update_client_basic updates existing name");
}

static void test_state_merge_clients_list_2101() {
    SelfState state{};

    ClientListEntry a{};
    a.id = make_client_id(70);
    std::copy_n("Alice", std::strlen("Alice"), a.name);
    a.name[NAME_SIZE - 1] = '\0';

    ClientListEntry b{};
    b.id = make_client_id(90);
    std::copy_n("Bob", std::strlen("Bob"), b.name);
    b.name[NAME_SIZE - 1] = '\0';

    std::vector<ClientListEntry> entries{ a, b };
    merge_clients_list_2101(state, entries);

    expect(state.known_clients.size() == 2, "state: merge_clients_list_2101 inserts all clients");
    expect(std::string(state.known_clients[0].name) == "Alice", "state: merge first client name");
    expect(std::string(state.known_clients[1].name) == "Bob", "state: merge second client name");
}

static void test_state_update_client_pubkey_ok() {
    SelfState state{};
    ClientId id = make_client_id(100);
    update_client_basic(state, id, "PubUser");

    std::array<uint8_t, PUBLIC_KEY_SIZE> key{};
    for (int i = 0; i < PUBLIC_KEY_SIZE; ++i)
        key[i] = static_cast<uint8_t>(i);

    update_client_pubkey(state, id, key);

    KnownClient* p = find_client_by_id(state, id);
    expect(p != nullptr, "state: update_client_pubkey target exists");
    expect(p && p->has_pubkey == true, "state: update_client_pubkey sets has_pubkey");
    expect(p->pubkey_bytes[0] == 0 && p->pubkey_bytes[PUBLIC_KEY_SIZE - 1] == PUBLIC_KEY_SIZE - 1,
        "state: update_client_pubkey stores bytes");
}

static void test_state_update_client_pubkey_missing_throws() {
    SelfState state{};
    ClientId id = make_client_id(110);

    std::array<uint8_t, PUBLIC_KEY_SIZE> key{};
    expect_throw([&] {
        update_client_pubkey(state, id, key);
        }, "state: update_client_pubkey on missing client throws");
}

static void test_state_set_client_symmetric_key_ok() {
    SelfState state{};
    ClientId id = make_client_id(120);
    update_client_basic(state, id, "SymUser");

    std::array<uint8_t, SYMMETRIC_KEY_SIZE> key{};
    for (int i = 0; i < SYMMETRIC_KEY_SIZE; ++i)
        key[i] = static_cast<uint8_t>(200 + i);

    set_client_symmetric_key(state, id, key);

    KnownClient* p = find_client_by_id(state, id);
    expect(p != nullptr, "state: set_client_symmetric_key target exists");
    expect(p->has_symkey == true, "state: set_client_symmetric_key sets has_symkey");
    expect(p->symkey_bytes[0] == 200 && p->symkey_bytes[SYMMETRIC_KEY_SIZE - 1] == 200 + SYMMETRIC_KEY_SIZE - 1,
        "state: set_client_symmetric_key stores bytes");
}

static void test_state_set_client_symmetric_key_missing_throws() {
    SelfState state{};
    ClientId id = make_client_id(130);

    std::array<uint8_t, SYMMETRIC_KEY_SIZE> key{};
    expect_throw([&] {
        set_client_symmetric_key(state, id, key);
        }, "state: set_client_symmetric_key on missing client throws");
}

int tests() {
    std::cout << "=== Client tests: config/utils ===\n";

    // ---- utils: parse_uuid_hex_32 ----
    expect_throw([] {
        hex_32_to_uuid_bytes("abc"); // too short
        }, "uuid: length must be 32");

    expect_throw([] {
        hex_32_to_uuid_bytes(std::string(32, 'g')); // invalid hex char
        }, "uuid: must be hex");

    {
        auto u = hex_32_to_uuid_bytes("00000000000000000000000000000000");
        expect(u[0] == 0 && u[15] == 0, "uuid: all zeros parses");
    }

    // ---- config: me.info ----
    write_file("me_test.info",
        "Doron\n"
        "00112233445566778899aabbccddeeff\n"
        "PRIVATEKEY\n"
    );

    {
        MeInfo me = load_me_info("me_test.info");
        expect(me.name == "Doron", "me.info: name loaded");
        expect(me.private_key_base64 == "PRIVATEKEY", "me.info: private key loaded");
        expect(me.uuid[0] == 0x00 && me.uuid[1] == 0x11, "me.info: uuid parsed");
    }

    write_file("me_bad.info",
        "OnlyTwoLines\n"
        "00112233445566778899aabbccddeeff\n"
    );
    expect_throw([] {
        load_me_info("me_bad.info");
        }, "me.info: must have exactly 3 lines");

    // ---- config: server.info ----
    write_file("server_test.info", "127.0.0.1:1357\n");
    {
        ServerInfo s = load_server_info("server_test.info");
        expect(s.host == "127.0.0.1", "server.info: host loaded");
        std::cout << "host is:" << s.host << "||" << std::endl;
        expect(s.port == 1357, "server.info: port loaded");
        std::cout << "port is:" << s.port << "||" << std::endl;
        std::cout << "sizeof(ServerInfo)=" << sizeof(ServerInfo) << "\n";
        std::cout << "sizeof(s.port)=" << sizeof(s.port) << "\n";
        std::cout << "port(dec uint16)=" << static_cast<unsigned>(s.port) << "\n";
    }

    write_file("server_bad.info", "127.0.0.1:\n");
    expect_throw([] {
        load_server_info("server_bad.info");
        }, "server.info: missing port invalid");
    

    // cleanup (optional)
    std::remove("me_test.info");
    std::remove("me_bad.info");
    std::remove("server_bad.info");

    std::cout << "=== Protocol tests ===\n";

    test_le_helpers();
    test_read_u32_le_high_bits();
    test_pack_request_header();
    test_unpack_response_header_ok();
    test_unpack_response_header_bad_size();

    test_smoke_701_clients_list();
    test_client_flow_701();

    test_parse_2101_empty_payload();
    test_parse_2101_one_entry_ok();
    test_parse_2101_many_entries_ok();
    test_parse_2101_bad_size_throws();
    test_parse_2101_missing_null_throws();
    
    test_702_payload_is_target_id();
    test_parse_2102_ok();
    test_parse_2102_bad_size_throws();

    std::cout << "=== Client state tests ===\n";

    test_state_find_client_by_id_empty();
    test_state_find_client_by_id_found();
    test_state_find_client_by_id_const_found();
    test_state_find_client_by_name_found();
    test_state_find_client_by_name_missing();
    test_state_update_client_basic_adds_new();
    test_state_update_client_basic_updates_existing();
    test_state_merge_clients_list_2101();
    test_state_update_client_pubkey_ok();
    test_state_update_client_pubkey_missing_throws();
    test_state_set_client_symmetric_key_ok();
    test_state_set_client_symmetric_key_missing_throws();

    std::cout << "=== Result: " << (failures == 0 ? "PASS" : "FAIL") << " (failures=" << failures << ")\n";
    return failures == 0 ? 0 : 1;
}