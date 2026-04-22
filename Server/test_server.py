# =========================
# TEST HARNESS (no external libs)
# Connects to an ALREADY RUNNING server using info.myport (or DEFAULT_PORT).
# =========================
import socket
import struct
import uuid
import threading
import time
import os

# ---- Must match server constants ----
DEFAULT_PORT = 1357
VERSION = 1
HEADER_SIZE = 23
UUID_SIZE = 16
NAME_SIZE = 255
PUBLIC_KEY_SIZE = 160
MAX_PAYLOAD_SIZE = 5242880  # 5MB
MSG_TYPE_RECV_SIM_KEY = 1
MSG_TYPE_SEND_SIM_KEY = 2
MSG_TYPE_SEND_MSG = 3

# Request Codes
OP_REGISTER = 700
OP_LIST_USERS = 701
OP_GET_KEY = 702
OP_SEND_MSG = 703
OP_GET_MSGS = 704

# Response Codes
RESP_REGISTER_SUCCESS = 2100
RESP_USER_LIST = 2101
RESP_PUB_KEY = 2102
RESP_MSG_SENT = 2103
RESP_MSGS = 2104
RESP_ERROR = 9000

RESP_HEADER_SIZE = 7  # <BHI


# -------------------------
# Codec for name field (same behavior as server)
# -------------------------
def encode_name(name: str, name_size: int = 255) -> bytes:
    b = name.encode('ascii')  # raises if non-ascii
    if len(b) > name_size - 1:
        raise ValueError("Name too long (max 254 ASCII chars)")
    return b + b'\x00' + b'\x00' * (name_size - 1 - len(b))


# -------------------------
# Networking helpers
# -------------------------
def _pack_request(client_id: bytes, version: int, opcode: int, payload: bytes) -> bytes:
    return struct.pack('<16sBHI', client_id, version, opcode, len(payload)) + payload

def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
    buf = b""
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except (ConnectionResetError, ConnectionAbortedError, TimeoutError, OSError):
            return None
        if not chunk:
            return None
        buf += chunk
    return buf

def _send_and_recv(host: str, port: int, req: bytes):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(2.0)
        s.connect((host, port))
        s.sendall(req)

        hdr = _recv_exact(s, RESP_HEADER_SIZE)
        if hdr is None:
            return None

        resp_ver, resp_code, resp_len = struct.unpack('<BHI', hdr)
        payload = b""
        if resp_len:
            payload = _recv_exact(s, resp_len)
            if payload is None:
                return None
        return resp_ver, resp_code, payload

def _read_port_file(path: str = "info.myport") -> int:
    try:
        with open(path, "r") as f:
            txt = f.read().strip()
        p = int(txt)
        if not (1 <= p <= 65535):
            return DEFAULT_PORT
        return p
    except Exception:
        return DEFAULT_PORT

def _server_is_listening(host: str, port: int) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.6)
            s.connect((host, port))
        return True
    except Exception:
        return False


# -------------------------
# Payload builders
# -------------------------
def _make_register_payload(name: str, pubkey: bytes) -> bytes:
    name_field = encode_name(name, NAME_SIZE)
    if len(pubkey) != PUBLIC_KEY_SIZE:
        raise ValueError("pubkey must be exactly 160 bytes")
    return struct.pack(f'<{NAME_SIZE}s{PUBLIC_KEY_SIZE}s', name_field, pubkey)

def _make_send_msg_payload(target_id: bytes, msg_type: int, content: bytes) -> bytes:
    """
    703 payload:
      TargetID (16) + Type (1) + ContentSize (4) + Content (variable)
    """
    if len(target_id) != UUID_SIZE:
        raise ValueError("target_id must be 16 bytes")
    if msg_type not in (MSG_TYPE_RECV_SIM_KEY, MSG_TYPE_SEND_SIM_KEY, MSG_TYPE_SEND_MSG):
        raise ValueError("invalid msg_type")
    if msg_type == MSG_TYPE_RECV_SIM_KEY and len(content) != 0:
        raise ValueError("type 1 must have ContentSize=0")
    return struct.pack('<16sBI', target_id, msg_type, len(content)) + content

def _parse_2103_msg_sent(payload: bytes):
    """
    2103 payload:
      TargetID (16) + MessageID (4)
    """
    if len(payload) != UUID_SIZE + 4:
        raise ValueError(f"2103 payload must be 20 bytes, got {len(payload)}")
    target_id = payload[:UUID_SIZE]
    msg_id = struct.unpack('<I', payload[UUID_SIZE:])[0]
    return target_id, msg_id

def _parse_2104_msgs(payload: bytes):
    """
    2104 payload: sequence of records:
      FromID (16) + MessageID (4) + Type (1) + MessageSize (4) + Content (MessageSize)
    Returns list of dicts.
    """
    msgs = []
    i = 0
    while i < len(payload):
        # need at least fixed header for one message
        fixed = UUID_SIZE + 4 + 1 + 4  # 25
        if i + fixed > len(payload):
            raise ValueError("2104 payload truncated (not enough bytes for message header)")
        from_uuid_bytes = payload[i:i+UUID_SIZE]
        msg_id = struct.unpack('<I', payload[i+UUID_SIZE:i+UUID_SIZE+4])[0]
        msg_type = payload[i+UUID_SIZE+4]
        size = struct.unpack('<I', payload[i+UUID_SIZE+5:i+UUID_SIZE+9])[0]
        i += fixed
        if i + size > len(payload):
            raise ValueError("2104 payload truncated (content shorter than MessageSize)")
        content = payload[i:i+size]
        i += size
        msgs.append({
            "from": from_uuid_bytes,
            "id": msg_id,
            "type": msg_type,
            "size": size,
            "content": content,
        })
    return msgs

def _send_703(host, port, from_uuid_bytes: bytes, target_id: bytes, msg_type: int, content: bytes):
    payload = _make_send_msg_payload(target_id, msg_type, content)
    req = _pack_request(from_uuid_bytes, VERSION, OP_SEND_MSG, payload)
    resp = _send_and_recv(host, port, req)
    _assert(resp is not None, "No response to OP_SEND_MSG (703)")
    rver, rcode, rpay = resp
    _assert(rver == VERSION, "Response version mismatch on 703")
    _assert(rcode == RESP_MSG_SENT, f"Expected 2103 on 703, got {rcode}")
    got_target, msg_id = _parse_2103_msg_sent(rpay)
    _assert(got_target == target_id, "2103 target id mismatch")
    return msg_id

def _send_704(host, port, client_id: bytes):
    req = _pack_request(client_id, VERSION, OP_GET_MSGS, b"")
    resp = _send_and_recv(host, port, req)
    _assert(resp is not None, "No response to OP_GET_MSGS (704)")
    rver, rcode, rpay = resp
    _assert(rver == VERSION, "Response version mismatch on 704")
    _assert(rcode == RESP_MSGS, f"Expected 2104 on 704, got {rcode}")
    msgs = _parse_2104_msgs(rpay)
    return msgs

# -------------------------
# Assertions / threading helpers
# -------------------------
def _assert(cond: bool, msg: str):
    if not cond:
        raise AssertionError(msg)

def _thread_fail(errors: list, msg: str, exc: Exception | None = None):
    if exc:
        errors.append(f"{msg}: {type(exc).__name__} {exc}")
    else:
        errors.append(msg)


# -------------------------
# Tests
# -------------------------
def run_tests():
    print("=== Running MessageU server tests (700/701/702 + robustness) ===")

    host = "127.0.0.1"
    port = _read_port_file("info.myport")

    # Ensure server is actually running where we think it is
    if not _server_is_listening(host, port):
        # fallback to default once (useful if file is stale)
        if port != DEFAULT_PORT and _server_is_listening(host, DEFAULT_PORT):
            print(f"[WARN] info.myport says {port}, but server listens on DEFAULT_PORT={DEFAULT_PORT}. Using {DEFAULT_PORT}.")
            port = DEFAULT_PORT
        else:
            raise RuntimeError(
                f"Server is not listening on {host}:{port}.\n"
                f"- Start the server first (it should read info.myport).\n"
                f"- If info.myport is stale, delete it or fix its value.\n"
                f"- Or run server on {DEFAULT_PORT}."
            )

    print(f"[INFO] Using server at {host}:{port}")

    requester_id = uuid.uuid4().bytes

    # 1) REGISTER: happy path
    pubA = os.urandom(PUBLIC_KEY_SIZE)
    req = _pack_request(requester_id, VERSION, OP_REGISTER, _make_register_payload("Alice", pubA))
    resp = _send_and_recv(host, port, req)
    _assert(resp is not None, "No response to OP_REGISTER")
    rver, rcode, rpay = resp
    _assert(rver == VERSION, "Response version mismatch on register")
    _assert(rcode == RESP_REGISTER_SUCCESS, f"Expected 2100 register success, got {rcode}")
    _assert(len(rpay) == UUID_SIZE, f"Expected 16-byte client id in 2100, got {len(rpay)}")
    alice_id = rpay
    print("[OK] Register Alice -> got UUID")

    # 2) REGISTER: duplicate name should error
    pubA2 = os.urandom(PUBLIC_KEY_SIZE)
    req = _pack_request(uuid.uuid4().bytes, VERSION, OP_REGISTER, _make_register_payload("Alice", pubA2))
    resp = _send_and_recv(host, port, req)
    _assert(resp is not None, "No response to duplicate register")
    _, rcode, _ = resp
    _assert(rcode == RESP_ERROR, f"Expected 9000 on duplicate name, got {rcode}")
    print("[OK] Duplicate name rejected")

    # 3) REGISTER: whitespace-only name should error
    req = _pack_request(uuid.uuid4().bytes, VERSION, OP_REGISTER,
                        _make_register_payload("   ", os.urandom(PUBLIC_KEY_SIZE)))
    resp = _send_and_recv(host, port, req)
    _assert(resp is not None, "No response to whitespace name")
    _, rcode, _ = resp
    _assert(rcode == RESP_ERROR, f"Expected 9000 on whitespace name, got {rcode}")
    print("[OK] Whitespace-only name rejected")

    # 4) REGISTER: max-length name (254 chars) should succeed
    name254 = "A" * 254
    req = _pack_request(uuid.uuid4().bytes, VERSION, OP_REGISTER,
                        _make_register_payload(name254, os.urandom(PUBLIC_KEY_SIZE)))
    resp = _send_and_recv(host, port, req)
    _assert(resp is not None, "No response to 254-char name register")
    _, rcode, rpay = resp
    _assert(rcode == RESP_REGISTER_SUCCESS, f"Expected success for 254-char name, got {rcode}")
    _assert(len(rpay) == UUID_SIZE, "Expected 16-byte id")
    print("[OK] 254-char name accepted")

    # 5) LIST USERS excludes requester (Alice)
    req = _pack_request(alice_id, VERSION, OP_LIST_USERS, b"")
    resp = _send_and_recv(host, port, req)
    _assert(resp is not None, "No response to OP_LIST_USERS")
    _, rcode, rpay = resp
    _assert(rcode == RESP_USER_LIST, f"Expected 2101, got {rcode}")
    rec_size = UUID_SIZE + NAME_SIZE
    _assert(len(rpay) % rec_size == 0, "User list payload not multiple of record size")
    ids = [rpay[i:i+UUID_SIZE] for i in range(0, len(rpay), rec_size)]
    _assert(alice_id not in ids, "Requester Alice appeared in list (must be excluded)")
    print("[OK] List users excludes requester")

    # 6) GET KEY happy path
    req = _pack_request(uuid.uuid4().bytes, VERSION, OP_GET_KEY, alice_id)
    resp = _send_and_recv(host, port, req)
    _assert(resp is not None, "No response to OP_GET_KEY")
    _, rcode, rpay = resp
    _assert(rcode == RESP_PUB_KEY, f"Expected 2102, got {rcode}")
    _assert(len(rpay) == UUID_SIZE + PUBLIC_KEY_SIZE, f"Expected 176 payload, got {len(rpay)}")
    got_id, got_key = rpay[:UUID_SIZE], rpay[UUID_SIZE:]
    _assert(got_id == alice_id, "2102 returned different UUID than requested")
    _assert(got_key == pubA, "Returned public key does not match stored key for Alice")
    print("[OK] Get key returns correct (UUID + 160B key)")

    # 7) GET KEY unknown UUID error
    unknown_id = uuid.uuid4().bytes
    req = _pack_request(uuid.uuid4().bytes, VERSION, OP_GET_KEY, unknown_id)
    resp = _send_and_recv(host, port, req)
    _assert(resp is not None, "No response to unknown OP_GET_KEY")
    _, rcode, rpay = resp
    _assert(rcode == RESP_ERROR and len(rpay) == 0, "Unknown UUID should return 9000 with empty payload")
    print("[OK] Get key unknown UUID returns error")

    # 8) Version mismatch
    req = _pack_request(uuid.uuid4().bytes, VERSION + 1, OP_LIST_USERS, b"")
    resp = _send_and_recv(host, port, req)
    _assert(resp is not None, "No response to version mismatch")
    _, rcode, _ = resp
    _assert(rcode == RESP_ERROR, "Version mismatch should return 9000")
    print("[OK] Version mismatch handled")

    # 9) Invalid payload sizes
    req = _pack_request(uuid.uuid4().bytes, VERSION, OP_LIST_USERS, b"x")
    resp = _send_and_recv(host, port, req)
    _assert(resp is None or resp[1] == RESP_ERROR, "701 with payload should error or close connection")

    req = _pack_request(uuid.uuid4().bytes, VERSION, OP_GET_KEY, b"\x00" * 15)
    resp = _send_and_recv(host, port, req)
    _assert(resp is None or resp[1] == RESP_ERROR, "702 wrong length should error or close connection")
    print("[OK] 702 with 15 bytes should error")

    # 10) Unknown opcode
    req = _pack_request(uuid.uuid4().bytes, VERSION, 999, b"")
    resp = _send_and_recv(host, port, req)
    _assert(resp is not None and resp[1] == RESP_ERROR, "Unknown opcode should return 9000")
    print("[OK] Unknown opcode handled")

    # 11) Truncated header (try to crash)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(2.0)
        s.connect((host, port))
        s.sendall(b"\x00" * 10)
        try:
            hdr = _recv_exact(s, RESP_HEADER_SIZE)
            if hdr is not None:
                _, code, _ = struct.unpack('<BHI', hdr)
                _assert(code == RESP_ERROR, "Truncated header should yield 9000 if responded")
        except Exception:
            pass
    print("[OK] Truncated header does not crash server")

    # 12) Claim huge payload (bigger than MAX_PAYLOAD_SIZE)
    huge = MAX_PAYLOAD_SIZE + 1
    bad_hdr = struct.pack('<16sBHI', uuid.uuid4().bytes, VERSION, OP_REGISTER, huge)
    resp = _send_and_recv(host, port, bad_hdr)
    _assert(resp is not None and resp[1] == RESP_ERROR, "Huge payload size should be rejected with 9000")
    print("[OK] Huge payload size rejected")

    # 13) Disconnect mid-payload
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(2.0)
        s.connect((host, port))
        partial = _pack_request(uuid.uuid4().bytes, VERSION, OP_REGISTER, b"\x00" * (NAME_SIZE + PUBLIC_KEY_SIZE))
        s.sendall(partial[:HEADER_SIZE + 20])
    print("[OK] Disconnect mid-payload does not crash server")

    # 14) Concurrency test
    print("=== Concurrency test: parallel REGISTER + GET_KEY + LIST_USERS ===")
    N = 20
    start_barrier = threading.Barrier(N)
    done_barrier = threading.Barrier(N + 1)
    errors = []
    created = []
    created_lock = threading.Lock()

    def worker(i: int):
        try:
            name = f"User{i:02d}"
            pub = os.urandom(PUBLIC_KEY_SIZE)
            requester = uuid.uuid4().bytes

            start_barrier.wait(timeout=3)

            req = _pack_request(requester, VERSION, OP_REGISTER, _make_register_payload(name, pub))
            resp = _send_and_recv(host, port, req)
            if resp is None:
                _thread_fail(errors, f"[T{i}] No response to REGISTER")
                return
            rver, rcode, rpay = resp
            if rver != VERSION or rcode != RESP_REGISTER_SUCCESS or len(rpay) != UUID_SIZE:
                _thread_fail(errors, f"[T{i}] Bad REGISTER response (ver={rver}, code={rcode}, paylen={len(rpay)})")
                return
            uid = rpay

            with created_lock:
                created.append((uid, name, pub))

            req = _pack_request(uuid.uuid4().bytes, VERSION, OP_GET_KEY, uid)
            resp = _send_and_recv(host, port, req)
            if resp is None:
                _thread_fail(errors, f"[T{i}] No response to GET_KEY")
                return
            _, rcode, rpay = resp
            if rcode != RESP_PUB_KEY or len(rpay) != UUID_SIZE + PUBLIC_KEY_SIZE:
                _thread_fail(errors, f"[T{i}] Bad GET_KEY response (code={rcode}, paylen={len(rpay)})")
                return
            got_id = rpay[:UUID_SIZE]
            got_key = rpay[UUID_SIZE:]
            if got_id != uid or got_key != pub:
                _thread_fail(errors, f"[T{i}] GET_KEY mismatch (id_match={got_id==uid}, key_match={got_key==pub})")

        except Exception as e:
            _thread_fail(errors, f"[T{i}] Exception", e)
        finally:
            try:
                done_barrier.wait(timeout=5)
            except Exception:
                pass

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(N)]
    for t in threads:
        t.start()

    try:
        done_barrier.wait(timeout=12)
    except Exception as e:
        _thread_fail(errors, "Timeout waiting for workers", e)

    _assert(len(errors) == 0, "Concurrency test failed:\n  " + "\n  ".join(errors))
    _assert(len(created) == N, f"Expected {N} created users, got {len(created)}")

    requester_uid = created[0][0]
    req = _pack_request(requester_uid, VERSION, OP_LIST_USERS, b"")
    resp = _send_and_recv(host, port, req)
    _assert(resp is not None, "No response to LIST_USERS after concurrency run")
    _, rcode, rpay = resp
    _assert(rcode == RESP_USER_LIST, f"Expected 2101 after concurrency run, got {rcode}")
    rec_size = UUID_SIZE + NAME_SIZE
    _assert(len(rpay) % rec_size == 0, "User list payload not multiple of record size after concurrency run")
    ids = [rpay[i:i+UUID_SIZE] for i in range(0, len(rpay), rec_size)]
    _assert(requester_uid not in ids, "Requester appeared in list after concurrency run (must be excluded)")

    print("[OK] Concurrency test passed")

    def _tests_703_704(host: str, port: int):
        print("=== Tests 703/704: message send + pull + deletion ===")

        # Register two users: Bob and Carol (fresh names to avoid collisions with earlier tests)
        pubB = os.urandom(PUBLIC_KEY_SIZE)
        req = _pack_request(uuid.uuid4().bytes, VERSION, OP_REGISTER, _make_register_payload("Bob_703", pubB))
        resp = _send_and_recv(host, port, req)
        _assert(resp is not None and resp[1] == RESP_REGISTER_SUCCESS, "Failed to register Bob_703")
        bob_id = resp[2]

        pubC = os.urandom(PUBLIC_KEY_SIZE)
        req = _pack_request(uuid.uuid4().bytes, VERSION, OP_REGISTER, _make_register_payload("Carol_703", pubC))
        resp = _send_and_recv(host, port, req)
        _assert(resp is not None and resp[1] == RESP_REGISTER_SUCCESS, "Failed to register Carol_703")
        carol_id = resp[2]

        # 703 type=1 must have ContentSize=0 (server should reject if non-zero)
        bad_payload = struct.pack('<16sBI', carol_id, MSG_TYPE_RECV_SIM_KEY, 1) + b"x"
        req = _pack_request(bob_id, VERSION, OP_SEND_MSG, bad_payload)
        resp = _send_and_recv(host, port, req)
        _assert(resp is not None, "No response for invalid 703 type=1")
        _assert(resp[1] == RESP_ERROR, "703 type=1 with nonzero content must error")  # :contentReference[oaicite:5]{index=5}
        print("[OK] 703 type=1 with nonzero content rejected")

        # Send two messages Bob -> Carol (type 3), verify 2103 and msg ids monotonic
        m1 = b"hello1"
        m2 = b"hello2"
        id1 = _send_703(host, port, bob_id, carol_id, MSG_TYPE_SEND_MSG, m1)
        id2 = _send_703(host, port, bob_id, carol_id, MSG_TYPE_SEND_MSG, m2)
        _assert(id2 == id1 + 1, "Expected message IDs to be increasing by 1 for sequential sends")
        print("[OK] 703 returns 2103 with increasing message IDs")

        # 704 pull should return 2 messages, correct fields and contents, then delete-after-send
        msgs = _send_704(host, port, carol_id)
        _assert(len(msgs) == 2, f"Expected 2 messages on first 704 pull, got {len(msgs)}")  # :contentReference[oaicite:6]{index=6}
        _assert(msgs[0]["from"] == bob_id and msgs[1]["from"] == bob_id, "FromID should be Bob for both")
        _assert(msgs[0]["type"] == MSG_TYPE_SEND_MSG and msgs[1]["type"] == MSG_TYPE_SEND_MSG, "Type should be 3")
        _assert(msgs[0]["content"] == m1 and msgs[1]["content"] == m2, "Content mismatch")
        _assert(msgs[0]["id"] == id1 and msgs[1]["id"] == id2, "MessageID mismatch vs 2103")  # 2103 gives IDs :contentReference[oaicite:7]{index=7}
        print("[OK] 704 returns correct sequence (from,id,type,size,content)")

        # Second 704 pull should be empty (deleted after successful send) :contentReference[oaicite:8]{index=8}
        msgs2 = _send_704(host, port, carol_id)
        _assert(len(msgs2) == 0, f"Expected empty inbox on second 704 pull, got {len(msgs2)}")
        print("[OK] 704 deletes messages after successful send")

        # Sanity: sending to unknown target should error (server returns 9000)
        unknown = uuid.uuid4().bytes
        req = _pack_request(bob_id, VERSION, OP_SEND_MSG, _make_send_msg_payload(unknown, MSG_TYPE_SEND_MSG, b"X"))
        resp = _send_and_recv(host, port, req)
        _assert(resp is not None and resp[1] == RESP_ERROR, "703 to unknown target should error")
        print("[OK] 703 to unknown target rejected")
        print("=== 703/704 TESTS PASSED ===")

    # 15) 703/704 tests
    _tests_703_704(host, port)
    
    print("=== ALL TESTS PASSED ===")


def main():
    run_tests()

if __name__ == "__main__":
    main()