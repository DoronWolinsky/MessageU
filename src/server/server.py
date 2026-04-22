
""" MessageU server.
    The file Implements the server side of MessageU protocol.

    Doron Wolinsky
    March 2026 """

import socket
import threading
import struct
import uuid
import time

# Protocol constants
HOST = ""
DEFAULT_PORT = 1357
HEADER_SIZE = 23
UUID_SIZE = 16
NAME_SIZE = 255
PUBLIC_KEY_SIZE = 160
VERSION = 1
MAX_PAYLOAD_SIZE = 5242880  
""" 5 MB limit
I added this as an extra defensive measure to avoid handling very large payloads.
The program can work with dynamic sizes, but having a strict upper bound helps
prevent excessive memory usage or potential abuse. """

# Message types used inside request 703 / response 2104
MSG_TYPE_RECV_SIM_KEY = 1
MSG_TYPE_SEND_SIM_KEY = 2
MSG_TYPE_SEND_MSG = 3
MSG_TYPE_SIZE = 1
MSG_CONTENTSIZE_SIZE = 4

# Request codes
OP_REGISTER = 700
OP_LIST_USERS = 701
OP_GET_KEY = 702
OP_SEND_MSG = 703
OP_GET_MSGS = 704

# Response codes
RESP_REGISTER_SUCCESS = 2100
RESP_USER_LIST = 2101
RESP_PUB_KEY = 2102
RESP_MSG_SENT = 2103
RESP_MSGS = 2104
RESP_ERROR = 9000


class EncryptionMethods:
    # returns name as a string of ascii letters.
    @staticmethod
    def decode_name(name_field: bytes) -> str:
        if len(name_field) != NAME_SIZE or b'\x00' not in name_field:
            raise ValueError(f"Name must be {NAME_SIZE} long and null terminated")

        raw = name_field.split(b'\x00', 1)[0]
        return raw.decode('ascii')

    # returns name in bytes
    @staticmethod
    def encode_name(name: str) -> bytes:
        
        name_bytes = name.encode('ascii')
        if len(name_bytes) > NAME_SIZE - 1:
            raise ValueError("Name too long (max 254 ASCII chars)")
        return name_bytes + b'\x00' + b'\x00' * (NAME_SIZE - 1 - len(name_bytes))

""" Keeps all server state in memory.
        Protected by one lock because several clients may connect at the same time. """
class DatabaseRAM:
    
    # dainamic nmemory allocation for the users and messages  
    def __init__(self):        
        self.clients = {}
        self.inbox = {}
        # I chose to use threads
        self.lock = threading.Lock()
        self.next_msg_id = 1

    # register a client
    def add_client(self, name, public_key):
        with self.lock:
            # Ensures that the user name is unique
            for _, data in self.clients.items():
                if data['name'] == name:
                    return None

            new_uuid = uuid.uuid4().bytes
            self.clients[new_uuid] = {
                'name': name,
                'public_key': public_key,
                'last_seen': time.time()
            }
            return new_uuid

    # gets a copy of the clients list. 
    def get_all_clients(self):
        with self.lock:
            return self.clients.copy()

    # checks if a client is registered by uuid
    def has_client(self, client_uuid_bytes):
        with self.lock:
            return client_uuid_bytes in self.clients

    # gets public key of a client by uuid
    def get_public_key_by_uuid(self, client_uuid_bytes):
        with self.lock:
            if client_uuid_bytes in self.clients:
                return self.clients[client_uuid_bytes]['public_key']
            return None

    # adds a messaage to the messages list
    def add_message(self, to_uuid_bytes, from_uuid_bytes, msg_type_int, content_bytes):
        with self.lock:
            if to_uuid_bytes not in self.clients:
                return None

            if msg_type_int not in [MSG_TYPE_RECV_SIM_KEY, MSG_TYPE_SEND_SIM_KEY, MSG_TYPE_SEND_MSG]:
                return None

            
            if msg_type_int == MSG_TYPE_RECV_SIM_KEY and len(content_bytes) != 0:
                return None

            if to_uuid_bytes not in self.inbox:
                self.inbox[to_uuid_bytes] = []

            self.inbox[to_uuid_bytes].append({
                'from': from_uuid_bytes,
                'id': self.next_msg_id,
                'type': msg_type_int,
                'size': len(content_bytes),
                'content': content_bytes
            })

            self.next_msg_id += 1
            return self.next_msg_id - 1

    # gets the messages for a specific client by uuid
    def get_messages(self, client_uuid_bytes):
        with self.lock:
            if client_uuid_bytes in self.inbox:
                msgs = self.inbox[client_uuid_bytes].copy()
                return msgs, [msg['id'] for msg in msgs]
            return [], []

    #delets messages of a client only after they were went successfuly
    def delete_messages(self, client_uuid_bytes, snapshot_msgs_ids):
        with self.lock:
            if client_uuid_bytes in self.inbox:
                self.inbox[client_uuid_bytes] = [
                    msg for msg in self.inbox[client_uuid_bytes]
                    if msg['id'] not in snapshot_msgs_ids
                ]


# server logic for replying to requests.
class RequestHandler:
    
    def __init__(self, db):
        self.db = db

    #pointing request to thier matching method by thier opcodes
    def handle_request(self, client_id, code, payload):
        if code == OP_REGISTER:
            r_code, r_payload = self._register(payload)
            return r_code, r_payload, None
        
        elif not self.db.has_client(client_id):
            return RESP_ERROR, b"", None

        elif code == OP_LIST_USERS:
            r_code, r_payload = self._list_users(client_id)
            return r_code, r_payload, None

        elif code == OP_GET_KEY:
            r_code, r_payload = self._get_key(payload)
            return r_code, r_payload, None

        elif code == OP_SEND_MSG:
            r_code, r_payload = self._send_msg(client_id, payload)
            return r_code, r_payload, None

        elif code == OP_GET_MSGS:
            # _get_msgs includes a request to delete the messages from the db after sending.
            return self._get_msgs(client_id)

        return RESP_ERROR, b"", None

    #registrarion logic
    def _register(self, payload):
        expected = NAME_SIZE + PUBLIC_KEY_SIZE
        if len(payload) != expected:
            print(f"[FAIL] Register: size mismatch between {len(payload)} and {expected}")
            return RESP_ERROR, b""

        try:
            name_bytes, pub_key = struct.unpack(f'<{NAME_SIZE}s{PUBLIC_KEY_SIZE}s', payload)
            name = EncryptionMethods.decode_name(name_bytes)
        except Exception:
            return RESP_ERROR, b""

        #empty name check
        name = name.strip()
        if not name:
            return RESP_ERROR, b""

        new_uuid = self.db.add_client(name, pub_key)
        if not new_uuid:
            print(f"[FAIL] User {name} exists.")
            return RESP_ERROR, b""

        print(f"[REGISTERED] {name} -> {new_uuid.hex()}")
        return RESP_REGISTER_SUCCESS, new_uuid

    # response to 701
    def _list_users(self, client_id):
        clients = self.db.get_all_clients()
        payload = b""

        for uid, data in clients.items():
            if uid != client_id:
                name_field = EncryptionMethods.encode_name(data['name'])
                user_entry = struct.pack(f'<{UUID_SIZE}s{NAME_SIZE}s', uid, name_field)
                payload += user_entry

        return RESP_USER_LIST, payload

    # response to 702 - returns the public key of a target client
    def _get_key(self, payload):
        target_id = payload
        target_public_key = self.db.get_public_key_by_uuid(target_id)

        if target_public_key is None:
            print(f"[FAIL] There is no {target_id.hex()} in clients.")
            return RESP_ERROR, b""

        if not isinstance(target_public_key, bytes):
            print(f"[ERROR] Target {target_id.hex()} has invalid key.")
            return RESP_ERROR, b""

        if len(target_public_key) != PUBLIC_KEY_SIZE:
            print(f"[ERROR] Key size mismatch between {len(target_public_key)} and {PUBLIC_KEY_SIZE}")
            return RESP_ERROR, b""

        new_payload = struct.pack(f'<{UUID_SIZE}s{PUBLIC_KEY_SIZE}s', target_id, target_public_key)
        return RESP_PUB_KEY, new_payload

    # saves the message sent to the messages list and returns a response payload.
    def _send_msg(self, from_client_id, payload):
        if len(payload) < UUID_SIZE + MSG_TYPE_SIZE + MSG_CONTENTSIZE_SIZE:
            print("[FAIL] Send message: invalid payload size")
            return RESP_ERROR, b""

        try:
            target_id, msg_type, content_size = struct.unpack(
                f'<{UUID_SIZE}sBI',
                payload[:UUID_SIZE + MSG_TYPE_SIZE + MSG_CONTENTSIZE_SIZE])
        except struct.error:
            print("[FAIL] Send message: invalid payload")
            return RESP_ERROR, b""

        if len(payload) != UUID_SIZE + MSG_TYPE_SIZE + MSG_CONTENTSIZE_SIZE + content_size:
            print("[FAIL] Send message: invalid payload size")
            return RESP_ERROR, b""

        if msg_type not in (MSG_TYPE_RECV_SIM_KEY, MSG_TYPE_SEND_SIM_KEY, MSG_TYPE_SEND_MSG):
            print("[FAIL] Send message: invalid message type")
            return RESP_ERROR, b""

        # message type 1 check.
        if msg_type == MSG_TYPE_RECV_SIM_KEY and content_size != 0:
            print("[FAIL] Send message: for type 1 content size must be 0")
            return RESP_ERROR, b""

        if not self.db.has_client(target_id):
            print("[FAIL] Send message: target client not found")
            return RESP_ERROR, b""

        content_bytes = payload[UUID_SIZE + MSG_TYPE_SIZE + MSG_CONTENTSIZE_SIZE:]
        message_id = self.db.add_message(target_id, from_client_id, msg_type, content_bytes)

        if message_id is None:
            print("[FAIL] Send message: unable to add message")
            return RESP_ERROR, b""

        print(f"[SUCCESS] Send message from {from_client_id.hex()} to {target_id.hex()} message id: {message_id}, size: {content_size}")
        return RESP_MSG_SENT, struct.pack(f'<{UUID_SIZE}sI', target_id, message_id)

    # gets the inbox for the client.
    def _get_msgs(self, client_id):
        messages, snapshot_msgs_ids = self.db.get_messages(client_id)
        payload = b""

        for msg in messages:
            size = len(msg['content'])
            payload += struct.pack(
                f'<{UUID_SIZE}sIBI{size}s',
                msg['from'],
                msg['id'],
                msg['type'],
                size,
                msg['content']
            )

        return RESP_MSGS, payload, ("delete_msgs", client_id, snapshot_msgs_ids)


#socket handeling- requests and responeses
class MessageUServer:

    def __init__(self, port_file='myport.info'):
        self.port = self.read_port(port_file)
        self.db = DatabaseRAM()
        self.handler = RequestHandler(self.db)

    #returns port number from the myport.info file
    def read_port(self, filename):
        print(f"Reading port from {filename}...")
        try:
            with open(filename, 'r') as f:
                content = f.read().strip()
                if not content:
                    return DEFAULT_PORT
                return int(content)
        except (FileNotFoundError, ValueError):
            print(f"[WARN] Using default port {DEFAULT_PORT}")
            return DEFAULT_PORT

    # starts the server
    def start(self):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind((HOST, self.port))
                s.listen()
                print(f"[STARTED] Listening on {self.port}")

                while True:
                    conn, addr = s.accept()
                    t = threading.Thread(target=self.handle_client, args=(conn, addr))
                    t.start()

        except KeyboardInterrupt:
            print("\n[STOPPED]")

    # read exactly the requested number of bytes or sends an empty byte array
    def receive_exactly(self, conn, size):
        buffer = b""
        while len(buffer) < size:
            try:
                chunk = conn.recv(size - len(buffer))
                if not chunk:
                    return None
                buffer += chunk
            except Exception:
                return None
        return buffer


    # checks if the payload recived is valid and send it to handle_request. 
    def handle_client(self, conn, addr):
        print(f"[NEW] {addr}")

        with conn:
            while True:
                data = self.receive_exactly(conn, HEADER_SIZE)
                if not data:
                    break

                try:
                    cid, ver, code, p_size = struct.unpack('<16sBHI', data)
                except struct.error:
                    self.send_server_error(conn)
                    conn.close()
                    break

                # wrong protocol version or oversized payload
                if ver != VERSION or p_size > MAX_PAYLOAD_SIZE:
                    if ver != VERSION:
                        print(f"[ERROR] Version mismatch {ver}")
                    else:
                        print(f"[ERROR] Payload size is bigger than {MAX_PAYLOAD_SIZE}")

                    self.send_server_error(conn)
                    conn.close()
                    break

                # check if the request payload header is in the correct size
                expected_valid = True

                if code in [OP_LIST_USERS, OP_GET_MSGS]:
                    if p_size != 0:
                        expected_valid = False

                elif code == OP_GET_KEY:
                    if p_size != UUID_SIZE:
                        expected_valid = False

                elif code == OP_SEND_MSG:
                    if p_size < (UUID_SIZE + MSG_TYPE_SIZE + MSG_CONTENTSIZE_SIZE):
                        expected_valid = False

                if not expected_valid:
                    print(f"[ERROR] Invalid payload size {p_size} for OpCode {code}")
                    self.send_server_error(conn)
                    conn.close()
                    break

                payload = b""
                if p_size > 0:
                    payload = self.receive_exactly(conn, p_size)
                    if not payload:
                        self.send_server_error(conn)
                        conn.close()
                        break

                print(f"[RECV] Op {code} from {cid.hex()}")

                try:
                    r_code, r_payload, r_post_send_action = self.handler.handle_request(cid, code, payload)
                except Exception as e:
                    print(f"[FAIL] Handler failed: {e}")
                    r_code, r_payload, r_post_send_action = RESP_ERROR, b"", None

                try:
                    resp = struct.pack('<BHI', VERSION, r_code, len(r_payload)) + r_payload
                    conn.sendall(resp)
                except Exception:
                    break

                #delete messages if they were sent successfuly
                if r_post_send_action and r_post_send_action[0] == "delete_msgs" and r_code == RESP_MSGS:
                    self.db.delete_messages(r_post_send_action[1], r_post_send_action[2])

        print(f"[DISCONNECT] {addr}")

    # send an error payload to the client
    def send_server_error(self, conn):
        try:
            r_code, r_payload = RESP_ERROR, b""
            resp = struct.pack('<BHI', VERSION, r_code, len(r_payload)) + r_payload
            conn.sendall(resp)
        except Exception:
            pass


def main():
    server = MessageUServer()
    server.start()


if __name__ == "__main__":
    main()