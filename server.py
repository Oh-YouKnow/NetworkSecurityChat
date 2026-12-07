
import socket
import threading
import json
import os
import uuid
import secrets
import base64
import queue
import time
import select


from protocol import SecureConnection
from crypto import (
    load_private_key,
    deserialize_public_key,
    sign,
    verify,
    generate_dh_key_pair,
    serialize_dh_public_key,
    deserialize_dh_public_key,
    derive_shared_secret,
    derive_mac_key,
    generate_hmac,
    verify_hmac
)


HOST = "0.0.0.0"
PORT = 9009
KEY_DIR = "keys"
USER_FILE = "users.json"

server_private_key = load_private_key(f"{KEY_DIR}/Server_private.pem")

users_lock = threading.Lock()

active_clients = {}
authenticated_users = {}
active_addresses = {}
users_in_sessions = set()

pending_session_requests = {}
active_sessions = {}

connections_lock = threading.Lock()
all_connections = set()

migration_inboxes = {}
migration_inboxes_lock = threading.Lock()

pending_migrations = {}

pending_connections = {}
pending_connections_lock = threading.Lock()


def load_users():
    if not os.path.exists(USER_FILE):
        return {}

    with open(USER_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


users = load_users()


def save_users():
    temporary_file = USER_FILE + ".tmp"

    with open(temporary_file, "w", encoding="utf-8") as file:
        json.dump(users, file, indent=4)

    os.replace(temporary_file, USER_FILE)

def valid_username(username):
    return (
        isinstance(username, str)
        and 1 <= len(username) <= 32
        and username == username.strip()
        and not any(ord(char) < 32 for char in username)
    )

def send_result(connection, result_type, status, request_id, username=None, user_id=None, reason=None):
    result = {
        "type": result_type,
        "status": status,
        "request_id": request_id
    }

    if username is not None:
        result["username"] = username

    if user_id is not None:
        result["user_id"] = user_id

    if reason is not None:
        result["reason"] = reason
    signature = sign(server_private_key, result)


    connection.send({
        **result,
        "signature": base64.b64encode(signature).decode("ascii")
    })

def receive_signature(response):
    try:
        return base64.b64decode(response.get("signature", ""), validate=True)
    except Exception:
        return None

def register(connection, request, address):
    username = request.get("username")
    request_id = request.get("request_id")
    public_key_data = request.get("public_key")

    if not valid_username(username) or not isinstance(request_id, str) or not request_id:
        raise ValueError("Invalid registration request")

    if not isinstance(public_key_data, str):
        raise ValueError("Missing public key")

    try:
        public_key = deserialize_public_key(public_key_data)
    except Exception:
        send_result(connection, "REGISTRATION_RESULT", "FAILURE", request_id,
                    username=username, reason="INVALID_PUBLIC_KEY")
        return None

    nonce = base64.b64encode(secrets.token_bytes(32)).decode("ascii")

    connection.send({
        "type": "REGISTRATION_CHALLENGE",
        "nonce": nonce,
        "request_id": request_id
    })

    response = connection.receive()

    if response.get("type") != "REGISTRATION_RESPONSE" or response.get("request_id") != request_id:
        raise ValueError("Invalid registration response")

    signature = receive_signature(response)

    challenge_data = {
        "nonce": nonce,
        "username": username,
        "request_id": request_id
    }

    if signature is None or not verify(public_key, challenge_data, signature):
        send_result(connection, "REGISTRATION_RESULT", "FAILURE", request_id,
                    username=username, reason="INVALID_SIGNATURE")
        return None

    username_key = username.casefold()

    with users_lock:
        if username_key in users:
            send_result(connection, "REGISTRATION_RESULT", "FAILURE", request_id,
                        username=username, reason="USERNAME_TAKEN")
            return None

        user_id = str(uuid.uuid4())

        users[username_key] = {
            "user_id": user_id,
            "username": username,
            "public_key": public_key_data
        }

        save_users()
        active_clients[username_key] = connection
        active_addresses[username_key] = address[0]
        authenticated_users[connection] = user_id

    send_result(connection, "REGISTRATION_RESULT", "SUCCESS", request_id,
                username=username, user_id=user_id)

    print(f"[+] Registered {username} (UserID: {user_id})")
    return username

def authenticate(connection, request, address):
    username = request.get("username")
    request_id = request.get("request_id")

    if not valid_username(username) or not isinstance(request_id, str) or not request_id:
        raise ValueError("Invalid authentication request")

    username_key = username.casefold()

    with users_lock:
        user = users.get(username_key)

    if user is None:
        send_result(connection, "AUTH_RESULT", "FAILURE", request_id,
                    username=username, reason="UNKNOWN_USER")
        return None

    public_key = deserialize_public_key(user["public_key"])
    user_id = user["user_id"]

    nonce = base64.b64encode(secrets.token_bytes(32)).decode("ascii")

    connection.send({
        "type": "AUTH_CHALLENGE",
        "nonce": nonce,
        "request_id": request_id
    })

    response = connection.receive()

    if response.get("type") != "AUTH_RESPONSE" or response.get("request_id") != request_id:
        raise ValueError("Invalid authentication response")

    signature = receive_signature(response)

    challenge_data = {
        "nonce": nonce,
        "username": username,
        "request_id": request_id
    }

    if signature is None or not verify(public_key, challenge_data, signature):
        send_result(connection, "AUTH_RESULT", "FAILURE", request_id,
                    username=username, reason="INVALID_SIGNATURE")
        return None

    with users_lock:
        if username_key in active_clients:
            send_result(connection, "AUTH_RESULT", "FAILURE", request_id,
                        username=username, reason="ALREADY_LOGGED_IN")
            return None

        active_clients[username_key] = connection
        active_addresses[username_key] = address[0]
        authenticated_users[connection] = user_id

        connection.set_peer_endpoint(address[0], None)

    send_result(connection, "AUTH_RESULT", "SUCCESS", request_id,
                username=username, user_id=user_id)

    print(f"[+] {username} authenticated (UserID: {user_id})")
    return username

def perform_server_handshake(connection):
    # Receive the client's DH public key.
    request = connection.receive()

    if request.get("type") != "CLIENT_DH_INIT":
        raise ValueError("Expected CLIENT_DH_INIT")

    handshake_id = request.get("handshake_id")
    client_key_data = request.get("client_public_key")

    if not isinstance(handshake_id, str) or not handshake_id:
        raise ValueError("Invalid handshake ID")

    if not isinstance(client_key_data, str):
        raise ValueError("Missing client DH public key")

    client_dh_public_key = deserialize_dh_public_key(client_key_data)

    # Generate a fresh server DH key pair.
    private_key, public_key = generate_dh_key_pair()

    server_key_data = serialize_dh_public_key(public_key)
    session_id = str(uuid.uuid4())

    # Prepare the information to authenticate with RSA.
    signed_data = {
        "type": "SERVER_DH_RESPONSE",
        "handshake_id": handshake_id,
        "session_id": session_id,
        "client_public_key": client_key_data,
        "server_public_key": server_key_data
    }

    signature = sign(server_private_key, signed_data)

    # Send the server's DH public key and RSA signature.
    connection.send({
        **signed_data,
        "signature": base64.b64encode(signature).decode("ascii")
    })

    # Calculate the shared secret.
    shared_secret = derive_shared_secret(
        private_key,
        client_dh_public_key
    )

    mac_key = derive_mac_key(shared_secret)

    # Receive the client's HMAC confirmation.
    client_confirmation = connection.receive()

    if (
        client_confirmation.get("type") != "CLIENT_DH_CONFIRM"
        or client_confirmation.get("handshake_id") != handshake_id
        or client_confirmation.get("session_id") != session_id
    ):
        raise ValueError("Invalid client DH confirmation")

    client_confirmation_data = {
        "role": "client",
        "handshake_id": handshake_id,
        "session_id": session_id,
        "client_public_key": client_key_data,
        "server_public_key": server_key_data
    }

    try:
        client_tag = base64.b64decode(
            client_confirmation.get("confirmation", ""),
            validate=True
        )
    except Exception:
        raise ValueError("Invalid client confirmation encoding")

    if not verify_hmac(
        mac_key,
        client_confirmation_data,
        client_tag
    ):
        raise ValueError("Client DH confirmation failed")

    # Generate the server's HMAC confirmation.
    server_confirmation_data = {
        "role": "server",
        "handshake_id": handshake_id,
        "session_id": session_id,
        "client_public_key": client_key_data,
        "server_public_key": server_key_data
    }

    server_tag = generate_hmac(
        mac_key,
        server_confirmation_data
    )

    connection.send({
        "type": "SERVER_DH_CONFIRM",
        "handshake_id": handshake_id,
        "session_id": session_id,
        "confirmation": base64.b64encode(
            server_tag
        ).decode("ascii")
    })

    # Activate the secure connection.
    connection.establish_session(
        shared_secret,
        mac_key,
        session_id
    )

    print(f"[+] Secure session established: {session_id}")

    return session_id

def user_discovery(connection, request):
    request_id = request.get("request_id")

    # Identify the user associated with this connection.
    with users_lock:
        authenticated_user_id = authenticated_users.get(connection)

    if authenticated_user_id is None:
        raise ValueError("Authentication required")

    if not isinstance(request_id, str) or not request_id:
        raise ValueError("Invalid Request ID")

    # Find the requesting user's registered account.
    with users_lock:
        user = next(
            (u for u in users.values() if u["user_id"] == authenticated_user_id),
            None
        )

        if user is None:
            raise ValueError("Unknown UserID")

        # Collect available users.
        available_users = []

        for username_key, client_connection in active_clients.items():
            # Exclude the requesting user.
            if client_connection is connection:
                continue

            # Exclude users already participating in a session.
            if username_key in users_in_sessions:
                continue

            registered_user = users.get(username_key)

            if registered_user is None:
                continue

            available_users.append({
                "username": registered_user["username"],
                "ip_address": active_addresses.get(username_key)
            })

    # Send the result. SecureConnection handles protection automatically.
    result = {
        "type": "USER_DISCOVERY_RESULT",
        "status": "SUCCESS",
        "request_id": request_id,
        "users": available_users
    }

    connection.send(result)

    print(
        f"[+] Sent user discovery list to "
        f"{user['username']} ({len(available_users)} users)"
    )

def session_request(connection, request):
    request_id = request.get("request_id")
    target_username = request.get("username")

    with users_lock:
        requester_user_id = authenticated_users.get(connection)

    if requester_user_id is None:
        raise ValueError("Authentication required")

    if not isinstance(request_id, str) or not request_id:
        raise ValueError("Invalid Request ID")

    if not valid_username(target_username):
        connection.send({
            "type": "SESSION_REQUEST_RESULT",
            "status": "FAILURE",
            "request_id": request_id,
            "reason": "INVALID_USERNAME"
        })
        return

    target_key = target_username.casefold()

    with users_lock:
        requester = next(
            (u for u in users.values()
             if u["user_id"] == requester_user_id),
            None
        )

        if requester is None:
            raise ValueError("Unknown UserID")

        requester_key = requester["username"].casefold()

        if requester_key == target_key:
            failure_reason = "CANNOT_REQUEST_SELF"
        elif target_key not in users or target_key not in active_clients:
            failure_reason = "USER_NOT_AVAILABLE"
        elif requester_key in users_in_sessions or target_key in users_in_sessions:
            failure_reason = "USER_IN_SESSION"
        else:
            failure_reason = None

        if failure_reason is None:
            recipient_connection = active_clients[target_key]
            bob_request_id = str(uuid.uuid4())

            pending_session_requests[bob_request_id] = {
                "alice_request_id": request_id,
                "requester": connection,
                "recipient": recipient_connection
            }

    if failure_reason:
        connection.send({
            "type": "SESSION_REQUEST_RESULT",
            "status": "FAILURE",
            "request_id": request_id,
            "reason": failure_reason
        })
        return

    try:
        recipient_connection.send({
            "type": "INCOMING_SESSION_REQUEST",
            "username": requester["username"],
            "request_id": bob_request_id
        })
    except (ConnectionError, OSError):
        with users_lock:
            pending_session_requests.pop(bob_request_id, None)

        connection.send({
            "type": "SESSION_REQUEST_RESULT",
            "status": "FAILURE",
            "request_id": request_id,
            "reason": "USER_NOT_AVAILABLE"
        })
        return

    print(f"[+] {requester['username']} requested a session with {target_username}")

def session_request_response(connection, request):
    bob_request_id = request.get("request_id")
    decision = request.get("decision")

    peer_port = request.get("port") if decision else None

    if decision and (
        not isinstance(peer_port, int)
        or not 1 <= peer_port <= 65535
    ):
        raise ValueError("Invalid listening port")

    if not isinstance(bob_request_id, str) or not isinstance(decision, bool):
        raise ValueError("Invalid session request response")

    with users_lock:
        pending = pending_session_requests.pop(bob_request_id, None)

        if pending is None or pending["recipient"] is not connection:
            raise ValueError("Invalid or expired session request")

        alice_connection = pending["requester"]
        

        if decision:
            alice_id = authenticated_users.get(alice_connection)
            bob_id = authenticated_users.get(connection)

            alice = next((u for u in users.values() if u["user_id"] == alice_id), None)
            bob = next((u for u in users.values() if u["user_id"] == bob_id), None)

            if (
                alice is None or bob is None
                or alice_connection not in authenticated_users
                or connection not in authenticated_users
                or alice["username"].casefold() in users_in_sessions
                or bob["username"].casefold() in users_in_sessions
            ):
                decision = None
            else:
                users_in_sessions.update({
                    alice["username"].casefold(),
                    bob["username"].casefold()
                })

    # Tell Alice Bob's decision.
    alice_connection.send({
        "type": "SESSION_REQUEST_RESULT",
        "status": "SUCCESS" if decision is not None else "FAILURE",
        "request_id": pending["alice_request_id"],
        "decision": decision if decision is not None else None
    })

    if decision is None or not decision:
        return

    # Tell both clients to begin their DH exchange.
    convo_id = str(uuid.uuid4())

    with users_lock:
        active_sessions[convo_id] = {
            "users": {
                alice["username"].casefold(),
                bob["username"].casefold()
            },
            "connections": {
                alice["username"].casefold(): alice_connection,
                bob["username"].casefold(): connection
            }
        }

    alice_message = {
    "type": "SESSION_START",
    "convo_id": convo_id,
    "username": alice["username"],
    "peer_username": bob["username"],
    "peer_public_key": bob["public_key"],
    "peer_address": active_addresses[bob["username"].casefold()],
    "peer_port": peer_port
    }

    bob_message = {
        "type": "SESSION_START",
        "convo_id": convo_id,
        "username": bob["username"],
        "peer_username": alice["username"],
        "peer_public_key": alice["public_key"]
    }

    alice_connection.send(alice_message)
    connection.send(bob_message)

def end_chat(connection, request):
    convo_id = request.get("convo_id")
    request_id = request.get("request_id")

    if (
        not isinstance(convo_id, str)
        or not isinstance(request_id, str)
        or not request_id
    ):
        raise ValueError("Invalid end chat request")

    with users_lock:
        user_id = authenticated_users.get(connection)

        user = next(
            (u for u in users.values() if u["user_id"] == user_id),
            None
        )

        session = active_sessions.get(convo_id)

        if (
            user is None
            or session is None
            or user["username"].casefold() not in session["users"]
            or session["connections"].get(
                user["username"].casefold()
            ) is not connection
        ):
            valid = False
        else:
            valid = True

            # Remove the conversation and free both participants.
            active_sessions.pop(convo_id)
            users_in_sessions.difference_update(session["users"])

    if not valid:
        connection.send({
            "type": "END_CHAT_RESULT",
            "status": "FAILURE",
            "convo_id": convo_id,
            "request_id": request_id
        })
        return

    # Notify both participants that the conversation has ended.
    for participant_connection in session["connections"].values():
        try:
            participant_connection.send({
                "type": "CHAT_ENDED",
                "convo_id": convo_id,
                "request_id": request_id
            })
        except (ConnectionError, OSError):
            pass

    print(f"[-] Chat ended: {convo_id}")

def wait_for_client_migration_message(inbox, expected_type, migration_id, timeout=30):
    deadline = time.monotonic() + timeout

    while True:
        remaining = deadline - time.monotonic()

        if remaining <= 0:
            raise TimeoutError(f"Timed out waiting for {expected_type}")

        try:
            message = inbox.get(timeout=remaining)
        except queue.Empty:
            raise TimeoutError(f"Timed out waiting for {expected_type}")

        if message.get("migration_id") != migration_id:
            continue

        if message.get("type") != expected_type:
            raise ValueError(
                f"Expected {expected_type}, received {message.get('type')}"
            )

        return message

def migrate_server(connection, request, address, username):
    username_key = username.casefold()
    new_port = request.get("new_port")
    old_session_id = connection.session_id
    new_connection = None

    try:
        if not isinstance(new_port, int) or not (1 <= new_port <= 65535):
            raise ValueError("INVALID_NEW_PORT")

        new_address = (address[0], new_port)

        # Confirm that the old connection is still authenticated.
        with users_lock:
            if active_clients.get(username_key) is not connection:
                raise ValueError("OLD_CONNECTION_NOT_ACTIVE")

            user_id = authenticated_users.get(connection)

            if user_id is None:
                raise ValueError("AUTHENTICATED_USER_NOT_FOUND")

        # Find the new silent connection.
        deadline = time.monotonic() + 5.0

        while time.monotonic() < deadline:
            with pending_connections_lock:
                new_connection = pending_connections.pop(
                    new_address, None
                )

            if new_connection is not None:
                break

            time.sleep(0.05)

        if new_connection is None:
            raise ValueError("NEW_CONNECTION_NOT_FOUND")

        # Challenge the client over the existing secure connection.
        connection.send({
            "type": "MIGRATE_SERVER_CHALLENGE",
            "old_session_id": old_session_id
        })

        # Receive the client's DH public key.
        dh_init = connection.receive()

        if dh_init.get("type") != "MIGRATION_DH_INIT":
            raise ValueError("INVALID_MIGRATION_DH_INIT")

        if dh_init.get("old_session_id") != old_session_id:
            raise ValueError("MIGRATION_SESSION_ID_MISMATCH")

        client_dh_public_key = deserialize_dh_public_key(
            dh_init["client_public_key"]
        )

        # Generate the server's DH key pair.
        server_dh_private_key, server_dh_public_key = generate_dh_key_pair()
        serialized_server_public_key = serialize_dh_public_key(
            server_dh_public_key
        )

        # Generate the new session ID.
        new_session_id = str(uuid.uuid4())

        # Send the server's DH public key over the old secure connection.
        connection.send({
            "type": "MIGRATION_DH_RESPONSE",
            "old_session_id": old_session_id,
            "client_public_key": dh_init["client_public_key"],
            "server_public_key": serialized_server_public_key,
            "new_session_id": new_session_id
        })

        # Derive the same new session keys as the client.
        shared_secret = derive_shared_secret(
            server_dh_private_key,
            client_dh_public_key
        )

        mac_key = derive_mac_key(shared_secret)

        # Install the new session on the new connection.
        new_connection.establish_session(
            shared_secret,
            mac_key,
            new_session_id
        )

        # Wait for the client to confirm the new secure connection.
        channel_confirmation = new_connection.receive()

        if channel_confirmation.get("type") != "MIGRATION_CHANNEL_CONFIRM":
            raise ValueError("NEW_CHANNEL_CONFIRMATION_FAILED")

        new_connection.send({
            "type": "MIGRATION_CHANNEL_ACK"
        })

        # Transfer the authenticated user's state to the new connection.
        with users_lock:
            if active_clients.get(username_key) is not connection:
                raise ValueError("OLD_CONNECTION_NO_LONGER_ACTIVE")

            active_clients[username_key] = new_connection

            authenticated_users.pop(connection, None)
            authenticated_users[new_connection] = user_id

            active_addresses[username_key] = new_address[0]

            for session in active_sessions.values():
                if username_key in session["users"]:
                    session["connections"][username_key] = new_connection

            for pending in pending_session_requests.values():
                if pending.get("requester") is connection:
                    pending["requester"] = new_connection
                if pending.get("recipient") is connection:
                    pending["recipient"] = new_connection

        # The new connection is already secure, so send the result normally.
        new_connection.send({
            "type": "MIGRATE_SERVER_RESULT",
            "status": "SUCCESS"
        })

        print(f"[*] {username} migrated to a new server connection.")

        # Close the old connection after the new one is active.
        connection.close()
        return new_connection, new_address

    except Exception as error:
        print(f"[!] Migration failed for {username}: {error}")

        if new_connection is not None:
            try:
                new_connection.close()
            except Exception:
                pass

            with connections_lock:
                all_connections.discard(new_connection)

        try:
            connection.send({
                "type": "MIGRATE_SERVER_FAILURE",
                "reason": str(error)
            })
        except Exception:
            pass
        return None

def handle_client(connection, address):
    username = None
    handed_off = False
    username_key = None

    print(f"[+] Connection from {address}")

    try:
        request = connection.receive()
        request_type = request.get("type")

        with pending_connections_lock:
            pending_connections.pop(address, None)

        connection.sock.settimeout(None)

        request_type = request.get("type")

        if request_type == "REGISTRATION_REQUEST":
            username = register(connection, request, address)

        elif request_type == "AUTH_REQUEST":
            username = authenticate(connection, request, address)

        else:
            raise ValueError("Unknown request type")

        if username is None:
            return

        username_key = username.casefold()

        perform_server_handshake(connection)

        while True:
            message = connection.receive()
            message_type = message.get("type", "")

            if message_type == "MIGRATE_SERVER_REQUEST":
                result = migrate_server(connection, message, address, username)

                if result is not None:
                    connection, address = result

            elif message_type == "USER_DISCOVERY_REQUEST":
                user_discovery(connection, message)

            elif message_type == "SESSION_REQUEST":
                session_request(connection, message)

            elif message_type == "SESSION_REQUEST_RESPONSE":
                session_request_response(connection, message)

            elif message_type == "END_CHAT_REQUEST":
                end_chat(connection, message)

            else:
                print(f"[!] Unknown message type: {message_type}")

    except Exception as error:
        print(f"[!] Error with {address}: {error}")

    finally:
        if not handed_off:
            if username_key:
                with users_lock:
                    if active_clients.get(username_key) is connection:
                        active_clients.pop(username_key, None)
                        active_addresses.pop(username_key, None)

                    authenticated_users.pop(connection, None)

            with connections_lock:
                all_connections.discard(connection)

            connection.close()

        print(f"[-] Disconnected: {address}")

def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.settimeout(1.0)
    server.bind((HOST, PORT))
    server.listen(50)

    print(f"[*] Server listening on {HOST}:{PORT}")

    try:
        while True:
            try:
                raw_connection, address = server.accept()
            except socket.timeout:
                continue

            connection = SecureConnection(raw_connection)

            with pending_connections_lock:
                pending_connections[address] = connection

            with connections_lock:
                all_connections.add(connection)

            # Check whether this is a normal connection sending an initial
            # registration/login message, or a silent migration connection.
            readable, _, _ = select.select(
                [raw_connection], [], [], 0.5
            )

            with pending_connections_lock:
                still_pending = (
                    pending_connections.get(address) is connection
                )

                if readable and still_pending:
                    pending_connections.pop(address, None)

            if readable and still_pending:
                threading.Thread(
                    target=handle_client,
                    args=(connection, address),
                    daemon=True
                ).start()

    except KeyboardInterrupt:
        print("\n[*] Shutting down server...")

    finally:
        server.close()

        with connections_lock:
            connections_to_close = list(all_connections)
            all_connections.clear()

        for connection in connections_to_close:
            try:
                connection.close()
            except Exception:
                pass

if __name__ == "__main__":
    start_server()
