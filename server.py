
import socket
import threading
import json
import os
import uuid
import secrets
import base64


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

def migrate_server(connection, request, address):
    username = request.get("username")
    request_id = request.get("request_id")
    old_session_id = request.get("old_session_id")

    if not isinstance(username, str) or not isinstance(request_id, str):
        raise ValueError("Invalid migration request")

    username_key = username.casefold()

    # Find the existing authenticated connection.
    old_connection = active_clients.get(username_key)
    user_id = authenticated_users.get(old_connection)

    if (
        old_connection is None
        or user_id is None
        or old_connection.session_key is None
        or old_connection.session_id != old_session_id
    ):
        raise ValueError("No matching authenticated connection")

    user = users.get(username_key)

    if user is None:
        raise ValueError("User does not exist")

    public_key = deserialize_public_key(user["public_key"])

    # Send the migration challenge.
    nonce = base64.b64encode(secrets.token_bytes(32)).decode("ascii")

    connection.send({
        "type": "MIGRATE_SERVER_CHALLENGE",
        "request_id": request_id,
        "nonce": nonce
    })

    # Receive the client's proof.
    proof = connection.receive()

    if (
        proof.get("type") != "MIGRATE_SERVER_PROOF"
        or proof.get("request_id") != request_id
    ):
        raise ValueError("Invalid migration proof")

    signature = base64.b64decode(proof["signature"], validate=True)

    challenge_data = {
        "type": "MIGRATE_SERVER_PROOF",
        "username": username,
        "request_id": request_id,
        "old_session_id": old_session_id,
        "nonce": nonce
    }

    if not verify(public_key, challenge_data, signature):
        raise ValueError("Invalid migration signature")

    # Establish a fresh client-server DH session.
    perform_server_handshake(connection)

    # Ensure the original connection hasn't changed.
    if active_clients.get(username_key) is not old_connection:
        raise ValueError("Original connection changed during migration")

    # Transfer authentication to the new connection.
    active_clients[username_key] = connection
    authenticated_users[connection] = user_id
    authenticated_users.pop(old_connection, None)
    active_addresses[username_key] = address[0]

    for pending in pending_session_requests.values():
        if pending["requester"] is old_connection:
            pending["requester"] = connection

        if pending["recipient"] is old_connection:
            pending["recipient"] = connection

    # Update active conversations.
    for session in active_sessions.values():
        for session_username, session_connection in session["connections"].items():
            if session_connection is old_connection:
                session["connections"][session_username] = connection

    # Close the old connection.
    old_connection.close()

    # Confirm migration.
    send_result(
        connection,
        "MIGRATE_SERVER_RESULT",
        "SUCCESS",
        request_id,
        username=username
    )

    print(f"[+] {username} migrated server connection to {address[0]}")

    return username

def handle_client(connection, address):
    username = None
    print(f"[+] Connection from {address}")

    try:
        request = connection.receive()
        request_type = request.get("type")
        if request_type == "MIGRATE_SERVER_REQUEST":
            username = migrate_server(connection, request, address)

        else:
            if request_type == "REGISTRATION_REQUEST":
                username = register(connection, request, address)

            elif request_type == "AUTH_REQUEST":
                username = authenticate(connection, request, address)

            else:
                raise ValueError("Unknown request type")

            if username is None:
                return

            perform_server_handshake(connection)

        if username is None:
            return

        while True:
            message = connection.receive()
            print(f"[DEBUG] Server received message: {message.get('type')}")

            if message.get("type") == "USER_DISCOVERY_REQUEST":
                user_discovery(connection, message)

            elif message.get("type") == "SESSION_REQUEST":
                session_request(connection, message)

            elif message.get("type") == "SESSION_REQUEST_RESPONSE":
                session_request_response(connection, message)

            elif message.get("type") == "END_CHAT_REQUEST":
                end_chat(connection, message)

            elif message.get("type") == "DISCONNECT":
                break

    except (ConnectionError, ValueError) as error:
        print(f"[-] {address}: {error}")

    except Exception as error:
        print(f"[!] Error with {address}: {error}")

    finally:
        if username is not None:
            username_key = username.casefold()

            with users_lock:
                if active_clients.get(username_key) is connection:
                    del active_clients[username_key]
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

    try:
        server.bind((HOST, PORT))
        server.listen(50)

        print(f"[+] Server listening on {HOST}:{PORT}")
        print(f"[+] Loaded {len(users)} registered users")

        while True:
            try:
                sock, address = server.accept()
            except socket.timeout:
                continue

            connection = SecureConnection(sock)

            with connections_lock:
                all_connections.add(connection)

            threading.Thread(
                target=handle_client,
                args=(connection, address),
                daemon=True
            ).start()

    except KeyboardInterrupt:
        print("\n[!] Shutting down server...")

    finally:
        # Stop accepting new connections.
        server.close()

        # Close every connected client, including unauthenticated clients.
        with connections_lock:
            connections_to_close = list(all_connections)
            all_connections.clear()

        for connection in connections_to_close:
            connection.close()

        with users_lock:
            active_clients.clear()
            active_addresses.clear()
            authenticated_users.clear()
            users_in_sessions.clear()

        print("[!] Server shut down.")


if __name__ == "__main__":
    start_server()
