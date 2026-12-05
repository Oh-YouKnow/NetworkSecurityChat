
import socket
import threading
import uuid
import base64
import os
import queue
import msvcrt
import time

from protocol import SecureConnection
from crypto import (
    generate_key_pair,
    save_private_key,
    load_private_key,
    load_public_key,
    serialize_public_key,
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


HOST = "127.0.0.1"
PORT = 9009
KEY_DIR = "keys"

import os
from crypto import load_private_key, load_public_key

KEYS_DIR = "keys"

def load_terminal_keys():
    while True:
        terminal_number = input("Which terminal is this? ")

        if not terminal_number.isdigit():
            print("Please enter a valid terminal number.")
            continue

        private_path = os.path.join(
            KEYS_DIR, f"Terminal{terminal_number}_private.pem"
        )
        public_path = os.path.join(
            KEYS_DIR, f"Terminal{terminal_number}_public.pem"
        )

        if not os.path.exists(private_path) or not os.path.exists(public_path):
            print(f"Keys for Terminal {terminal_number} were not found.")
            continue

        private_key = load_private_key(private_path)
        public_key = load_public_key(public_path)

        print(f"Using Terminal {terminal_number}.")
        return private_key, public_key


def verify_server_result(server_public_key, result, expected_type, request_id, username):
    if result.get("type") != expected_type:
        raise ValueError("Unexpected server response")

    if result.get("request_id") != request_id:
        raise ValueError("Server response has incorrect request ID")

    if result.get("username") != username:
        raise ValueError("Server response has incorrect username")

    try:
        signature = base64.b64decode(result.get("signature", ""), validate=True)
    except Exception:
        raise ValueError("Invalid server signature encoding")

    signed_result = {key: value for key, value in result.items() if key not in ("signature", "timestamp", "sequence", "session_id")}

    if not verify(server_public_key, signed_result, signature):
        raise ValueError("Server signature verification failed")

    if result.get("status") != "SUCCESS":
        raise ValueError(f"Request failed: {result.get('reason', 'UNKNOWN_ERROR')}")

    return result

def register(connection, username, server_public_key, private_key, public_key):
    request_id = str(uuid.uuid4())

    connection.send({
        "type": "REGISTRATION_REQUEST",
        "username": username,
        "public_key": serialize_public_key(public_key),
        "request_id": request_id
    })

    challenge = connection.receive()

    if challenge.get("type") == "REGISTRATION_RESULT":
        verify_server_result(
            server_public_key, challenge,
            "REGISTRATION_RESULT", request_id, username
        )
        return challenge

    if (challenge.get("type") != "REGISTRATION_CHALLENGE"
            or challenge.get("request_id") != request_id):
        raise ValueError("Invalid registration challenge")

    challenge_data = {
        "nonce": challenge.get("nonce"),
        "username": username,
        "request_id": request_id
    }

    signature = sign(private_key, challenge_data)

    connection.send({
        "type": "REGISTRATION_RESPONSE",
        "request_id": request_id,
        "signature": base64.b64encode(signature).decode("ascii")
    })

    result = connection.receive()

    return verify_server_result(
        server_public_key, result,
        "REGISTRATION_RESULT", request_id, username
    )

def authenticate(connection, username, server_public_key, private_key):
    request_id = str(uuid.uuid4())

    connection.send({
        "type": "AUTH_REQUEST",
        "username": username,
        "request_id": request_id
    })

    challenge = connection.receive()

    if challenge.get("type") == "AUTH_RESULT":
        verify_server_result(
            server_public_key, challenge,
            "AUTH_RESULT", request_id, username
        )
        return challenge

    if (challenge.get("type") != "AUTH_CHALLENGE"
            or challenge.get("request_id") != request_id):
        raise ValueError("Invalid authentication challenge")

    challenge_data = {
        "nonce": challenge.get("nonce"),
        "username": username,
        "request_id": request_id
    }

    signature = sign(private_key, challenge_data)

    connection.send({
        "type": "AUTH_RESPONSE",
        "request_id": request_id,
        "signature": base64.b64encode(signature).decode("ascii")
    })

    result = connection.receive()

    return verify_server_result(
        server_public_key, result,
        "AUTH_RESULT", request_id, username
    )

def user_discovery(connection):
    request_id = str(uuid.uuid4())

    # Request the list of available users.
    connection.send({
        "type": "USER_DISCOVERY_REQUEST",
        "request_id": request_id
    })
    response = discovery_responses.get()
    # Verify that this is the expected response.
    if response.get("type") != "USER_DISCOVERY_RESULT":
        raise ValueError("Unexpected user discovery response")

    if response.get("request_id") != request_id:
        raise ValueError("User discovery response has incorrect Request ID")

    if response.get("status") != "SUCCESS":
        raise ValueError(
            f"User discovery failed: {response.get('reason', 'UNKNOWN_ERROR')}"
        )

    available_users = response.get("users")

    if not isinstance(available_users, list):
        raise ValueError("Invalid user list received")

    # Validate and display the returned entries.
    print("\n--- Available Users ---")

    for available_user in available_users:
        if not isinstance(available_user, dict):
            raise ValueError("Invalid user entry received")

        username = available_user.get("username")
        ip_address = available_user.get("ip_address")

        if not isinstance(username, str) or not isinstance(ip_address, str):
            raise ValueError("Invalid user information received")

        print(f"{username} ({ip_address})")

    if not available_users:
        print("No other users are currently available.")

    return available_users

def session_request(connection, username):
    request_id = str(uuid.uuid4())

    connection.send({
        "type": "SESSION_REQUEST",
        "username": username,
        "request_id": request_id
    })

    print(f"[*] Session request sent to {username}")

    # Wait for the server's response to our request.
    response = session_results.get()

    if response.get("request_id") != request_id:
        raise ValueError("Unexpected session request response")

    if response.get("status") != "SUCCESS":
        print(f"[!] Session request failed: {response.get('reason')}")
        return

    if response.get("decision") is not True:
        print(f"[-] {username} rejected your session request.")
        return

    print(f"[+] {username} accepted your session request.")

    # Wait for the server to provide the session information.
    session_start = session_starts.get()
    print("[DEBUG] Alice SESSION_START:", session_start)

    peer_connection = perform_peer_client_handshake(
        session_start,
        terminal_private_key
    )

    chat_session(connection, peer_connection, session_start)

def handle_session_request(connection, decision):
    try:
        request = incoming_requests.get_nowait()
    except queue.Empty:
        print("[!] No pending incoming requests.")
        return

    if(decision):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("0.0.0.0", 0))
        listener.listen(1)

        host, port = listener.getsockname()

        print(f"[*] Listening for peer connection on port {port}")

    connection.send({
        "type": "SESSION_REQUEST_RESPONSE",
        "decision": decision,
        "request_id": request["request_id"],
        "port": port if decision else None
    })

    print(
        f"[*] {'Accepted' if decision else 'Rejected'} "
        f"request from {request['username']}"
    )

    if not decision:
        return

    # Wait for the server to confirm that the session is starting.
    session_start = session_starts.get()

    peer_socket, address = listener.accept()
    listener.close()

    peer_connection = perform_peer_server_handshake(
        peer_socket, session_start, terminal_private_key
    )

    chat_session(connection, peer_connection, session_start)    

def perform_client_handshake(connection, server_public_key):
    # Generate a fresh DH key pair.
    private_key, public_key = generate_dh_key_pair()

    client_public_key = serialize_dh_public_key(public_key)
    handshake_id = str(uuid.uuid4())

    # Send our DH public key to the server.
    connection.send({
        "type": "CLIENT_DH_INIT",
        "handshake_id": handshake_id,
        "client_public_key": client_public_key
    })

    # Receive the server's DH public key.
    response = connection.receive()

    if (
        response.get("type") != "SERVER_DH_RESPONSE"
        or response.get("handshake_id") != handshake_id
    ):
        raise ValueError("Invalid server DH response")

    session_id = response.get("session_id")
    server_key_data = response.get("server_public_key")

    if not isinstance(session_id, str) or not session_id:
        raise ValueError("Invalid session ID")

    if not isinstance(server_key_data, str):
        raise ValueError("Missing server DH public key")

    # Verify the server's RSA signature.
    signed_data = {
        "type": "SERVER_DH_RESPONSE",
        "handshake_id": handshake_id,
        "session_id": session_id,
        "client_public_key": client_public_key,
        "server_public_key": server_key_data
    }

    try:
        signature = base64.b64decode(
            response.get("signature", ""),
            validate=True
        )
    except Exception:
        raise ValueError("Invalid server DH signature encoding")

    if not verify(server_public_key, signed_data, signature):
        raise ValueError("Server DH signature verification failed")

    # Calculate the shared secret.
    server_dh_public_key = deserialize_dh_public_key(server_key_data)

    shared_secret = derive_shared_secret(
        private_key,
        server_dh_public_key
    )

    mac_key = derive_mac_key(shared_secret)

    # Construct the client confirmation data.
    client_confirmation_data = {
        "role": "client",
        "handshake_id": handshake_id,
        "session_id": session_id,
        "client_public_key": client_public_key,
        "server_public_key": server_key_data
    }

    confirmation = generate_hmac(
        mac_key,
        client_confirmation_data
    )

    # Prove that we possess the shared secret.
    connection.send({
        "type": "CLIENT_DH_CONFIRM",
        "handshake_id": handshake_id,
        "session_id": session_id,
        "confirmation": base64.b64encode(
            confirmation
        ).decode("ascii")
    })

    # Receive the server's confirmation.
    server_confirmation = connection.receive()

    if (
        server_confirmation.get("type") != "SERVER_DH_CONFIRM"
        or server_confirmation.get("handshake_id") != handshake_id
        or server_confirmation.get("session_id") != session_id
    ):
        raise ValueError("Invalid server DH confirmation")

    server_confirmation_data = {
        "role": "server",
        "handshake_id": handshake_id,
        "session_id": session_id,
        "client_public_key": client_public_key,
        "server_public_key": server_key_data
    }

    try:
        server_tag = base64.b64decode(
            server_confirmation.get("confirmation", ""),
            validate=True
        )
    except Exception:
        raise ValueError("Invalid server confirmation encoding")

    if not verify_hmac(
        mac_key,
        server_confirmation_data,
        server_tag
    ):
        raise ValueError("Server DH confirmation failed")

    # Both parties have now confirmed possession of the shared secret.
    connection.establish_session(
        shared_secret,
        mac_key,
        session_id
    )

    print("[+] Secure client-server session established")

def perform_peer_client_handshake(session_start, own_private_key):
    peer_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    peer_socket.bind(("0.0.0.0", 0))
    peer_socket.connect((
        session_start["peer_address"],
        session_start["peer_port"]
    ))

    connection = SecureConnection(peer_socket)

    session_id = session_start["convo_id"]
    peer_username = session_start["peer_username"]
    peer_public_key = deserialize_public_key(
        session_start["peer_public_key"]
    )

    handshake_id = str(uuid.uuid4())

    private_key, public_key = generate_dh_key_pair()
    client_public_key = serialize_dh_public_key(public_key)

    # Sign our DH initialization to authenticate ourselves to Bob.
    signed_data = {
        "type": "PEER_DH_INIT",
        "handshake_id": handshake_id,
        "session_id": session_id,
        "initiator": session_start["username"],
        "responder": peer_username,
        "client_public_key": client_public_key
    }

    connection.send({
        **signed_data,
        "signature": base64.b64encode(
            sign(own_private_key, signed_data)
        ).decode("ascii")
    })

    # Receive Bob's DH public key and signature.
    response = connection.receive()

    if (
        response.get("type") != "PEER_DH_RESPONSE"
        or response.get("handshake_id") != handshake_id
        or response.get("session_id") != session_id
    ):
        raise ValueError("Invalid peer DH response")

    server_key_data = response.get("server_public_key")

    response_data = {
        "type": "PEER_DH_RESPONSE",
        "handshake_id": handshake_id,
        "session_id": session_id,
        "initiator": session_start["username"],
        "responder": peer_username,
        "client_public_key": client_public_key,
        "server_public_key": server_key_data
    }

    signature = base64.b64decode(
        response.get("signature", ""),
        validate=True
    )

    if not verify(peer_public_key, response_data, signature):
        raise ValueError("Peer DH signature verification failed")

    # Derive the shared secret and MAC key.
    peer_dh_public_key = deserialize_dh_public_key(server_key_data)

    shared_secret = derive_shared_secret(private_key, peer_dh_public_key)
    mac_key = derive_mac_key(shared_secret)

    # Confirm possession of the shared secret.
    confirmation_data = {
        "role": "initiator",
        **response_data
    }

    connection.send({
        "type": "PEER_DH_CONFIRM",
        "handshake_id": handshake_id,
        "session_id": session_id,
        "confirmation": base64.b64encode(
            generate_hmac(mac_key, confirmation_data)
        ).decode("ascii")
    })

    # Verify Bob's confirmation.
    response = connection.receive()

    if (
        response.get("type") != "PEER_DH_CONFIRM"
        or response.get("handshake_id") != handshake_id
        or response.get("session_id") != session_id
    ):
        raise ValueError("Invalid peer DH confirmation")

    confirmation_data["role"] = "responder"

    if not verify_hmac(
        mac_key,
        confirmation_data,
        base64.b64decode(response.get("confirmation", ""), validate=True)
    ):
        raise ValueError("Peer DH confirmation failed")

    connection.establish_session(shared_secret, mac_key, session_id)

    print(f"[+] Secure session established with {peer_username}")

    return connection

def perform_peer_server_handshake(peer_socket, session_start, own_private_key):
    connection = SecureConnection(peer_socket)

    session_id = session_start["convo_id"]
    peer_username = session_start["peer_username"]
    peer_public_key = deserialize_public_key(
        session_start["peer_public_key"]
    )

    # Receive Alice's DH initialization.
    request = connection.receive()
    #print("[DEBUG] Bob received:", request)
    #print("[DEBUG] Expected session ID:", session_id)

    if (
        request.get("type") != "PEER_DH_INIT"
        or request.get("session_id") != session_id
    ):
        raise ValueError("Invalid peer DH initialization")

    handshake_id = request.get("handshake_id")
    client_key_data = request.get("client_public_key")

    if not isinstance(handshake_id, str) or not isinstance(client_key_data, str):
        raise ValueError("Invalid peer DH parameters")

    # Verify Alice's identity.
    signed_data = {
        "type": "PEER_DH_INIT",
        "handshake_id": handshake_id,
        "session_id": session_id,
        "initiator": peer_username,
        "responder": session_start["username"],
        "client_public_key": client_key_data
    }

    signature = base64.b64decode(
        request.get("signature", ""),
        validate=True
    )

    if not verify(peer_public_key, signed_data, signature):
        raise ValueError("Peer identity verification failed")

    # Generate Bob's DH key pair.
    private_key, public_key = generate_dh_key_pair()
    server_public_key = serialize_dh_public_key(public_key)

    response_data = {
        "type": "PEER_DH_RESPONSE",
        "handshake_id": handshake_id,
        "session_id": session_id,
        "initiator": peer_username,
        "responder": session_start["username"],
        "client_public_key": client_key_data,
        "server_public_key": server_public_key
    }

    connection.send({
        **response_data,
        "signature": base64.b64encode(
            sign(own_private_key, response_data)
        ).decode("ascii")
    })

    # Derive the shared secret and MAC key.
    client_dh_public_key = deserialize_dh_public_key(client_key_data)

    shared_secret = derive_shared_secret(private_key, client_dh_public_key)
    mac_key = derive_mac_key(shared_secret)

    # Verify Alice's confirmation.
    confirmation_data = {
        "role": "initiator",
        **response_data
    }

    confirmation = connection.receive()

    if (
        confirmation.get("type") != "PEER_DH_CONFIRM"
        or confirmation.get("handshake_id") != handshake_id
        or confirmation.get("session_id") != session_id
    ):
        raise ValueError("Invalid peer DH confirmation")

    if not verify_hmac(
        mac_key,
        confirmation_data,
        base64.b64decode(
            confirmation.get("confirmation", ""),
            validate=True
        )
    ):
        raise ValueError("Peer DH confirmation failed")

    # Confirm possession of the shared secret to Alice.
    confirmation_data["role"] = "responder"

    connection.send({
        "type": "PEER_DH_CONFIRM",
        "handshake_id": handshake_id,
        "session_id": session_id,
        "confirmation": base64.b64encode(
            generate_hmac(mac_key, confirmation_data)
        ).decode("ascii")
    })

    connection.establish_session(shared_secret, mac_key, session_id)

    print(f"[+] Secure session established with {peer_username}")

    return connection

def chat_session(server_connection, connection, session_start):
    peer_username = session_start["peer_username"]
    convo_id = session_start["convo_id"]
    stop_event = threading.Event()

    peer_connection = {"connection": connection}
    pending_listener = None
    peer_lock = threading.Lock()

    migration_state = {"in_progress": False}

    def receive_messages():
        while not stop_event.is_set():
            with peer_lock:
                current_connection = peer_connection["connection"]

            try:
                message = current_connection.receive()

            except (ConnectionError, OSError, ValueError) as e:
                # If the connection was replaced, continue with the new one.
                with peer_lock:
                    if current_connection is not peer_connection["connection"]:
                        continue

                if not stop_event.is_set():
                    print(f"\n[!] Chat connection ended: {e}")
                    stop_event.set()

                break
            if message.get("type") == "PEER_MIGRATION_OFFER":
                if message.get("convo_id") != convo_id:
                    continue

                print(
                    f"\n[*] {peer_username} is migrating their connection "
                    f"to {message['address']}:{message['port']}"
                )

                migration_session = session_start.copy()
                migration_session["peer_address"] = message["address"]
                migration_session["peer_port"] = message["port"]

                new_connection = perform_peer_client_handshake(
                    migration_session,
                    terminal_private_key
                )

                with peer_lock:
                    old_connection = peer_connection["connection"]
                    new_connection.risk_monitor = old_connection.risk_monitor
                    peer_connection["connection"] = new_connection

                new_connection.risk_monitor.migration_succeeded()
                old_connection.close()

                print("[+] Peer connection migrated successfully.")
                continue
            if message.get("type") == "CHAT_MESSAGE":
                print(f"\n[{peer_username}]: {message['message']}")

                current_connection.send({
                    "type": "MESSAGE_ACK",
                    "acknowledged_sequence": message["sequence"]
                })

            elif message.get("type") == "MESSAGE_ACK":
                pass

    def initiate_peer_migration():
        if migration_state["in_progress"]:
            return

        migration_state["in_progress"] = True

        with peer_lock:
            old_connection = peer_connection["connection"]

        try:
            listener = migrate_peer(old_connection, session_start)

            def accept_migration():
                try:
                    peer_socket, address = listener.accept()
                    listener.close()

                    new_connection = perform_peer_server_handshake(
                        peer_socket,
                        session_start,
                        terminal_private_key
                    )

                    new_connection.risk_monitor = old_connection.risk_monitor

                    with peer_lock:
                        peer_connection["connection"] = new_connection

                    new_connection.risk_monitor.migration_succeeded()

                    old_connection.close()

                    print("\n[+] Peer connection migrated successfully.")

                except (ConnectionError, OSError, ValueError) as e:
                    print(f"\n[!] Peer migration failed: {e}")

                finally:
                    listener.close()
                    migration_state["in_progress"] = False

            threading.Thread(
                target=accept_migration,
                daemon=True
            ).start()

        except (ConnectionError, OSError, ValueError) as e:
            print(f"\n[!] Could not initiate peer migration: {e}")
            migration_state["in_progress"] = False


    receiver = threading.Thread(
        target=receive_messages,
        daemon=True
    )
    receiver.start()

    input_buffer = ""
    waiting_for_end = False

    print(f"[*] Chatting with {peer_username}. Type /leave to leave.")

    try:
        while not stop_event.is_set():
            # Check for server notifications without blocking.
            try:
                response = chat_end_responses.get_nowait()

                if response.get("convo_id") == convo_id:
                    if response.get("type") == "CHAT_ENDED":
                        print("\n[*] Chat ended.")
                        break

                    elif response.get("type") == "END_CHAT_RESULT":
                        print("\n[!] Server rejected the end-chat request.")
                        waiting_for_end = False

            except queue.Empty:
                pass

            if stop_event.is_set():
                break
            
            with peer_lock:
                current_connection = peer_connection["connection"]

            if (
                not migration_state["in_progress"]
                and current_connection.risk_monitor.should_migrate()
            ):
                print("\n[!] Elevated connection risk detected.")
                print("[*] Initiating automatic peer migration...")

                initiate_peer_migration()

            # Check for keyboard input without blocking.
            if msvcrt.kbhit():
                char = msvcrt.getwch()

                if char in ("\r", "\n"):
                    print()
                    message = input_buffer
                    input_buffer = ""

                    if not message:
                        continue

                    if message in ("/leave", "/quit"):
                        if not waiting_for_end:
                            request_id = str(uuid.uuid4())

                            server_connection.send({
                                "type": "END_CHAT_REQUEST",
                                "convo_id": convo_id,
                                "request_id": request_id
                            })

                            waiting_for_end = True
                            print("[*] Waiting for the server to end the chat...")

                        continue

                    if message == "/migrate":
                        initiate_peer_migration()
                        continue

                    if not waiting_for_end:
                        with peer_lock:
                            peer_connection["connection"].send({
                                "type": "CHAT_MESSAGE",
                                "message": message
                            })

                    continue

                elif char == "\b":
                    if input_buffer:
                        input_buffer = input_buffer[:-1]
                        print("\b \b", end="", flush=True)

                elif char in ("\x00", "\xe0"):
                    # Ignore special keys.
                    msvcrt.getwch()

                else:
                    input_buffer += char
                    print(char, end="", flush=True)

            else:
                time.sleep(0.05)

    except (ConnectionError, OSError):
        pass

    finally:
        stop_event.set()

        with peer_lock:
            peer_connection["connection"].close()

        print("[*] Chat session ended")

def migrate_server(connection, username, server_public_key):
    if connection.session_key is None or not hasattr(connection, "session_id"):
        raise ValueError("No established server session to migrate")

    new_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    new_connection = None

    try:
        # Bind to a new local port before connecting.
        new_socket.bind(("0.0.0.0", 0))
        new_socket.connect((HOST, PORT))
        new_connection = SecureConnection(new_socket)

        new_endpoint = new_socket.getsockname()
        print(f"[*] Connecting from new endpoint: {new_endpoint[0]}:{new_endpoint[1]}")

        request_id = str(uuid.uuid4())

        # Request migration of the existing server connection.
        new_connection.send({
            "type": "MIGRATE_SERVER_REQUEST",
            "username": username,
            "request_id": request_id,
            "old_session_id": connection.session_id
        })

        # Receive the server's challenge.
        challenge = new_connection.receive()

        if (
            challenge.get("type") != "MIGRATE_SERVER_CHALLENGE"
            or challenge.get("request_id") != request_id
        ):
            raise ValueError("Invalid migration challenge")

        nonce = challenge.get("nonce")

        if not isinstance(nonce, str) or not nonce:
            raise ValueError("Invalid migration nonce")

        # Sign the challenge to prove ownership of the account.
        challenge_data = {
            "type": "MIGRATE_SERVER_PROOF",
            "username": username,
            "request_id": request_id,
            "old_session_id": connection.session_id,
            "nonce": nonce
        }

        signature = sign(terminal_private_key, challenge_data)

        new_connection.send({
            "type": "MIGRATE_SERVER_PROOF",
            "request_id": request_id,
            "signature": base64.b64encode(signature).decode("ascii")
        })

        # Establish a fresh client-server DH session.
        perform_client_handshake(new_connection, server_public_key)

        # Verify the server's migration confirmation.
        result = new_connection.receive()

        verify_server_result(
            server_public_key,
            result,
            "MIGRATE_SERVER_RESULT",
            request_id,
            username
        )

        print("[+] Server connection migrated successfully")
        print(f"[+] New local port: {new_endpoint[1]}")

        return new_connection

    except Exception:
        if new_connection is not None:
            new_connection.close()
        else:
            new_socket.close()

        raise

def migrate_peer(connection, session_start):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        listener.bind(("0.0.0.0", 0))
        listener.listen(1)

        # Keep the same IP, but advertise the new listening port.
        address = connection.sock.getsockname()[0]
        port = listener.getsockname()[1]

        migration_id = str(uuid.uuid4())

        connection.send({
            "type": "PEER_MIGRATION_OFFER",
            "convo_id": session_start["convo_id"],
            "migration_id": migration_id,
            "address": address,
            "port": port
        })

        print(f"[*] Migration offer sent. Listening on {address}:{port}")

        return listener

    except Exception:
        listener.close()
        raise

def input_thread(connection, username, server_public_key):
    connection_state = {"connection": connection}
    connection_lock = threading.Lock()
    migration_lock = threading.Lock()
    migration_state = {"in_progress": False}
    stop_event = threading.Event()

    def initiate_server_migration():
        with migration_lock:
            if migration_state["in_progress"] or stop_event.is_set():
                return

            migration_state["in_progress"] = True

        def migration_worker():
            with connection_lock:
                old_connection = connection_state["connection"]

            try:
                new_connection = migrate_server(
                    old_connection,
                    username,
                    server_public_key
                )

                if stop_event.is_set():
                    new_connection.close()
                    return

                new_connection.risk_monitor = old_connection.risk_monitor

                with connection_lock:
                    if connection_state["connection"] is not old_connection:
                        new_connection.close()
                        return

                    connection_state["connection"] = new_connection

                new_connection.risk_monitor.migration_succeeded()
                old_connection.close()

                threading.Thread(
                    target=output_thread,
                    args=(new_connection,),
                    daemon=True
                ).start()

                print("[+] Server connection switched successfully.")

            except Exception as e:
                print(f"[!] Server migration failed: {e}")

            finally:
                with migration_lock:
                    migration_state["in_progress"] = False

        threading.Thread(
            target=migration_worker,
            daemon=True
        ).start()

    def monitor_server_connection():
        while not stop_event.is_set():
            with connection_lock:
                current_connection = connection_state["connection"]

            with migration_lock:
                migrating = migration_state["in_progress"]

            if (
                not migrating
                and current_connection.risk_monitor.should_migrate()
            ):
                print("\n[!] Elevated server connection risk detected.")
                print("[*] Initiating automatic server migration...")
                initiate_server_migration()

            time.sleep(0.5)

    threading.Thread(
        target=monitor_server_connection,
        daemon=True
    ).start()

    try:
        while True:
            text = input()

            with connection_lock:
                current_connection = connection_state["connection"]

            if text.lower() == "/quit":
                current_connection.send({"type": "DISCONNECT"})
                return current_connection

            elif text.lower() == "/users":
                user_discovery(current_connection)
                continue

            elif text.lower().startswith("/request "):
                peer_username = text[9:].strip()

                if peer_username:
                    session_request(current_connection, peer_username)
                else:
                    print("[!] Specify a username")

            elif text.lower() == "/accept":
                handle_session_request(current_connection, True)

            elif text.lower() == "/reject":
                handle_session_request(current_connection, False)

            elif text.lower() == "/migrate":
                initiate_server_migration()
                continue

            if not text:
                continue

            with connection_lock:
                current_connection = connection_state["connection"]

            current_connection.send({
                "type": "CHAT_MESSAGE",
                "text": text
            })

    except (EOFError, KeyboardInterrupt, ConnectionError):
        pass

    finally:
        stop_event.set()

        with connection_lock:
            connection_state["connection"].close()

def output_thread(connection): #sorts the incoming messages to the other protocols so nothing gets missed / backed up
    while not connection.closed:
        try:
            message = connection.receive()
            if message.get("type") == "USER_DISCOVERY_RESULT":
                discovery_responses.put(message)
            elif message.get("type") == "INCOMING_SESSION_REQUEST":
                incoming_requests.put(message)
                print(f"\n[*] {message.get('username')} wants to " f"start a conversation.")
                print("[*] Use /accept or /reject to respond to the next request.")
            elif message.get("type") == "SESSION_START":
                session_starts.put(message)
            elif message.get("type") == "SESSION_REQUEST_RESULT":
                session_results.put(message)
            elif message.get("type") in ("CHAT_ENDED", "END_CHAT_RESULT"):
                chat_end_responses.put(message)

            else:
                print(f"\n[Server] {message}")

        except ConnectionError:
            print("\n[!] Disconnected from server")

discovery_responses = queue.Queue()
incoming_requests = queue.Queue()
session_results = queue.Queue()
session_starts = queue.Queue()
peer_messages = queue.Queue()
chat_end_responses = queue.Queue()



terminal_private_key, terminal_public_key = "", ""

def main():
    global terminal_private_key, terminal_public_key
    connection = None
    
    print("1. Register")
    print("2. Log in")

    choice = input("Select an option: ").strip()
    username = input("Username: ").strip()

    if not username or len(username) > 32:
        print("[!] Username must be between 1 and 32 characters")
        return

    if choice not in ("1", "2"):
        print("[!] Invalid option")
        return

    server_public_key = load_public_key(f"{KEY_DIR}/Server_public.pem")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        terminal_private_key, terminal_public_key = load_terminal_keys()
        sock.connect((HOST, PORT))
        connection = SecureConnection(sock)

        print("[+] Connected to server")

        if choice == "1":
            result = register(
                connection, username, server_public_key,
                terminal_private_key, terminal_public_key
            )
            print("[+] Registration successful!")

        else:
            result = authenticate(
                connection, username, server_public_key, terminal_private_key
            )
            print("[+] Successfully authenticated!")

        #setup session key
        perform_client_handshake(connection, server_public_key)

        print("/quit to disconnect")
        print("/users to get a list of active users")
        print("/request [username] to send a chat request")
        print("/migrate to migrate ports")




        receiver = threading.Thread(
            target=output_thread,
            args=(connection,),
            daemon=True)
        
        receiver.start()

        connection = input_thread(connection, username, server_public_key)
    except KeyboardInterrupt:
        print("\nClosing client...")

    except (ConnectionRefusedError, ConnectionError, ValueError, OSError) as error:
        print(f"[!] Client error: {error}")

    finally:
        if connection is not None:
            connection.close()
        print("[*] Client shut down")


if __name__ == "__main__":
    main()
