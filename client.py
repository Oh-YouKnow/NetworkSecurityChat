
import socket
import threading
import uuid
import base64
import os

from protocol import SecureConnection
from crypto import (
    generate_key_pair,
    save_private_key,
    load_private_key,
    load_public_key,
    serialize_public_key,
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

    signed_result = {key: value for key, value in result.items() if key not in ("signature", "timestamp")}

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

def input_thread(connection):
    try:
        while True:
            text = input()

            if text.lower() == "/quit":
                connection.send({"type": "DISCONNECT"})
                break

            if not text:
                continue

            connection.send({
                "type": "CHAT_MESSAGE",
                "text": text
            })

    except (EOFError, KeyboardInterrupt, ConnectionError):
        pass

    finally:
        connection.close()


def output_thread(connection):
    try:
        while True:
            message = connection.receive()
            print(f"\n[Server] {message}")

    except ConnectionError:
        print("\n[!] Disconnected from server")


def main():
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

        print(f"    Username: {result['username']}")
        print(f"    UserID:   {result['user_id']}")
        print("Type /quit to disconnect")

        receiver = threading.Thread(
            target=output_thread,
            args=(connection,),
            daemon=True)
        
        receiver.start()

        input_thread(connection)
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
