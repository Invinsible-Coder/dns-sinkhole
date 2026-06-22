import socket
import struct

def extract_domain(data):
    pointer = 12
    domain_name = []
    while True:
        length = data[pointer]
        if length == 0:
            return ".".join(domain_name), pointer + 1
        domain_name.append(data[pointer + 1: length + 1 + pointer].decode("utf-8"))
        pointer += length + 1


LOCAL_IP = '127.0.0.1'
LOCAL_PORT = 5354

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

sock.bind((LOCAL_IP, LOCAL_PORT))

while True:
    packet_data, sender_address = sock.recvfrom(512)
    BLOCKLIST = ["doubleclick.net", "analytics.google.com", "flurry.com"]
    domain, ptr = extract_domain(packet_data)
    if domain in BLOCKLIST:
        print(f"🚨 SINKHOLED: {domain}")

        # Grab Header + Name + Type (2) + Class (2)
        response = bytearray(packet_data[: ptr + 4])

        response[2] = response[2] | 0x80  # Flip 'Query' to 'Response'
        response[7] = 1                   # "There is 1 answer inside"
        response[11] = 0

        answer_bytes = struct.pack(
            "! H H H I H I",
            0xC00C, 0x0001, 0x0001, 60, 4, 0
        )

        response = response + answer_bytes
        sock.sendto(response, sender_address)
    else:
        upstream_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        upstream_sock.sendto(packet_data, ("1.1.1.1", 53))
        reply_data, reply_address = upstream_sock.recvfrom(512)
        sock.sendto(reply_data, sender_address)
