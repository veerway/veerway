import socket, ssl

captured = []


class Capture(socket.socket):
    def sendall(self, data):
        captured.append(bytes(data))
        socket.socket.sendall(self, data)

    def send(self, data):
        captured.append(bytes(data))
        return socket.socket.send(self, data)


s = Capture(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(15)
s.connect(('127.0.0.1', 8443))

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
try:
    conn = ctx.wrap_socket(s, server_hostname='claude.ai')
    print('handshake ok, cipher:', conn.cipher())
    conn.close()
except Exception as e:
    print('handshake:', type(e).__name__, e)

data = b''.join(captured)
open('test/clienthello.bin', 'wb').write(data)
print('captured bytes:', len(data), 'first16:', data[:16].hex())
