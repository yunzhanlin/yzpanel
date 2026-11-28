"""Dedicated acceptance process: occupy only loopback port 80 until the test stops the unit."""
import socket,signal
s=socket.socket();s.bind(('127.0.0.1',80));s.listen(1);signal.pause()
