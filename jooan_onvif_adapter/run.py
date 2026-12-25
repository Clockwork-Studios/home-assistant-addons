#!/usr/bin/env python3
"""Read Supervisor options, validate them, then run without root privileges."""
import ipaddress
import json
import os
from pathlib import Path

options = json.loads(Path("/data/options.json").read_text())
address = ipaddress.IPv4Address(options["camera_ip"])
if address.is_unspecified or address.is_loopback or address.is_multicast:
    raise ValueError("camera_ip must be a unicast IPv4 address on the camera network")
port = int(options["camera_port"])
if not 1 <= port <= 65535:
    raise ValueError("camera_port must be between 1 and 65535")
os.environ.update(
    BIND_IP="127.0.0.1",
    PORT="18899",
    CAMERA_IP=str(address),
    CAMERA_PORT=str(port),
    ALLOW_IPS="127.0.0.1",
)

if os.getuid() == 0:
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)

os.execv("/usr/local/bin/python", ["python", "/app/adapter.py"])
