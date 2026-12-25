# Setup
1. Install the app and enter the camera's LAN IPv4 address and ONVIF port (usually 8899).
2. Start the app and enable start on boot.
3. Add or reconfigure the native ONVIF integration using host `127.0.0.1`, port `18899`, and the camera's own username and password.
4. Verify live video and PTZ.

## Security
The listener binds only to the Home Assistant host's loopback interface. Host networking is necessary so that Home Assistant Core can reach the listener; no LAN port is published. Camera addressing and forwarded paths are restricted, requests and responses are bounded, and credentials are forwarded without logging or storage. The process drops root privileges after reading options. Keep the camera isolated on a trusted network and use a unique camera password.

The adapter handles one camera. Native RTSP video still travels directly to the camera. Motion/events and any unsupported camera snapshot functions are not repaired. Do not expose this app to the internet.
