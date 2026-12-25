# Jooan ONVIF Adapter
A compatibility adapter for Jooan cameras that reject valid ONVIF requests when the operation namespace declaration is inside the SOAP body. It also disables unsupported event subscriptions that otherwise hang configuration.

Home Assistant uses its native ONVIF integration. Live video, PTZ and camera authentication remain native; this app only normalises control requests. No camera credentials are stored.
