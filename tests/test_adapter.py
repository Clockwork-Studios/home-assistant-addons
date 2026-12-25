"""Unit tests for the SOAP compatibility logic; no camera or network required."""
import os
import sys
import unittest
from pathlib import Path
from xml.dom import minidom
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "jooan_onvif_adapter"))
os.environ.update(BIND_IP="127.0.0.1", PORT="18899", CAMERA_IP="192.0.2.1",
                  CAMERA_PORT="8899", ALLOW_IPS="127.0.0.1")
from adapter import normalize, rewrite_response, UnsupportedEvent

SOAP = "http://www.w3.org/2003/05/soap-envelope"
DEV = "http://www.onvif.org/ver10/device/wsdl"
def envelope(op, header=""):
    return f'<s:Envelope xmlns:s="{SOAP}">{header}<s:Body>{op}</s:Body></s:Envelope>'.encode()

class TestAdapter(unittest.TestCase):
    def test_normalizes_and_preserves_security(self):
        header = '<s:Header><x:Token xmlns:x="urn:security">unchanged</x:Token></s:Header>'
        result = minidom.parseString(normalize(envelope(f'<d:GetDeviceInformation xmlns:d="{DEV}"/>', header)))
        self.assertEqual(result.documentElement.getAttribute("xmlns:d"), DEV)
        self.assertEqual(result.getElementsByTagName("x:Token")[0].firstChild.data, "unchanged")
        self.assertEqual(result.getElementsByTagName("d:GetDeviceInformation")[0].namespaceURI, DEV)
    def test_event_fault(self):
        with self.assertRaises(UnsupportedEvent):
            normalize(envelope('<d:CreatePullPointSubscription xmlns:d="http://www.onvif.org/ver10/events/wsdl"/>'))
    def test_bad_xml(self):
        for raw in [b'<!DOCTYPE x><x/>', b'<x/>', envelope('<x:A xmlns:x="urn:foreign"/>')]:
            with self.assertRaises(ValueError):
                normalize(raw)
    def test_rewrite_control_only(self):
        raw=b"http://192.0.2.1:8899/onvif/device_service rtsp://192.0.2.1:554/live/ch00_0"
        self.assertEqual(rewrite_response(raw),b"http://127.0.0.1:18899/onvif/device_service rtsp://192.0.2.1:554/live/ch00_0")

if __name__ == "__main__":unittest.main()
