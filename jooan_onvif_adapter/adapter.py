#!/usr/bin/env python3
"""Single-camera ONVIF namespace compatibility proxy. No credentials stored."""
import http.client
import ipaddress
import os
import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from xml.dom import minidom, Node
from xml.parsers.expat import ExpatError

SOAP = 'http://www.w3.org/2003/05/soap-envelope'
XMLNS = 'http://www.w3.org/2000/xmlns/'
BIND = str(ipaddress.IPv4Address(os.environ['BIND_IP']))
PORT = int(os.environ['PORT'])
CAMERA = str(ipaddress.IPv4Address(os.environ['CAMERA_IP']))
CAMERA_PORT = int(os.environ.get('CAMERA_PORT', '8899'))
ALLOWED = frozenset(str(ipaddress.IPv4Address(x.strip())) for x in os.environ['ALLOW_IPS'].split(','))
SOURCE = f'http://{CAMERA}:{CAMERA_PORT}/'.encode()
PROXY = f'http://{BIND}:{PORT}/'.encode()
MAX_REQ = 256 * 1024
MAX_RESP = 4 * 1024 * 1024
SLOTS = threading.BoundedSemaphore(8)
# Camera advertises no WSPullPoint support and stalls on synchronization. Do not
# let HA's optional event subscription probing delay camera/PTZ setup.
EVENT_FAULT = b'''<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:ter="http://www.onvif.org/ver10/error"><s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>ter:ActionNotSupported</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang="en">Event subscriptions not supported by this adapter</s:Text></s:Reason><s:Detail/></s:Fault></s:Body></s:Envelope>'''
class UnsupportedEvent(ValueError): pass

def normalize(raw):
    if re.search(br'<!\s*(?:DOCTYPE|ENTITY)',raw,re.I):
        raise ValueError('DTD/entity declarations prohibited')
    d = minidom.parseString(raw)
    root = d.documentElement
    if root.namespaceURI != SOAP or root.localName != 'Envelope':
        raise ValueError('Expected SOAP 1.2 envelope')
    bodies = [e for e in root.childNodes if e.nodeType == Node.ELEMENT_NODE and e.namespaceURI == SOAP and e.localName == 'Body']
    if len(bodies) != 1: raise ValueError('Expected one SOAP body')
    ops = [e for e in bodies[0].childNodes if e.nodeType == Node.ELEMENT_NODE]
    if len(ops) != 1: raise ValueError('Expected one SOAP operation')
    op = ops[0]
    if op.localName in {'CreatePullPointSubscription','Subscribe'} and op.namespaceURI in {'http://www.onvif.org/ver10/events/wsdl','http://docs.oasis-open.org/wsn/b-2'}:
        raise UnsupportedEvent('Event subscriptions disabled for this camera')
    if not op.namespaceURI or not op.namespaceURI.startswith('http://www.onvif.org/'):
        # Some standard ONVIF event management calls use the OASIS WS-N namespace.
        if op.namespaceURI != 'http://docs.oasis-open.org/wsn/b-2':
            raise ValueError('Expected ONVIF operation')
    if not op.prefix:
        raise ValueError('Expected explicit operation namespace prefix')
    declaration = 'xmlns:' + op.prefix
    old = root.getAttribute(declaration)
    if old and old != op.namespaceURI:
        raise ValueError('Conflicting operation namespace')
    root.setAttributeNS(XMLNS,declaration,op.namespaceURI)
    if op.getAttribute(declaration) == op.namespaceURI:
        op.removeAttribute(declaration)
    return d.toxml(encoding='utf-8')

def rewrite_response(raw):
    # Advertised SOAP control endpoints must return to the compatibility adapter.
    # Media stream URLs (rtsp://) and the native HTTP snapshot endpoint remain direct.
    return raw.replace(SOURCE, PROXY)

class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'ONVIF-compat'
    sys_version = ''
    def log_message(self,*args): pass
    def setup(self):
        super().setup();self.connection.settimeout(12)
    def reply(self,status,body=b'',headers=()):
        try:
            self.send_response(status)
            for k,v in headers:
                if k.lower() in {'content-type','www-authenticate','retry-after'}:
                    self.send_header(k,v)
            self.send_header('Cache-Control','no-store')
            self.send_header('Content-Length',str(len(body)))
            self.send_header('Connection','close')
            self.end_headers();self.wfile.write(body)
        except (BrokenPipeError,ConnectionResetError,socket.timeout):pass
        self.close_connection=True
    def allowed(self):
        if self.client_address[0] not in ALLOWED:
            self.reply(403,b'Forbidden');return False
        return True
    def do_GET(self):
        if not self.allowed():return
        if self.path == '/health':self.reply(200,b'ok',(('Content-Type','text/plain'),))
        else:self.reply(405,b'Method not allowed')
    def do_POST(self):
        if not self.allowed():return
        p=urlsplit(self.path)
        if p.scheme or p.netloc or not p.path.startswith('/onvif/') or '..' in p.path or '\\' in p.path:
            self.reply(404,b'Not found');return
        if self.headers.get('Transfer-Encoding'):
            self.reply(411,b'Content-Length required');return
        try:n=int(self.headers.get('Content-Length','0'))
        except ValueError:n=0
        if not 0<n<=MAX_REQ:self.reply(413,b'Request too large or empty');return
        if not SLOTS.acquire(blocking=False):self.reply(503,b'Busy');return
        conn=None
        try:
            raw=self.rfile.read(n)
            if len(raw)!=n:raise ValueError('Truncated request')
            body=normalize(raw)
            # Preserve the WS-Security UsernameToken verbatim and any HTTP auth headers.
            heads={k:v for k,v in self.headers.items() if k.lower() in {'content-type','soapaction','authorization','accept'}}
            heads.setdefault('Content-Type','application/soap+xml; charset=utf-8')
            heads['Accept-Encoding']='identity'
            conn=http.client.HTTPConnection(CAMERA,CAMERA_PORT,timeout=10)
            conn.request('POST',self.path,body=body,headers=heads)
            resp=conn.getresponse();data=resp.read(MAX_RESP+1)
            if len(data)>MAX_RESP:raise OSError('Upstream response too large')
            self.reply(resp.status,rewrite_response(data),resp.getheaders())
        except UnsupportedEvent:
            self.reply(400,EVENT_FAULT,(('Content-Type','application/soap+xml; charset=utf-8'),))
        except (ValueError, TypeError, IndexError, AttributeError, ExpatError):
            self.reply(400,b'Invalid ONVIF SOAP request')
        except (OSError,http.client.HTTPException):self.reply(502,b'Camera unavailable')
        finally:
            if conn:conn.close()
            SLOTS.release()

if __name__=='__main__':
    server=ThreadingHTTPServer((BIND,PORT),Handler)
    server.daemon_threads=True
    print(f'ONVIF compatibility adapter listening on {BIND}:{PORT}; allowed client count {len(ALLOWED)}',flush=True)
    server.serve_forever()
