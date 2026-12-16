"""Servicio HTTP inocuo que escucha únicamente en el loopback del laboratorio."""
from http.server import BaseHTTPRequestHandler, HTTPServer


class Demo(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != '/health':
            self.send_error(404)
            return
        message = b'SECOPS_AI_DEMO_V1\n'
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(message)))
        self.end_headers()
        self.wfile.write(message)


if __name__ == '__main__':
    HTTPServer(('127.0.0.1', 2121), Demo).serve_forever()
