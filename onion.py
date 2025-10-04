#!/usr/bin/env python3

import http.server
import socketserver
import webbrowser
import os
import json
import urllib.parse
import urllib.request
import time
from pathlib import Path
from http import HTTPStatus
import threading
from urllib.error import URLError, HTTPError

class SecurityManager:
    def __init__(self):
        self.rate_limits = {}
        self.max_requests_per_minute = 10
        self.suspicious_patterns = [
            r'<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>',
            r'javascript:',
            r'on\w+\s*=',
            r'eval\(',
            r'union\s+select',
            r'drop\s+table',
            r'insert\s+into',
            r'select\s+\*\s+from',
            r'--',
            r'\/\*'
        ]
        import re
        self.patterns = [re.compile(pattern, re.IGNORECASE) for pattern in self.suspicious_patterns]

    def sanitize_input(self, input_str):
        if not isinstance(input_str, str):
            return ''
        
        sanitized = input_str.strip()
        sanitized = sanitized.replace('<', '').replace('>', '')
        sanitized = sanitized.replace("'", "").replace('"', '').replace('`', '')
        sanitized = sanitized.replace('$', '').replace('|', '').replace('&', '')
        sanitized = sanitized.replace('?', '').replace('*', '').replace('\\', '').replace('/', '')
        
        for pattern in self.patterns:
            if pattern.search(sanitized):
                raise ValueError('Обнаружена потенциально опасная строка')
        
        return sanitized[:100]

    def check_rate_limit(self, identifier):
        now = time.time()
        window_start = now - 60
        
        if identifier not in self.rate_limits:
            self.rate_limits[identifier] = []
        
        requests = [req_time for req_time in self.rate_limits[identifier] if req_time > window_start]
        
        if len(requests) >= self.max_requests_per_minute:
            return False
        
        requests.append(now)
        self.rate_limits[identifier] = requests
        return True

    def validate_search_type(self, search_type, value):
        validators = {
            'phone': lambda v: bool(v) and all(c in '0123456789+- ()' for c in v) and 10 <= len(v.replace(' ', '').replace('-', '').replace('+', '').replace('(', '').replace(')', '')) <= 15,
            'email': lambda v: bool(v) and '@' in v and '.' in v and len(v) <= 100,
            'inn': lambda v: bool(v) and v.isdigit() and len(v) in [10, 12],
            'snils': lambda v: bool(v) and all(c in '0123456789- ' for c in v) and 11 <= len(v.replace(' ', '').replace('-', '')) <= 14
        }
        
        return validators.get(search_type, lambda v: False)(value)

class APIService:
    def __init__(self):
        self.base_url = 'https://api.depsearch.digital'
        self.token = '30L5ZJxVhQjNnMynqSYvGND80Gj3Xx7x'
        self.security = SecurityManager()

    def search(self, search_type, query):
        identifier = f"{search_type}_{query}"
        
        if not self.security.check_rate_limit(identifier):
            raise Exception('Превышен лимит запросов. Попробуйте позже.')
        
        if not self.security.validate_search_type(search_type, query):
            raise Exception('Неверный формат данных')
        
        sanitized_query = self.security.sanitize_input(query)
        
        search_endpoints = {
            'phone': f'/quest={sanitized_query}',
            'email': f'/quest={sanitized_query}',
            'inn': f'/quest=inn{sanitized_query}',
            'snils': f'/quest=snils{sanitized_query}'
        }
        
        endpoint = search_endpoints.get(search_type, f'/quest={sanitized_query}')
        url = f"{self.base_url}{endpoint}?token={self.token}&lang=ru"
        
        try:
            req = urllib.request.Request(
                url,
                headers={
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                    'Accept': 'application/json'
                }
            )
            
            with urllib.request.urlopen(req, timeout=30) as response:
                data = json.loads(response.read().decode('utf-8'))
                return {
                    'success': True,
                    'query': sanitized_query,
                    'results': data.get('results', []),
                    'search_time_seconds': data.get('search_time_seconds', 0),
                    'total_results': len(data.get('results', [])),
                    'raw_response': data
                }
                
        except HTTPError as e:
            if e.code == 403:
                raise Exception('Доступ запрещен. Проверьте токен API.')
            elif e.code == 404:
                return {
                    'success': True,
                    'query': sanitized_query,
                    'results': [],
                    'search_time_seconds': 0,
                    'total_results': 0,
                    'raw_response': {'error': 'Not found'}
                }
            else:
                raise Exception(f'Ошибка API: {e.code}')
        except URLError as e:
            raise Exception(f'Ошибка сети: {e.reason}')
        except Exception as e:
            raise Exception(f'Ошибка при выполнении запроса: {str(e)}')

class APIRequestHandler(http.server.BaseHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        self.api_service = APIService()
        super().__init__(*args, **kwargs)
    
    def do_OPTIONS(self):
        self.send_response(200)
        self.send_cors_headers()
        self.end_headers()
    
    def do_GET(self):
        if self.path == '/':
            self.path = '/onion.html'
        
        if self.path.endswith('.html') or self.path.endswith('.css') or self.path.endswith('.js') or self.path.endswith('.jpg'):
            try:
                self.send_static_file()
            except Exception as e:
                self.send_error(404, f"File not found: {str(e)}")
        else:
            self.send_error(404, "File not found")
    
    def do_POST(self):
        if self.path == '/api/search':
            self.handle_api_search()
        else:
            self.send_error(404, "Endpoint not found")
    
    def handle_api_search(self):
        try:
            content_length = int(self.headers['Content-Length'])
            post_data = self.rfile.read(content_length)
            request_data = json.loads(post_data.decode('utf-8'))
            
            search_type = request_data.get('type')
            query = request_data.get('query')
            
            if not search_type or not query:
                self.send_json_response(400, {'error': 'Не указаны тип поиска или запрос'})
                return
            
            result = self.api_service.search(search_type, query)
            self.send_json_response(200, result)
            
        except Exception as e:
            self.send_json_response(500, {'error': str(e)})
    
    def send_static_file(self):
        file_path = self.path[1:]
        
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File {file_path} not found")
        
        content_type = self.get_content_type(file_path)
        
        with open(file_path, 'rb') as file:
            content = file.read()
        
        self.send_response(200)
        self.send_cors_headers()
        self.send_header('Content-type', content_type)
        self.send_header('Content-Length', str(len(content)))
        self.send_header('Cache-Control', 'no-cache, no-store, must-revalidate')
        self.send_header('Pragma', 'no-cache')
        self.send_header('Expires', '0')
        self.end_headers()
        self.wfile.write(content)
    
    def send_json_response(self, status_code, data):
        response_data = json.dumps(data, ensure_ascii=False).encode('utf-8')
        
        self.send_response(status_code)
        self.send_cors_headers()
        self.send_header('Content-type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(response_data)))
        self.end_headers()
        self.wfile.write(response_data)
    
    def send_cors_headers(self):
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('X-XSS-Protection', '1; mode=block')
    
    def get_content_type(self, file_path):
        content_types = {
            '.html': 'text/html',
            '.css': 'text/css',
            '.js': 'application/javascript',
            '.jpg': 'image/jpeg',
            '.png': 'image/png',
            '.json': 'application/json'
        }
        
        ext = os.path.splitext(file_path)[1].lower()
        return content_types.get(ext, 'application/octet-stream')
    
    def log_message(self, format, *args):
        pass

def run_server(port=8000):
    os.chdir(Path(__file__).parent)
    
    with socketserver.TCPServer(("", port), APIRequestHandler) as httpd:
        print(f"🚀 Сервер запущен на http://localhost:{port}")
        print("📁 Обслуживаемая папка:", os.getcwd())
        print("🔒 API интегрировано в сервер")
        print("📊 Поддержка пролистывания результатов")
        print("🔧 Показ сырых данных API")
        print("⏹️  Для остановки сервера нажмите Ctrl+C")
        
        webbrowser.open(f'http://localhost:{port}/')
        
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n🛑 Сервер остановлен")

if __name__ == "__main__":
    run_server()