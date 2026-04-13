"""
web_app.py - OPAQUE 协议 Web 应用服务器
基于 Flask 实现，提供 RESTful API 接口
"""

import os
import json
import base64
from flask import Flask, render_template, request, jsonify, session
from flask_cors import CORS
from server import OpaqueServer, PoWChallenge
from client import OpaqueClient
import secrets

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
CORS(app)

opaque_server = OpaqueServer(pow_difficulty=2)
pow_challenge = PoWChallenge(difficulty=2)

session_store = {}


@app.route('/')
def index():
    """主页"""
    return render_template('index.html')


@app.route('/register')
def register_page():
    """注册页面"""
    return render_template('register.html')


@app.route('/login')
def login_page():
    """登录页面"""
    return render_template('login.html')


@app.route('/api/pow/challenge', methods=['POST'])
def get_pow_challenge():
    """获取 PoW 挑战"""
    session_id = secrets.token_hex(16)
    challenge_data, difficulty = pow_challenge.generate_challenge(session_id)
    
    return jsonify({
        'session_id': session_id,
        'challenge': base64.b64encode(challenge_data).decode('utf-8'),
        'difficulty': difficulty
    })


@app.route('/api/pow/verify', methods=['POST'])
def verify_pow_solution():
    """验证 PoW 解答"""
    data = request.json
    session_id = data.get('session_id')
    nonce = base64.b64decode(data.get('nonce'))
    
    valid = pow_challenge.verify_solution(session_id, nonce)
    
    return jsonify({
        'valid': valid,
        'message': 'PoW verified successfully' if valid else 'Invalid PoW solution'
    })


@app.route('/api/register/start', methods=['POST'])
def register_start():
    """注册流程第一步：客户端盲化"""
    data = request.json
    username = data.get('username')
    password = data.get('password')
    use_fingerprint = data.get('use_fingerprint', True)
    
    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400
    
    client = OpaqueClient(use_device_fingerprint=use_fingerprint)
    
    blinded, blinding_factor, oprf_input = client.registration_start(password)
    
    session_id = secrets.token_hex(16)
    session_store[session_id] = {
        'client': client,
        'blinding_factor': blinding_factor,
        'oprf_input': oprf_input,
        'username': username,
        'password': password,
        'use_fingerprint': use_fingerprint
    }
    
    evaluated = opaque_server.registration_start(blinded)
    
    return jsonify({
        'session_id': session_id,
        'blinded': base64.b64encode(blinded).decode('utf-8'),
        'evaluated': base64.b64encode(evaluated).decode('utf-8'),
        'oprf_public_key': base64.b64encode(opaque_server.get_oprf_public_key()).decode('utf-8')
    })


@app.route('/api/register/finish', methods=['POST'])
def register_finish():
    """注册流程完成"""
    data = request.json
    session_id = data.get('session_id')
    
    if session_id not in session_store:
        return jsonify({'error': 'Invalid session'}), 400
    
    session_data = session_store[session_id]
    client = session_data['client']
    username = session_data['username']
    password = session_data['password']
    blinding_factor = session_data['blinding_factor']
    oprf_input = session_data['oprf_input']
    
    evaluated = base64.b64decode(data.get('evaluated'))
    oprf_public_key = base64.b64decode(data.get('oprf_public_key'))
    
    record, export_key = client.registration_finish(
        password, blinding_factor, oprf_input,
        evaluated, oprf_public_key
    )
    
    success = opaque_server.registration_finish(username, record)
    
    del session_store[session_id]
    
    return jsonify({
        'success': success,
        'message': 'Registration successful' if success else 'Registration failed'
    })


@app.route('/api/login/start', methods=['POST'])
def login_start():
    """登录流程开始"""
    data = request.json
    username = data.get('username')
    password = data.get('password')
    use_fingerprint = data.get('use_fingerprint', True)
    
    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400
    
    if username not in opaque_server.user_db:
        return jsonify({'error': 'User not found'}), 404
    
    client = OpaqueClient(use_device_fingerprint=use_fingerprint)
    
    ke1, client_state = client.login_start(password)
    
    session_id = secrets.token_hex(16)
    session_store[session_id] = {
        'client': client,
        'client_state': client_state,
        'username': username,
        'password': password
    }
    
    # Extract parameters from ke1
    import struct
    offset = 0
    blinded_len = struct.unpack("<H", ke1[offset:offset+2])[0]
    offset += 2
    blinded_element = ke1[offset:offset+blinded_len]
    offset += blinded_len
    client_nonce_len = struct.unpack("<H", ke1[offset:offset+2])[0]
    offset += 2
    client_nonce = ke1[offset:offset+client_nonce_len]
    offset += client_nonce_len
    eph_pub_len = struct.unpack("<H", ke1[offset:offset+2])[0]
    offset += 2
    client_ephemeral_pub = ke1[offset:offset+eph_pub_len]

    ke2_result = opaque_server.login_start(blinded_element, username, client_nonce, client_ephemeral_pub)
    if ke2_result[0] is None:
        return jsonify({'error': 'User not found'}), 404
    ke2 = ke2_result[0]
    # Store server state for later verification
    session_store[session_id]['server_state'] = ke2_result[1]
    
    return jsonify({
        'session_id': session_id,
        'ke1': base64.b64encode(ke1).decode('utf-8'),
        'ke2': base64.b64encode(ke2).decode('utf-8')
    })


@app.route('/api/login/finish', methods=['POST'])
def login_finish():
    """登录流程完成"""
    data = request.json
    session_id = data.get('session_id')
    
    if session_id not in session_store:
        return jsonify({'error': 'Invalid session'}), 400
    
    session_data = session_store[session_id]
    client = session_data['client']
    client_state = session_data['client_state']
    username = session_data['username']
    
    ke2 = base64.b64decode(data.get('ke2'))
    server_oprf_public_key = opaque_server.get_oprf_public_key()

    ke3, session_key, export_key = client.login_finish(client_state, ke2, server_oprf_public_key)
    
    # Use stored server state for verification
    server_state = session_data.get('server_state')
    if server_state is None:
        # Fallback for backward compatibility (should not happen)
        success = False
    else:
        # Extract rw from client state (计算方式与客户端相同)
        from crypto_utils import OprfCipherSuite
        oprf_suite = OprfCipherSuite()
        
        # 从client_state中获取必要的参数
        blinding_factor = client_state['blinding_factor']
        
        # 解析ke2获取evaluated
        import struct
        ke2_data = base64.b64decode(data.get('ke2'))
        offset = 0
        eval_len = struct.unpack("<H", ke2_data[offset:offset+2])[0]
        offset += 2
        evaluated = ke2_data[offset:offset+eval_len]
        
        # 计算rw (与客户端相同的方式)
        oprf_output = oprf_suite.unblind(evaluated, blinding_factor)
        rw = oprf_output
        
        # 调用服务器的login_finish方法，它返回session_key或None
        server_session_key = opaque_server.login_finish(server_state, ke3, rw)
        # 如果返回了session_key，则登录成功
        success = server_session_key is not None
    
    del session_store[session_id]
    
    return jsonify({
        'success': success,
        'message': 'Login successful' if success else 'Login failed',
        'session_key': base64.b64encode(session_key).decode('utf-8') if success else None
    })


@app.route('/api/status')
def status():
    """系统状态"""
    return jsonify({
        'registered_users': len(opaque_server.user_db),
        'active_sessions': len(session_store),
        'server_oprf_public_key': base64.b64encode(opaque_server.get_oprf_public_key()).decode('utf-8')
    })


if __name__ == '__main__':
    os.makedirs('templates', exist_ok=True)
    os.makedirs('static', exist_ok=True)
    app.run(debug=True, host='0.0.0.0', port=5000)
