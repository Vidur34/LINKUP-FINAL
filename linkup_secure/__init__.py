import base64
import binascii
import json
import secrets
import threading

from flask import Blueprint, Response, jsonify, render_template, request, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from crypto import CryptoError, decrypt_text, encrypt_text


blueprint = Blueprint(
    'linkup_secure',
    __name__,
    url_prefix='/linkup-secure',
    template_folder='templates',
    static_folder='static',
)


_SECURE_CHAT_LOCK = threading.RLock()
_SECURE_CHATS: dict[str, dict] = {}
_SECURE_TOKEN_INDEX: dict[str, tuple[str, str]] = {}
_SECURE_REJECTED: dict[str, dict] = {}
_SECURE_TERMINATED: dict[str, dict] = {}
_MAX_ATTACHMENT_BYTES = 2 * 1024 * 1024


def _chat_key(chat_name: str) -> str:
    return (chat_name or '').strip().lower()


def _new_token() -> str:
    return secrets.token_urlsafe(18)


def _find_chat_by_token(token: str):
    token = (token or '').strip()
    if not token:
        return None, None, None
    with _SECURE_CHAT_LOCK:
        hit = _SECURE_TOKEN_INDEX.get(token)
        if not hit:
            return None, None, None
        chat_key, role = hit
        chat = _SECURE_CHATS.get(chat_key)
        if not chat:
            return None, None, None
        return chat_key, chat, role


def _clear_chat(chat_key: str) -> None:
    chat = _SECURE_CHATS.pop(chat_key, None)
    if not chat:
        return

    owner = chat.get('owner', {})
    guest = chat.get('guest') or {}
    pending = chat.get('pending_request') or {}
    for token in (owner.get('token'), guest.get('token'), pending.get('token')):
        if token:
            _SECURE_TOKEN_INDEX.pop(token, None)


def _safe_decrypt(value: str) -> str:
    try:
        return decrypt_text(value)
    except CryptoError:
        return '[message unavailable]'
    except Exception:
        return '[message unavailable]'


def _safe_decrypt_attachment(value: str):
    try:
        raw = decrypt_text(value)
        data = json.loads(raw)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    return {
        'name': str(data.get('name') or ''),
        'mime': str(data.get('mime') or 'application/octet-stream'),
        'data': str(data.get('data') or ''),
        'size': int(data.get('size') or 0),
        'kind': str(data.get('kind') or 'file'),
    }


def _normalize_attachment(payload):
    if not isinstance(payload, dict):
        return None

    name = str(payload.get('name') or '').strip()
    mime = str(payload.get('mime') or 'application/octet-stream').strip() or 'application/octet-stream'
    data = str(payload.get('data') or '').strip()
    if not name or not data:
        raise ValueError('invalid_attachment')

    try:
        raw = base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError('invalid_attachment') from exc

    if len(raw) == 0:
        raise ValueError('invalid_attachment')
    if len(raw) > _MAX_ATTACHMENT_BYTES:
        raise ValueError('attachment_too_large')

    normalized_b64 = base64.b64encode(raw).decode('ascii')
    return {
        'name': name[:140],
        'mime': mime[:120],
        'data': normalized_b64,
        'size': len(raw),
        'kind': 'image' if mime.startswith('image/') else 'file',
    }


@blueprint.get('/')
def home():
    return render_template('linkup_secure/index.html')


@blueprint.get('/link')
def link():
    return render_template('linkup_secure/link.html')


@blueprint.get('/manifest.webmanifest')
def secure_manifest():
    payload = {
        'name': 'LinkUp Secure',
        'short_name': 'Secure',
        'description': 'LinkUp Secure temporary private chat workspace.',
        'start_url': url_for('linkup_secure.home'),
        'scope': '/linkup-secure/',
        'display': 'standalone',
        'display_override': ['standalone', 'window-controls-overlay'],
        'orientation': 'portrait',
        'background_color': '#06131a',
        'theme_color': '#06131a',
        'icons': [
            {
                'src': url_for('static', filename='linkup_logo.svg'),
                'sizes': 'any',
                'type': 'image/svg+xml',
                'purpose': 'any'
            }
        ],
    }
    return Response(json.dumps(payload), mimetype='application/manifest+json')


@blueprint.get('/qw')
def qw():
    token = (request.args.get('token') or '').strip()
    return render_template('linkup_secure/qw.html', token=token)


@blueprint.post('/api/chat/create')
def api_create_chat():
    payload = request.get_json(silent=True) or {}
    user_id = (payload.get('user_id') or '').strip()
    chat_name = (payload.get('chat_name') or '').strip()
    protected = bool(payload.get('protected'))
    password = payload.get('password') or ''

    if not user_id or not chat_name:
        return jsonify({'error': 'missing_fields'}), 400
    if len(user_id) > 80 or len(chat_name) > 120:
        return jsonify({'error': 'field_too_long'}), 400
    if protected and not str(password).strip():
        return jsonify({'error': 'password_required'}), 400

    chat_key = _chat_key(chat_name)
    with _SECURE_CHAT_LOCK:
        if chat_key in _SECURE_CHATS:
            return jsonify({'error': 'chat_exists'}), 409

        owner_token = _new_token()
        _SECURE_CHATS[chat_key] = {
            'chat_name': chat_name,
            'protected': protected,
            'password_hash': generate_password_hash(password) if protected else None,
            'owner': {'user_id': user_id, 'token': owner_token},
            'guest': None,
            'pending_request': None,
            'messages': [],
            'next_message_id': 1,
        }
        _SECURE_TOKEN_INDEX[owner_token] = (chat_key, 'owner')

    return jsonify({
        'ok': True,
        'status': 'waiting',
        'token': owner_token,
        'next_url': url_for('linkup_secure.qw', token=owner_token),
    })


@blueprint.post('/api/chat/join')
def api_join_chat():
    payload = request.get_json(silent=True) or {}
    user_id = (payload.get('user_id') or '').strip()
    chat_name = (payload.get('chat_name') or '').strip()
    password = payload.get('password') or ''

    if not user_id or not chat_name:
        return jsonify({'error': 'missing_fields'}), 400

    chat_key = _chat_key(chat_name)
    with _SECURE_CHAT_LOCK:
        chat = _SECURE_CHATS.get(chat_key)
        if not chat:
            return jsonify({'error': 'chat_not_found'}), 404
        if chat.get('guest'):
            return jsonify({'error': 'chat_in_use'}), 409
        if chat.get('protected'):
            if not str(password).strip():
                return jsonify({'error': 'password_required'}), 400
            if not check_password_hash(chat.get('password_hash') or '', str(password)):
                return jsonify({'error': 'invalid_password'}), 403
            guest_token = _new_token()
            chat['guest'] = {'user_id': user_id, 'token': guest_token}
            _SECURE_TOKEN_INDEX[guest_token] = (chat_key, 'guest')
            return jsonify({
                'ok': True,
                'status': 'connected',
                'token': guest_token,
                'next_url': url_for('linkup_secure.qw', token=guest_token),
            })

        if chat.get('pending_request'):
            return jsonify({'error': 'join_request_pending'}), 409

        pending_token = _new_token()
        chat['pending_request'] = {
            'user_id': user_id,
            'token': pending_token,
            'status': 'pending',
        }
        _SECURE_TOKEN_INDEX[pending_token] = (chat_key, 'pending')

    return jsonify({
        'ok': True,
        'status': 'pending',
        'token': pending_token,
        'next_url': url_for('linkup_secure.qw', token=pending_token),
    })


@blueprint.get('/api/chat/session/<string:token>')
def api_chat_session(token: str):
    token = (token or '').strip()
    after_id_raw = request.args.get('after_id', '0')
    try:
        after_id = max(int(after_id_raw), 0)
    except Exception:
        after_id = 0

    with _SECURE_CHAT_LOCK:
        rejected = _SECURE_REJECTED.pop(token, None)
        if rejected:
            return jsonify({'ok': True, 'status': 'rejected', **rejected})

        terminated = _SECURE_TERMINATED.pop(token, None)
        if terminated:
            return jsonify({'ok': True, 'status': 'terminated', **terminated})

        chat_key, chat, role = _find_chat_by_token(token)
        if not chat:
            return jsonify({'error': 'session_not_found'}), 404

        owner = chat['owner']
        guest = chat.get('guest')
        pending = chat.get('pending_request')

        if role == 'owner':
            status = 'connected' if guest else 'waiting'
            user_id = owner['user_id']
            peer_id = guest['user_id'] if guest else None
        elif role == 'guest':
            status = 'connected'
            user_id = guest['user_id'] if guest else ''
            peer_id = owner['user_id']
        else:
            status = (pending or {}).get('status', 'pending')
            user_id = (pending or {}).get('user_id', '')
            peer_id = owner['user_id']

        items = []
        for item in chat.get('messages', []):
            if int(item['id']) <= after_id:
                continue
            items.append({
                'id': int(item['id']),
                'sender_id': item['sender_id'],
                'content': _safe_decrypt(item['content']),
                'attachment': _safe_decrypt_attachment(item['attachment']) if item.get('attachment') else None,
                'own': item['sender_id'] == user_id,
            })

        response = {
            'ok': True,
            'status': status,
            'role': role,
            'chat_name': chat['chat_name'],
            'user_id': user_id,
            'peer_id': peer_id,
            'protected': bool(chat.get('protected')),
            'messages': items,
        }
        if role == 'owner' and pending:
            response['join_request'] = {
                'user_id': pending['user_id'],
                'status': pending['status'],
            }
        return jsonify(response)


@blueprint.post('/api/chat/session/<string:token>/decision')
def api_chat_decision(token: str):
    payload = request.get_json(silent=True) or {}
    decision = (payload.get('decision') or '').strip().lower()
    if decision not in ('accept', 'reject'):
        return jsonify({'error': 'invalid_decision'}), 400

    with _SECURE_CHAT_LOCK:
        chat_key, chat, role = _find_chat_by_token(token)
        if not chat or role != 'owner':
            return jsonify({'error': 'session_not_found'}), 404
        pending = chat.get('pending_request')
        if not pending:
            return jsonify({'error': 'no_pending_request'}), 404

        pending_token = pending['token']
        if decision == 'accept':
            chat['guest'] = {'user_id': pending['user_id'], 'token': pending_token}
            chat['pending_request'] = None
            _SECURE_TOKEN_INDEX[pending_token] = (chat_key, 'guest')
            return jsonify({'ok': True, 'status': 'connected'})

        chat['pending_request'] = None
        _SECURE_TOKEN_INDEX.pop(pending_token, None)
        _SECURE_REJECTED[pending_token] = {
            'chat_name': chat['chat_name'],
            'user_id': pending['user_id'],
        }
        return jsonify({'ok': True, 'status': 'rejected'})


@blueprint.post('/api/chat/session/<string:token>/message')
def api_chat_message(token: str):
    payload = request.get_json(silent=True) or {}
    content = (payload.get('content') or '').strip()
    try:
        attachment = _normalize_attachment(payload.get('attachment')) if payload.get('attachment') is not None else None
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400

    if not content and not attachment:
        return jsonify({'error': 'empty_message'}), 400
    if len(content) > 2000:
        return jsonify({'error': 'message_too_long'}), 400

    with _SECURE_CHAT_LOCK:
        _chat_key_value, chat, role = _find_chat_by_token(token)
        if not chat or role not in ('owner', 'guest'):
            return jsonify({'error': 'session_not_found'}), 404
        if not chat.get('guest'):
            return jsonify({'error': 'chat_not_connected'}), 409

        sender_id = chat['owner']['user_id'] if role == 'owner' else chat['guest']['user_id']
        message_id = int(chat['next_message_id'])
        chat['next_message_id'] = message_id + 1
        chat['messages'].append({
            'id': message_id,
            'sender_id': sender_id,
            'content': encrypt_text(content),
            'attachment': encrypt_text(json.dumps(attachment)) if attachment else None,
        })

    return jsonify({'ok': True, 'id': message_id})


@blueprint.post('/api/chat/session/<string:token>/terminate')
def api_chat_terminate(token: str):
    with _SECURE_CHAT_LOCK:
        chat_key, chat, _role = _find_chat_by_token(token)
        if not chat:
            return jsonify({'error': 'session_not_found'}), 404

        owner = chat.get('owner') or {}
        guest = chat.get('guest') or {}
        pending = chat.get('pending_request') or {}
        info = {'chat_name': chat.get('chat_name', '')}
        for item in (owner, guest, pending):
            token_value = item.get('token')
            if token_value:
                _SECURE_TERMINATED[token_value] = info.copy()

        _clear_chat(chat_key)

    return jsonify({'ok': True, 'status': 'terminated'})