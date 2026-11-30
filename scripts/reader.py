"""Decode bounded message payloads; no clients, credentials, network or model calls."""
import io
import re
from xml.etree import ElementTree as ET

LIMIT = 1024 * 1024
TYPES = {1: 'text', 3: 'image', 34: 'voice', 42: 'card', 43: 'video', 47: 'sticker',
         48: 'location', 49: 'link', 50: 'call', 10000: 'system', 10002: 'system'}
LABELS = {'image': '［图片，未还原］', 'voice': '［语音，未转写］', 'video': '［视频，未还原］',
          'sticker': '［表情，未还原］', 'card': '［名片］', 'location': '［位置］', 'call': '［通话记录］'}


def redact(text):
    text = re.sub(r'(?i)((?:api[_ -]?key|access[_ -]?token|secret|password|密钥)\s*[=:：]\s*)[^\s<>，。；;]{8,}',
                  r'\1［凭据已隐藏］', text)
    text = re.sub(r'(?i)\bBearer\s+[A-Za-z0-9._~+/-]{12,}', 'Bearer ［凭据已隐藏］', text)
    return ''.join(c for c in text if c in '\n\t' or ord(c) >= 32)


def decode(value):
    if value is None or value == b'' or value == '':
        return '', 'empty'
    if isinstance(value, str):
        return (value, 'ok') if len(value.encode('utf-8', errors='replace')) <= LIMIT else ('', 'oversize')
    if not isinstance(value, bytes):
        return '', 'unsupported'
    if len(value) > LIMIT:
        return '', 'oversize'
    if value.startswith(b'\x28\xb5\x2f\xfd'):
        try:
            try:
                from compression import zstd
                decoder = zstd.ZstdDecompressor()
                value = decoder.decompress(value, max_length=LIMIT + 1)
                if len(value) > LIMIT:
                    return '', 'oversize'
                if not decoder.eof:
                    return '', 'decompression_failed'
            except ImportError:
                import zstandard
                with zstandard.ZstdDecompressor(max_window_size=1024).stream_reader(io.BytesIO(value)) as reader:
                    value = reader.read(LIMIT + 1)
                if len(value) > LIMIT:
                    return '', 'oversize'
        except ImportError:
            return '', 'zstd_unavailable'
        except Exception:
            return '', 'decompression_failed'
    try:
        return value.decode('utf-8'), 'ok'
    except UnicodeDecodeError:
        return '', 'unknown_blob'


def xml_root(body):
    if re.search(r'<!\s*(DOCTYPE|ENTITY)', body, re.I):
        return None
    try:
        root = ET.fromstring(body)
    except (ValueError, ET.ParseError):
        return None
    stack, count = [(root, 0)], 0
    while stack:
        node, depth = stack.pop(); count += 1
        if count > 12000 or depth > 24:
            return None
        stack.extend((child, depth + 1) for child in node)
    return root


def body(kind, value, compressed=None):
    kind = TYPES.get(int(kind or 0) & 0xffffffff, 'other')
    text, state = decode(value)
    if not text and compressed is not None:
        fallback, fallback_state = decode(compressed)
        if fallback or state == 'empty':
            text, state = fallback, fallback_state
    prefix = ''
    if ':\n' in text:
        first, rest = text.split(':\n', 1)
        if re.fullmatch(r'[A-Za-z0-9_.@-]{1,128}', first):
            prefix, text = first, rest
    if kind in LABELS:
        return {'text': LABELS[kind], 'type': kind, 'state': 'placeholder', 'prefix': prefix}
    if not text:
        return {'text': '［空消息］' if state == 'empty' else '［正文未解析］', 'type': kind, 'state': state, 'prefix': prefix}
    if text.lstrip().startswith('<'):
        root = xml_root(text)
        if root is None:
            return {'text': '［结构化消息未解析］', 'type': kind, 'state': 'invalid_xml', 'prefix': prefix}
        parts = []
        app = root.find('.//appmsg')
        if app is not None:
            for field in ('title', 'des'):
                item = app.findtext(field, '').strip()
                if item and item not in parts:
                    parts.append(item)
            if app.findtext('type') == '6':
                kind = 'file'
            reference = app.findtext('refermsg/content', '').strip()
            if reference and not reference.startswith('<'):
                parts.append('引用：' + reference)
        elif kind == 'system':
            for node in root.iter():
                if node.tag in ('plain', 'content', 'replacemsg') and node.text and not node.text.lstrip().startswith('<'):
                    parts.append(node.text)
        text, state = ('\n'.join(parts), 'structured') if parts else ('［结构化消息，无可读文字］', 'placeholder')
    return {'text': redact(text), 'type': kind, 'state': state, 'prefix': prefix}
