# -*- coding: utf-8 -*-
#
# amezo.py - Python 版あめぞう風掲示板
#

import sys
import os
import re
import time
import fcntl
import hmac
import urllib.parse
import html
import hashlib
import base64
import socket
import ipaddress
import gzip as gzip_module
from datetime import datetime, timedelta, timezone

# スクリプトのあるディレクトリに固定
try:
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
except Exception:
    pass

try:
    sys.stdout.reconfigure(encoding='utf-8', newline='')
except AttributeError:
    pass

# =========================================================================
# 設定
# =========================================================================
COPYRIGHT = """<!--
    Script for amezo-like BBS (Python Version)
    Original Copyright (C) 1999-2003 amezo_
    http://www17.big.or.jp/~amezo_/
    http://ame.x0.com/
-->
"""

AMEZO = '＠あめぞう'
URLBASE = 'http://ame.x0.com/'
ADMIN = 'サポート'

POST_INTERVAL = 5
GLOBAL_WINDOW = 180        # 同じ IP の新規スレッド作成の間隔 (秒)。0 なら実質無制限 (config.ini で変更可)
MAX_THREADS = 200          # この数を超えた古いスレッドは o数字.html に退避 (0 なら退避しない)
JUMP_ENABLED = True        # 投稿の URL を、署名つきの中継ページ (jump.cgi) 経由のリンクにする
ARCHIVE_QUIET_SECONDS = 600  # 過去ログの圧縮 (archive.py): 最後の書き込みからこの秒数は触らない
KAKO_FILE = 'kako.html'    # 退避したスレッド(過去ログ)の一覧ページ
KAKO_LIST = 'kako.txt'     # 退避したスレッドの題名の一覧。1行: o数字.html<>題名 (古い順に追記)
KAKO_SEP = '<>'            # 題名は < と > をエスケープ済みなので、<> は題名に現れない

# ---- 入力の長さの上限 -----------------------------------------------------
# 文字数は「見た目の文字数」: 全角も半角も絵文字も1文字、&amp; などのエスケープも1文字、
# 本文の改行も1文字として数える。
MAX_POST_BYTES = 7500      # 送信全体の上限 (荒らし対策。送信形式の長さなので内容の上限ではない)
SUBJ_MAX = 45              # 題名     超えたらエラー (空白を除いた文字数)
NAME_MAX = 25              # 名前     超えたら切り捨て (空白を除いた文字数)
MAIL_MAX = 50              # メール   超えたらエラー
COMM_MAX = 400             # 本文     超えたらエラー
COMM_LINES_MAX = 20        # 本文の改行の数
PAGE_CACHE = 10
JST = timezone(timedelta(hours=9))   # 日時 (投稿日・スレッド番号・IDの日付) は、サーバーの時刻に関係なく日本時間
PER_PAGE = 20              # 1ページに表示するスレッドの数
HEADLINE_COUNT = 100       # 見出し (HEAD LINE) の数
TAIL_MIN_SIZE = 262144     # このサイズを超えるスレッドは、全部読まずに先頭行と末尾だけ読む
TAIL_CHUNK = 131072        # 末尾から読む大きさ
TRUSTED_PROXIES = ['127.0.0.1', '::1']
DELCRYPTFILE = 'delpass.txt'

HASH_SCHEME = 'pbkdf2_sha256'
HASH_ITERATIONS = 100000

# ---- トリップ / キャップ ------------------------------------------------------
# 名前欄に「名前#パスワード」と書くと、名前の後ろに ◆ と10文字を付ける。
# 同じパスワードなら同じ10文字になる。計算には trip_secret.txt の秘密鍵を使い、
# このファイルが無くなると (クローンし直したときなど) 全員のトリップが変わる。
TRIP_SECRET_FILE = 'trip_secret.txt'
# ---- ID ---------------------------------------------------------------------
# 書き込みごとに ID:xxxxxxxx を付ける。同じ回線 (IP) の人は、同じ日・同じ板なら同じ ID になる (日替わり)。
# ID = HMAC(id_secret.txt の鍵, 'id:' + IP + '|' + 日付(日本時間) + '|' + 板名) の先頭8文字。IP そのものは保存しない。
# 鍵はトリップ用の trip_secret.txt とは別のファイル (片方が漏れても、もう片方は無事なように)。
ID_SECRET_FILE = 'id_secret.txt'
ID_LEN = 8
SCRIPT_TAG = '<script src="../hide.js" defer></script>'   # ID・トリップの非表示 (ブラウザの中だけで動く)。新しいスレッドと板のページに入れる
ID_CTX = 'id:'             # ID 計算の接頭辞 (別の用途の値と混ざらないように)
RL_CTX = 'rl:'             # 連続投稿制限 (global.mem) の接頭辞
TRIP_PASS_MAX = 100        # パスワードの最大文字数 (超えた分は無視)
TRIP_MARK = '◆'            # トリップの印 (名前に直接書かれたら ◇ に置き換える)
CAP_MARK = '★'             # キャップの印 (名前に直接書かれたら ☆ に置き換える)
CAP_FILE = 'cap.txt'       # 1行: 表示名,パスワードのハッシュ (amezo.py --make-hash で作る)

# ---- 認証キー (鍵つきスレッド) -------------------------------------------------
KEY_SECRET_FILE = 'key_secret.txt'   # キーのハッシュ用の秘密鍵 (トリップ/ID とは別)
KEY_CTX = 'key:'           # 公開後に変えない
KEYS_FILE = 'keys.txt'     # 板ごと: <板>/keys.txt
KEY_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

# ---- 中継ページ (jump.py): 投稿の URL への署名つきリンク -------------------------
JUMP_SECRET_FILE = 'jump_secret.txt' # 署名用の秘密鍵 (他の鍵とは別)。失うと、投稿済みの中継リンクが全部使えなくなる
JUMP_CTX = 'jump:'         # 公開後に変えない
JUMP_SIG_LEN = 22          # 署名の長さ (base64url で22文字 = 132bit)
URL_MAX_LEN = 2000

# ---- 設定ファイル (config.ini) -------------------------------------------------
# config.ini は実行されない形式。キー・型・範囲・文字種を検査して、外れた値は無視する (理由は標準エラーに出る)。
# 値の中の ${…} や定数名は展開しない (そのままの文字列として検査する)。
# 古い config.php のような「読み込むと実行される設定」は無い (あれば警告だけ出す)。

def config_schema():
    """名前 => (型, 既定値, 最小, 最大)。最小・最大は、int なら値、text なら文字数、ips なら個数"""
    return {
        'AMEZO': ('text', '＠あめぞう', 0, 40),
        'URLBASE': ('url', 'http://ame.x0.com/', 0, 200),
        'ADMIN': ('text', 'サポート', 1, 20),
        'POST_INTERVAL': ('int', 5, 0, 3600),
        'GLOBAL_WINDOW': ('int', 180, 0, 86400),
        'MAX_THREADS': ('int', 200, 0, 100000),
        'PAGE_CACHE': ('int', 10, 0, 3600),
        'MAX_POST_BYTES': ('int', 7500, 1000, 1000000),
        'SUBJ_MAX': ('int', 45, 1, 500),
        'NAME_MAX': ('int', 25, 1, 200),
        'MAIL_MAX': ('int', 50, 1, 500),
        'COMM_MAX': ('int', 400, 1, 10000),
        'COMM_LINES_MAX': ('int', 20, 1, 1000),
        'HASH_ITERATIONS': ('int', 100000, 1000, 5000000),
        'TRUSTED_PROXIES': ('ips', ['127.0.0.1', '::1'], 0, 16),
        'JUMP_ENABLED': ('bool', True, 0, 1),
        'ARCHIVE_QUIET_SECONDS': ('int', 600, 0, 604800),
    }


def config_check(type_, v, min_, max_):
    """1つの値を検査する。通れば (True, 型を直した値)、外れれば (False, 理由)"""
    if type_ == 'int':
        if not isinstance(v, str) or not re.fullmatch(r'-?\d{1,12}', v.strip()):
            return False, '整数ではありません'
        n = int(v.strip())
        return (True, n) if min_ <= n <= max_ else (False, f'{min_}〜{max_} の範囲外です')
    if type_ == 'bool':
        l = v.strip().lower() if isinstance(v, str) else ''
        if l in ('1', 'true', 'yes', 'on'):
            return True, True
        if l in ('0', 'false', 'no', 'off'):
            return True, False
        return False, 'true / false ではありません'
    if type_ == 'text':   # 画面にそのまま出す文字列。HTML や展開に使われうる文字は入れさせない
        if not isinstance(v, str):
            return False, '文字列ではありません'
        if re.search(r'[\x00-\x1f\x7f<>"\'&$\\]', v):
            return False, '使えない文字 (制御文字 < > " \' & $ \\) を含みます'
        return (True, v) if min_ <= len(v) <= max_ else (False, f'{min_}〜{max_} 文字ではありません')
    if type_ == 'url':
        if not isinstance(v, str) or len(v.encode('utf-8')) > max_ or \
                (v != '' and not re.fullmatch(r'https?://[A-Za-z0-9][A-Za-z0-9.\-:/_]*', v)):
            return False, 'http:// か https:// で始まる URL ではありません'
        return True, v
    if type_ == 'ips':
        if v == '':
            return True, []                       # 「TRUSTED_PROXIES =」 は、どのプロキシも信用しない
        if not isinstance(v, list) or len(v) > max_:
            return False, 'IP アドレスの並びではありません'
        out = []
        for ip in v:
            if not isinstance(ip, str):
                return False, 'IP アドレスではない値があります'
            try:
                ipaddress.ip_address(ip.strip())
            except ValueError:
                return False, 'IP アドレスではない値があります'
            out.append(ip.strip())
        return True, out
    return False, '未対応の型です'


def _parse_ini_raw(text):
    """INI の生の値を読む (展開はしない)。書き方の誤りがあれば None。
    戻り値: {キー: 文字列 or [文字列]}。同じキーが複数あれば最後の値 (KEY[] は積む)。"""
    raw = {}
    for line in text.splitlines():
        s = line.strip()
        if s == '' or s.startswith(';') or s.startswith('#'):
            continue
        if s.startswith('[') or '=' not in s:
            return None
        k, _, v = s.partition('=')
        k = k.strip()
        v = v.strip()
        if k == '':
            return None
        is_list = k.endswith('[]')
        if is_list:
            k = k[:-2].strip()
        if v.startswith('"'):
            end = v.find('"', 1)
            if end > 0:
                v = v[1:end]
        else:
            v = re.split(r'[ \t];', v, maxsplit=1)[0].strip()
        if is_list:
            prev = raw.get(k)
            if isinstance(prev, list):
                prev.append(v)
            elif prev is None:
                raw[k] = [v]
            else:
                raw[k] = [prev, v]
        else:
            raw[k] = v
    return raw


def config_load(file):
    """config.ini を読み、検査を通った値だけを返す。戻り値: (値の dict, 無視した理由の list)"""
    if not os.path.isfile(file):
        return {}, []
    try:
        with open(file, 'r', encoding='utf-8') as f:
            text = f.read()
    except (OSError, UnicodeDecodeError):
        return {}, ['読み込めません (書き方の誤り)']
    raw = _parse_ini_raw(text)
    if raw is None:
        return {}, ['読み込めません (書き方の誤り)']
    schema = config_schema()
    out = {}
    errors = []
    for k, v in raw.items():
        if k not in schema:
            errors.append(f'不明なキー: {k}')
            continue
        type_, _default, min_, max_ = schema[k]
        ok, val = config_check(type_, v, min_, max_)
        if ok:
            out[k] = val
        else:
            errors.append(f'{k}: {val}')
    return out, errors


_cfg_values, _cfg_errors = config_load(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'config.ini'))
for _e in _cfg_errors:
    print(f'amezo: config.ini の {_e} (無視して、既定値を使います)', file=sys.stderr)
if os.path.isfile(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'config.php')):
    print('amezo: config.php は読み込みません (実行される形式の設定は使いません)。config.ini に移してください', file=sys.stderr)
for _k, _v in _cfg_values.items():
    globals()[_k] = _v
for _tmp_name in ('_cfg_values', '_cfg_errors', '_e', '_k', '_v'):
    globals().pop(_tmp_name, None)
del _tmp_name

HEADER = "Content-type: text/html; charset=UTF-8\r\n\r\n"

_ENTITY_TOKEN = re.compile(r'&(?:amp|quot|lt|gt|#39);|[\s\S]')
_INVISIBLE = re.compile(
    '[\u0080-\u009F\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5'
    '\u180B-\u180E\u200B\u200C\u200E\u200F\u2028-\u202E\u2060-\u206F'
    '\u3164\uFEFF\uFFA0\uFFF9-\uFFFB]'
)

# =========================================================================
# ユーティリティ関数
# =========================================================================

def error(msg):
    sys.stdout.write(HEADER)
    sys.stdout.write(
        "<html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=UTF-8\">"
        f"</head><body><h2>{html.escape(msg)}</h2></body></html>"
    )
    sys.exit(0)


def to_utf8(b):
    if not b:
        return ""
    for enc in ('utf-8', 'cp932'):
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            pass
    return b.decode('ascii', errors='ignore')


def strip_invisible(s):
    return _INVISIBLE.sub('', s)


def html_escape(s):
    return (s.replace('&', '&amp;')
             .replace('"', '&quot;')
             .replace('<', '&lt;')
             .replace('>', '&gt;')
             .replace("'", '&#39;'))


def html_chars_len(s):
    return len(_ENTITY_TOKEN.findall(s))


def ccut(s, max_len):
    return ''.join(_ENTITY_TOKEN.findall(s)[:max_len])


def url_decode(s):
    if isinstance(s, str):
        s = s.encode('latin1', errors='ignore')
    return to_utf8(urllib.parse.unquote_to_bytes(s.replace(b'+', b' ')))


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def client_ip():
    addr = os.environ.get('REMOTE_ADDR', '')
    if addr not in TRUSTED_PROXIES:
        return addr
    cf = os.environ.get('HTTP_CF_CONNECTING_IP', '')
    if cf and _is_ip(cf):
        return cf
    xff = [p.strip() for p in os.environ.get('HTTP_X_FORWARDED_FOR', '').split(',')]
    if xff and _is_ip(xff[-1]):
        return xff[-1]
    return addr

# ---- パスワードハッシュ (admin.py からも使う) ---------------------------------

def make_hash(password, iterations=HASH_ITERATIONS, salt=None):
    if salt is None:
        salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations)
    return f"{HASH_SCHEME}${iterations}${salt.hex()}${dk.hex()}"


def verify_hash(password, stored):
    try:
        scheme, iters, salt_hex, hash_hex = stored.strip().split('$')
        if scheme != HASH_SCHEME:
            return False
        iters = int(iters)
        if not (1 <= iters <= 5000000):
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iters)
    return hmac.compare_digest(dk, expected)


# ---- トリップ / キャップ -----------------------------------------------------

def load_secret(path):
    """秘密鍵 (32バイト) をファイル path から読む。無ければ作る。トリップ用と ID 用で、別のファイルを使う。
    同時に作られても、最初に置かれた鍵が全員に使われるよう os.link で置く。
    os.link が使えない環境 (Google Drive のマウントなど) では、最終のファイルを直接作る。
    既にあるファイルが壊れているときは置き換えず、None を返して止める (PHP 版と同じ)。
    勝手に新しい鍵にすると、投稿済みの中継リンクやトリップが黙って使えなくなるためで、
    壊れたファイルは手で直せるよう残す。"""
    def read_key():
        try:
            with open(path, 'r', encoding='ascii') as f:
                s = f.read().strip()
            if re.fullmatch(r'[0-9a-f]{64}', s):
                return bytes.fromhex(s)
        except (OSError, UnicodeDecodeError):
            pass
        return None

    key = read_key()
    if key:
        return key
    key = os.urandom(32)
    data = key.hex() + '\n'
    tmp = f"{path}.tmp{os.getpid()}"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w', encoding='ascii') as w:
            w.write(data)
        try:
            os.link(tmp, path)
        except FileExistsError:
            for _ in range(20):        # 他のプロセスが書いている途中かもしれないので少し待つ
                other = read_key()
                if other:
                    return other
                time.sleep(0.05)
            return None                # 壊れた鍵ファイルは置き換えずに止める (PHP 版と同じ)
        except OSError:
            # ハードリンクが使えない環境: 最終のファイルを直接 (既にあれば失敗する形で) 作る
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                for _ in range(20):                # 他のプロセスが書いている途中かもしれないので少し待つ
                    time.sleep(0.05)
                    other = read_key()
                    if other:
                        return other
                return None            # 壊れた鍵ファイルは置き換えずに止める (PHP 版と同じ)
            else:
                with os.fdopen(fd, 'w', encoding='ascii') as w:
                    w.write(data)
    except OSError:
        pass
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    return read_key()


def clean_trip_password(password):
    """空白を除き、全角の英数字・記号を半角にそろえ、長さを制限する"""
    pw = re.sub(r' |　', '', password)
    pw = ''.join(chr(ord(c) - 0xFEE0) if '\uff01' <= c <= '\uff5e' else c for c in pw)
    return pw[:TRIP_PASS_MAX]


def make_trip(password):
    """パスワードからトリップの10文字を作る。パスワードが空なら ''"""
    pw = clean_trip_password(password)
    if not pw:
        return ''
    key = load_secret(TRIP_SECRET_FILE)
    if not key:
        error('トリップ用の鍵を保存できません.')
    digest = hmac.new(key, pw.encode('utf-8'), hashlib.sha256).digest()
    return base64.b64encode(digest).decode('ascii')[:10].replace('+', '.').replace('/', '_')


def ip_unit(ip):
    """IPv6 は上位64bitでまとめる (下位は端末が勝手に変えるので)。IPv4 はそのまま。"""
    if ':' in ip:
        try:
            packed = socket.inet_pton(socket.AF_INET6, ip)
        except (OSError, ValueError):
            return ip
        if len(packed) == 16:
            return packed[:8].hex()
    return ip


def id_key():
    key = load_secret(ID_SECRET_FILE)
    if not key:
        error('ID用の鍵を保存できません.')
    return key


def make_id(ip, board, now):
    """ID (8文字)。now は日本時間の日時。日付が変わると変わる。"""
    msg = ID_CTX + ip_unit(ip) + '|' + now.strftime('%Y%m%d') + '|' + board
    digest = hmac.new(id_key(), msg.encode('utf-8'), hashlib.sha256).digest()
    return base64.b64encode(digest).decode('ascii')[:ID_LEN].replace('+', '.').replace('/', '_')


def is_cap(name_escaped, password):
    """名前とパスワードが cap.txt の組と一致するか (名前が一致したときだけ重い計算をする)"""
    if not password:
        return False
    try:
        with open(CAP_FILE, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.rstrip('\r\n')
                if not line or line.startswith('#') or ',' not in line:
                    continue
                cap_name, _, stored = line.rpartition(',')
                if html_escape(re.sub(r' |　|\u200D', '', cap_name)) == name_escaped and verify_hash(password, stored):
                    return True
    except OSError:
        pass
    return False


def load_delcrypt():
    try:
        with open(DELCRYPTFILE, 'r', encoding='utf-8') as f:
            return f.read().strip()
    except FileNotFoundError:
        return ""

# ---- 板処理・制限 -----------------------------------------------------

def is_board(folder):
    try:
        with open('./blist.txt', 'r', encoding='utf-8') as f:
            for line in f:
                line = line.rstrip('\r\n')
                if line and line.split(',')[0] == folder:
                    return True
    except FileNotFoundError:
        pass
    return False


def post_interval_left(folder):
    if POST_INTERVAL <= 0:
        return 0
    last = 0
    try:
        with open(f'./{folder}/lasttime.txt', 'r', encoding='utf-8') as f:
            content = f.read().strip()
            if content.isdigit():
                last = int(content)
    except FileNotFoundError:
        pass
    left = POST_INTERVAL - (int(time.time()) - last)
    return left if left > 0 else 0


def touch_lasttime(folder):
    if POST_INTERVAL <= 0:
        return
    try:
        with open(f'./{folder}/lasttime.txt', 'w', encoding='utf-8') as f:
            f.write(str(int(time.time())))
    except OSError:
        pass


def check_global_ip(ip):
    """同じ接続元の新規スレッドを GLOBAL_WINDOW 秒止める。IP は保存せず、鍵つきハッシュで覚える。"""
    who = hmac.new(id_key(), (RL_CTX + ip_unit(ip)).encode('utf-8'), hashlib.sha256).hexdigest()[:24]
    try:
        fd = os.open('global.mem', os.O_RDWR | os.O_CREAT, 0o600)
    except OSError:
        return
    with os.fdopen(fd, 'r+', encoding='utf-8') as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        now = int(time.time())
        iplist = {}
        for line in f:
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit() and now - int(parts[1]) < GLOBAL_WINDOW:
                iplist[parts[0]] = int(parts[1])
        if who in iplist:
            remain = GLOBAL_WINDOW - (now - iplist[who])
            error(f"あと {remain} 秒たってから投稿してください")
        iplist[who] = now
        f.seek(0)
        f.truncate()
        for k, v in iplist.items():
            f.write(f"{k} {v}\n")


def archived_path(folder, name):
    """過去ログ (退避済みのスレッド) の実体のパス。name は 'o数字.html'。
    平文があれば平文、無ければ .gz。どちらも無ければ None"""
    p = f'./{folder}/{name}'
    if os.path.isfile(p):
        return p
    return p + '.gz' if os.path.isfile(p + '.gz') else None


def archived_exists(folder, res):
    """この番号のスレッドが、過去ログとして (平文でも .gz でも) 残っているか"""
    return bool(re.fullmatch(r'\d+', res)) and archived_path(folder, f'o{res}.html') is not None


def thread_missing(folder, res, verb):
    """スレッドが見つからないとき。過去ログに退避済みなら、その旨を知らせる"""
    if archived_exists(folder, res):
        error(f'このスレッドは過去ログになったため{verb}できません.')
    error('スレッドがありません.')


def redirect(folder, index_name):
    target = html.escape(f"{folder}/{index_name}", quote=True)
    sys.stdout.write("Status: 303 See Other\r\n")
    sys.stdout.write(f"Location: ../{target}\r\n")
    sys.stdout.write(HEADER)
    sys.stdout.write(
        f"<html><head><meta http-equiv=\"refresh\" content=\"0;url=../{target}\"></head>"
        f"<body>Redirecting to <a href=\"../{target}\">{target}</a>...</body></html>"
    )
    sys.exit(0)


def b64url_encode(b):
    return base64.urlsafe_b64encode(b).decode('ascii').rstrip('=')


def b64url_decode(s):
    """base64url を bytes に戻す。文字種が違う・形が壊れていれば None"""
    if not s or not re.fullmatch(r'[A-Za-z0-9_-]+', s):
        return None
    try:
        return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
    except ValueError:
        return None


def url_is_valid(url):
    """中継ページに渡してよい URL か (http/https、ホスト名は英数字か [ で始まる、使える文字は ASCII の URL 文字だけ)"""
    if not url or len(url.encode('utf-8')) > URL_MAX_LEN:
        return False
    return bool(re.fullmatch(r"https?://[A-Za-z0-9\[][A-Za-z0-9\-._~:/?#\[\]@!$*+,;=%()'&]*", url))


def jump_secret_key():
    key = load_secret(JUMP_SECRET_FILE)
    if not key:
        error('中継用の鍵を保存できません.')
    return key


def jump_sign(url):
    """URL の署名: HMAC-SHA256(中継用の秘密鍵, 'jump:' + URL) の先頭132bit"""
    digest = hmac.new(jump_secret_key(), (JUMP_CTX + url).encode('utf-8'), hashlib.sha256).digest()
    return b64url_encode(digest)[:JUMP_SIG_LEN]


def jump_verify(url, sig):
    return url_is_valid(url) and hmac.compare_digest(jump_sign(url), sig)


def jump_href(url):
    """スレッド HTML に書く中継リンクの href (属性用にエスケープ済み。板のフォルダの中から見た相対パス)"""
    return '../jump.cgi?u=' + b64url_encode(url.encode('utf-8')) + '&amp;s=' + jump_sign(url)


def linkify_urls(escaped, jump=None):
    """エスケープ済みの本文から URL を探して、リンクにする。
    - URL に使える ASCII の文字と、エスケープされた &amp; &#39; だけを URL とみなす
      (直後の日本語、&gt; &quot; などのエスケープ、<br> は URL に含めない)
    - 末尾の . , ; : ! ? ( と、対応のない ) ] は URL に含めない
    - http:// か https:// で始まり、ホスト名の最初が英数字 (または [ ) のものだけ
    jump (既定は JUMP_ENABLED) が True なら、リンク先は署名つきの中継ページ。表示する文字は元の URL のまま。
    False なら直リンク。href はエスケープを戻してから属性用に正しくエスケープし直す (生の & を入れない)。"""
    if jump is None:
        jump = JUMP_ENABLED

    def repl(m):
        dsp = m.group(0)
        tail = ''
        while dsp:
            if dsp.endswith('&amp;') or dsp.endswith('&#39;'):
                cut = 5
            else:
                c = dsp[-1]
                if c in '.,;:!?(':
                    cut = 1
                elif c == ')' and dsp.count(')') > dsp.count('('):
                    cut = 1
                elif c == ']' and dsp.count(']') > dsp.count('['):
                    cut = 1
                else:
                    break
            tail = dsp[-cut:] + tail
            dsp = dsp[:-cut]
        url = dsp.replace('&amp;', '&').replace('&#39;', "'")
        if not url_is_valid(url):
            return m.group(0)
        href = jump_href(url) if jump else html_escape(url)
        return f'<a href="{href}" target="_blank" rel="noopener noreferrer nofollow">{dsp}</a>' + tail

    return re.sub(r"https?://(?:[A-Za-z0-9\-._~:/?#\[\]@!$*+,;=%()]|&amp;|&#39;)+", repl, escaped)


def reply_form(res, links='', locked=False):
    """レス用フォーム(1行で返す。スレッドファイルのパーサが行単位のため)。鍵つきスレッドは認証キーの欄が付く"""
    return (
        '<form method=post action="../amezo.cgi" class="post">'
        f'<input type=hidden name="res" value="{res}">'
        '<div class="row">投稿者 <input type=text name="name" size=20> '
        'メール <input type=text name="mail" size=20 maxlength=50></div>'
        + ('<div class="row">🔒 認証キー <input type=password name="key" size=32 autocomplete=off required>'
           ' このスレッドは認証キーがないと書き込めません</div>' if locked else '')
        + '<textarea name="comm" rows=4 cols=70 maxlength=400></textarea>'
        '<div class="row"><input type=submit value="↑へのレスカキコ"></div>'
        f'{links}'
        '</form>'
    )

# ---- 認証キー (鍵つきスレッド): <板>/<スレ番号>.lock があれば、書き込みにキーが要る ----------

def thread_is_locked(folder, res):
    return os.path.isfile(f'./{folder}/{res}.lock')


def base32_encode_bytes(b):
    return base64.b32encode(b).decode('ascii').rstrip('=')


def key_normalize(s):
    """入力されたキーを正規の形 (大文字24文字) にそろえる。形が違えば None"""
    c = re.sub(r'[^A-Za-z2-7]', '', s).upper()
    return c if len(c) == 24 else None


def key_display(canon):
    return '-'.join(canon[i:i + 4] for i in range(0, len(canon), 4))


def key_secret_key():
    key = load_secret(KEY_SECRET_FILE)
    if not key:
        error('認証キー用の鍵を保存できません.')
    return key


def key_hash(canon):
    return hmac.new(key_secret_key(), (KEY_CTX + canon).encode('utf-8'), hashlib.sha256).hexdigest()


def _parse_key_row(line):
    p = line.rstrip('\r\n').split('\t')
    if len(p) != 6:
        return None
    m = re.match(r'-?\d+', p[4])
    return {'id': p[0], 'label': p[1], 'hash': p[2], 'scope': p[3],
            'created': int(m.group()) if m else 0, 'status': p[5]}


def keys_load(folder):
    """keys.txt の全行 (管理画面用。キーは板ごとに数が少ない前提)"""
    rows = []
    try:
        with open(f'./{folder}/{KEYS_FILE}', 'r', encoding='utf-8') as f:
            for line in f:
                row = _parse_key_row(line)
                if row is not None:
                    rows.append(row)
    except OSError:
        pass
    return rows


def key_find_row(folder, kid):
    """投稿のときの照合用: ID の行だけを、1行ずつ読んで探す"""
    try:
        with open(f'./{folder}/{KEYS_FILE}', 'r', encoding='utf-8') as f:
            for line in f:
                if line.startswith(kid + '\t'):
                    return _parse_key_row(line)
    except OSError:
        pass
    return None


def key_verify(folder, res, input_key):
    """キーがこのスレッドに書き込めるか。失効・範囲外・存在しない・形が違う、はどれも False (区別しない)"""
    canon = key_normalize(input_key)
    if canon is None:
        return False
    row = key_find_row(folder, canon[:4])
    if row is None or row['status'] != 'active':
        return False
    if not hmac.compare_digest(row['hash'], key_hash(canon)):
        return False
    return row['scope'] == '*' or row['scope'] == res


def keys_update(folder, fn):
    """keys.txt を排他ロックして、fn(全行) の結果で書き直す (一時ファイル + rename)。失敗したら False"""
    try:
        lk = open(f'./{folder}/keys.lock', 'a+')
    except OSError:
        return False
    with lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        rows = fn(keys_load(folder))
        path = f'./{folder}/{KEYS_FILE}'
        tmp = f'{path}.tmp{os.getpid()}'
        ok = False
        try:
            old = os.umask(0o077)
            try:
                W = open(tmp, 'w', encoding='utf-8', newline='')
            finally:
                os.umask(old)
            with W:
                for r in rows:
                    W.write('\t'.join([r['id'], r['label'], r['hash'], r['scope'], str(r['created']), r['status']]) + '\n')
            os.replace(tmp, path)
            ok = True
        except OSError:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        fcntl.flock(lk, fcntl.LOCK_UN)
    return ok


def key_issue(folder, label, scope):
    """管理者がキーを発行する。戻り値: (ID, 表示用のキー) の組 (この1回しか見られない)。保存できなければ None"""
    label = re.sub(r'[\x00-\x1f\x7f]', ' ', label).strip()
    label = label[:40]
    if label == '':
        label = '(無題)'
    if scope != '*' and not re.fullmatch(r'\d{1,20}', scope):
        return None
    result = {}

    def fn(rows):
        used = {r['id'] for r in rows}
        while True:
            canon = base32_encode_bytes(os.urandom(15))      # 120bit = 24文字。先頭4文字が ID
            kid = canon[:4]
            if kid not in used:
                break
        rows.append({'id': kid, 'label': label, 'hash': key_hash(canon), 'scope': scope,
                     'created': int(time.time()), 'status': 'active'})
        result['id'] = kid
        result['display'] = key_display(canon)
        return rows

    if not keys_update(folder, fn):
        return None
    return result['id'], result['display']


def key_revoke(folder, kid):
    hit = [False]

    def fn(rows):
        for r in rows:
            if r['id'] == kid and r['status'] == 'active':
                r['status'] = 'revoked'
                hit[0] = True
        return rows

    return keys_update(folder, fn) and hit[0]


def thread_set_lock(folder, res, lock):
    """スレッドに鍵をかける/外す。返信フォームの行を差し替え、印 (.lock) を作る/消す。
    投稿側も同じスレッドのロックの中で .lock を確認するので、フォームと実際の状態がずれない。"""
    path = f'./{folder}/{res}.html'
    if not os.path.isfile(path):
        return False
    try:
        W = open(path, 'r+b')
    except OSError:
        return False
    with W:
        fcntl.flock(W, fcntl.LOCK_EX)
        data = W.read()
        idx = data.rfind(b'\n<form')
        footer = idx + 1 if idx >= 0 else len(data)
        new = (reply_form(res, '', lock) + '</body></html>\n').encode('utf-8')
        W.seek(footer)
        W.write(new)
        W.truncate()
        W.flush()
        lockfile = f'./{folder}/{res}.lock'
        try:
            if lock:
                with open(lockfile, 'w'):
                    pass
            elif os.path.exists(lockfile):
                os.unlink(lockfile)
        except OSError:
            return False
    return True

# ---- 表示処理 -----------------------------------------------------

def res_view(folder, form):
    """レス表示 (Perl の res サブルーチン相当)"""
    res = form.get('res', '')
    if not re.match(r'^\d+$', res):
        error('不正なスレッド指定です')
    try:
        from_idx = int(form.get('from', '1'))
    except ValueError:
        from_idx = 1
    if from_idx < 1:
        from_idx = 1

    file_path = f"./{folder}/{res}.html"
    if not os.path.exists(file_path):
        thread_missing(folder, res, '表示')

    sys.stdout.write("Content-type: text/html; charset=UTF-8\r\n\r\n")
    fol_tag = f'<input type="hidden" name="folder" value="{html.escape(folder, quote=True)}">'

    def fixj(line):
        # / 直下から出力するので、中継リンクの相対パスを直す
        return line.replace('href="../jump.cgi?', 'href="jump.cgi?') if '../jump.cgi?' in line else line

    def form_line(line):
        # 返信フォームの行は、action を板のない位置に直し、folder を足して出す
        return line.replace('action="../', 'action="').replace('</form>', f'{fol_tag}</form>')

    with open(file_path, 'r', encoding='utf-8') as rf:
        for line in rf:
            line = line.replace('href="../style.css"', 'href="style.css"').replace('src="../hide.js"', 'src="hide.js"').replace('href="../jump.cgi?', 'href="jump.cgi?')
            sys.stdout.write(line)
            if '<dl>' in line or '<dt>' in line:
                break

        matched = False
        footer = None
        for line in rf:
            if line.startswith('<form'):
                footer = line
            m = re.search(r'<dt>(\d+)', line)
            if m and int(m.group(1)) >= from_idx:
                sys.stdout.write(fixj(line))
                matched = True
                break

        if not matched and footer is not None:     # from が大きすぎても、返信フォームは出す
            sys.stdout.write(form_line(footer))

        for line in rf:
            sys.stdout.write(form_line(line) if '</form>' in line else fixj(line))
    sys.exit(0)

# ---- 過去ログ一覧 -----------------------------------------------------

def read_thread_title(path):
    """スレッドのファイルの1行目から題名を取り出す (読めなければ '')。.gz の過去ログも読む"""
    try:
        if path.endswith('.gz'):
            with gzip_module.open(path, 'rb') as rf:
                first = rf.readline().decode('utf-8', errors='replace')
        else:
            with open(path, 'r', encoding='utf-8') as rf:
                first = rf.readline()
        m = re.search(r'<b>([^<]*)</b>', first)
        return m.group(1) if m else ''
    except OSError:
        return ''


def kako_list_size(folder):
    """kako.txt の大きさ。無ければ -1"""
    try:
        return os.path.getsize(f"./{folder}/{KAKO_LIST}")
    except OSError:
        return -1


def append_kako_list(folder, items):
    """今回退避したスレッド [(更新時刻の文字列, 'o数字.html'), ...] の題名を kako.txt に追記する。
    退避は古いものから順に起きるので、追記すれば古い順のままになる。"""
    buf = ''
    for ts, name in sorted(items):
        buf += f"{name}{KAKO_SEP}{read_thread_title(archived_path(folder, name) or f'./{folder}/{name}')}\n"
    try:
        with open(f"./{folder}/{KAKO_LIST}", 'a', encoding='utf-8', newline='') as W:
            fcntl.flock(W, fcntl.LOCK_EX)
            W.write(buf)
        return True
    except OSError:
        return False


def rebuild_kako_list(folder, names):
    """今ある o数字.html から kako.txt を作り直す (kako.txt が無いときの1回だけ)。更新日時の古い順。"""
    items = []
    for name in names:
        try:
            mtime = int(os.path.getmtime(archived_path(folder, name) or f"./{folder}/{name}"))
        except OSError:
            mtime = 0
        items.append((f"{mtime:011d}", name))
    items.sort()
    path = f"./{folder}/{KAKO_LIST}"
    tmp_path = f"{path}.tmp{os.getpid()}"
    try:
        with open(tmp_path, 'w', encoding='utf-8', newline='') as W:
            for ts, name in items:
                W.write(f"{name}{KAKO_SEP}{read_thread_title(archived_path(folder, name) or f'./{folder}/{name}')}\n")
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, path)
        return True
    except OSError:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        return False


def reverse_lines(path):
    """ファイルを末尾から1行ずつ返す (新しい順に読みたいが、全体をメモリに載せたくないとき用)"""
    try:
        fp = open(path, 'rb')
    except OSError:
        return
    with fp:
        fp.seek(0, os.SEEK_END)
        pos = fp.tell()
        carry = b''
        while pos > 0:
            n = min(65536, pos)
            pos -= n
            fp.seek(pos)
            parts = (fp.read(n) + carry).split(b'\n')
            carry = parts.pop(0)               # 欠けている先頭の行は、さらに前の塊とつなげる
            for part in reversed(parts):
                if part:
                    yield part.decode('utf-8', errors='replace')
        if carry:
            yield carry.decode('utf-8', errors='replace')


def write_kako(folder, body_tag, title0, amezo_name, main_title_suffix, title):
    """過去ログの一覧 板/kako.html を、kako.txt から作る (新しい退避が上。末尾から少しずつ読む)。
    失敗しても投稿処理は止めない (一覧が古いままになるだけ)。"""
    list_path = f"./{folder}/{KAKO_LIST}"
    if not os.path.isfile(list_path):
        return
    kako_path = f"./{folder}/{KAKO_FILE}"
    tmp_path = f"{kako_path}.tmp{os.getpid()}"
    try:
        with open(tmp_path, 'w', encoding='utf-8') as W:
            W.write(
                f'<html><head><meta http-equiv="Content-Type" content="text/html; charset=UTF-8">\n'
                f'<meta name="viewport" content="width=device-width, initial-scale=1">\n'
                f'<link rel="stylesheet" href="../style.css">\n'
                f'<title>{title0}{amezo_name}{main_title_suffix} 過去ログ</title></head>\n'
                f'{COPYRIGHT}\n'
                f'{body_tag}\n'
                f'<font size=+2>{title}{amezo_name}{main_title_suffix} 過去ログ</font>\n'
                f'<div class="row links"><a href="./">板へ戻る</a></div>\n'
                f'<font size=2>\n'
            )
            i = 0
            for line in reverse_lines(list_path):     # 新しい退避が上。全部は読み込まない
                name, sep, ttl = line.partition(KAKO_SEP)
                if not sep or not re.fullmatch(r'o\d+\.html', name):    # 壊れた行は読み飛ばす
                    continue
                i += 1
                W.write(f' {i}<a href="{name}">{ttl}</a>\n')
            W.write('</font>\n<hr></body></html>\n')
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, kako_path)
    except OSError:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

# ---- インデックス再生成 (amezo.py の投稿処理と admin.py の両方から使う) -------------

# ---- ページ送り・スレッドの読み込み ------------------------------------------

def count_threads(folder):
    """表示中のスレッド数 (ファイル名を1つずつ見て数える。退避済みの大量のファイルがあっても溜めない)"""
    n = 0
    try:
        entries = os.listdir(f'./{folder}')
    except OSError:
        return 0
    for f in entries:
        if f and '0' <= f[0] <= '9' and re.fullmatch(r'\d+\.html', f):
            n += 1
    return min(n, MAX_THREADS) if MAX_THREADS > 0 else n


def total_pages(n_threads):
    return max(1, (n_threads + PER_PAGE - 1) // PER_PAGE)


def page_clamp(folder, page):
    """ページ番号を、実在するページ (1〜最後のページ) に直す。範囲外は最後のページ"""
    if page <= 1:
        return 1
    return min(page, total_pages(count_threads(folder)))


def pager_html(folder, page, total):
    """ページ送りのリンク。1ページしか無いときは何も出さない。
    10ページ以下なら全部の番号、11ページ以上なら 1・最後・現在の前後2つだけ出して、間は … にする。
    2ページ目以降のリンクは CGI (amezo.cgi?folder=板&page=N) を通る。"""
    if total <= 1:
        return ''
    q = urllib.parse.quote(folder, safe='')

    def href(p):
        return './' if p == 1 else f'../amezo.cgi?folder={q}&amp;page={p}'

    nums = []
    last = 0
    for p in range(1, total + 1):
        if total > 10 and p != 1 and p != total and abs(p - page) > 2:
            continue
        if last and p - last > 1:
            nums.append('…')
        nums.append(f'<b>[{p}]</b>' if p == page else f'<a href="{href(p)}">{p}</a>')
        last = p
    segments = []
    if page > 1:
        segments.append(f'<a href="{href(page - 1)}">← 前の{PER_PAGE}件</a>')
    segments.append(' '.join(nums))
    if page < total:
        segments.append(f'<a href="{href(page + 1)}">次の{PER_PAGE}件 →</a>')
    return '<div class="row links pager">' + '　'.join(segments) + '</div>\n'


def scan_threads(folder, want_old=True):
    """板のフォルダを調べる。戻り値: (スレッド [(更新時刻の文字列, ファイル名)] を新しい順, 退避済みのファイル名の一覧)
    同じ秒のときはファイル名の新しい順 (並びを毎回同じにするため)。"""
    files = []
    old_names = []      # 退避済み (o数字.html) のファイル名。更新日時などは調べない
    old_seen = set()
    try:
        for f_name in os.listdir(f"./{folder}"):
            if re.match(r'^\d+\.html$', f_name):
                try:
                    mtime = int(os.path.getmtime(f"./{folder}/{f_name}"))
                except OSError:
                    mtime = 0
                files.append((f"{mtime:011d}", f_name))
            elif want_old:
                m_old = re.match(r'^(o\d+\.html)(?:\.gz)?$', f_name)   # 平文と gz が両方あっても1つ。.gz.tmp* は含まない
                if m_old and m_old.group(1) not in old_seen:
                    old_seen.add(m_old.group(1))
                    old_names.append(m_old.group(1))
    except OSError:
        pass
    files.sort(key=lambda x: (x[0], x[1]), reverse=True)
    return files, old_names


def read_thread_tail(path, size):
    """大きなスレッドのファイルから、先頭行と最後の7レスだけを読む。
    戻り値: (先頭行, 最後の7レス, レス行の総数)。形が想定と違えば None (呼び出し側が全部読む)。
    想定: 改行が \\n だけで、最後に <form で始まる行が1つあり、その前の行が <dl><dt> で始まる。
    レス行の総数は、ファイル全体の改行を数えて求める (少しずつ読むので、メモリは増えない。
    管理画面でレスを消すと番号に飛びが出るので、最後の番号からは数えない)。"""
    with open(path, 'rb') as f:
        head = f.read(65536)
        first_end = head.find(b'\n')
        if first_end < 0 or b'\r' in head:
            return None
        first_line = head[:first_end + 1].decode('utf-8')
        chunk_start = max(first_end + 1, size - TAIL_CHUNK)
        f.seek(chunk_start)
        tail = f.read()
    if b'\r' in tail:
        return None
    if chunk_start > first_end + 1:             # 読み始めが行の途中なので、最初の1行は捨てる
        cut = tail.find(b'\n')
        if cut < 0:
            return None
        tail = tail[cut + 1:]
    lines = re.findall(r'[^\n]*\n|[^\n]+', tail.decode('utf-8'))
    form_idx = [i for i, l in enumerate(lines) if l.startswith('<form')]
    if len(form_idx) != 1:
        return None
    reply = lines[:form_idx[0]]
    if len(reply) < 7:
        return None
    last7 = reply[-7:]
    if not all(l.startswith('<dl><dt>') for l in last7):
        return None
    total_nl = 0
    with open(path, 'rb') as f:
        while True:
            buf = f.read(65536)
            if not buf:
                break
            total_nl += buf.count(b'\n')
    total_lines = total_nl + (0 if tail.endswith(b'\n') else 1)
    after_form = len(lines) - form_idx[0]        # <form の行から最後までの行数
    return first_line, last7, total_lines - 1 - after_form     # 先頭行と、<form 以降を除いた、レス行の数


def read_thread_excerpt(path):
    """スレッドのファイルから、表示に使う部分を取り出す。
    戻り値: (先頭行, 最後の7レス, レス行の総数)。読めなければ None。"""
    try:
        size = os.path.getsize(path)
        if size > TAIL_MIN_SIZE:
            r = read_thread_tail(path, size)
            if r is not None:
                return r
        lines = []
        with open(path, 'r', encoding='utf-8') as rf:
            first_line = rf.readline()
            for line in rf:
                if line.startswith('<form'):
                    break
                lines.append(line)
        return first_line, lines[max(len(lines) - 7, 0):], len(lines)
    except OSError:
        return None


def write_index_page(W, folder, page, total, files, v):
    """index の内容を W に書く。v: 板の見た目の情報 (regen_index が作る)"""
    pager = pager_html(folder, page, total)
    W.write(
        f'<html><head><meta http-equiv="Content-Type" content="text/html; charset=UTF-8">\n'
        f'<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f'<link rel="stylesheet" href="../style.css">{SCRIPT_TAG}\n'
        f'<title>{v["title0"]}{v["amezo_name"]}{v["suffix"]}</title></head>\n'
        f'{COPYRIGHT}\n'
        f'<body{v["bg_attr"]} bgcolor="{v["color"]}"{v["text_attr"]}>\n'
        f'<font size=+2>{v["title"]}{v["amezo_name"]}{v["suffix"]}</font>\n'
    )

    if os.path.exists('./header.html'):
        try:
            with open('./header.html', 'r', encoding='utf-8') as hf:
                W.write(hf.read())
        except OSError:
            pass

    W.write(pager + '<font size=2>\n<!-- HEAD LINE -->\n')

    start_idx = (page - 1) * PER_PAGE
    for i in range(start_idx, start_idx + HEADLINE_COUNT):
        if i >= len(files):
            break
        ts, f_name = files[i]
        ttl = ""
        try:
            with open(f"./{folder}/{f_name}", 'r', encoding='utf-8') as rf:
                first_line = rf.readline()
                m_ttl = re.search(r'<b>([^<]*)</b>', first_line)
                if m_ttl:
                    ttl = m_ttl.group(1)
        except OSError:
            pass
        W.write(f' {i+1}<a href="{f_name}">{ttl}</a>\n')

    W.write("<!-- HEAD LINE END -->\n</font>\n")
    if kako_list_size(folder) > 0:
        W.write(f'<div class="row links"><a href="{KAKO_FILE}">過去ログ</a></div>\n')

    # 各スレッドの内容表示
    for i in range(start_idx, start_idx + PER_PAGE):
        if i >= len(files):
            break
        ts, f_name = files[i]
        W.write('<table border=1 cellspacing=1 cellpadding=2 width=100% bgcolor="#efefef"><tr><td><font color="#000000">\n')

        lines = []
        n_lines = 0
        ex = read_thread_excerpt(f"./{folder}/{f_name}")
        if ex is not None:
            first_line, lines, n_lines = ex
            # スレッドの先頭行から html/head/body/meta/title/link を削って出力
            first_line = re.sub(r'</?(?:html|head|body)[^>]*>', '', first_line)
            first_line = re.sub(r'<(?:meta|link)[^>]*>', '', first_line)
            first_line = re.sub(r'<title>.*?</title>', '', first_line)
            first_line = re.sub(r'<script[^>]*></script>', '', first_line)
            W.write(first_line)

        # 最後の7レスのみを抜粋して表示
        for line in lines:
            W.write(line)

        res_id = f_name.replace('.html', '')
        sub_tag = ""
        if n_lines > 200:
            k_idx = n_lines - 98
            sub_tag = (f'<input type=text name="from" value="{k_idx}" size="4">'
                       '<input type=submit name="sub" value="〜"> ')

        links = (f'<div class="row links"><a href="{res_id}.html">レス全部を見る</a> '
                 f'{sub_tag}<a href="#top">上へ</a> <a href="./">リロード</a></div>')

        W.write('</font></td></tr></table>\n' + reply_form(res_id, links, thread_is_locked(folder, res_id)) + '<hr>\n')

    W.write(pager + '<hr></body></html>\n')


# ---- インデックス再生成 (amezo.py の投稿処理と admin.py の両方から使う) -------------

def regen_index(folder, page=1, reload_flag=False, use_cache=True):
    """板の index.html (page=1) または index{page}.html を再生成する。
    1ページ目は、投稿のたびに作り直し、古いスレッドの退避と過去ログの更新もする。
    2ページ目以降は、ページ送りのリンクが押されたときだけ、読むだけで作る (ページごとに別のファイル。
    同じページなら誰が頼んでも同じ内容なので、同時に作っても、取り違えは起きない)。
    戻り値: (index_name, status)
      status: 'done'   再生成した
              'cached' 直近に更新済みのため再生成しなかった (use_cache=True のときのみ)
              'busy'   他のプロセスが再生成中でロックを取れなかった (1ページ目だけ)
    """
    page = max(1, int(page))

    # blist.txt から板の背景色とタイトル取得
    color = ""
    title = ""
    try:
        with open('./blist.txt', 'r', encoding='utf-8') as rf:
            for line in rf:
                line = line.rstrip('\r\n')
                if not line:
                    continue
                parts = line.split(',')
                if parts[0] == folder:
                    color = parts[1] if len(parts) > 1 else ''
                    title = parts[2] if len(parts) > 2 else ''
                    break
    except FileNotFoundError:
        pass

    main_title_suffix = "(メイン)" if folder == 'main' else ''

    bg_attr = ""
    color_parts = color.split('!')
    color = color_parts[0]
    if len(color_parts) > 1:
        bg_attr = f' background="{color_parts[1]}"'

    text_attr = ""
    if color.endswith('*'):
        text_attr = ' text="#ffffff" link="red" vlink="orange"'
        color = color[:-1]

    title = title.replace('#c#', ',')
    title0 = title
    amezo_name = AMEZO
    m_title = re.search(r'alt="([^"]+)', title0)
    if m_title:
        title0 = m_title.group(1)
        amezo_name = ""

    v = {'title0': title0, 'amezo_name': amezo_name, 'suffix': main_title_suffix, 'bg_attr': bg_attr,
         'color': color, 'text_attr': text_attr, 'title': title}

    def replace_index(tmp_path, index_path):
        try:
            if os.path.exists(index_path):
                orig_mode = os.stat(index_path).st_mode & 0o7777
            else:
                orig_mode = 0o644
            os.chmod(tmp_path, orig_mode)
            os.replace(tmp_path, index_path)
        except OSError:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            error("indexを更新できません.")

    # ---- 2ページ目以降: 読むだけで、そのページのファイルを作る ----
    if page > 1:
        files, _ = scan_threads(folder, want_old=False)
        if MAX_THREADS > 0:
            files = files[:MAX_THREADS]          # 退避は1ページ目の再生成のときに行うので、ここでは数えないだけ
        total = total_pages(len(files))
        if page > total:
            page = total
        if page == 1:                             # 範囲外のページは、最後のページに寄せる
            return regen_index(folder, 1, True, use_cache)
        index_name = f"index{page}.html"
        index_path = f"./{folder}/{index_name}"
        if use_cache and PAGE_CACHE > 0:
            try:
                if time.time() - os.path.getmtime(index_path) < PAGE_CACHE:
                    return index_name, 'cached'
            except OSError:
                pass
        tmp_path = f"{index_path}.tmp{os.getpid()}"
        try:
            W = open(tmp_path, 'w', encoding='utf-8')
        except OSError:
            error("indexを書き込めません.")
        write_index_page(W, folder, page, total, files, v)
        W.close()
        replace_index(tmp_path, index_path)
        return index_name, 'done'

    # ---- 1ページ目 ----
    index_name = "index.html"
    index_path = f"./{folder}/{index_name}"

    # キャッシュチェック
    if use_cache and reload_flag and POST_INTERVAL > 0:
        try:
            mtime = os.path.getmtime(index_path)
            if time.time() - mtime < POST_INTERVAL:
                return index_name, 'cached'
        except OSError:
            pass

    # ロック獲得とインデックス再生成
    lock_path = f"./{folder}/regen.lock"
    try:
        lk_fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT, 0o644)
        LK = os.fdopen(lk_fd, 'w')
    except OSError:
        error("ロックファイルを作成できません.")

    locked = False
    if not reload_flag:
        # ブロッキングロック (CGIタイムアウトを考慮し最大10秒)
        for _ in range(100):
            try:
                fcntl.flock(LK, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except BlockingIOError:
                time.sleep(0.1)
    else:
        try:
            fcntl.flock(LK, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except BlockingIOError:
            pass

    if not locked:
        LK.close()
        return index_name, 'busy'

    # ディレクトリ走査してヘッドラインをソート生成
    # 退避済みの名前は、過去ログ一覧を作り直すときだけ集める (何万本あっても普段は溜めない)
    files, old_names = scan_threads(folder, want_old=(kako_list_size(folder) <= 0))
    retired_now = []    # 今回の再生成で新しく退避した [(更新時刻の文字列, 'o数字.html'), ...]

    # 古いスレッドを退避 (oスレッドID.html)
    if MAX_THREADS > 0:
        n_thr = 0
        filtered_files = []
        for ts, f_name in files:
            n_thr += 1
            if n_thr > MAX_THREADS:
                if not archived_exists(folder, f_name[:-5]):
                    try:
                        os.rename(f"./{folder}/{f_name}", f"./{folder}/o{f_name}")
                        retired_now.append((ts, f"o{f_name}"))
                        try:
                            os.unlink(f"./{folder}/{f_name[:-5]}.lock")   # 過去ログは書き込めないので、鍵の印は要らない
                        except OSError:
                            pass
                    except OSError:
                        pass
            else:
                filtered_files.append((ts, f_name))
        files = filtered_files

    # 過去ログの題名一覧 (kako.txt): 退避したスレッドの題名を追記していくので、
    # 退避済みのファイルを毎回開かずに済む。無い (または空の) ときだけ、今ある o〜.html から作る。
    kako_changed = False
    if kako_list_size(folder) <= 0:
        if old_names or retired_now:
            kako_changed = rebuild_kako_list(folder, old_names + [n for _, n in retired_now])
    elif retired_now:
        kako_changed = append_kako_list(folder, retired_now)
    has_kako = kako_list_size(folder) > 0

    tmp_path = f"{index_path}.tmp{os.getpid()}"
    try:
        W = open(tmp_path, 'w', encoding='utf-8')
    except OSError:
        LK.close()
        error("indexを書き込めません.")

    write_index_page(W, folder, 1, total_pages(len(files)), files, v)
    W.close()
    replace_index(tmp_path, index_path)

    # 過去ログ一覧 (kako.html): 題名の一覧が変わったとき、またはまだ無いときだけ作り直す
    if has_kako and (kako_changed or not os.path.exists(f"./{folder}/{KAKO_FILE}")):
        write_kako(folder, f'<body{bg_attr} bgcolor="{color}"{text_attr}>',
                   title0, amezo_name, main_title_suffix, title)

    # 古い「次のページ」のファイルを掃除する
    try:
        for f_name in os.listdir(f"./{folder}"):
            if re.fullmatch(r'index[0-9].*\.html', f_name):
                try:
                    if time.time() - os.path.getmtime(f"./{folder}/{f_name}") > 600:
                        os.unlink(f"./{folder}/{f_name}")
                except OSError:
                    pass
    except OSError:
        pass

    try:
        fcntl.flock(LK, fcntl.LOCK_UN)
        LK.close()
    except OSError:
        pass

    return index_name, 'done'

# =========================================================================
# メインロジック
# =========================================================================

def main():
    if len(sys.argv) > 1 and sys.argv[1] == '--make-hash':
        if len(sys.argv) < 3:
            print("Usage: python3 amezo.py --make-hash PASSWORD", file=sys.stderr)
            sys.exit(1)
        print(make_hash(sys.argv[2]))
        sys.exit(0)

    content_len = 0
    try:
        content_len = int(os.environ.get('CONTENT_LENGTH', '0'))
    except ValueError:
        pass

    if content_len < 0:
        error('投稿内容が不正です')
    if content_len > MAX_POST_BYTES:
        error('投稿内容が大きすぎます')

    try:
        buffer = sys.stdin.buffer.read(content_len)
    except Exception:
        buffer = b''

    if len(buffer) > MAX_POST_BYTES:
        error('投稿内容が大きすぎます')

    query_params = {}
    query_string = os.environ.get('QUERY_STRING', '')
    if query_string:
        for pair in query_string.split('&'):
            if '=' in pair:
                k, v = pair.split('=', 1)
                query_params[k] = url_decode(v)

    form = {}
    trip_pw = ''        # 名前欄の「#」より後ろ (エスケープ前のまま。保存も表示もしない)
    if buffer:
        for pair in buffer.split(b'&'):
            if b'=' in pair:
                k_b, v_b = pair.split(b'=', 1)
                key = to_utf8(k_b)
                value = url_decode(v_b)
                value = strip_invisible(value)
                if key == 'name':
                    # 最初の半角 # で、名前とパスワードに分ける (全角の ＃ は区切りにしない)
                    value, _, pw_part = value.partition('#')
                    trip_pw = re.sub(r'[\x00-\x1f]', '', pw_part)
                value = html_escape(value)
                value = value.replace('\r\n', '\r').replace('\n', '\r')
                if key == 'comm':
                    value = value.replace('\r', '<br>')
                value = re.sub(r'[\x00-\x1f]', '', value)
                form[key] = value

    folder = form.get('folder', query_params.get('folder', ''))
    if not folder:
        referer = os.environ.get('HTTP_REFERER', '')
        referer = url_decode(referer)
        referer = re.sub(r'^(https?://)www\.', r'\1', referer)
        m = re.search(r'https?://[^/]+/([^/]+)/', referer)
        if m:
            folder = m.group(1)

    if not folder:
        error('板名が判定できません。')
    if '/' in folder or '..' in folder or not is_board(folder):
        error('板名が不正です')
    
    
    # CORS/Origin 検証 (一時的に無効化)
    # origin = os.environ.get('HTTP_ORIGIN', '')
    # referer = os.environ.get('HTTP_REFERER', '')
    # http_host = os.environ.get('HTTP_HOST', '')
    # if origin:
    #     url_cmp = re.sub(r'^(https?://)www\.', r'\1', URLBASE)
    #     ori_cmp = re.sub(r'^(https?://)www\.', r'\1', origin)
    #     if not url_cmp.startswith(ori_cmp + '/'):
    #         if http_host:
    #             clean_host = http_host.split(':')[0]
    #             if clean_host not in ori_cmp:
    #                 error('不正なリクエストです(Origin不一致)')
    #         elif referer:
    #             clean_host = http_host.split(':')[0]
    #             if clean_host not in referer and URLBASE not in referer:
    #                 error('不正なリクエストです(Origin判定不可/Referer不一致)')
    # elif referer and http_host:
    #     clean_host = http_host.split(':')[0]
    #     if clean_host not in referer and URLBASE not in referer:
    #         error('不正なリクエストです(Referer不一致)')
    
    name = form.get('name', '')
    mail = form.get('mail', '')
    comm = form.get('comm', '')
    subj = form.get('subj', '')
    res = form.get('res', '')

    if res and not re.match(r'^\d*$', res):
        error('不正なスレッド指定です')

    if 'sub' in form and len(form['sub']):
        res_view(folder, form)

    # ページ指定: ページ送りのリンク (?page=N)。POST でも GET でも受ける。実在するページにだけ飛ぶ (範囲外は最後のページ)。
    # 古いフォームの next (開始位置) も、ページに直して受け付ける
    page_raw = form['page'] if 'page' in form else query_params.get('page', '')
    next_raw = form['next'] if 'next' in form else query_params.get('next', '')
    if re.match(r'^\d{1,6}$', page_raw):
        page = int(page_raw)
    elif re.match(r'^\d{1,6}$', next_raw):
        page = (max(1, int(next_raw)) - 1) // PER_PAGE + 1
    else:
        page = 1
    page = page_clamp(folder, page)

    reload_flag = False
    if name == subj and name == comm:
        reload_flag = True
    if not name and not subj and not comm:
        reload_flag = True

    if comm.count('<br>') > COMM_LINES_MAX:
        error('改行が多すぎます')
    # 本文の改行 (<br>) は1文字として数える
    if html_chars_len(comm.replace('<br>', '\n')) > COMM_MAX:
        error('コメントが長すぎます')
    if html_chars_len(mail) > MAIL_MAX:
        error('メールが長すぎます')

    subj = re.sub(r' |　|＿', '', subj)
    if html_chars_len(subj) > SUBJ_MAX:
        error('題名が長すぎます')

    name = name.replace(TRIP_MARK, '◇').replace(CAP_MARK, '☆')   # トリップ・キャップの偽造防止
    name = re.sub(r' |　|\u200D', '', name)
    name = ccut(name, NAME_MAX)
    comm = re.sub(r'&gt;(&gt;)+', '&gt;', comm)

    # NGワードチェック用の元メッセージデコード
    comm2 = comm
    if os.path.exists('./ng.txt'):
        try:
            with open('./ng.txt', 'r', encoding='utf-8') as rf:
                for line in rf:
                    line = line.rstrip('\r\n')
                    if not line:
                        continue
                    parts = line.split(',')
                    ng = parts[0]
                    opt = parts[1] if len(parts) > 1 else ''
                    if not ng:
                        continue
                    ng_esc = re.escape(html_escape(ng))     # 比べる文章はエスケープ済みなので、ワードもそろえる
                    if opt == 'n':
                        if re.search(ng_esc, name):
                            reload_flag = True
                    elif opt == 'c':
                        if re.search(ng_esc, comm2):
                            reload_flag = True
                    else:
                        name = re.sub(ng_esc, '', name)
                        comm = re.sub(ng_esc, '', comm)
                        mail = re.sub(ng_esc, '', mail)
                        subj = re.sub(ng_esc, '', subj)
        except OSError:
            pass

    if page == 1 and not reload_flag:
        # キャップ (cap.txt の名前とパスワードに一致したとき) は、管理者名の置き換えをしない
        cap_ok = is_cap(name, trip_pw)

        # 管理者名偽装防止
        if not cap_ok:
            admin_pat = re.escape(ADMIN)
            name = re.sub(admin_pat, f"＃{ADMIN}", name)

        if res:
            subj = ''

        if not name:
            error('投稿者を記入してください')
        if not comm:
            error('コメントが入力されていません')
        if not res and not subj:
            error('題名が入力されていません')

        left_sec = post_interval_left(folder)
        if left_sec > 0:
            error(f"連投を検知しました。あと {left_sec} 秒ほど待ってから投稿してください")

        ip = client_ip()
        if subj:
            check_global_ip(ip)

        comm = linkify_urls(comm)
        trip = ''
        if cap_ok:
            name += CAP_MARK
        else:
            trip = make_trip(trip_pw)
            if trip:
                name += TRIP_MARK + trip
        if mail:
            name = f'<a href="mailto:{mail} ">{name} </a>'

        now = datetime.now(JST)
        post_id = make_id(ip, folder, now)
        wdays = ["月", "火", "水", "木", "金", "土", "日"]
        wday = wdays[now.weekday()]
        date_str = now.strftime(f"20%y年%m月%d日({wday})%H時%M分%S秒")

        if not res:
            res = now.strftime("%y%m%d%H%M%S")

        file_path = f"./{folder}/{res}.html"
        if subj:
            for try_cnt in range(31):
                file_path = f"./{folder}/{res}.html"
                if not os.path.exists(f"./{folder}/x{res}.html") and not archived_exists(folder, res):
                    try:
                        fd = os.open(file_path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o644)
                        W = os.fdopen(fd, 'r+', encoding='utf-8')
                        break
                    except FileExistsError:
                        pass
                if try_cnt >= 30:
                    error('スレッドを作成できません.')
                res = str(int(res) + 1)
        else:
            try:
                W = open(file_path, 'r+', encoding='utf-8')
            except FileNotFoundError:
                thread_missing(folder, res, '返信')

        fcntl.flock(W, fcntl.LOCK_EX)
        # 返信: ロックを待っているあいだに、過去ログの圧縮 (archive.py) がこのファイルの名前を消していたら (nlink = 0)、
        # 書き込んでも、どこにも残らない。成功したように見せずに、エラーにする。
        # (圧縮側は、消す直前に同じファイルの flock を取って確認するので、この確認と書き込みのあいだに消されることもない)
        if not subj:
            try:
                nlink = os.fstat(W.fileno()).st_nlink
            except OSError:
                nlink = 1
            if nlink == 0:
                W.close()
                thread_missing(folder, res, '返信')

        # 鍵つきスレッド: 状態の確認からフォームの書き込みまで、同じロックの中でやる (管理者の鍵のかけ外しとずれない)
        locked = not subj and thread_is_locked(folder, res)
        if locked:
            given = form.get('key', '')
            if given == '':
                W.close()
                error('このスレッドは認証キーが必要です。ページを再読み込みして、認証キーの欄に入力してください。')
            if not key_verify(folder, res, given):
                W.close()
                error('認証キーが正しくありません。')

        cnt = 0
        pos = 0
        prev = ""
        # for line in W だと途中の tell() が OSError になるため readline() で読む
        while True:
            line = W.readline()
            if not line:
                break
            m = re.search(r'<dt>(\d+)', line)
            if not m:
                break
            cnt = int(m.group(1))
            prev = line
            pos = W.tell()

        W.seek(pos, 0)
        cnt += 1

        prev_m = re.search(r'投稿者：<font[^>]*><b>(.+?) </b>.+<dd>(.+?) </dl>', prev)
        if prev_m and name == prev_m.group(1) and comm == prev_m.group(2):
            W.close()
            error('二重カキコです.')

        subj1 = ""
        subj2 = ""
        if subj:
            subj1 = ('<html><head><meta charset="UTF-8">'
                     '<meta name="viewport" content="width=device-width, initial-scale=1">'
                     f'<title>{subj} </title>'
                     f'<link rel="stylesheet" href="../style.css">{SCRIPT_TAG}'
                     '</head><body>')
            subj2 = f'<font size=+2 color=red><b>{subj} </b></font>'

        meta = f'<font size=-1 class="meta" data-id="{post_id}"' + (f' data-trip="{trip}"' if trip else '') + '>'
        new_line = (f"{subj1}<dl><dt>{cnt}{subj2}投稿者：<font color=forestgreen><b>{name} </b></font>"
                    f"{meta}　投稿日：{date_str} ID:{post_id}</font><br><dd>{comm} </dl>\n")
        W.write(new_line)
        W.write(reply_form(res, '', locked) + '</body></html>\n')
        W.truncate()
        W.flush()
        W.close()
        touch_lasttime(folder)

    index_name, _ = regen_index(folder, page, reload_flag)
    redirect(folder, index_name)


if __name__ == '__main__':
    main()
