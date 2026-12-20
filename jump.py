#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# jump.py - 外部サイトへの中継ページ (jump.php の Python 移植。/jump.cgi も、ここに向く)
#
#   投稿された URL へのリンクは、このページを経由する: /jump.cgi?u=<URL (base64url)>&s=<署名>
#   署名が合うもの (= この掲示板に実際に投稿された URL) だけを表示する。署名がなければ、
#   このページは「どんな URL へも飛ばせる踏み台」になってしまい、フィッシングに悪用される。
#   自動では転送しない。飛び先を文字で全部見せて、「進む」を押したときだけ外へ出る。
#
#   署名の照合・URL の検査・base64url の復号は amezo.py の
#   jump_verify / url_is_valid / b64url_decode を使う (jump.php が lib.php を使うのと同じ分担)。

import sys
import os
import re
import secrets

import amezo   # jump_verify / url_is_valid / b64url_decode / html_escape を共用

# どこから実行されても、このファイルのあるフォルダを基準にする (dai.py / admin.py と同じ)
try:
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
except Exception:
    pass

# CGI 環境 (LANG=C 等) でも日本語を UTF-8 で出力する
try:
    sys.stdout.reconfigure(encoding='utf-8', newline='')
except AttributeError:
    pass

APP_DIR = os.path.dirname(os.path.abspath(__file__))

STYLE = (
    ':root{color-scheme:light dark}body{font-family:sans-serif;max-width:40em;margin:1.5em auto;padding:0 1em;line-height:1.6}'
    '.url{word-break:break-all;border:1px solid #888;padding:.6em .8em;margin:.8em 0;font-family:monospace}'
    '.host{font-size:1.4em;font-weight:bold;word-break:break-all}'
    '.btns{margin:1.2em 0}.go,.back{display:inline-block;padding:.5em 1.6em;margin-right:.8em;border:1px solid #888;border-radius:6px;'
    'font-size:1em;text-decoration:none;cursor:pointer;background:transparent;color:inherit}.go{font-weight:bold}'
    '.note{font-size:.9em;opacity:.85}.warn{border:1px solid #c60;padding:.4em .7em;margin:.6em 0}'
    '.ad{margin:1.5em 0}.ad small{display:block;opacity:.7}.ad iframe{width:100%;height:260px;border:1px solid #888}'
)


def E(s):
    # jump.php の htmlspecialchars(..., ENT_QUOTES, 'UTF-8') と同じ表記にする
    # (単引用符は &#39; でなく &#039;。掲示板本体の html_escape は PHP 版 lib.php と同じ &#39;)
    return amezo.html_escape(str(s)).replace('&#39;', '&#039;')


def jump_headers(nonce):
    return (
        'Content-Type: text/html; charset=UTF-8\r\n'
        'Cache-Control: no-store\r\n'
        'X-Robots-Tag: noindex, nofollow\r\n'
        'Referrer-Policy: no-referrer\r\n'
        'X-Content-Type-Options: nosniff\r\n'
        f"Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; "
        "frame-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n"
        '\r\n'
    )


def jump_page(title, body, nonce, with_back=True):
    out = jump_headers(nonce)
    out += (
        '<!DOCTYPE html><html lang="ja"><head><meta charset="UTF-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="robots" content="noindex, nofollow"><meta name="referrer" content="no-referrer">'
        f'<title>{E(title)}</title>'
        f'<style>{STYLE}</style>'
        f'</head><body><h2>{E(title)}</h2>{body}'
    )
    if with_back:
        out += (
            f'<script nonce="{nonce}">document.getElementById("back").addEventListener("click",function(){{'
            'if(history.length>1){history.back();}else{window.close();}});</script>'
        )
    out += '</body></html>'
    sys.stdout.write(out)
    sys.exit(0)


def get_params():
    """QUERY_STRING を PHP の $_GET と同じ感覚で読む。
    同じキーが複数あれば最後のものが勝ち、u[]=... のような配列形式は文字列ではない (None) として扱う"""
    params = {}
    query_string = os.environ.get('QUERY_STRING', '')
    if query_string:
        for pair in query_string.split('&'):
            if not pair:
                continue
            if '=' in pair:
                k, v = pair.split('=', 1)
            else:
                k, v = pair, ''
            k = amezo.url_decode(k)
            v = amezo.url_decode(v)
            if '[' in k:                       # u[]=... は配列 (PHP の is_string チェックで弾かれる形)
                params[k.split('[', 1)[0]] = None
            else:
                params[k] = v
    return params


def get_string(params, key):
    v = params.get(key)
    return v if isinstance(v, str) else ''


def parse_host(url):
    """PHP の parse_url($url, PHP_URL_HOST) に当たる部分を取り出す。読めなければ None"""
    rest = url.split('://', 1)[1] if '://' in url else ''
    authority = re.split(r'[/?#]', rest, maxsplit=1)[0]
    authority = authority.rsplit('@', 1)[-1]          # ユーザー情報は捨てる
    if authority.startswith('['):                     # IPv6 は ] まで (括弧も含めて返す)
        end = authority.find(']')
        if end == -1:
            return None
        host, rest = authority[:end + 1], authority[end + 1:]
        port = rest[1:] if rest.startswith(':') else None
        if rest and port is None:
            return None
    else:
        host, sep, port = authority.partition(':')    # ポートは捨てる
        if not sep:
            port = None
    if port is not None and not (port.isdigit() and int(port) <= 65535):
        return None                                   # parse_url が読めない形 (不正なポート)
    return host or None


def main():
    nonce = secrets.token_hex(12)                     # bin2hex(random_bytes(12)) と同じ24桁の16進数
    params = get_params()
    u = get_string(params, 'u')
    s = get_string(params, 's')

    raw = amezo.b64url_decode(u) if len(u) <= 3000 else None
    url = None
    if raw is not None:
        try:
            url = raw.decode('utf-8')
        except UnicodeDecodeError:
            url = None                                # URL として読めないバイト列は、表示もしない (PHP の url_is_valid で落ちるのと同じ)

    if url is None or not amezo.jump_verify(url, s):
        # 署名が合わない: リンクにはしない。URL として読めるなら、文字だけ見せる (自分で確かめてから開けるように)
        body = ('<p>このリンクは、署名が合わないため、自動では開きません。<br>'
                '掲示板に投稿された URL ではないか、投稿のあとに署名の鍵が変わった可能性があります。</p>')
        if url is not None and amezo.url_is_valid(url):
            body += ('<p class="note">URL (リンクにはしていません。確かめてから、自分で開いてください):</p>'
                     f'<div class="url">{E(url)}</div>')
        body += '<div class="btns"><button type="button" class="back" id="back">戻る</button></div>'
        jump_page('このリンクは使えません', body, nonce)

    host = parse_host(url) or '(ホスト名を読み取れません)'

    body = ('<p>この掲示板に投稿された、外部サイトへのリンクです。移動先を確かめてから、「進む」を押してください。</p>'
            f'<p class="note">移動先のサイト</p><div class="host">{E(host)}</div>'
            f'<p class="note">URL 全体</p><div class="url">{E(url)}</div>')
    if 'xn--' in host.lower():
        body += ('<div class="warn">ドメイン名に <code>xn--</code> が含まれています。'
                 '見た目が似た別のサイトのことがあるので、特に注意してください。</div>')
    body += (f'<div class="btns"><a class="go" href="{E(url)}" rel="noopener noreferrer nofollow" referrerpolicy="no-referrer">進む</a>'
             '<button type="button" class="back" id="back">戻る</button></div>'
             '<p class="note">このページは自動では転送しません。リンク先の内容について、掲示板は責任を負いません。</p>')
    # 広告枠: ad.html があるときだけ。別オリジン扱い (allow-same-origin なし) の iframe に入れて、掲示板のデータに触れさせない
    if os.path.isfile(os.path.join(APP_DIR, 'ad.html')):
        body += ('<div class="ad"><small>広告</small>'
                 '<iframe src="ad.html" sandbox="allow-scripts allow-popups" referrerpolicy="no-referrer" loading="lazy" title="広告"></iframe></div>')
    jump_page('外部サイトへ移動します', body, nonce)


if __name__ == '__main__':
    try:
        main()
    except Exception as e:                            # jump.php が RuntimeException を受けて 500 にするのと同じ
        print(f'jump: {e}', file=sys.stderr)
        sys.stdout.write('Status: 500\r\n\r\nサーバーの設定に問題があります。')
