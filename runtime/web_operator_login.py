"""Loopback browser login for the existing Modular LIVE operator credential."""
import re
from http.cookies import CookieError, SimpleCookie
from urllib.parse import parse_qsl

from providers.exact import ExactCallError


LOGIN = '/login'
LOGOUT = '/logout'
STYLE = '/operator-login.css'


def cookie_value(headers, name):
    rows = headers.get_all('Cookie', [])
    if len(rows) != 1 or len(rows[0]) > 4096:
        return None
    names = re.findall(r'(?:^|;\s*)' + re.escape(name) + r'=', rows[0])
    if len(names) != 1:
        return None
    try:
        item = SimpleCookie(rows[0]).get(name)
    except CookieError:
        return None
    return item.value if item and re.fullmatch(r'[A-Za-z0-9_-]{43}', item.value) else None


def set_cookie(name, token, lifetime):
    return f'{name}={token}; Max-Age={lifetime}; Path=/; HttpOnly; SameSite=Strict; Secure'


def redirect(handler, location, *, cookie=None):
    handler.send_response(303)
    handler.send_header('Location', location)
    handler.send_header('Content-Length', '0')
    if cookie is not None:
        handler.send_header('Set-Cookie', cookie)
    handler.end_headers()


def form(handler, status=200, notice=''):
    # Notices are selected by the server, without reflecting user input.
    message = f'<p role="alert">{notice}</p>' if notice else ''
    body = ('''<!doctype html>
<html lang="pl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Logowanie operatora | AIOA spArkHAT</title>
<link rel="icon" href="data:,">
<link rel="stylesheet" href="/operator-login.css"></head>
<body><main><h1>AIOA spArkHAT</h1><h2>Logowanie operatora</h2>'''
            + message + '''
<form action="/login" method="post">
<label for="operator-user">Użytkownik</label>
<input id="operator-user" name="username" value="operator" autocomplete="username" required maxlength="32">
<label for="operator-password">Hasło</label>
<input id="operator-password" name="password" type="password" autocomplete="current-password"
       required autofocus maxlength="128">
<button type="submit">Zaloguj się</button>
</form></main></body></html>''').encode()
    handler.send_response(status)
    handler.send_header('Content-Type', 'text/html; charset=utf-8')
    handler.send_header('Content-Length', str(len(body)))
    handler.operator_form = True
    handler.end_headers()
    handler.wfile.write(body)


def submit(handler, question, origin, name):
    headers = handler.headers
    if (headers.get_all('Origin') != [origin] or headers.get_all('Sec-Fetch-Site', []) not in ([], ['same-origin'])
            or any(headers.get_all(key) for key in ('Transfer-Encoding', 'Expect'))):
        handler._write_json(403, {'error': 'QUESTION_LOGIN_ORIGIN_REQUIRED'})
        return
    if handler.path == LOGOUT:
        question.revoke_browser_session(cookie_value(headers, name), origin)
        redirect(handler, LOGIN, cookie=set_cookie(name, '', 0))
        return
    lengths = headers.get_all('Content-Length', [])
    if (headers.get_all('Content-Type') != ['application/x-www-form-urlencoded']
            or len(lengths) != 1 or not re.fullmatch(r'[0-9]{1,3}', lengths[0])
            or not 1 <= int(lengths[0]) <= 512):
        form(handler, 400, 'Nieprawidłowy formularz. Otwórz ponownie stronę logowania.')
        return
    try:
        length = int(lengths[0])
        body = handler.rfile.read(length)
        if len(body) != length:
            raise ValueError
        fields = dict(parse_qsl(body.decode('ascii'), strict_parsing=True, errors='strict', max_num_fields=2))
        if set(fields) != {'username', 'password'}:
            raise ValueError
    except (OSError, ValueError):
        form(handler, 400, 'Nie udało się odczytać formularza. Spróbuj ponownie.')
        return
    try:
        token, lifetime = question.create_browser_session(
            fields['username'].strip(), fields['password'].strip(), origin)
    except ExactCallError as error:
        if error.code == 'QUESTION_OPERATOR_REQUIRED':
            form(handler, 401, 'Nazwa użytkownika lub hasło są nieprawidłowe.')
        else:
            form(handler, 503, 'Nie można teraz otworzyć sesji operatora. Zamknij zbędne sesje i spróbuj ponownie.')
        return
    question.revoke_browser_session(cookie_value(headers, name), origin)
    redirect(handler, '/', cookie=set_cookie(name, token, lifetime))
