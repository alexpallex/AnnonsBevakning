from __future__ import annotations

import hashlib
import hmac
import imaplib
import json
import logging
import os
import re
import secrets
import smtplib
import ssl
import subprocess
import sys
import threading
import time
import unicodedata
import webbrowser
from copy import deepcopy
from datetime import datetime
from difflib import SequenceMatcher
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parent
PORT = int(os.environ.get("PORT", "8764"))
ADDRESS = f"http://127.0.0.1:{PORT}"
PUBLIC_ORIGIN = (os.environ.get("WATCH_ORIGIN") or os.environ.get("RENDER_EXTERNAL_URL", "")).rstrip("/")
INVITE_KEY = os.environ.get("WATCH_LINK_KEY", "")
RECIPIENT = os.environ.get("WATCH_RECIPIENT", "").strip()
DATA = Path(os.environ["WATCH_DATA_DIR"]) if os.environ.get("WATCH_DATA_DIR") else None
DATABASE_URL = os.environ.get("DATABASE_URL", "")
DATABASE_EXPIRES = int(os.environ.get("WATCH_DB_EXPIRES", "0"))
HOST_ALWAYS_ON = os.environ.get("WATCH_ALWAYS_ON") == "1"
INTERVAL = 15 * 60
DURATION = 28 * 24 * 60 * 60
SWE = "SweClockers Marknad"
SOURCES = ("Tradera", "Blocket", "Facebook Marketplace", SWE)
PUBLIC_SEARCH_SOURCES = tuple(source for source in SOURCES if source != SWE)
PUBLIC_SEARCH_LOCK = threading.Lock()
PUBLIC_SEARCH_CACHE = {}
MANUAL_SEARCH_URLS = {
    "Tradera": ("www.tradera.com", r"/search/?"),
    "Blocket": ("www.blocket.se", r"/recommerce/forsale/search/?"),
    "Facebook Marketplace": ("www.facebook.com", r"/marketplace/(?:[A-Za-z0-9._-]+/)?search/?"),
}
CONNECTION_FIELDS = {
    "tradera": ("app_id", "app_key"),
    "imap": ("host", "port", "user", "password", "blocket_folder", "facebook_folder"),
    "smtp": ("host", "port", "user", "password", "from"),
}
SECRET_FIELDS = {"app_key", "password"}
TLS = ssl.create_default_context()
EMAIL = re.compile(r"[^\s@,<>;]+@[^\s@,<>;]+\.[^\s@,<>;]+")
TOKEN = secrets.token_urlsafe(24)
SESSION = hashlib.sha256(("annonsbevakaren-session:" + INVITE_KEY).encode()).hexdigest()

DEFAULT = {
    "rules": "", "zip": "", "area": "", "maxPrice": "", "email": "",
    "sources": list(SOURCES), "start": 0, "end": 0, "active": False,
    "next": 0, "last": 0, "status": {}, "lastSuccess": {}, "history": {}, "mailStatus": "",
}


def read_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return deepcopy(default)


def write_json(target, value):
    temporary = target.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
    for attempt in range(5):
        try:
            temporary.replace(target)
            return
        except PermissionError:
            if attempt == 4:
                raise
            time.sleep(0.05 * (attempt + 1))


def write_state(state):
    if not DATABASE_URL:
        write_json((DATA or ROOT) / "bevakning.json", state)
        return
    with database() as connection:
        connection.execute(
            "INSERT INTO annonsbevakning_state (id, data) VALUES (1, %s::jsonb) "
            "ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data",
            (json.dumps(state, ensure_ascii=False),),
        )


def database():
    import psycopg
    return psycopg.connect(DATABASE_URL, connect_timeout=8)


def read_state():
    if not DATABASE_URL:
        return read_json((DATA or ROOT) / "bevakning.json", {})
    with database() as connection:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS annonsbevakning_state "
            "(id integer PRIMARY KEY CHECK (id = 1), data jsonb NOT NULL)"
        )
        stored = connection.execute("SELECT data FROM annonsbevakning_state WHERE id = 1").fetchone()
        return stored[0] if stored else {}


def read_settings():
    if not PUBLIC_ORIGIN:
        return read_json(ROOT / "anslutningar.json", {})
    return {
        "tradera": {"app_id": os.environ.get("TRADERA_APP_ID"), "app_key": os.environ.get("TRADERA_APP_KEY")},
        "imap": {"host": os.environ.get("IMAP_HOST"), "port": os.environ.get("IMAP_PORT", "993"),
                 "user": os.environ.get("IMAP_USER"), "password": os.environ.get("IMAP_PASSWORD"),
                 "blocket_folder": os.environ.get("IMAP_BLOCKET_FOLDER"),
                 "facebook_folder": os.environ.get("IMAP_FACEBOOK_FOLDER")},
        "smtp": {"host": os.environ.get("SMTP_HOST"), "port": os.environ.get("SMTP_PORT", "465"),
                 "user": os.environ.get("SMTP_USER"), "password": os.environ.get("SMTP_PASSWORD"),
                 "from": os.environ.get("SMTP_FROM")},
        "mail_api": {"key": os.environ.get("SMTP2GO_API_KEY"), "from": os.environ.get("SMTP2GO_FROM")},
    }


def available(settings):
    tradera, imap, smtp = (settings.get(name, {}) for name in ("tradera", "imap", "smtp"))
    sources = []
    if tradera.get("app_id") and tradera.get("app_key"):
        sources.append("Tradera")
    if all(imap.get(key) for key in ("host", "user", "password")):
        for source, field in zip(SOURCES[1:3], ("blocket_folder", "facebook_folder")):
            if imap.get(field):
                sources.append(source)
    sources.append(SWE)
    mail_api = settings.get("mail_api", {})
    return sources, bool(mail_api.get("key") and mail_api.get("from")) or all(
        smtp.get(key) for key in ("host", "user", "password"))


def local_connections(settings):
    return {
        group: {
            field: bool(values.get(field)) if field in SECRET_FIELDS else values.get(field, "")
            for field in fields
        }
        for group, fields in CONNECTION_FIELDS.items()
        for values in (settings.get(group, {}),)
    }


def save_connections(payload):
    settings = read_settings()
    for group, fields in CONNECTION_FIELDS.items():
        supplied = payload.get(group, {})
        values = settings.setdefault(group, {})
        for field in fields:
            if field not in supplied:
                continue
            value = supplied[field].strip()
            if len(value) > 500 or any(ord(char) < 32 for char in value):
                raise ValueError("Kontrollera anslutningsuppgifterna.")
            if field == "port":
                default = 993 if group == "imap" else 465
                if value and (not value.isascii() or not value.isdecimal() or not 1 <= int(value) <= 65535):
                    raise ValueError("Ange en giltig port mellan 1 och 65535.")
                values[field] = int(value) if value else default
            elif field not in SECRET_FIELDS or value:
                values[field] = value
    write_json(ROOT / "anslutningar.json", settings)
    return local_connections(settings)


def words(value):
    value = unicodedata.normalize("NFKD", value.casefold())
    return re.findall(r"[a-z0-9]+", "".join(c for c in value if not unicodedata.combining(c)))


def rules_from(value):
    return [list(dict.fromkeys(part.strip() for part in line.split("|") if words(part)))
            for line in value.splitlines() if words(line)]


def manual_terms(value):
    terms = {}
    for line in value.splitlines():
        term = line.strip()
        if words(term):
            terms.setdefault(term.casefold(), term)
    return list(terms.values())


def manual_options(payload):
    sources = [source for source in SOURCES if source in payload.get("sources", SOURCES)]
    templates = {}
    for source, value in payload.get("templates", {}).items():
        host, path = MANUAL_SEARCH_URLS[source]
        value = value.strip()
        if not value:
            continue
        url = urlsplit(value)
        if url.scheme != "https" or url.netloc != host or not re.fullmatch(path, url.path):
            raise ValueError(f"Klistra in en HTTPS-länk till sökresultaten på {source}.")
        templates[source] = url._replace(fragment="").geturl()
    return {"sources": sources, "templates": templates}


def query_words(value):
    tokens = []
    for raw in re.findall(r"[^\W_]+", value):
        marked = re.sub(r"[xX]{2,}|(?<=\d)[xX](?![A-Za-z])|X(?=\d)|(?<=[^\W_])X(?=[^\W_])",
                        lambda match: "?" * len(match[0]), raw)
        if raw == "X" or any(letter.islower() for letter in raw):
            marked = marked.replace("X", "?")
        token = "".join(section if section.startswith("?") else "".join(words(section))
                        for section in re.split(r"(\?+)", marked))
        if token:
            tokens.append(token)
    return tokens


def model_words(value, patterns=False):
    tokens = query_words(value) if patterns else words(value)
    parts = " ".join(part for token in tokens
                     for part in ([token] if "?" in token else re.findall(r"[a-z]+|[0-9]+", token)))
    parts = re.sub(r"\bplay\s*station\b", "ps", parts)
    parts = re.sub(r"\bgeforce (?=[2345][0-9]{3}\b)", "rtx ", parts)
    return parts.split()


def wildcard_matches(candidate, pattern):
    return re.fullmatch(re.escape(pattern).replace(r"\?", "[a-z0-9]"), candidate) is not None


def matches(title, phrase):
    subject, expected = model_words(title), model_words(phrase, patterns=True)
    if not subject or not expected:
        return False

    expected_compact = "".join(expected)
    has_wildcards = "?" in expected_compact
    expected_numbers = [token for token in expected if token.isdecimal()]
    for start in range(len(subject)):
        joined = ""
        numbers = []
        for token in subject[start:start + len(expected) + 1]:
            joined += token
            if token.isdecimal():
                numbers.append(token)
            if (joined == expected_compact and numbers == expected_numbers
                    or has_wildcards and all(number in numbers for number in expected_numbers)
                    and wildcard_matches(joined, expected_compact)):
                return True
            if len(joined) >= len(expected_compact):
                break

    remaining = subject.copy()
    # Reserve exact words first, so a fuzzy match cannot consume one needed later.
    missing = []
    for token in expected:
        if token in remaining:
            remaining.remove(token)
        else:
            missing.append(token)
    for token in sorted(missing, key=lambda token: token.count("?") or float("inf")):
        if "?" in token:
            matched = False
            for start in range(len(remaining)):
                joined = ""
                for end, candidate in enumerate(remaining[start:], start):
                    joined += candidate
                    if len(joined) >= len(token):
                        if wildcard_matches(joined, token):
                            del remaining[start:end + 1]
                            matched = True
                        break
                if matched:
                    break
            if not matched:
                return False
            continue
        if not token.isalpha() or len(token) < 5:
            return False
        position = next((i for i, candidate in enumerate(remaining)
                         if candidate.isalpha() and min(len(token), len(candidate)) >= 5
                         and abs(len(token) - len(candidate)) <= 1
                         and SequenceMatcher(None, token, candidate).ratio() >= 0.83), None)
        if position is None:
            return False
        remaining.pop(position)
    return True


def match_rule(title, rules):
    return max((term for line in rules for term in line if matches(title, term)),
               key=lambda term: (len(model_words(term)), len(term)), default=None)


def match_listing(hit, rules):
    term = match_rule(hit["title"], rules)
    if term:
        return term, "rubrik"
    description = hit.get("description")
    if not description:
        return None, None
    title_numbers = {word for word in model_words(hit["title"]) if word.isdecimal()}
    for line in rules:
        for phrase in line:
            numbers = {word for word in model_words(phrase, patterns=True)
                       if word.isdecimal() or re.fullmatch(r"[0-9]+\?+", word)}
            if numbers and any(not any(wildcard_matches(title_number, pattern) for pattern in numbers)
                               for title_number in title_numbers):
                continue
            if matches(description, phrase):
                return phrase, "beskrivning"
    return None, None


def request_data(request, parser, timeout=15):
    for attempt in range(2):
        try:
            with urlopen(request, timeout=timeout, context=TLS) as response:
                return parser(response)
        except HTTPError as error:
            if attempt or not 500 <= error.code < 600:
                raise
        except (URLError, TimeoutError):
            if attempt:
                raise
        time.sleep(1)


def public_queries(phrase):
    tokens = query_words(phrase)
    if not tokens or all("?" not in token for token in tokens):
        return phrase if tokens else ""
    anchors = [token for token in tokens if "?" not in token]
    if anchors:
        return " ".join(anchors)
    return max(re.findall(r"[a-z0-9]{2,}", " ".join(tokens)), key=len, default="")


def crawl_public(queries):
    if not PUBLIC_SEARCH_LOCK.acquire(timeout=3):
        raise RuntimeError("En annan sökning pågår. Försök igen om en stund.")
    try:
        now = time.monotonic()
        missing = {}
        results = {}
        for source, terms in queries.items():
            results[source] = {}
            for term in terms:
                cached = PUBLIC_SEARCH_CACHE.get((source, term))
                if cached and now - cached[0] < 60:
                    results[source][term] = cached[1]
                else:
                    missing.setdefault(source, []).append(term)
        if missing:
            response = subprocess.run([sys.executable, str(ROOT / "public_search.py")],
                                      input=json.dumps(missing), encoding="utf-8", capture_output=True,
                                      check=True, timeout=24)
            fetched = json.loads(response.stdout)
            for source, terms in fetched.items():
                results[source].update(terms)
                for term, data in terms.items():
                    PUBLIC_SEARCH_CACHE[(source, term)] = (time.monotonic(), data)
            if len(PUBLIC_SEARCH_CACHE) > 160:
                oldest = sorted(PUBLIC_SEARCH_CACHE, key=lambda key: PUBLIC_SEARCH_CACHE[key][0])
                for key in oldest[:-160]:
                    del PUBLIC_SEARCH_CACHE[key]
        return results
    finally:
        PUBLIC_SEARCH_LOCK.release()


def matched_items(items, rules):
    hits = {}
    for item in items:
        match, field = match_listing(item, rules)
        if match:
            hit = {key: value for key, value in item.items() if key != "description"}
            hits[hit["url"]] = {**hit, "match": match, "matchField": field}
    return list(hits.values())


def sweclockers_items():
    url = "https://www.sweclockers.com/feeds/marknad"
    request = Request(url, headers={"Accept": "application/rss+xml, application/xml, text/xml",
                                    "User-Agent": "AnnonsBevakning/1.0 (RSS-klient)"})
    payload = request_data(request, lambda response: response.read(2_000_001))
    if len(payload) > 2_000_000 or b"<!DOCTYPE" in payload.upper() or b"<!ENTITY" in payload.upper():
        raise RuntimeError("RSS-flödet var för stort eller hade ett oväntat format.")
    root = ElementTree.fromstring(payload)
    channel = root.find("channel")
    if channel is None:
        raise RuntimeError("RSS-flödet innehöll ingen annonskanal.")
    rows = []
    for item in channel.findall("item"):
        url = urlsplit(item.findtext("link", ""))
        path = re.search(r"^/marknad/(?:annons/)?(\d+)(?:[-/]|$)", url.path)
        title = item.findtext("title", "").strip()
        if (url.scheme not in {"https", "http"} or url.hostname not in {"www.sweclockers.com", "sweclockers.com"}
                or not path or not title or re.search(r"^\[(?:köpes|sökes)\]", title, re.I)):
            continue
        hit = record(SWE, (path[1], "https://www.sweclockers.com" + url.path), title)
        hit["description"] = re.sub(r"<[^>]*>", " ", item.findtext("description", ""))[:1800]
        try:
            hit["published"] = int(parsedate_to_datetime(item.findtext("pubDate", "")).timestamp())
        except (ValueError, TypeError, OverflowError):
            pass
        rows.append(hit)
    if channel.findall("item") and not rows:
        raise RuntimeError("RSS-formatet ändrades eller saknar giltiga säljannonser.")
    latest = max((hit.get("published", 0) for hit in rows), default=0)
    if latest and time.time() - latest > 7 * 86400:
        raise RuntimeError("RSS-flödet innehåller inga annonser publicerade den senaste veckan.")
    return rows, f"{len(rows)} annonser i det senaste RSS-flödet"


def listing_link(source, value):
    try:
        url = urlsplit(value)
        if url.scheme != "https" or url.username or url.password or url.port is not None:
            return None
        host = url.hostname
        if source == "Facebook Marketplace":
            if host in {"l.facebook.com", "lm.facebook.com"} and url.path == "/l.php":
                target = parse_qs(url.query).get("u", [""])[0]
                url = urlsplit(target)
                if url.scheme != "https" or url.username or url.password or url.port is not None:
                    return None
                host = url.hostname
            item = re.fullmatch(r"/marketplace/item/(\d+)/?", url.path)
            if host in {"www.facebook.com", "facebook.com", "m.facebook.com"} and item:
                return item[1], f"https://www.facebook.com/marketplace/item/{item[1]}/"
        elif source == "Blocket" and host in {"www.blocket.se", "blocket.se"}:
            item = re.search(r"(?:^/recommerce/forsale/item/|^/annons/.+/)(\d+)/?$", url.path)
            if item:
                return item[1], f"https://www.blocket.se{url.path}"
        elif source == "Tradera" and host in {"www.tradera.com", "tradera.com"}:
            item = re.match(r"^/item/\d+/(\d+)(?:/|$)", url.path)
            if item:
                return item[1], f"https://www.tradera.com{url.path}"
    except ValueError:
        return None
    return None


def tradera_items(config, settings, rules):
    tradera = settings.get("tradera", {})
    if not tradera.get("app_id") or not tradera.get("app_key"):
        return [], "Ange App-ID och App Key i anslutningar.json."
    results = {}
    truncated = False
    queries = {}
    for line in rules:
        # OR gives the local similarity filter a chance to see spelling variants.
        query = " ".join(dict.fromkeys(word for term in line for word in query_words(term)
                                      if len(word) >= 2 and "?" not in word))
        if not query:
            anchors = re.findall(r"[a-z0-9]{2,}", " ".join(query_words(line[0])))
            query = max(anchors, key=len, default=line[0])
        alternates = []
        for term in line:
            tokens = model_words(term)
            if tokens[:2] == ["ps", "5"]:
                alternates.append("ps5 playstation")
            if "rtx" in tokens:
                alternates.append("geforce")
        query = " ".join(dict.fromkeys((query + " " + " ".join(alternates)).split()))
        queries[query] = None
    for query in queries:
        body = {"searchWords": query, "categoryId": 0, "mode": "Or",
                "orderBy": "StartDateDescending", "itemStatus": "Active", "itemsPerPage": 240}
        if config["zip"]:
            body["zipCode"] = config["zip"]
        if config["maxPrice"]:
            body["priceMaximum"] = int(config["maxPrice"])
        body["pageNumber"] = 1
        request = Request("https://api.tradera.com/v4/search/advanced",
                          data=json.dumps(body).encode(), method="POST",
                          headers={"Content-Type": "application/json", "Accept": "application/json",
                                   "X-App-Id": str(tradera["app_id"]), "X-App-Key": str(tradera["app_key"])})
        data = request_data(request, json.load)
        if data.get("errors") or "items" not in data:
            raise RuntimeError("Tradera svarade med ett sökfel. Kontrollera sökord och filter.")
        truncated |= (data.get("totalNumberOfPages") or 0) > 1
        for item in data["items"] or []:
            link = listing_link("Tradera", item.get("itemUrl") or "")
            title = item.get("shortDescription")
            if not link or not title or item.get("isEnded"):
                continue
            price = item.get("buyItNowPrice")
            if price is None:
                price = item.get("nextBid")
            region = f"Postnummerfilter {config['zip']}" if config["zip"] else ""
            hit = record("Tradera", link, title, region, price)
            if isinstance(item.get("longDescription"), str):
                hit["description"] = re.sub(r"<[^>]*>", " ", item["longDescription"])[:1800]
            started = item.get("startDate")
            if isinstance(started, str):
                try:
                    published = datetime.fromisoformat(started)
                    if published.tzinfo is not None:
                        hit["published"] = int(published.timestamp())
                except ValueError:
                    pass
            results[link[0]] = hit
    status = f"{len(results)} annonser kontrollerade"
    if truncated:
        status += " · bara de 240 nyaste per sökning. Precisera sökorden vid behov."
    return list(results.values()), status


class MailLinks(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.href = None
        self.label = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "a":
            self.href = values.get("href")
            self.label = [values.get("title") or "", values.get("aria-label") or ""]
        if tag == "img" and self.href:
            self.label.append(values.get("alt") or "")

    def handle_data(self, data):
        if self.href:
            self.label.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self.href:
            self.links.append((self.href, " ".join(" ".join(self.label).split())))
            self.href = None


def record(source, link, title, location="", price=None):
    return {"id": f"{source}:{link[0]}", "source": source, "title": title[:240],
            "url": link[1], "location": location, "price": price, "time": int(time.time())}


def mail_records(source, message, rules, area):
    subject = str(message["Subject"] or "")
    plain = message.get_body(preferencelist=("plain",))
    html = message.get_body(preferencelist=("html",))
    links = []
    if html:
        parser = MailLinks()
        parser.feed(html.get_content()[:1_000_000])
        links.extend(parser.links)
    if plain:
        previous = ""
        for line in plain.get_content()[:1_000_000].splitlines():
            for href in re.findall(r'https://[^\s<>"\]]+', line):
                label = line.split(href, 1)[0].strip(" -:([") or previous
                links.append((href.rstrip(").,"), label.strip()))
            if line.strip():
                previous = line.strip()
    ids = {link[0] for href, _ in links if (link := listing_link(source, href))}
    hits = {}
    for href, label in links:
        link = listing_link(source, href)
        if not link:
            continue
        if not match_rule(label, rules):
            if len(ids) != 1 or not match_rule(subject, rules):
                continue
            label = subject
        location = f"Sparad sökning: {area}" if area else "Plats ej verifierad"
        hits[link[0]] = record(source, link, label, location)
    return list(hits.values()), len(ids)


def mail_items(source, config, settings, rules):
    account = settings.get("imap", {})
    folder = account.get("blocket_folder" if source == "Blocket" else "facebook_folder")
    if not folder or not all(account.get(key) for key in ("host", "user", "password")):
        return [], "Anslut en bevakningsmapp. Använd sajtens egna notiser tills dess."
    if folder == account.get("blocket_folder") == account.get("facebook_folder"):
        raise RuntimeError("Ange olika bevakningsmappar för Blocket och Facebook.")
    if not re.fullmatch(r"[A-Za-z0-9_ /\.-]{1,100}", folder):
        raise RuntimeError("Använd ett enkelt IMAP-mappnamn med bokstäver A–Z.")
    start = datetime.fromtimestamp(config["start"])
    months = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
    since = f"{start.day}-{months[start.month - 1]}-{start.year}"
    hits, link_count = [], 0
    with imaplib.IMAP4_SSL(account["host"], int(account.get("port", 993)), ssl_context=TLS,
                         timeout=12) as mailbox:
        mailbox.login(account["user"], account["password"])
        if mailbox.select(f'"{folder}"', readonly=True)[0] != "OK":
            raise RuntimeError("Kunde inte öppna bevakningsmappen.")
        status, data = mailbox.uid("SEARCH", None, "SINCE", since)
        if status != "OK":
            raise RuntimeError("Kunde inte söka efter bevakningsmejl.")
        ids = data[0].split() if data and data[0] else []
        if ids:
            status, data = mailbox.uid("FETCH", b",".join(ids[-60:]), "(BODY.PEEK[]<0.350000>)")
            if status != "OK":
                raise RuntimeError("Kunde inte hämta ett bevakningsmejl.")
            for part in data:
                if isinstance(part, tuple):
                    message = BytesParser(policy=policy.default).parsebytes(part[1])
                    items, links = mail_records(source, message, rules, config["area"])
                    hits.extend(items)
                    link_count += links
    status = f"{min(60, len(ids))} bevakningsmejl lästa · {link_count} direkta annonslänkar"
    if ids and not link_count:
        status += " · kontrollera att mejlen innehåller annonslänkar"
    if len(ids) > 60:
        status += " · bara de 60 senaste mejlen"
    return hits, status


def send_mail(settings, recipient, subject, body):
    mail_api = settings.get("mail_api", {})
    if mail_api.get("key") and mail_api.get("from"):
        request = Request("https://api.smtp2go.com/v3/email/send",
                          data=json.dumps({"sender": mail_api["from"], "to": [recipient],
                                           "subject": subject, "text_body": body}).encode(),
                          method="POST",
                          headers={"Content-Type": "application/json", "X-Smtp2go-Api-Key": mail_api["key"]})
        with urlopen(request, timeout=12, context=TLS) as response:
            result = json.load(response).get("data", {})
        if result.get("succeeded") != 1:
            raise RuntimeError("E-posttjänsten accepterade inte utskicket.")
        return
    smtp = settings.get("smtp", {})
    if not all(smtp.get(key) for key in ("host", "user", "password")):
        raise RuntimeError("Ange SMTP-server, användarnamn och applösenord i anslutningar.json.")
    msg = EmailMessage()
    msg["From"] = smtp.get("from") or smtp["user"]
    msg["To"] = recipient
    msg["Subject"] = subject
    msg.set_content(body)
    port = int(smtp.get("port", 465))
    if port == 465:
        connection = smtplib.SMTP_SSL(smtp["host"], port, timeout=12, context=TLS)
    else:
        connection = smtplib.SMTP(smtp["host"], port, timeout=12)
    with connection:
        if port != 465:
            connection.starttls(context=TLS)
        connection.login(smtp["user"], smtp["password"])
        connection.send_message(msg)


def describe_error(error):
    # Provider error messages can include mailbox or authentication details.
    if isinstance(error, HTTPError):
        return f"Tjänsten svarade HTTP {error.code}."
    if isinstance(error, RuntimeError):
        return str(error)
    return f"Anslutningen misslyckades ({type(error).__name__}). Kontrollera inställningarna."


def validated(payload):
    rules = payload.get("rules", "").strip()
    zip_code = re.sub(r"\s+", "", payload.get("zip", ""))
    if zip_code and not re.fullmatch(r"\d{3,5}", zip_code):
        raise ValueError("Ange 3–5 siffror i postnumret.")
    price = payload.get("maxPrice", "").strip()
    if price and not re.fullmatch(r"[0-9]{1,7}", price):
        raise ValueError("Ange maxpris som ett helt antal kronor.")
    email = payload.get("email", "").strip()
    if email and (len(email) > 254 or not EMAIL.fullmatch(email)):
        raise ValueError("Kontrollera mottagarens e-postadress.")
    sources = [name for name in SOURCES if name in payload.get("sources", [])]
    return {"rules": rules, "zip": zip_code, "area": payload.get("area", "").strip()[:100],
            "maxPrice": price, "email": email, "sources": sources}


class Watcher:
    def __init__(self):
        self.state = {**DEFAULT, **read_state()}
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.busy = False
        self.rules_revision = 0

    def save_manual(self, payload):
        rules = manual_terms(payload.get("rules", ""))
        manual = manual_options(payload)
        with self.lock:
            draft = {**self.state, "rules": "\n".join(rules), "manual": manual,
                     "active": False, "paused": True, "next": 0}
            write_state(draft)
            self.state = draft
            self.rules_revision += 1
            self.wake.set()
        return {**manual, "rules": draft["rules"]}

    def manual_search(self, payload):
        result = self.save_manual(payload)
        result.update(hits=[], feedError="", searchedAt=int(time.time()))
        if SWE not in result["sources"] or not result["rules"]:
            return result
        try:
            items, _ = sweclockers_items()
            rules = rules_from(result["rules"])
            for hit in items:
                term, field = match_listing(hit, rules)
                if term:
                    hit.pop("description", None)
                    result["hits"].append({**hit, "match": term, "matchField": field})
        except Exception as error:
            result["feedError"] = describe_error(error)
        return result

    def edit_manual_list(self, payload):
        action = payload.get("action")
        with self.lock:
            lists = deepcopy(self.state.get("manualLists") or [
                {"id": "default", "name": "Min lista", "terms": manual_terms(self.state["rules"])}
            ])
            list_id = payload.get("id")
            options = manual_options(payload["options"]) if "options" in payload else self.state.get("manual")
            if action == "create":
                name = payload.get("name", "").strip()
                if not name or len(name) > 80:
                    raise ValueError("Ange ett listnamn på 1–80 tecken.")
                list_id = secrets.token_urlsafe(12)
                lists.append({"id": list_id, "name": name, "terms": []})
            else:
                listing = next((item for item in lists if item["id"] == list_id), None)
                if listing is None:
                    raise ValueError("Välj en söklista.")
                current = listing["terms"]
                if action == "add":
                    incoming = manual_terms(payload.get("term", ""))
                    if not incoming:
                        raise ValueError("Skriv ett sökord först.")
                    known = {word.casefold() for word in current}
                    current.extend(term for term in incoming if term.casefold() not in known)
                elif action in {"edit", "remove"}:
                    original = payload.get("original")
                    if original not in current:
                        raise ValueError("Sökordet har redan ändrats eller tagits bort.")
                    if action == "remove":
                        current.remove(original)
                    else:
                        incoming = manual_terms(payload.get("term", ""))
                        if len(incoming) != 1:
                            raise ValueError("Skriv ett sökord på en rad.")
                        if any(term != original and term.casefold() == incoming[0].casefold() for term in current):
                            raise ValueError("Sökordet finns redan i listan.")
                        current[current.index(original)] = incoming[0]
                elif action != "options":
                    raise ValueError("Okänd liståtgärd.")
            draft = {**self.state, "manualLists": lists, "manual": options, "active": False,
                     "paused": True, "next": 0}
            write_state(draft)
            self.state = draft
            self.rules_revision += 1
            self.wake.set()
        return {"lists": lists, "id": list_id}

    def quick_search(self, payload):
        terms = manual_terms(payload.get("terms", ""))
        rules_by_term = {term: rules_from(term) for term in terms}
        rules = [line for grouped in rules_by_term.values() for line in grouped]
        per_term = payload.get("perTerm") is True
        groups = rules_by_term if per_term else {"": rules}
        options = manual_options(payload)
        settings = read_settings()
        connected, _ = available(settings)
        direct = {SWE: sweclockers_items}
        if "Tradera" in connected and "Tradera" not in options["templates"]:
            direct["Tradera"] = lambda: tradera_items({"zip": "", "maxPrice": ""}, settings, rules)
        mail_config = {"start": int(time.time()) - DURATION, "area": ""}
        for source in ("Blocket", "Facebook Marketplace"):
            if source in connected:
                direct[source] = lambda source=source: mail_items(source, mail_config, settings, rules)
        results = {}
        for source, fetch_items in direct.items():
            if not rules or source not in options["sources"]:
                continue
            try:
                items, detail = fetch_items()
                by_term = {}
                for query, query_rules in groups.items():
                    by_term[query] = matched_items(items, query_rules)
                matches = {"byTerm": by_term} if per_term else {"hits": by_term[""]}
                results[source] = {**matches, "detail": detail, "error": ""}
            except Exception as error:
                results[source] = {"hits": [], "error": describe_error(error)}
        return results

    def public_search(self, payload):
        terms = manual_terms(payload.get("terms", ""))
        selected = payload.get("sources", [])
        sources = [source for source in PUBLIC_SEARCH_SOURCES if source in selected]
        by_term = {term: list(dict.fromkeys(query for phrase in rules_from(term)[0]
                                          if (query := public_queries(phrase)))) for term in terms}
        queries = list(dict.fromkeys(query for variants in by_term.values() for query in variants))[:12]
        if not sources or not queries:
            return {source: {term: {"error": "Ange fler kända tecken för att söka på sajten."} for term in terms}
                    for source in sources}
        try:
            scraped = crawl_public(dict.fromkeys(sources, queries))
        except (OSError, ValueError, subprocess.SubprocessError, RuntimeError) as error:
            if isinstance(error, subprocess.CalledProcessError):
                logging.warning("Den publika sökprocessen avslutades med kod %s", error.returncode)
            message = str(error) if isinstance(error, RuntimeError) else "Den publika sökningen kunde inte slutföras."
            return {source: {term: {"error": message} for term in terms} for source in sources}
        results = {}
        for source in sources:
            results[source] = {}
            for term, variants in by_term.items():
                pages = [scraped[source].get(query, {"error": "Sökningen hann inte behandla alla ord."})
                         for query in variants]
                items = [item for page in pages for item in page.get("items", [])]
                errors = [page["error"] for page in pages if "error" in page]
                if not pages or len(errors) == len(pages):
                    results[source][term] = {"error": errors[0] if errors else "Ange fler kända tecken."}
                else:
                    results[source][term] = {"hits": matched_items(items, rules_from(term)), "partial": bool(errors)}
        return results

    def snapshot(self):
        with self.lock:
            state = {key: deepcopy(value) for key, value in self.state.items()
                     if key not in {"history", "emailChallenge", "emailLastRequest"}}
            history = self.state["history"]
            state["emailPending"] = self.state.get("emailChallenge", {}).get("address", "")
            state.update(busy=self.busy, hits=len(history),
                         recent=deepcopy(sorted(history.values(), key=lambda hit: (hit["time"], hit["id"]),
                                                reverse=True)[:60]))
            return state

    def export_hits(self):
        with self.lock:
            return sorted(deepcopy(list(self.state["history"].values())), key=lambda hit: hit["time"], reverse=True)

    def update_email(self, action, payload):
        settings = read_settings()
        with self.lock:
            challenge = self.state.get("emailChallenge", {})
            now = int(time.time())
            draft = dict(self.state)
            if action == "email-request":
                address = str(payload.get("email", "")).strip()
                if not EMAIL.fullmatch(address) or len(address) > 254:
                    raise ValueError("Kontrollera e-postadressen.")
                if not available(settings)[1]:
                    raise ValueError("E-posttjänsten är inte ansluten.")
                if now - draft.get("emailLastRequest", 0) < 60:
                    raise ValueError("Vänta en minut innan du begär en ny kod.")
                code = f"{secrets.randbelow(1_000_000):06d}"
                draft["emailLastRequest"] = now
                write_state(draft)
                self.state = dict(draft)
                self.rules_revision += 1
                send_mail(settings, address, "Kod för AnnonsBevakning",
                          f"Din kod för att aktivera e-postnotiser är {code}. Koden gäller i 15 minuter.")
                digest = hmac.new(SESSION.encode(), (address + ":" + code).encode(), "sha256").hexdigest()
                draft["emailChallenge"] = {"address": address, "created": now, "digest": digest, "tries": 0}
            elif action == "email-confirm":
                code = str(payload.get("code", ""))
                if not challenge or now - challenge["created"] >= 900 or challenge["tries"] >= 5:
                    raise ValueError("Koden har gått ut. Begär en ny kod.")
                address = challenge["address"]
                digest = hmac.new(SESSION.encode(), (address + ":" + code).encode(), "sha256").hexdigest()
                if not secrets.compare_digest(digest, challenge["digest"]):
                    draft["emailChallenge"] = {**challenge, "tries": challenge["tries"] + 1}
                    write_state(draft)
                    self.state = draft
                    self.rules_revision += 1
                    raise ValueError("Koden stämmer inte.")
                draft.update(email=address, mailStatus="E-post är verifierad.")
                draft.pop("emailChallenge", None)
            else:
                draft.update(email="", mailStatus="E-postnotiser är avstängda.")
                draft.pop("emailChallenge", None)
            write_state(draft)
            self.state = draft
            self.rules_revision += 1
            self.wake.set()

    def configure(self, action, payload):
        with self.lock:
            if self.busy:
                raise ValueError("En kontroll pågår. Försök igen om en stund.")
            draft = deepcopy(self.state)
            now = int(time.time())
            if action in ("save", "start", "extend"):
                draft.update(validated(payload))
                if PUBLIC_ORIGIN:
                    draft["email"] = self.state["email"]
                    connected = available(read_settings())[0]
                    draft["sources"] = [source for source in draft["sources"] if source in connected]
                    if action in ("start", "extend") and not draft["sources"]:
                        raise ValueError("Välj minst en ansluten annonskälla.")
                if (action in ("start", "extend") or draft["active"]) and (
                    not rules_from(draft["rules"]) or not draft["sources"]
                ):
                    raise ValueError("Ange minst ett sökord och välj minst en källa.")
            if action in ("start", "extend"):
                if action == "extend" or not draft["end"] or draft["end"] <= now:
                    if DATABASE_EXPIRES and now + DURATION >= DATABASE_EXPIRES:
                        raise ValueError("Databasen löper ut före periodens slut. Kontakta den som driftar bevakningen.")
                    draft["start"], draft["end"] = now, now + DURATION
                draft.update(active=True, next=now, paused=False)
            if action == "stop":
                draft.update(active=False, next=0, paused=True)
            write_state(draft)
            self.state = draft
            self.wake.set()

    def edit_rules(self, action, term, original=None):
        if not isinstance(term, str) or not term.strip():
            raise ValueError("Skriv ett sökord först.")
        with self.lock:
            rules = self.state["rules"].splitlines()
            if action == "add":
                existing = {rule.strip().casefold() for rule in rules}
                for phrase in term.splitlines():
                    phrase = phrase.strip()
                    if words(phrase) and phrase.casefold() not in existing:
                        rules.append(phrase)
                        existing.add(phrase.casefold())
            elif action == "remove":
                rules = [rule for rule in rules if rule != term]
            else:
                if original not in rules:
                    raise ValueError("Sökordet har redan ändrats eller tagits bort.")
                if len(term.splitlines()) != 1 or not words(term):
                    raise ValueError("Skriv ett sökord på en rad.")
                term = term.strip()
                position = rules.index(original)
                if any(rule.casefold() == term.casefold() for i, rule in enumerate(rules) if i != position):
                    raise ValueError("Sökordet finns redan i listan.")
                rules[position] = term
            updated = validated({"rules": "\n".join(rules)})["rules"]
            if updated == self.state["rules"]:
                return
            draft = {**self.state, "rules": updated}
            now = int(time.time())
            if not updated:
                draft.update(active=False, next=0)
            elif draft["active"]:
                draft["next"] = now
            elif action == "add" and not draft.get("paused"):
                try:
                    connected, smtp = available(read_settings())
                except (ValueError, TypeError, AttributeError, OSError):
                    connected, smtp = [], False
                chosen = [source for source in draft["sources"] if source in connected]
                if PUBLIC_ORIGIN and not chosen:
                    chosen = connected
                mail_ready = not draft["email"] or smtp
                fits = draft["end"] > now or not DATABASE_EXPIRES or now + DURATION < DATABASE_EXPIRES
                if chosen and mail_ready and fits:
                    if draft["end"] <= now:
                        draft.update(start=now, end=now + DURATION)
                    draft.update(active=True, next=now, sources=chosen)
            write_state(draft)
            self.state = draft
            self.rules_revision += 1
            self.wake.set()

    def loop(self):
        if not self.state["active"] and not self.state["lastSuccess"].get(SWE):
            try:
                _, details = sweclockers_items()
                with self.lock:
                    draft = deepcopy(self.state)
                    draft["lastSuccess"][SWE] = int(time.time())
                    draft["status"][SWE] = details + " · källan svarar"
                    write_state(draft)
                    self.state = draft
            except Exception as error:
                with self.lock:
                    self.state["status"][SWE] = "Kontrollen misslyckades. " + describe_error(error)
        while True:
            self.wake.clear()
            now = int(time.time())
            with self.lock:
                if self.state["active"] and self.state["end"] <= now:
                    expired = {**self.state, "active": False, "next": 0}
                    try:
                        write_state(expired)
                    except Exception:
                        logging.exception("Kunde inte spara avslutad bevakning")
                    self.state = expired
                run = self.state["active"] and self.state["next"] <= now
                if run:
                    self.busy = True
                    draft = deepcopy(self.state)
                    revision = self.rules_revision
            if run:
                try:
                    settings = self.scan(draft)
                    with self.lock:
                        if revision == self.rules_revision:
                            if settings is not None:
                                self.deliver(draft, settings)
                            write_state(draft)
                            self.state = draft
                except Exception:
                    logging.exception("Kontrollen avbröts")
                    with self.lock:
                        if revision == self.rules_revision:
                            self.state.update(next=now + INTERVAL, mailStatus="Kontrollen avbröts. Se bevakare.log.")
                finally:
                    with self.lock:
                        self.busy = False
            self.wake.wait(timeout=2)

    def scan(self, draft):
        now = int(time.time())
        draft.update(last=now, next=now + INTERVAL)
        rules = rules_from(draft["rules"])
        try:
            settings = read_settings()
        except (ValueError, OSError):
            draft["status"] = dict.fromkeys(draft["sources"], "Kunde inte läsa anslutningar.json.")
            return
        draft["status"] = {}
        connected, _ = available(settings)
        last_success = draft.setdefault("lastSuccess", {})
        for source in draft["sources"]:
            try:
                if source not in connected:
                    raise RuntimeError("Källan behöver anslutas.")
                if source == "Tradera":
                    hits, status = tradera_items(draft, settings, rules)
                elif source == SWE:
                    hits, status = sweclockers_items()
                else:
                    hits, status = mail_items(source, draft, settings, rules)
                count = 0
                for hit in hits:
                    term, found_in = match_listing(hit, rules)
                    count += bool(term)
                    if term and hit["id"] not in draft["history"]:
                        hit.pop("description", None)
                        draft["history"][hit["id"]] = {**hit, "match": term, "matchField": found_in, "sent": False}
                last_success[source] = int(time.time())
                draft["status"][source] = f"{status} · {count} matchningar"
            except Exception as error:
                draft["status"][source] = "Kontrollen misslyckades. " + describe_error(error)
        return settings

    def deliver(self, draft, settings):
        rules = rules_from(draft["rules"])
        pending = [hit for hit in draft["history"].values() if not hit["sent"]
                   and hit["source"] in draft["sources"]
                   and (match_rule(hit["title"], rules) or any(hit.get("match") in row for row in rules))][:20]
        # Persist the outbox before attempting delivery so a failed scan can be retried.
        write_state(draft)
        if not draft["email"]:
            draft["mailStatus"] = "Träffar visas här. Fyll i mottagaradress för e-post."
        elif pending and time.time() < draft["end"]:
            try:
                body = "\n\n".join(format_hit(hit) for hit in pending)
                send_mail(settings, draft["email"], f"Annonsbevakaren · {len(pending)} möjliga träffar", body)
                for hit in pending:
                    hit["sent"] = True
                draft["mailStatus"] = f"Senaste utskick: {len(pending)} träffar."
            except Exception as error:
                draft["mailStatus"] = describe_error(error)
        elif not draft["mailStatus"]:
            draft["mailStatus"] = "Inga nya träffar att skicka."


def format_hit(hit):
    meta = [hit["source"], hit["location"], f'{hit["price"]} kr' if hit["price"] is not None else ""]
    return f'{hit["title"]}\n{" · ".join(filter(None, meta))}\n{hit["url"]}'


def demo(payload):
    config = validated(payload)
    rules = rules_from(config["rules"]) or [["SteelSeries Arctis Nova 7", "Arctis Nova7"]]
    sample = rules[0][0]
    examples = [sample, f"Begagnad {sample}", f"{sample} med originalkartong"]
    return [{"source": source, "title": title,
             "location": config["area"] or "Exempelområde", "price": None,
             "match": match_rule(title, rules), "demo": True}
            for source, title in zip(SOURCES, examples) if source in config["sources"]]


class Handler(BaseHTTPRequestHandler):
    def send(self, value, status=200, content_type="application/json; charset=utf-8", cookie=None, filename=None):
        payload = value if isinstance(value, bytes) else json.dumps(value, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Robots-Tag", "noindex, nofollow, noarchive")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(payload)

    def local(self):
        if PUBLIC_ORIGIN:
            return True
        if self.headers.get("Host") in {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}:
            return True
        self.send({"error": "Öppna prototypen via den lokala adressen."}, 403)
        return False

    def authorized(self):
        if not PUBLIC_ORIGIN:
            return True
        cookies = SimpleCookie(self.headers.get("Cookie", ""))
        value = cookies.get("__Host-bevakning")
        return value is not None and secrets.compare_digest(value.value, SESSION)

    def do_GET(self):
        if not self.local():
            return
        if self.path == "/":
            filename = "manual.html" if PUBLIC_ORIGIN else "index.html"
            page = (ROOT / filename).read_bytes().replace(b"__CSRF__", TOKEN.encode())
            self.send(page, content_type="text/html; charset=utf-8")
        elif self.path == "/api/state":
            if not self.authorized():
                self.send({"error": "Öppna hela länken du fick för att komma in."}, 401)
                return
            try:
                sources, smtp = available(read_settings())
            except (ValueError, TypeError, AttributeError, OSError):
                self.send({"error": "Kunde inte läsa serverns anslutningar."}, 503)
                return
            self.send({**self.server.watcher.snapshot(), "available": sources, "mailReady": smtp,
                       "hosted": bool(PUBLIC_ORIGIN), "alwaysOn": HOST_ALWAYS_ON,
                       "databaseExpires": DATABASE_EXPIRES})
        elif self.path == "/api/export":
            if not self.authorized():
                self.send({"error": "Öppna hela inbjudningslänken först."}, 401)
                return
            hits = self.server.watcher.export_hits()
            self.send({ "exportedAt": int(time.time()), "hits": hits }, filename="annonsbevakning.json")
        elif self.path == "/robots.txt":
            self.send(b"User-agent: *\nDisallow: /\n", content_type="text/plain; charset=utf-8")
        elif self.path == "/healthz":
            self.send({"ok": True})
        elif self.path == "/api/connections" and not PUBLIC_ORIGIN:
            try:
                self.send(local_connections(read_settings()))
            except (ValueError, TypeError, AttributeError, OSError):
                self.send({"error": "Kunde inte läsa anslutningar.json."}, 503)
        else:
            self.send({"error": "Sidan finns inte."}, 404)

    def do_POST(self):
        if not self.local():
            return
        if self.headers.get("X-Watch-Token") != TOKEN:
            self.send({"error": "Ladda om sidan och försök igen."}, 403)
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
            if not 0 < length < 1_000_000:
                raise ValueError("Ogiltigt formulär.")
            payload = json.loads(self.rfile.read(length))
            action = self.path.removeprefix("/api/")
            if PUBLIC_ORIGIN and self.headers.get("Origin") != PUBLIC_ORIGIN:
                self.send({"error": "Använd adressen i inbjudningslänken."}, 403)
                return
            if action == "unlock" and PUBLIC_ORIGIN:
                key = payload.get("key")
                if not isinstance(key, str) or not secrets.compare_digest(key.encode(), INVITE_KEY.encode()):
                    self.send({"error": "Länken är ogiltig. Öppna hela inbjudningslänken igen."}, 401)
                    return
                self.send({"unlocked": True}, cookie=f"__Host-bevakning={SESSION}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={DURATION}")
            elif not self.authorized():
                self.send({"error": "Öppna först inbjudningslänken."}, 401)
            elif action == "manual-save" and PUBLIC_ORIGIN:
                self.send(self.server.watcher.save_manual(payload))
            elif action == "manual-search" and PUBLIC_ORIGIN:
                self.send(self.server.watcher.manual_search(payload))
            elif action == "manual-list" and PUBLIC_ORIGIN:
                self.send(self.server.watcher.edit_manual_list(payload))
            elif action == "quick-search" and PUBLIC_ORIGIN:
                self.send(self.server.watcher.quick_search(payload))
            elif action == "public-search" and PUBLIC_ORIGIN:
                self.send(self.server.watcher.public_search(payload))
            elif action == "demo" and not PUBLIC_ORIGIN:
                self.send({"history": demo(payload)})
            elif action == "connections" and not PUBLIC_ORIGIN:
                with self.server.watcher.lock:
                    settings = save_connections(payload)
                self.send(settings)
            elif action == "test" and not PUBLIC_ORIGIN:
                destination = validated(payload)["email"]
                if not destination:
                    raise ValueError("Fyll i mottagarens e-postadress.")
                send_mail(read_settings(), destination,
                          "Annonsbevakaren · testmejl", "Det här är ett test av annonsbevakningen.")
                self.send({"message": "Testmejlet accepterades av e-postservern."})
            elif action in {"email-request", "email-confirm", "email-disable"} and PUBLIC_ORIGIN:
                self.server.watcher.update_email(action, payload)
                self.send(self.server.watcher.snapshot())
            elif action in {"save", "start", "stop", "extend"}:
                self.server.watcher.configure(action, payload)
                self.send(self.server.watcher.snapshot())
            elif action in {"add", "remove", "edit"}:
                self.server.watcher.edit_rules(action, payload.get("term"), payload.get("original"))
                self.send(self.server.watcher.snapshot())
            else:
                self.send({"error": "Okänd åtgärd."}, 404)
        except (ValueError, TypeError, AttributeError, KeyError) as error:
            message = str(error) if type(error) is ValueError else "Kontrollera formulär och inställningar."
            self.send({"error": message}, 400)
        except Exception as error:
            self.send({"error": describe_error(error)}, 502)

    def log_message(self, *_):
        pass


def main():
    if PUBLIC_ORIGIN:
        origin = urlsplit(PUBLIC_ORIGIN)
        if origin.scheme != "https" or not origin.hostname or origin.path or origin.query or origin.fragment or origin.username:
            raise SystemExit("WATCH_ORIGIN måste vara den publika HTTPS-adressen utan sökväg.")
        if not re.fullmatch(r"[A-Za-z0-9_-]{40,}", INVITE_KEY) or not (DATABASE_URL or DATA):
            raise SystemExit("Ange WATCH_LINK_KEY samt DATABASE_URL eller en beständig WATCH_DATA_DIR.")
        if RECIPIENT and not EMAIL.fullmatch(RECIPIENT):
            raise SystemExit("WATCH_RECIPIENT måste vara en e-postadress.")
        if DATA:
            DATA.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(filename=None if PUBLIC_ORIGIN else ROOT / "bevakare.log", encoding="utf-8", level=logging.WARNING)
    try:
        server = ThreadingHTTPServer(("0.0.0.0" if PUBLIC_ORIGIN else "127.0.0.1", PORT), Handler)
    except OSError:
        if PUBLIC_ORIGIN:
            raise
        # The launcher can be opened a second time to bring the running dashboard back.
        try:
            with urlopen(f"{ADDRESS}/api/state", timeout=1) as response:
                if "sources" not in json.load(response):
                    raise RuntimeError("Porten används av ett annat program.")
        except Exception:
            raise SystemExit(f"Kunde inte öppna {ADDRESS}. Kontrollera att port {PORT} är ledig.")
        webbrowser.open(ADDRESS)
        return
    with server:
        server.watcher = Watcher()
        threading.Thread(target=server.watcher.loop, daemon=True).start()
        if PUBLIC_ORIGIN:
            print(f"Annonsbevakaren kör på {PUBLIC_ORIGIN}", flush=True)
        if not PUBLIC_ORIGIN:
            webbrowser.open(ADDRESS)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
