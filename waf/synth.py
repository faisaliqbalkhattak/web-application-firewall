"""Synthetic *benign* traffic used to teach the ML layer what ordinary web traffic of many different
sites looks like (CSIC-2010 alone only covers one Spanish shop). Attacks are never synthesised here:
all attack knowledge in the ML models comes from the public CSIC-2010 dataset."""
from __future__ import annotations

import json
import random
import uuid

from .request import Request

FIRST = ["John", "Maria", "Ahmed", "Sara", "Li", "Olivia", "Noah", "Fatima", "Carlos", "Emma", "Ali", "Hina", "Peter", "Zainab",
         "Liam", "Sofia", "Omar", "Ayesha", "Daniel", "Chloe", "Bilal", "Mei", "Hassan", "Nora", "Usman", "Lucas"]
LAST = ["Smith", "Khan", "Garcia", "Chen", "O'Connor", "D'Angelo", "Müller", "Ahmed", "Brown", "Singh", "Lopez", "Ali", "Rossi",
        "Nguyen", "Kowalski", "Iqbal", "Johnson", "Tanaka", "Hussain", "Ivanov", "Sullivan", "McDonald"]
WORDS = ("laptop phone camera shoes jacket coffee tea book garden table chair lamp monitor keyboard mouse bag watch bottle headphones "
         "speaker router printer backpack sofa desk bike helmet guitar piano novel puzzle toy blender kettle toaster mattress pillow "
         "winter summer sale new used cheap premium organic wireless portable compact large small red blue green black white").split()
CITIES = ["Islamabad", "Lahore", "Karachi", "London", "Berlin", "Madrid", "Paris", "New York", "Tokyo", "Dubai", "Toronto", "Sydney"]
PATHS = ["/", "/home", "/products", "/products/list", "/search", "/catalog", "/category/electronics", "/item", "/cart", "/cart/add",
         "/checkout", "/account", "/account/orders", "/profile", "/login", "/register", "/contact", "/about", "/help/faq", "/blog",
         "/blog/2024/new-arrivals", "/api/v1/products", "/api/v1/users/42", "/api/v2/orders", "/api/search", "/news/latest",
         "/forum/thread/1832", "/wiki/Main_Page", "/downloads/report.pdf", "/images/logo.png", "/static/app.js", "/static/css/site.css",
         "/events/2025/spring", "/store/locator", "/reviews", "/wishlist", "/subscribe", "/unsubscribe", "/feedback", "/tickets/new",
         "/user/settings", "/dashboard", "/reports/monthly", "/invoice/2024-0042", "/shop/p/1203", "/shop/c/9"]
KEYS = ["q", "query", "search", "s", "page", "limit", "sort", "order", "id", "pid", "cat", "category", "name", "firstname", "lastname",
        "email", "phone", "city", "country", "zip", "address", "comment", "message", "title", "subject", "lang", "ref", "tag", "color",
        "size", "qty", "price", "from", "to", "date", "token", "session", "username", "user", "view", "format", "filter", "min", "max"]
SENTENCES = [
    "I really like this product, it works great and arrived on time.",
    "Please select your size from the dropdown list and choose a colour.",
    "Where can I find the update for my account settings?",
    "Looking for a union jack flag, size large, delivery to London.",
    "Can you drop me a line when the order ships? Thanks!",
    "The delivery was late; however the support team fixed it quickly.",
    "Is this compatible with Windows 11 & macOS? Need it for work.",
    "Great value - 5/5 stars, will buy again.",
    "Order #48213: two items, total $59.90 (free shipping).",
    "My name is O'Brien and I would like to change my delivery address.",
    "Does the bundle include the charger, the case, and a spare cable?",
    "Meeting at 10:30 on Monday, bring the report and the slides.",
    "How do I reset my password? The link in the email does not work.",
    "Is it 100% cotton? I am allergic to polyester.",
    "Thanks for the quick reply! I'll check the tracking number tonight.",
    "The table is nice but the legs were scratched; can I get a replacement?",
    "Add to cart, then proceed to checkout and select express delivery.",
    "We offer a 30-day return policy, no questions asked.",
    "Rock & roll tickets for the Friday show, two adults and one child.",
    "Tom & Jerry DVD box set, region 2, in good condition.",
    "Best price for a 27\" monitor? Budget is around 300 dollars.",
    "Which is better: option A or option B? Please advise.",
    "Install the app, open settings and tap 'About' to find the version.",
    "Delete my account please, I no longer use this service.",
    "Insert the card into the slot and wait for the green light.",
    "The script of the movie was great, the ending was a surprise.",
    "How to create a table of contents in a document?",
    "I need to alter the trousers, they are slightly too long.",
    "Select all items from the last order and mark them as returned.",
    "Fish and chips, with extra tartare sauce, please.",
]
UAS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
       "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
       "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
       "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
       "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/124.0 Mobile Safari/537.36"]


def _value(r: random.Random, key: str) -> str:
    if key in ("page", "limit", "id", "pid", "qty", "min", "max", "zip", "price"):
        return str(r.randint(0, 5000))
    if key in ("email",):
        return f"{r.choice(FIRST).lower()}.{r.choice(LAST).lower().replace(chr(39), '')}{r.randint(1, 99)}@{r.choice(['example.com', 'mail.org', 'uni.edu.pk', 'corp.net'])}"
    if key in ("name", "firstname", "lastname", "user", "username"):
        return r.choice(FIRST) + (" " + r.choice(LAST) if r.random() < .5 else "")
    if key in ("city",):
        return r.choice(CITIES)
    if key in ("date", "from", "to"):
        return f"20{r.randint(20, 26)}-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}"
    if key in ("token", "session"):
        return uuid.UUID(int=r.getrandbits(128)).hex
    if key in ("comment", "message", "subject", "title"):
        return r.choice(SENTENCES)
    if key in ("sort", "order"):
        return r.choice(["asc", "desc", "price", "name", "date", "rating", "newest"])
    if key in ("lang",):
        return r.choice(["en", "es", "fr", "de", "ur", "en-US"])
    if key in ("ref",):
        return r.choice(["https://www.example.com/page?id=1", "https://news.site.org/a/2024/story", "home", "newsletter", "https://example.org/"])
    if key in ("phone",):
        return "+" + str(r.randint(10**9, 10**12))
    return " ".join(r.choice(WORDS) for _ in range(r.randint(1, 4)))


def benign_requests(n: int, seed: int = 7) -> list[Request]:
    r = random.Random(seed)
    out: list[Request] = []
    for _ in range(n):
        path = r.choice(PATHS)
        keys = r.sample(KEYS, r.randint(0, 4))
        form = "&".join(f"{k}={_enc(_value(r, k))}" for k in keys)
        headers = {"User-Agent": r.choice(UAS), "Accept": "text/html"}
        kind = r.random()
        if kind < .55:
            out.append(Request("GET", path, form, headers, ""))
        elif kind < .8:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            out.append(Request("POST", path, "", headers, form))
        else:
            headers["Content-Type"] = "application/json"
            body = {k: _value(r, k) for k in keys} or {"ok": True}
            if r.random() < .3:
                body["items"] = [{"sku": r.randint(100, 999), "qty": r.randint(1, 5)} for _ in range(r.randint(1, 3))]
            out.append(Request(r.choice(["POST", "PUT"]), path, "", headers, json.dumps(body)))
    return out


STATIC_EXT = ["css", "js", "png", "jpg", "svg", "ico", "woff2", "pdf", "txt", "xml", "json", "map", "gif", "webp"]
PAGES = ["/", "/index.html", "/about", "/contact", "/products", "/cart", "/checkout", "/login", "/register", "/help", "/faq", "/terms",
         "/privacy", "/healthz", "/api/v1/health", "/robots.txt", "/sitemap.xml", "/favicon.ico", "/manifest.json", "/blog", "/news", "/search"]


def benign_static(n: int, seed: int = 11) -> list[Request]:
    """Parameterless page views and static assets - the bulk of real traffic, almost absent from CSIC-2010 benign data."""
    r = random.Random(seed)
    out = []
    for _ in range(n):
        h = {"User-Agent": r.choice(UAS), "Accept": "*/*"}
        k = r.random()
        if k < .35:
            path = r.choice(PAGES)
        elif k < .7:
            path = f"/{r.choice(['static', 'assets', 'public', 'media', 'img', 'dist', 'cdn'])}/{r.choice(['css', 'js', 'img', 'fonts', 'files'])}/" \
                   f"{r.choice(WORDS)}-{r.randint(1, 99)}.{r.choice(STATIC_EXT)}"
        else:
            path = "/" + "/".join(r.choice(WORDS) for _ in range(r.randint(1, 4))) + r.choice(["", "/", ".html", ".php", ".jsp", f"/{r.randint(1, 9999)}"])
        q = ""
        if r.random() < .25:
            q = r.choice([f"v={r.randint(1, 999)}", f"page={r.randint(1, 30)}", f"ver={r.randint(1, 9)}.{r.randint(0, 9)}.{r.randint(0, 9)}",
                          f"_={r.randint(10**12, 10**13)}", f"lang={r.choice(['en', 'es', 'fr'])}"])
        out.append(Request(r.choice(["GET", "GET", "GET", "HEAD"]), path, q, h, ""))
    return out


def benign_xml(n: int, seed: int = 13) -> list[Request]:
    """Benign XML / SOAP / plain-text API bodies (structure deliberately different from the evaluation corpus)."""
    r = random.Random(seed)
    out = []
    for _ in range(n):
        k = r.random()
        h = {"User-Agent": r.choice(UAS), "Content-Type": "application/xml"}
        if k < .35:
            body = f'<?xml version="1.0" encoding="UTF-8"?><cart>' + "".join(f'<line sku="{r.randint(100, 999)}" qty="{r.randint(1, 5)}"/>' for _ in range(r.randint(1, 4))) + "</cart>"
        elif k < .6:
            body = f'<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"><soap:Body><GetPrice xmlns="http://example.com/prices"><Item>{r.choice(WORDS)}</Item></GetPrice></soap:Body></soap:Envelope>'
        elif k < .85:
            body = f'<?xml version="1.0"?><feedback><rating>{r.randint(1, 5)}</rating><text>{r.choice(SENTENCES).replace("&", "and").replace("<", "").replace(chr(34), "")}</text><user>{r.choice(FIRST)}</user></feedback>'
        else:
            h["Content-Type"] = "text/plain"
            body = r.choice(SENTENCES)
        out.append(Request("POST", r.choice(["/api/xml", "/service", "/ws/orders", "/feedback", "/submit", "/xml"]), "", h, body))
    return out


def _enc(s: str) -> str:
    from urllib.parse import quote_plus
    return quote_plus(s) if random.random() < .7 else quote_plus(s, safe="'!,.@:/()")
