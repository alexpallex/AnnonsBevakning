import json
import re
import sys
from urllib.parse import urlencode, urlsplit, urlunsplit

import scrapy
from scrapy.crawler import CrawlerProcess

from bevakare import listing_link, record


SEARCH_PAGES = {
    "Blocket": ("https://www.blocket.se/recommerce/forsale/search", "q"),
    "Tradera": ("https://www.tradera.com/search", "q"),
    "Facebook Marketplace": ("https://www.facebook.com/marketplace/search/", "query"),
}
NO_RESULTS = re.compile(
    r"\b(?:inga (?:annonser|sökresultat|träffar)|0 annonser|no (?:results|listings|items) found)\b", re.I
)
GENERIC_LABELS = {"gå till annonsen", "visa annons", "open listing", "read more"}
FACEBOOK_SEARCH_PATH = re.compile(r"/marketplace/(?:[A-Za-z0-9._-]+/)?search/?")
REDIRECT_CODES = (301, 302, 303, 307, 308)


def is_search_page(source, url):
    base, _ = SEARCH_PAGES[source]
    canonical = urlsplit(base)
    if url.scheme != "https" or url.netloc != canonical.netloc:
        return False
    if source == "Facebook Marketplace":
        return FACEBOOK_SEARCH_PATH.fullmatch(url.path) is not None
    return url.path.rstrip("/") == canonical.path.rstrip("/")


def listing_label(anchor):
    candidates = [anchor.attrib.get("title"), anchor.attrib.get("aria-label")]
    candidates.extend(anchor.xpath(".//text()[normalize-space()]").getall())
    return next((label for candidate in candidates if candidate
                 and len(label := " ".join(candidate.split())) >= 3
                 and label.casefold() not in GENERIC_LABELS
                 and not re.fullmatch(r"[\d ,.]+\s*(?:kr|sek)?", label, re.I)), "")


def structured_objects(response):
    for raw in response.css('script[type="application/ld+json"]::text').getall():
        try:
            values = [json.loads(raw)]
        except ValueError:
            continue
        while values:
            value = values.pop()
            if isinstance(value, dict):
                yield value
                values.extend(value.values())
            elif isinstance(value, list):
                values.extend(value)


def parse_items(source, response):
    items = {}
    for anchor in response.css("a[href]"):
        link = listing_link(source, response.urljoin(anchor.attrib["href"]))
        if link and link[0] not in items:
            label = listing_label(anchor)
            if label:
                items[link[0]] = record(source, link, label)
    for value in structured_objects(response):
        href = value.get("url")
        title = value.get("name")
        if not isinstance(href, str) or not isinstance(title, str) or not title.strip():
            continue
        link = listing_link(source, response.urljoin(href))
        if link:
            items[link[0]] = record(source, link, title.strip())
    return list(items.values())


class PublicSearch(scrapy.Spider):
    name = "annonsbevakning_public_search"

    def __init__(self, queries, outcomes, **kwargs):
        super().__init__(**kwargs)
        self.queries = queries
        self.outcomes = outcomes

    async def start(self):
        for source, terms in self.queries.items():
            base, parameter = SEARCH_PAGES[source]
            for term in terms:
                yield scrapy.Request(
                    base + "?" + urlencode({parameter: term}),
                    callback=self.parse_page, errback=self.failed,
                    cb_kwargs={"source": source, "term": term},
                    headers={"Accept": "text/html", "Accept-Language": "sv-SE,sv;q=0.9"},
                    meta={"handle_httpstatus_list": REDIRECT_CODES, "public_redirects": 0},
                )

    def parse_page(self, response, source, term):
        if response.status in REDIRECT_CODES:
            location = response.headers.get("Location", b"").decode("latin-1")
            redirect = urlsplit(response.urljoin(location))
            redirects = response.meta["public_redirects"]
            if location and redirects < 2 and is_search_page(source, redirect):
                _, parameter = SEARCH_PAGES[source]
                target = urlunsplit((redirect.scheme, redirect.netloc, redirect.path,
                                     urlencode({parameter: term}), ""))
                if target != response.request.url:
                    return response.request.replace(url=target, meta={**response.meta, "public_redirects": redirects + 1})
            if redirect.path.startswith(("/login", "/checkpoint", "/auth/login")):
                error = "Sajten kräver inloggning för den här sökningen."
            else:
                error = "Sajten omdirigerade bort från den publika sökningen."
        elif not is_search_page(source, urlsplit(response.url)):
            error = "Sajten svarade från en annan sida än den publika sökningen."
        elif not isinstance(response, scrapy.http.HtmlResponse):
            error = "Sajten skickade inget läsbart sökresultat."
        else:
            items = parse_items(source, response)
            if items or any(NO_RESULTS.search(text) for text in
                            response.xpath("//main//*[not(self::script or self::style)]/text()").getall()):
                self.outcomes[source][term] = {"items": items}
                return
            error = "Sajten visade inga läsbara annonsresultat."
        self.outcomes[source][term] = {"error": error}

    def failed(self, failure):
        source = failure.request.cb_kwargs["source"]
        term = failure.request.cb_kwargs["term"]
        response = getattr(failure.value, "response", None)
        error = f"Sajten svarade HTTP {response.status}." if response else "Ingen läsbar söksida kunde hämtas."
        self.outcomes[source][term] = {"error": error}


def main():
    queries = json.load(sys.stdin)
    outcomes = {source: {term: {"error": "Sökningen hann inte svara."} for term in terms}
                for source, terms in queries.items()}
    crawler = CrawlerProcess(settings={
        "LOG_ENABLED": False,
        "USER_AGENT": "AnnonsBevakning/1.0",
        "COOKIES_ENABLED": False,
        "RETRY_ENABLED": False,
        "REDIRECT_ENABLED": False,
        "METAREFRESH_ENABLED": False,
        "DOWNLOAD_TIMEOUT": 6,
        "DOWNLOAD_MAXSIZE": 4 * 1024 * 1024,
        "DOWNLOAD_WARNSIZE": 0,
        "CONCURRENT_REQUESTS": 6,
        "CONCURRENT_REQUESTS_PER_DOMAIN": 1,
        "DOWNLOAD_DELAY": 0.6,
        "CLOSESPIDER_TIMEOUT": 18,
    })
    crawler.crawl(PublicSearch, queries=queries, outcomes=outcomes)
    crawler.start()
    json.dump(outcomes, sys.stdout, ensure_ascii=True)


if __name__ == "__main__":
    main()
