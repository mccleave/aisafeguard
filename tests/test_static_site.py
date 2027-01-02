import unittest
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[1]
SITE_PAGES = (
    "index.html",
    "demo.html",
    "charts.html",
    "map.html",
    "staging.html",
    "about.html",
    "contact.html",
    "gemini-scam-checker.html",
    "scam-checker.html",
    "claude-scam-checker.html",
    "manus-scam-checker.html",
    "chatgpt-scam-shield.html",
    "support.html",
)


class PageAudit(HTMLParser):
    def __init__(self):
        super().__init__()
        self.language = None
        self.titles = 0
        self.headings = 0
        self.main_targets = []
        self.skip_targets = []
        self.primary_navs = 0
        self.current_pages = 0
        self.ids = []
        self.stylesheets = []
        self.links = []
        self.local_file_links = []
        self.in_title = False
        self.title_text = ""

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "html":
            self.language = attrs.get("lang")
        elif tag == "title":
            self.titles += 1
            self.in_title = True
        elif tag == "h1":
            self.headings += 1
        elif tag == "main" and attrs.get("id"):
            self.main_targets.append(attrs["id"])
        elif tag == "nav" and attrs.get("aria-label") == "Primary navigation":
            self.primary_navs += 1
        elif tag == "a":
            href = attrs.get("href")
            if href:
                self.links.append(href)
                if href.startswith("file:///"):
                    self.local_file_links.append(href)
            if attrs.get("class") == "skip-link":
                self.skip_targets.append(attrs.get("href"))
            if attrs.get("aria-current") == "page":
                self.current_pages += 1
        if attrs.get("id"):
            self.ids.append(attrs["id"])
        if tag == "link" and attrs.get("rel") == "stylesheet":
            self.stylesheets.append(attrs.get("href"))

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.title_text += data.strip()


class StaticSiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pages = {}
        for name in SITE_PAGES:
            parser = PageAudit()
            parser.feed((ROOT / name).read_text(encoding="utf-8"))
            cls.pages[name] = parser

    def test_pages_have_shared_accessible_shell(self):
        for name, page in self.pages.items():
            with self.subTest(page=name):
                self.assertTrue(page.language)
                self.assertEqual(page.titles, 1)
                self.assertTrue(page.title_text)
                self.assertEqual(page.headings, 1)
                self.assertEqual(page.skip_targets, ["#main-content"])
                self.assertEqual(page.main_targets.count("main-content"), 1)
                self.assertEqual(page.primary_navs, 1)
                self.assertEqual(page.current_pages, 1)
                self.assertIn("support.html", page.links)
                self.assertEqual(len(page.ids), len(set(page.ids)))
                self.assertIn("assets/site.css", page.stylesheets)

    def test_local_html_links_resolve_and_demo_has_no_machine_paths(self):
        for name, page in self.pages.items():
            with self.subTest(page=name):
                self.assertEqual(page.local_file_links, [])
                for href in page.links:
                    parsed = urlsplit(href)
                    if parsed.scheme or parsed.netloc or not parsed.path.endswith(".html"):
                        continue
                    self.assertTrue((ROOT / parsed.path).is_file(), href)

    def test_charts_include_text_equivalents(self):
        content = (ROOT / "charts.html").read_text(encoding="utf-8")
        for summary_id in ("riskChartSummary", "categoryChartSummary", "dailyChartSummary"):
            with self.subTest(summary=summary_id):
                self.assertIn(f'id="{summary_id}"', content)
        self.assertIn('aria-describedby="dailyChartSummary"', content)

    def test_support_page_discloses_estimates_and_project_readiness(self):
        content = (ROOT / "support.html").read_text(encoding="utf-8")
        for detail in (
            "Support AI SAFEGUARD",
            "£50,000",
            "Paul McCleave",
            "experimental cybersecurity demonstrator",
            "not a production-ready service",
            "professional development, independent testing and secure infrastructure",
            "Provisional estimates",
            "rather than confirmed supplier quotations",
            "Secure contribution arrangements are being prepared",
            "Individual supporters",
            "Business sponsors",
            "Potential funding partners",
            "AI scam-detection development</th><td>£15,000",
            "Cybersecurity platform development</th><td>£10,000",
            "Independent security testing</th><td>£7,500",
            "Secure hosting and infrastructure</th><td>£5,000",
            "Privacy, legal and compliance work</th><td>£4,000",
            "Accessibility and public testing</th><td>£3,500",
            "Public education and awareness</th><td>£2,500",
            "Contingency</th><td>£2,500",
        ):
            with self.subTest(detail=detail):
                self.assertIn(detail, content)
        self.assertNotIn("<button", content.lower())
        self.assertNotIn("<form", content.lower())
        for bank_detail in ("iban", "sort code", "account number"):
            with self.subTest(bank_detail=bank_detail):
                self.assertNotIn(bank_detail, content.lower())


if __name__ == "__main__":
    unittest.main()
