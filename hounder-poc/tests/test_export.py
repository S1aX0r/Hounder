import csv
import json

from hounder.analysis.corpus import build_timeline, find_duplicates, summarize_metadata
from hounder.export import build_bundle, export, md
from hounder.models import CollectedItem
from hounder.service import AnalysisOptions, compute_analysis, persist_analysis
from hounder.textsafe import csv_cell, one_line, safe_text

ESC, RLO, PDF = chr(0x1B), chr(0x202E), chr(0x202C)
HOSTILE_TITLE = f'=HYPERLINK("http://evil.example/")<script>alert(1)</script>![x](https://pixel.example/p.png){ESC}[2J'


def seed(storage, cfg):
    storage.upsert_item(
        CollectedItem(
            source_name="feed",
            connector="rss",
            source_url="https://intel.example/rss",
            title=HOSTILE_TITLE,
            item_url="https://intel.example/post",
            content_text="Visit hxxps://evil[.]example[.]top/login.pdf.exe now. CVE-2026-0001",
            metadata={"guid": "1", "raw_links": ["javascript:alert(1)"]},
        ),
        None,
    )
    items = storage.get_items()
    persist_analysis(
        storage, compute_analysis(items, AnalysisOptions(links=True, entities=True), cfg)
    )


def test_textsafe_primitives():
    assert safe_text(f"a{ESC}[31mb{RLO}c{PDF}\r\nd\re") == "a�[31mb�c�\nd�e"
    assert one_line("a\n b   c", 3) == "a …"
    assert csv_cell("=1+1") == "'=1+1" and csv_cell("＝cmd") == "'＝cmd" and csv_cell(3) == 3
    assert (
        md("![x](https://p.example/i.png) <b>") == r"\!\[x\]\(https://p.example/i.png\) &lt;b&gt;"
    )


def test_json_export_keeps_provenance_and_analysis(storage, cfg, tmp_path):
    seed(storage, cfg)
    [path] = export(build_bundle(storage), "json", tmp_path / "out.json")
    doc = json.loads(path.read_text())
    [rec] = doc["items"]
    assert rec["provenance"]["source_url"] == "https://intel.example/rss"
    assert {e["value"] for e in rec["entities"]} >= {"CVE-2026-0001", "evil.example.top"}
    assert any(lk["severity"] == "high" for lk in rec["links"])
    assert doc["hounder"]["database"].startswith("sqlite:///")


def test_csv_export_neutralises_formulas(storage, cfg, tmp_path):
    seed(storage, cfg)
    paths = export(build_bundle(storage), "csv", tmp_path / "out.csv")
    assert [p.name for p in paths] == ["out.csv", "out.links.csv", "out.entities.csv"]
    with paths[0].open(newline="") as fh:
        row = next(csv.DictReader(fh))
    assert row["title"].startswith("'=HYPERLINK") and ESC not in row["title"]
    assert row["retrieval_sha256"] == ""


def test_html_export_is_inert(storage, cfg, tmp_path):
    seed(storage, cfg)
    [path] = export(build_bundle(storage), "html", tmp_path / "out.html")
    page = path.read_text()
    assert "Content-Security-Policy" in page and "default-src 'none'" in page
    assert "<script>" not in page and "<img" not in page
    assert "&lt;script&gt;" in page and ESC not in page
    assert "hxxps://evil[.]example[.]top/login.pdf.exe" in page  # defanged by default
    assert 'href="http' not in page and "href='http" not in page


def test_markdown_export_cannot_load_remote_images(storage, cfg, tmp_path):
    seed(storage, cfg)
    [path] = export(build_bundle(storage), "markdown", tmp_path / "out.md")
    text = path.read_text()
    assert "![x](" not in text and "\\!\\[x\\]" in text
    assert "<script>" not in text
    [plain] = export(build_bundle(storage), "markdown", tmp_path / "raw.md", defang_urls=False)
    assert "https://evil.example.top/login.pdf.exe" in plain.read_text()


def test_corpus_analyses(storage):
    for name in ("a", "b"):
        storage.upsert_item(
            CollectedItem(
                source_name=name,
                connector="rss",
                source_url=f"https://{name}.example/rss",
                title="Same syndicated headline about phishing",
                item_url="https://news.example/story?utm_source=x",
                content_text="Identical body text that is long enough to count as a real duplicate.",
                metadata={"tags": ["Phishing"]},
            ),
            None,
        )
    items = storage.get_items()
    reasons = {g.reason for g in find_duplicates(items)}
    assert reasons == {"identical_content"}  # same ids are reported once, strongest reason first
    timeline = build_timeline(items)
    assert all(e.estimated for e in timeline)
    meta = summarize_metadata(items)
    assert meta["top_tags"] == [("phishing", 2)] and meta["undated"] == 2
