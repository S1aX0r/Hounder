from datetime import UTC, datetime, timedelta

from hounder.models import CollectedItem, NetworkEvent
from hounder.storage import EntityRecord, LinkRecord


def item(**kw) -> CollectedItem:
    base = {
        "source_name": "s",
        "connector": "rss",
        "source_url": "https://feed.example/rss",
        "content_text": "hello world",
        "item_url": "https://feed.example/1",
        "metadata": {"guid": "g1"},
    }
    base.update(kw)
    return CollectedItem(**base)


def test_upsert_dedupes_and_keeps_first_seen_provenance(storage):
    run = storage.start_run("s", "rss", {"limit": 5})
    assert storage.upsert_item(item(retrieval_sha256="a" * 64), run) is True
    assert storage.upsert_item(item(retrieval_sha256="b" * 64, title="changed"), run) is False
    [stored] = storage.get_items()
    assert stored.seen_count == 2 and stored.title is None
    assert stored.retrieval_sha256 == "a" * 64
    assert stored.collected_at.tzinfo is not None
    prov = stored.provenance()
    assert prov["source_url"] == "https://feed.example/rss" and prov["run_id"] == run


def test_same_record_from_another_source_is_a_separate_item(storage):
    storage.upsert_item(item(), None)
    storage.upsert_item(item(source_name="mirror"), None)
    assert len(storage.get_items()) == 2
    assert len(storage.get_items(source_names=["mirror"])) == 1


def test_time_filters_use_published_then_collected(storage):
    now = datetime.now(UTC)
    storage.upsert_item(item(metadata={"guid": "old"}, published_at=now - timedelta(days=10)), None)
    storage.upsert_item(item(metadata={"guid": "new"}, published_at=now - timedelta(hours=1)), None)
    storage.upsert_item(item(metadata={"guid": "undated"}, published_at=None), None)
    recent = storage.get_items(since=now - timedelta(days=1))
    assert sorted(i.metadata["guid"] for i in recent) == ["new", "undated"]
    assert [i.metadata["guid"] for i in storage.get_items(until=now - timedelta(days=5))] == ["old"]


def test_analysis_results_are_replaced_not_duplicated(storage):
    storage.upsert_item(item(), None)
    [stored] = storage.get_items()
    link = LinkRecord(
        "https://x.example/",
        "https://x.example/",
        "https",
        "x.example",
        "x.example",
        "text",
        "info",
        [],
    )
    for _ in range(2):
        storage.replace_links(stored.id, [link])
        storage.replace_entities(stored.id, [EntityRecord("cve", "CVE-2026-0001")] * 2)
    assert len(storage.links_for([stored.id])[stored.id]) == 1
    assert len(storage.entities_for([stored.id])[stored.id]) == 1


def test_runs_and_network_events(storage):
    run = storage.start_run("s", "rss", {})
    storage.finish_run(run, status="error", items_new=0, items_seen=0, error="boom")
    storage.record_network_event(
        NetworkEvent("rss", "GET", "https://x.example/", "ok", 200, run_id=run)
    )
    [r] = storage.list_runs()
    assert r["status"] == "error" and r["finished_at"] is not None
    [e] = storage.list_network_events()
    assert e["status_code"] == 200 and e["ts"].tzinfo is not None
    assert storage.stats()["network_events"] == 1


def test_database_file_is_private(cfg, storage):
    db = cfg.general.data_dir / "hounder.db"
    assert db.exists()
    assert db.stat().st_mode & 0o077 == 0
    assert cfg.general.data_dir.stat().st_mode & 0o077 == 0
