from __future__ import annotations

import hashlib
import io
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from offpolicy.api import storage
from offpolicy.api.settings import Settings


@pytest.fixture(params=["local", "mock-r2", "live-r2"])
def adapter(request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> storage.StorageAdapter:
    if request.param == "local":
        return storage.LocalStorage(tmp_path)
    if request.param == "live-r2":
        live = Settings()
        if not live.r2_enabled:
            pytest.skip("Live R2 credentials are unavailable")
        return storage.R2Storage(live)

    fixtures = Settings(
        r2_account_id="a" * 32,
        r2_bucket="offpolicy-test",
        r2_access_key_id="synthetic-access-id",
        r2_secret_access_key="synthetic-secret-key",
    )
    objects: dict[str, bytes] = {}

    def put_object(*, Bucket: str, Key: str, Body: bytes) -> None:  # noqa: N803 — S3 API keywords
        assert Bucket == fixtures.r2_bucket
        objects[Key] = Body

    def get_object(*, Bucket: str, Key: str) -> dict[str, io.BytesIO]:  # noqa: N803 — S3 API keywords
        assert Bucket == fixtures.r2_bucket
        return {"Body": io.BytesIO(objects[Key])}

    client = Mock(return_value=SimpleNamespace(put_object=put_object, get_object=get_object))
    monkeypatch.setattr(storage, "import_module", lambda _: SimpleNamespace(client=client))
    implementation = storage.make_storage(fixtures)
    assert client.call_args.kwargs["region_name"] == "auto"
    assert client.call_args.kwargs["endpoint_url"] == f"https://{fixtures.r2_account_id}.r2.cloudflarestorage.com"
    return implementation


def test_artifact_storage_contract(adapter: storage.StorageAdapter) -> None:
    data = b"OffPolicy synthetic artifact storage test"
    expected = hashlib.sha256(data).hexdigest()
    key, digest = adapter.put("storage-test", "txt", data)
    assert (key, digest) == (f"storage-test/{expected}.txt", expected)
    assert adapter.put("storage-test", "txt", data) == (key, digest)
    assert adapter.get(key) == data
    with pytest.raises(ValueError):
        adapter.put("../other", "txt", data)
