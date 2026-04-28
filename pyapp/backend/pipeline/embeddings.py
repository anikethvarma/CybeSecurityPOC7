import hashlib
import json
import math
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import httpx

try:
    import faiss  # type: ignore
except Exception:  # pragma: no cover - optional dependency
    faiss = None

try:
    import numpy as np  # type: ignore
except Exception:  # pragma: no cover - optional dependency
    np = None

from ..settings import settings
from .contracts import EpisodeHit, MemoryHit, SimilarityMatch


def _normalize(vector: List[float]) -> List[float]:
    norm = math.sqrt(sum(value * value for value in vector)) or 1.0
    return [value / norm for value in vector]


def _hash_vector(text: str, dims: int = 64) -> List[float]:
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    values = []
    for index in range(dims):
        byte = digest[index % len(digest)]
        values.append(((byte / 255.0) * 2.0) - 1.0)
    return _normalize(values)


class OllamaEmbeddingService:
    def __init__(self, endpoint: str, model: str, timeout_s: float = settings.embedding_timeout_s):
        self.endpoint = endpoint.rstrip("/")
        self.model = model
        self.timeout_s = timeout_s

    def configure(self, endpoint: str, model: str):
        self.endpoint = endpoint.rstrip("/")
        self.model = model

    async def embed_text(self, text: str) -> List[float]:
        payload = {"model": self.model, "input": text}
        timeout = httpx.Timeout(
            connect=min(self.timeout_s, 0.75),
            read=self.timeout_s,
            write=min(self.timeout_s, 0.75),
            pool=min(self.timeout_s, 0.75),
        )
        async with httpx.AsyncClient(timeout=timeout) as client:
            for route in ("/api/embed", "/api/embeddings"):
                try:
                    response = await client.post(
                        f"{self.endpoint}{route}",
                        json=payload if route == "/api/embed" else {"model": self.model, "prompt": text},
                    )
                    if response.status_code != 200:
                        continue
                    data = response.json()
                    vector = data.get("embedding")
                    if not vector and data.get("embeddings"):
                        embeddings = data.get("embeddings") or []
                        vector = embeddings[0] if embeddings else None
                    if vector:
                        return _normalize([float(value) for value in vector])
                except Exception:
                    continue
        return _hash_vector(text)


class _PersistentVectorCollection:
    def __init__(self, index_path: str, metadata_path: str, key_field: str):
        self.index_path = Path(index_path)
        self.metadata_path = Path(metadata_path)
        self.key_field = key_field
        self.metadata: List[Dict[str, Any]] = []
        self.vectors: List[List[float]] = []
        self.index = None
        self._load()

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        for item in self.metadata:
            if str(item.get(self.key_field) or "") == str(key):
                return item
        return None

    def add(self, key: str, vector: List[float], metadata: Dict[str, Any], blend: bool = True):
        vector = _normalize(vector)
        for idx, item in enumerate(self.metadata):
            if str(item.get(self.key_field) or "") != str(key):
                continue
            sample_count = max(int(item.get("sample_count") or 1), 1)
            merged_vector = (
                _normalize(
                    [
                        ((stored * sample_count) + current) / (sample_count + 1)
                        for stored, current in zip(self.vectors[idx], vector)
                    ]
                )
                if blend
                else vector
            )
            self.vectors[idx] = merged_vector
            item["vector"] = merged_vector
            item["sample_count"] = sample_count + 1 if blend else sample_count
            self._merge_metadata(item, metadata)
            self._rebuild_index()
            self._persist()
            return

        record = dict(metadata)
        record[self.key_field] = key
        record["vector"] = vector
        record["sample_count"] = max(int(record.get("sample_count") or 0), 1)
        self.metadata.append(record)
        self.vectors.append(vector)
        self._rebuild_index()
        self._persist()

    def update_metadata(self, key: str, patch: Dict[str, Any]):
        for item in self.metadata:
            if str(item.get(self.key_field) or "") != str(key):
                continue
            self._merge_metadata(item, patch, preserve_lists=True)
            self._persist()
            return

    def search_raw(
        self,
        vector: List[float],
        k: int,
        filter_fn: Optional[Callable[[Dict[str, Any]], bool]] = None,
    ) -> List[Dict[str, Any]]:
        if not self.metadata or not vector:
            return []
        vector = _normalize(vector)
        results: List[Dict[str, Any]] = []
        if self.index is not None and faiss is not None and np is not None:
            scores, indexes = self.index.search(np.array([vector], dtype="float32"), min(max(k * 3, k), len(self.metadata)))
            for score, idx in zip(scores[0], indexes[0]):
                if idx < 0:
                    continue
                item = self.metadata[idx]
                if filter_fn and not filter_fn(item):
                    continue
                results.append({"score": float(score), "metadata": item})
                if len(results) >= k:
                    break
            return results

        for idx, stored in enumerate(self.vectors):
            item = self.metadata[idx]
            if filter_fn and not filter_fn(item):
                continue
            score = sum(left * right for left, right in zip(vector, stored))
            results.append({"score": round(float(score), 4), "metadata": item})
        results.sort(key=lambda item: item["score"], reverse=True)
        return results[:k]

    def count(self) -> int:
        return len(self.metadata)

    def total_samples(self) -> int:
        return sum(max(int(item.get("sample_count") or 1), 1) for item in self.metadata)

    def clear(self):
        self.metadata = []
        self.vectors = []
        self.index = None
        if self.metadata_path.exists():
            self.metadata_path.unlink()
        if self.index_path.exists():
            self.index_path.unlink()

    def _merge_metadata(self, target: Dict[str, Any], incoming: Dict[str, Any], preserve_lists: bool = False):
        for key, value in incoming.items():
            if value is None or value == "":
                continue
            if preserve_lists and isinstance(value, list):
                current = target.get(key)
                if not isinstance(current, list):
                    current = []
                seen = {json.dumps(item, sort_keys=True) if isinstance(item, (dict, list)) else str(item) for item in current}
                for item in value:
                    marker = json.dumps(item, sort_keys=True) if isinstance(item, (dict, list)) else str(item)
                    if marker not in seen:
                        current.append(item)
                        seen.add(marker)
                target[key] = current
                continue
            target[key] = value

    def _ensure_index(self, dim: int):
        if self.index is None and faiss is not None:
            self.index = faiss.IndexFlatIP(dim)

    def _load(self):
        if self.metadata_path.exists():
            try:
                payload = json.loads(self.metadata_path.read_text(encoding="utf-8"))
                self.metadata = payload.get("items", [])
                self.vectors = [item.get("vector", []) for item in self.metadata]
                for item in self.metadata:
                    item["sample_count"] = max(int(item.get("sample_count") or 1), 1)
            except Exception:
                self.metadata = []
                self.vectors = []
        self._rebuild_index()

    def _persist(self):
        self.metadata_path.parent.mkdir(parents=True, exist_ok=True)
        self.metadata_path.write_text(json.dumps({"items": self.metadata}, indent=2), encoding="utf-8")
        if self.index is not None and faiss is not None:
            faiss.write_index(self.index, str(self.index_path))

    def _rebuild_index(self):
        self.index = None
        if faiss is None or np is None or not self.vectors:
            return
        self._ensure_index(len(self.vectors[0]))
        self.index.add(np.array(self.vectors, dtype="float32"))


class FaissPatternStore:
    def __init__(
        self,
        index_path: str = settings.vector_index_path,
        metadata_path: str = settings.vector_metadata_path,
        similarity_threshold: float = settings.vector_similarity_threshold,
    ):
        self.similarity_threshold = similarity_threshold
        self.collection = _PersistentVectorCollection(index_path=index_path, metadata_path=metadata_path, key_field="template_hash")

    def add(self, template_hash: str, vector: List[float], metadata: Dict[str, Any]):
        self.collection.add(template_hash, vector, metadata, blend=True)

    def search(self, vector: List[float], k: int = 3) -> List[SimilarityMatch]:
        raw = self.collection.search_raw(vector, k=k)
        matches: List[SimilarityMatch] = []
        for item in raw:
            metadata = item["metadata"]
            matches.append(
                SimilarityMatch(
                    template_hash=str(metadata.get("template_hash") or ""),
                    threat_type=str(metadata.get("threat_type") or ""),
                    score=float(item["score"]),
                    template_text=str(metadata.get("template_text") or ""),
                    source=str(metadata.get("source") or "pattern-memory"),
                    support_count=max(int(metadata.get("sample_count") or 1), 1),
                    analyst_support=max(int(metadata.get("analyst_support") or 0), 0),
                    decision=str(metadata.get("decision") or "unknown"),
                    safe_support=max(int(metadata.get("safe_support") or 0), 0),
                    not_log_support=max(int(metadata.get("not_log_support") or 0), 0),
                    confidence_prior=float(metadata.get("confidence_prior") or 0.0),
                    exact_pattern=str(metadata.get("exact_pattern") or ""),
                )
            )
        return matches

    def get(self, template_hash: str) -> Optional[Dict[str, Any]]:
        return self.collection.get(template_hash)

    def update_metadata(self, template_hash: str, patch: Dict[str, Any]):
        self.collection.update_metadata(template_hash, patch)

    def count(self) -> int:
        return self.collection.count()

    def total_samples(self) -> int:
        return self.collection.total_samples()

    def clear(self):
        self.collection.clear()


class LogMemoryStore:
    def __init__(
        self,
        index_path: str = settings.reviewed_log_index_path,
        metadata_path: str = settings.reviewed_log_metadata_path,
    ):
        self.collection = _PersistentVectorCollection(index_path=index_path, metadata_path=metadata_path, key_field="memory_key")

    def add(self, memory_key: str, vector: List[float], metadata: Dict[str, Any]):
        self.collection.add(memory_key, vector, metadata, blend=False)

    def search(self, vector: List[float], k: int = 10, reviewed_only: Optional[bool] = None) -> List[MemoryHit]:
        def _filter(item: Dict[str, Any]) -> bool:
            if reviewed_only is None:
                return True
            return bool(item.get("reviewed")) is reviewed_only

        raw = self.collection.search_raw(vector, k=k, filter_fn=_filter)
        return [self._to_hit(item["metadata"], float(item["score"])) for item in raw]

    def get(self, memory_key: str) -> Optional[Dict[str, Any]]:
        return self.collection.get(memory_key)

    def find_by_event_id(self, event_id: int) -> Optional[Dict[str, Any]]:
        for item in self.collection.metadata:
            if int(item.get("event_id") or 0) == int(event_id):
                return item
        return None

    def find_latest_reviewed_by_signature(self, review_signature: Optional[str]) -> Optional[Dict[str, Any]]:
        signature = str(review_signature or "").strip()
        if not signature:
            return None
        candidates = [
            item
            for item in self.collection.metadata
            if bool(item.get("reviewed")) and str(item.get("review_signature") or "").strip() == signature
        ]
        if not candidates:
            return None
        return max(candidates, key=self._sort_key)

    def find_latest_reviewed_by_template(self, template_hash: Optional[str]) -> Optional[Dict[str, Any]]:
        value = str(template_hash or "").strip()
        if not value:
            return None
        candidates = [
            item
            for item in self.collection.metadata
            if bool(item.get("reviewed")) and str(item.get("template_hash") or "").strip() == value
        ]
        if not candidates:
            return None
        return max(candidates, key=self._sort_key)

    def update_metadata(self, memory_key: str, patch: Dict[str, Any]):
        self.collection.update_metadata(memory_key, patch)

    def count(self) -> int:
        return self.collection.count()

    def reviewed_count(self) -> int:
        return sum(1 for item in self.collection.metadata if bool(item.get("reviewed")))

    def clear(self):
        self.collection.clear()

    def _to_hit(self, item: Dict[str, Any], score: float) -> MemoryHit:
        return MemoryHit(
            memory_key=str(item.get("memory_key") or ""),
            score=score,
            analysis_state=str(item.get("analysis_state") or "non-threat"),
            threat_type=str(item.get("threat_type") or ""),
            threat_types=[str(value) for value in (item.get("threat_types") or []) if str(value).strip()],
            template_hash=str(item.get("template_hash") or ""),
            event_id=int(item.get("event_id") or 0),
            run_id=int(item.get("run_id") or 0),
            source_file=str(item.get("source_file") or ""),
            reviewed=bool(item.get("reviewed")),
            source=str(item.get("source") or "reviewed-log-memory"),
            explanation=str(item.get("explanation") or ""),
            severity=str(item.get("severity") or ""),
            exact_pattern=str(item.get("exact_pattern") or ""),
            review_signature=str(item.get("review_signature") or ""),
            normalized_log=item.get("normalized_log") if isinstance(item.get("normalized_log"), dict) else {},
            field_vectors=item.get("field_vectors") if isinstance(item.get("field_vectors"), dict) else {},
        )

    def _sort_key(self, item: Dict[str, Any]) -> tuple[str, int]:
        updated_at = str(item.get("updated_at") or "")
        event_id = int(item.get("event_id") or 0)
        return (updated_at, event_id)


class IncidentEpisodeStore:
    def __init__(
        self,
        index_path: str = settings.incident_episode_index_path,
        metadata_path: str = settings.incident_episode_metadata_path,
    ):
        self.collection = _PersistentVectorCollection(index_path=index_path, metadata_path=metadata_path, key_field="episode_key")

    def add(self, episode_key: str, vector: List[float], metadata: Dict[str, Any]):
        self.collection.add(episode_key, vector, metadata, blend=True)

    def get(self, episode_key: str) -> Optional[Dict[str, Any]]:
        return self.collection.get(episode_key)

    def update_metadata(self, episode_key: str, patch: Dict[str, Any]):
        self.collection.update_metadata(episode_key, patch)

    def search(self, vector: List[float], k: int = 6) -> List[EpisodeHit]:
        raw = self.collection.search_raw(vector, k=k)
        hits: List[EpisodeHit] = []
        for item in raw:
            metadata = item["metadata"]
            hits.append(
                EpisodeHit(
                    episode_key=str(metadata.get("episode_key") or ""),
                    score=float(item["score"]),
                    predominant_state=str(metadata.get("predominant_state") or "non-threat"),
                    threat_type=str(metadata.get("threat_type") or ""),
                    support_count=max(int(metadata.get("support_count") or metadata.get("sample_count") or 0), 0),
                    reviewed_count=max(int(metadata.get("reviewed_count") or 0), 0),
                    run_id=int(metadata.get("run_id") or 0),
                    source_file=str(metadata.get("source_file") or ""),
                    template_hash=str(metadata.get("template_hash") or ""),
                    service_name=str(metadata.get("service_name") or ""),
                    source_ip=str(metadata.get("source_ip") or ""),
                    related_event_ids=[int(value) for value in (metadata.get("related_event_ids") or []) if str(value).isdigit()],
                    exact_pattern=str(metadata.get("exact_pattern") or ""),
                )
            )
        return hits

    def count(self) -> int:
        return self.collection.count()

    def clear(self):
        self.collection.clear()
