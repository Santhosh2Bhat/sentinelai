from functools import cached_property
from typing import Any

from sentinelai.records import InputError


MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"
MODEL_REVISION = "c9745ed1d9f207416be6d2e6f8de32d1f16199bf"
_MAX_TOKENS = 256
_BATCH_SIZE = 16


class MiniLMEmbedder:
    """Encode short text with the pinned MiniLM checkpoint in the local cache."""

    model_name = MODEL_NAME
    revision = MODEL_REVISION

    @cached_property
    def _runtime(self) -> tuple[Any, Any, Any]:
        try:
            import torch
            from huggingface_hub import snapshot_download
            from transformers import AutoModel, AutoTokenizer
        except ImportError:
            raise InputError("Install the optional dependencies from requirements-embeddings.txt.") from None

        cache_options = {
            "local_files_only": True,
            "trust_remote_code": False,
            "token": False,
        }
        try:
            model_dir = snapshot_download(
                MODEL_NAME, revision=MODEL_REVISION, local_files_only=True, token=False,
            )
            tokenizer = AutoTokenizer.from_pretrained(model_dir, **cache_options)
            model = AutoModel.from_pretrained(model_dir, use_safetensors=True, **cache_options)
        except OSError:
            raise InputError(
                "The pinned MiniLM model or tokenizer is missing from the local cache. "
                "Run HF_HUB_DISABLE_IMPLICIT_TOKEN=1 "
                f"hf download {MODEL_NAME} config.json tokenizer.json tokenizer_config.json "
                f"special_tokens_map.json vocab.txt model.safetensors --revision {MODEL_REVISION}."
            ) from None
        model.to("cpu").eval()
        return torch, tokenizer, model

    def encode(self, texts: tuple[str, ...]) -> tuple[tuple[float, ...], ...]:
        if not texts:
            return ()

        torch, tokenizer, model = self._runtime
        vectors: list[tuple[float, ...]] = []
        with torch.inference_mode():
            for start in range(0, len(texts), _BATCH_SIZE):
                inputs = tokenizer(
                    list(texts[start:start + _BATCH_SIZE]),
                    padding=True,
                    truncation=True,
                    max_length=_MAX_TOKENS,
                    return_tensors="pt",
                ).to("cpu")
                embeddings = model(**inputs).last_hidden_state
                mask = inputs["attention_mask"].unsqueeze(-1).to(embeddings.dtype)
                pooled = (embeddings * mask).sum(dim=1) / mask.sum(dim=1).clamp_min(1)
                normalized = torch.nn.functional.normalize(pooled, p=2, dim=1)
                if not torch.isfinite(normalized).all().item():
                    raise InputError("The cached MiniLM model returned invalid embeddings.")
                vectors.extend(tuple(vector) for vector in normalized.tolist())
        return tuple(vectors)
