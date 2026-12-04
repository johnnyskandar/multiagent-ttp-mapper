"""Provider factory. This is the ONLY module allowed to import a provider package.

Chat model: selected by LLM_PROVIDER (currently "groq").
Embeddings: always a local sentence-transformers model (no API key), never Groq.
Provider imports are done inside the functions so importing this module is cheap
and does not require any API key.
"""

import re
from collections.abc import Callable

from langchain_core.embeddings import Embeddings
from langchain_core.language_models.chat_models import BaseChatModel

from attack_mapper import config

SUPPORTED_PROVIDERS = ("groq",)


class ConfigError(RuntimeError):
    """Raised when a required environment variable is missing or invalid."""


HIDE_REASONING_OPTIONS = ("include_reasoning", "reasoning_format")
TRANSIENT_STATUS_CODES = frozenset({408, 409, 429, 500, 502, 503, 504})


def get_llm(
    temperature: float = 0.0,
    *,
    model: str | None = None,
    reasoning_effort: str | None = None,
    hide_reasoning: str | None = None,
) -> BaseChatModel:
    """Return the chat model for the configured provider.

    The keyword arguments override config (used by scripts/smoke_test_models.py).
    The client does no retries of its own (max_retries=0): agents/common.with_backoff is
    the single retry layer, so attempts do not multiply.
    """
    provider = config.LLM_PROVIDER
    model = model or config.LLM_MODEL
    if not model:
        raise ConfigError("LLM_MODEL is not set. Add it to your .env (see .env.example).")
    if _cache_state is None:
        enable_llm_cache()

    if provider == "groq":
        import os

        if not os.getenv("GROQ_API_KEY"):
            raise ConfigError("GROQ_API_KEY is not set. Add it to your .env (see .env.example).")
        from langchain_groq import ChatGroq

        kwargs: dict = {}
        if model.startswith("openai/gpt-oss"):
            kwargs["reasoning_effort"] = reasoning_effort or config.LLM_REASONING_EFFORT
            hide = hide_reasoning or config.LLM_HIDE_REASONING
            if hide not in HIDE_REASONING_OPTIONS:
                raise ConfigError(f"hide_reasoning must be one of {HIDE_REASONING_OPTIONS}")
            if hide == "reasoning_format":
                kwargs["reasoning_format"] = "hidden"
            else:  # not a ChatGroq field, passed through to the API request
                kwargs["model_kwargs"] = {"include_reasoning": False}
        return ChatGroq(model=model, temperature=temperature, max_retries=0, **kwargs)

    raise ConfigError(
        f"Unsupported LLM_PROVIDER={provider!r}. Supported: {', '.join(SUPPORTED_PROVIDERS)}."
    )


def is_transient_error(exc: BaseException) -> bool:
    """True for errors worth retrying: rate limits (429), timeouts, connection and 5xx errors."""
    try:
        import groq

        if isinstance(
            exc,
            (groq.RateLimitError, groq.APITimeoutError, groq.APIConnectionError, groq.InternalServerError),
        ):
            return True
    except ImportError:  # provider package missing, fall back to the status code
        pass
    return getattr(exc, "status_code", None) in TRANSIENT_STATUS_CODES


def is_provider_error(exc: BaseException) -> bool:
    """True for errors raised by the provider API (any groq.APIError, for example a 400
    tool_use_failed), or by anything carrying an integer HTTP status_code."""
    try:
        import groq

        if isinstance(exc, groq.APIError):
            return True
    except ImportError:  # provider package missing, fall back to the status code
        pass
    return isinstance(getattr(exc, "status_code", None), int)


# None = not configured yet, "on" = SQLite cache active, "off" = disabled on purpose
_cache_state: str | None = None


def enable_llm_cache() -> bool:
    """Turn on LangChain's SQLite LLM cache in llm_cache/ when LLM_CACHE=1. Returns True if on.

    The cache key is the prompt plus the model settings (tools and response format
    included), so a changed prompt or schema is a cache miss, never a stale hit.
    """
    global _cache_state
    from langchain_core.globals import set_llm_cache

    if not config.LLM_CACHE:
        set_llm_cache(None)
        _cache_state = "off"
        return False
    import warnings

    with warnings.catch_warnings():  # langchain-community warns on import that it is being sunset
        warnings.simplefilter("ignore", DeprecationWarning)
        from langchain_community.cache import SQLiteCache

    config.LLM_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    set_llm_cache(_normalized_cache_class(SQLiteCache)(database_path=str(config.LLM_CACHE_PATH)))
    _cache_state = "on"
    return True


# On a cache hit langchain-core adds "total_cost": 0 to the cached AIMessage's usage_metadata.
# That message is part of the next tool-loop prompt, so without this the next step's cache key
# never matches the one stored by the original live run.
_CACHE_HIT_COST = re.compile(r', "total_cost": 0(?=\})')


def cache_key_prompt(prompt: str) -> str:
    """The prompt string with the cache-hit cost marker removed, used as the cache key."""
    return _CACHE_HIT_COST.sub("", prompt)


def _normalized_cache_class(base: type) -> type:
    class NormalizedCache(base):
        """LLM cache keyed on cache_key_prompt(prompt), so replays match the original run."""

        def lookup(self, prompt: str, llm_string: str):
            return super().lookup(cache_key_prompt(prompt), llm_string)

        def update(self, prompt: str, llm_string: str, return_val) -> None:
            super().update(cache_key_prompt(prompt), llm_string, return_val)

    return NormalizedCache


def disable_llm_cache() -> None:
    """Turn the LLM cache off for this process (the smoke test needs real calls every trial)."""
    global _cache_state
    from langchain_core.globals import set_llm_cache

    set_llm_cache(None)
    _cache_state = "off"


_EMBEDDINGS: Embeddings | None = None


def get_embeddings() -> Embeddings:
    """Return the local sentence-transformers embedding model (cached, loaded once)."""
    global _EMBEDDINGS
    if _EMBEDDINGS is None:
        from langchain_huggingface import HuggingFaceEmbeddings

        # query_encode_kwargs replaces encode_kwargs for queries, so normalization is repeated.
        query_kwargs: dict = {"normalize_embeddings": True}
        if config.EMBEDDING_QUERY_PROMPT:
            query_kwargs["prompt"] = config.EMBEDDING_QUERY_PROMPT
        _EMBEDDINGS = HuggingFaceEmbeddings(
            model_name=config.EMBEDDING_MODEL,
            model_kwargs={"device": config.EMBEDDING_DEVICE},
            encode_kwargs={"normalize_embeddings": True},
            query_encode_kwargs=query_kwargs,
        )
    return _EMBEDDINGS


def get_embedding_token_counter() -> tuple[Callable[[str], int], int]:
    """Return (count_tokens, max_tokens) for the embedding model's own tokenizer.

    Used by the index builder to keep every chunk under the model's input limit.
    """
    from transformers import AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(config.EMBEDDING_MODEL)

    def count_tokens(text: str) -> int:
        return len(tokenizer.encode(text, add_special_tokens=True))

    return count_tokens, int(tokenizer.model_max_length)
