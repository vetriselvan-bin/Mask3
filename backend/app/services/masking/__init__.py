"""Dynamic masking engine.

Phase 4B.1 (this package, so far): the **pure transformation layer**. ``MaskingEngine`` turns a single value into its
masked form according to a Phase 4A strategy (FULL_MASK, PARTIAL_MASK, EMAIL_MASK, HASH_MASK; CUSTOM_MASK is refused).
It does not query a database, parse or rewrite SQL, decide who may see what, expose an API, or log anything. The
policy definitions (names, parameters, validation) are the Phase 4A registry's, reused as they are.

Still to come in later phases, not here: SQL execution, query-time masking, span-level masking inside free text.
"""

from app.services.masking.engine import (
    MAX_INPUT_LENGTH,
    MaskingEngine,
    MaskingPlan,
    MaskResult,
    MaskStatus,
)
from app.services.masking.errors import (
    CustomMaskUnavailableError,
    InvalidMaskingConfigError,
    MaskingError,
    MaskingFailedError,
    MaskingKeyError,
    NotAMaskingDecisionError,
    UnsupportedStrategyError,
    UnsupportedValueError,
)
from app.services.masking.keys import (
    MIN_HMAC_SECRET_LENGTH,
    HmacKey,
    HmacKeyProvider,
    SettingsHmacKeyProvider,
    StaticHmacKeyProvider,
)

__all__ = [
    "MAX_INPUT_LENGTH",
    "MIN_HMAC_SECRET_LENGTH",
    "CustomMaskUnavailableError",
    "HmacKey",
    "HmacKeyProvider",
    "InvalidMaskingConfigError",
    "MaskResult",
    "MaskStatus",
    "MaskingEngine",
    "MaskingError",
    "MaskingFailedError",
    "MaskingKeyError",
    "MaskingPlan",
    "NotAMaskingDecisionError",
    "SettingsHmacKeyProvider",
    "StaticHmacKeyProvider",
    "UnsupportedStrategyError",
    "UnsupportedValueError",
]
