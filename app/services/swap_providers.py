# SPDX-License-Identifier: MIT
"""Swap providers for the wallet's own swaps.

The providers come from the one registry the wallet and Anonymize share
(:func:`app.services.anonymize.operators.load_registry_state`): the signed
``operators.json``, or ``SWAP_PROVIDERS_OVERRIDE`` when set. All of them run
the Boltz backend (API v2), so :class:`BoltzSwapService` talks to each the
same way.

* New swaps go to the providers enabled for new swaps that support the
  direction, in registry order (failover, see
  ``BoltzSwapService.create_reverse_swap``). When the signed registry does
  not verify and no override is set, there are none: the wallet makes no
  new swaps.
* An existing swap always goes to the provider recorded on its row
  (``boltz_swaps.provider_id`` / ``provider_base_url``), whatever the
  registry says now. :func:`endpoint_for_swap` resolves that, and works
  with no registry at all.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Optional
from urllib.parse import urlsplit

from app.core.config import settings
from app.services.anonymize.operators import OperatorEntry, RegistryState, load_registry_state

if TYPE_CHECKING:
    from app.models.boltz_swap import BoltzSwap

logger = logging.getLogger(__name__)

# Provider recorded on swap rows made before providers were recorded
# (migration 055 backfills them with it).
LEGACY_PROVIDER_ID = "boltz-canonical"

# URLs of providers that have been in a registry, so a swap row whose
# provider has since left the registry still has a clearnet or onion
# alternative. The 0.4.x ones mirror the constants in migration 055.
KNOWN_PROVIDER_URLS: dict[str, tuple[str, Optional[str], str]] = {
    # id: (onion, clearnet, display name)
    "boltz-canonical": (
        "http://boltzzzbnus4m7mta3cxmflnps4fp7dueu2tgurstbvrbt6xswzcocyd.onion/api/v2",
        "https://api.boltz.exchange/v2",
        "Boltz",
    ),
    "satsrouting": (
        "http://w2mqd2fcbgiop7oyxoes2ozmdnvgon22oipj7vzh2rquepf7cxauauad.onion/v2",
        "https://satsrouting.exchange/v2",
        "SATS Routing",
    ),
    "middleway": (
        "http://middlwayksj5gak7pgaag32kcslzkjrpois57qtquiydpaqpy5fhzhqd.onion/v2",
        "https://api.middle-way.space/v2",
        "Middle Way",
    ),
    "eldamar": (
        "http://mnyazp2duhs3jewqzw7g6vv44g73ijiujdmk5z6js72fn3epybup2yqd.onion/v2",
        "https://boltz-api.eldamar.icu/v2",
        "Eldamar",
    ),
}


@dataclass(frozen=True)
class ProviderEndpoint:
    """Where one call to a provider goes.

    ``base_url`` is the API root (ends in ``/v2``). ``clearnet_url`` is the
    provider's clearnet root, used only for the optional clearnet fallback
    (``BOLTZ_FALLBACK_CLEARNET``) and when the wallet has no Tor proxy for
    an onion ``base_url``.
    """

    provider_id: str
    display_name: str
    base_url: str
    clearnet_url: Optional[str] = None


def _is_onion(url: str) -> bool:
    try:
        host = urlsplit(url if "://" in url else "http://" + url).hostname or ""
    except ValueError:
        return False
    return host.lower().endswith(".onion")


def wallet_uses_tor() -> bool:
    """Whether the wallet's swap traffic goes through its Tor proxy."""
    return bool(settings.boltz_use_tor and settings.lnd_tor_proxy)


def endpoint_for_new_swap(entry: OperatorEntry) -> Optional[ProviderEndpoint]:
    """The endpoint the wallet uses to make a new swap at ``entry``.

    Through Tor: the onion (the clearnet URL, over Tor, for an override
    entry that has no onion). Without Tor: the clearnet URL, or nothing
    when the provider has none (an onion cannot be reached without Tor).
    """
    clearnet = (entry.clearnet_fallback or "").strip() or None
    onion = (entry.onion or "").strip() or None
    if wallet_uses_tor() and onion:
        base = onion
    elif clearnet:
        base = clearnet
    else:
        return None
    return ProviderEndpoint(
        provider_id=entry.operator_id,
        display_name=entry.name,
        base_url=base.rstrip("/"),
        clearnet_url=clearnet.rstrip("/") if clearnet else None,
    )


def providers_for_new_swaps(direction: str, state: Optional[RegistryState] = None) -> list[OperatorEntry]:
    """Providers the wallet may make a new ``direction`` swap with, in order.

    Empty when the registry is not trusted (signature failed and no
    override): the wallet then makes no new swaps.
    """
    st = state if state is not None else load_registry_state()
    if not st.verified:
        return []
    return st.enabled(direction)


def new_swap_endpoints(direction: str) -> list[ProviderEndpoint]:
    """Endpoints for :func:`providers_for_new_swaps`, skipping providers
    this wallet cannot reach (onion only, no Tor)."""
    out: list[ProviderEndpoint] = []
    for entry in providers_for_new_swaps(direction):
        endpoint = endpoint_for_new_swap(entry)
        if endpoint is not None:
            out.append(endpoint)
    return out


def why_no_providers(direction: str = "reverse") -> str:
    """A user-facing reason why no provider is available for new swaps."""
    st = load_registry_state()
    if st.source == "unverified":
        return (
            "No swap service is available for new swaps: the provider list did not pass its "
            "signature check. Existing swaps are not affected."
        )
    if st.source == "invalid":
        return f"No swap service is available for new swaps: the provider list could not be read ({st.error})."
    if not st.new_swaps_allowed:
        return (
            f"No swap service is available for new swaps on {settings.bitcoin_network}: the built-in "
            "providers are mainnet services. Set SWAP_PROVIDERS_OVERRIDE to a provider for this network."
        )
    if not st.enabled(direction):
        return "No swap service is enabled for new swaps."
    return "No swap service can be reached without Tor; enable Tor for swaps (BOLTZ_USE_TOR with LND_TOR_PROXY)."


def _registry_entry(provider_id: str) -> Optional[OperatorEntry]:
    """The registry entry for ``provider_id``, or ``None``. Never raises:
    calls on existing swaps must not fail because of the registry."""
    try:
        return load_registry_state().by_id(provider_id)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Swap provider registry lookup for %s failed: %s", provider_id, exc)
        return None


def provider_display_name(provider_id: Optional[str]) -> str:
    """Display name for a provider id, from the registry, else the known
    list, else the id itself."""
    if not provider_id:
        return ""
    entry = _registry_entry(provider_id)
    if entry is not None:
        return entry.name
    known = KNOWN_PROVIDER_URLS.get(provider_id)
    if known is not None:
        return known[2]
    return provider_id


def _clearnet_for(provider_id: str) -> Optional[str]:
    entry = _registry_entry(provider_id)
    if entry is not None and entry.clearnet_fallback:
        return entry.clearnet_fallback.strip().rstrip("/") or None
    known = KNOWN_PROVIDER_URLS.get(provider_id)
    return known[1] if known is not None else None


def _onion_for(provider_id: str) -> Optional[str]:
    entry = _registry_entry(provider_id)
    if entry is not None and entry.onion:
        return entry.onion.strip().rstrip("/") or None
    known = KNOWN_PROVIDER_URLS.get(provider_id)
    return known[0] if known is not None else None


def endpoint_for_swap(swap: "BoltzSwap") -> Optional[ProviderEndpoint]:
    """The endpoint for every call on an existing swap: the provider and URL
    recorded on its row.

    The registry is consulted only for a different transport to the same
    provider (its clearnet URL when the row holds an onion and the wallet
    has no Tor proxy, and the clearnet fallback). ``None`` when the row
    records no URL and the provider is unknown.
    """
    raw_id = getattr(swap, "provider_id", None)
    raw_base = getattr(swap, "provider_base_url", None)
    provider_id = (raw_id if isinstance(raw_id, str) and raw_id.strip() else LEGACY_PROVIDER_ID).strip()
    base = (raw_base if isinstance(raw_base, str) else "").strip().rstrip("/")
    if not base:
        base = (_onion_for(provider_id) if wallet_uses_tor() else _clearnet_for(provider_id)) or ""
        if not base:
            base = _onion_for(provider_id) or ""
    if not base:
        return None
    clearnet = base if not _is_onion(base) else _clearnet_for(provider_id)
    if _is_onion(base) and not wallet_uses_tor() and clearnet:
        base = clearnet
    try:
        display_name = provider_display_name(provider_id) or provider_id
    except Exception:  # noqa: BLE001
        display_name = provider_id
    return ProviderEndpoint(
        provider_id=provider_id,
        display_name=display_name,
        base_url=base,
        clearnet_url=clearnet,
    )


def log_registry_state_at_startup() -> None:
    """One log line saying where the swap providers come from."""
    st = load_registry_state()
    ids = ", ".join(f"{e.operator_id}{'' if e.enabled_for_new_swaps else ' (disabled)'}" for e in st.entries)
    if st.source == "override":
        logger.warning(
            "SWAP_PROVIDERS_OVERRIDE is set: using its %d provider(s) instead of the signed registry: %s",
            len(st.entries),
            ids,
        )
    elif st.source == "signed":
        logger.info("Swap providers from the signed registry: %s", ids)
    elif st.source == "unverified":
        logger.error(
            "The swap provider registry did not verify (%s). The wallet makes no new swaps "
            "and Anonymize stays off; existing swaps still go to their own provider. "
            "Set SWAP_PROVIDERS_OVERRIDE to choose providers yourself.",
            st.error,
        )
    elif st.source == "invalid":
        logger.error("The swap provider list could not be read (%s); the wallet makes no new swaps.", st.error)
    else:
        logger.warning("The swap provider registry is empty; the wallet makes no new swaps.")


__all__ = [
    "KNOWN_PROVIDER_URLS",
    "LEGACY_PROVIDER_ID",
    "ProviderEndpoint",
    "endpoint_for_new_swap",
    "endpoint_for_swap",
    "log_registry_state_at_startup",
    "new_swap_endpoints",
    "provider_display_name",
    "providers_for_new_swaps",
    "wallet_uses_tor",
    "why_no_providers",
]
