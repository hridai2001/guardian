"""
GUARDIAN -- optional SecureBERT relevance scorer (Pillar 2).

  1. SecureBERT (Aghaei et al., 2022) embeds the stack profile and EVERY stored advisory (up to MAX_ADVISORIES),
     in batches, and cosine similarity scores each one. Version 13 and earlier embedded only a 60-item TF-IDF
     shortlist, so an advisory that applied to the stack but shared few words with it never reached SecureBERT
     (in the version 13 live run, 210 of 270 advisories, including 152 of 171 CISA KEV entries, were never scored).
     Mean-pooled embeddings from a model like SecureBERT all point in roughly the same direction (they are
     "anisotropic"), so raw cosines bunch together: in the version 14 live run every one of 271 advisories scored
     between 0.81 and 0.96, and after rescaling unrelated products (Prowler, Spinnaker, a Dyson MQTT server) came
     out as the most similar. From version 15 the embeddings are CENTRED before the cosine is taken: the mean
     advisory vector of this run is subtracted from every advisory and from the stack profile, which removes the
     shared direction and leaves what distinguishes one advisory from another (Mu and Viswanath, 2018; Ethayarajh,
     2019). The centred cosine is the text similarity; the raw cosine is kept as similarity_raw for comparison.
     Centring alone did not fix the ranking. The version 15 run showed SecureBERT was mostly measuring the KIND of
     text: NVD descriptions averaged 0.22 against -0.14 for CISA KEV entries, within NVD the score correlated 0.90
     with description length, and advisories about AWS and GCP products scored lower than third-party ones. So from
     version 16 three more things change:
       a. each advisory is compared with each failing control SEPARATELY (threat_intel.profile_parts) and keeps its
          best match, which is recorded, instead of being compared with one long concatenated profile;
       b. each advisory is embedded as a short summary of about the same length for every advisory (title plus first
          sentence, threat_intel.advisory_summary), so length stops mattering;
       c. the best-match similarity is z-scored within its own feed (threat_intel.normalise_within_feeds), so one
          feed's writing style cannot lift or sink all of its advisories; the z-scores are rescaled to 0-1.
     threat_intel.length_bias() reports the remaining correlation with length, so a run shows whether this worked.
     Version 18 adds a variant as a fourth engine in the probe check only (variant="csls"; the default ranking is not
     changed by it): each side is centred on its OWN mean, and the cosine gets the CSLS hub correction (Lample et al.,
     2018), so an advisory or control that is close to everything no longer wins by being a hub:
     CSLS(a, c) = 2 cos(a, c) - r(a) - r(c), r = the mean cosine to its k nearest neighbours on the other side.
  2. threat_intel.prioritise() then combines that text score with applicability (see threat_intel.py).

Requires PyTorch and transformers, installed with:  ./install.sh --securebert
The first use downloads about 500 MB from Hugging Face (free, no API key). Embeddings are cached
in memory, so later runs are quick; the first scoring of about 300 advisories takes roughly a minute on a laptop CPU.
"""

import hashlib
import importlib.util
import os
import re
from typing import List, Dict, Tuple

import numpy as np

from modules.threat_intel import ScoredAdvisory, score_advisories as tfidf_score

MODEL_NAME = "ehsanaghaei/SecureBERT"
# Reproducibility: pinned to the commit hash of the weights on Hugging Face Hub, read from the model repo's
# API (https://huggingface.co/api/models/ehsanaghaei/SecureBERT, field "sha") on 2026-10-14. That API call
# does not need the weights themselves, so it worked even though this build environment could not download
# the ~500 MB of weights to verify the pin by actually loading them -- do that once on a machine with normal
# internet access (see is_pinned()/loaded_commit() below) before relying on results from this pin.
# A newer commit can still be used deliberately: export GUARDIAN_SECUREBERT_REVISION=<40-hex-char hash>,
# taken from https://huggingface.co/ehsanaghaei/SecureBERT/commits/main or
#   cat ~/.cache/huggingface/hub/models--ehsanaghaei--SecureBERT/refs/main
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_PINNED_REVISION = "3a47918dd874e5c769efd152b51c5756a953fb67"  # ehsanaghaei/SecureBERT @ main, 2025-11-01
_env_rev = os.environ.get("GUARDIAN_SECUREBERT_REVISION", "").strip().lower()
MODEL_REVISION = _env_rev if _COMMIT.match(_env_rev) else _PINNED_REVISION
MAX_ADVISORIES = 1000          # safety cap; every stored advisory is scored up to this many
BATCH = 16
CSLS_K = 10                    # neighbours for the hub correction, the value used by Lample et al. (capped at the side size)

_tok = _model = None
_cache: Dict[str, np.ndarray] = {}


def is_pinned() -> bool:
    return bool(_COMMIT.match(MODEL_REVISION))


def loaded_commit():
    """Commit hash of the weights actually in memory (None before the model is loaded)."""
    h = getattr(getattr(_model, "config", None), "_commit_hash", None)
    return h if isinstance(h, str) and _COMMIT.match(h) else None


def engine_tag(variant: str = "centred") -> str:
    """Written into every export, so a result states exactly which weights produced it."""
    name = "securebert" if variant == "centred" else f"securebert-{variant}"
    if is_pinned():
        return f"{name}@{MODEL_REVISION}"
    h = loaded_commit()
    return f"{name}@main(unpinned,loaded={h if h else 'unknown'})"


def available() -> Tuple[bool, str]:
    if importlib.util.find_spec("torch") and importlib.util.find_spec("transformers"):
        return True, ""
    return False, "PyTorch and transformers are not installed. Run ./install.sh --securebert (see README)."


def _load():
    global _tok, _model
    if _model is None:
        try:
            from transformers import RobertaTokenizerFast, RobertaModel
            _tok = RobertaTokenizerFast.from_pretrained(MODEL_NAME, revision=MODEL_REVISION)
            _model = RobertaModel.from_pretrained(MODEL_NAME, revision=MODEL_REVISION).eval()
        except Exception as exc:
            raise RuntimeError(f"Could not load SecureBERT ({type(exc).__name__}). Check your internet "
                               f"connection and free disk space (about 1 GB), then try again.") from exc
    return _tok, _model


def _embed(text: str) -> np.ndarray:
    key = hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()
    if key not in _cache:
        import torch
        tok, model = _load()
        inputs = tok(text, return_tensors="pt", truncation=True, max_length=256)
        with torch.no_grad():
            _cache[key] = model(**inputs).last_hidden_state.mean(dim=1).squeeze().numpy()
    return _cache[key]


def _embed_many(texts: List[str]) -> List[np.ndarray]:
    """Embeds texts in batches (mean of the token vectors, ignoring padding), using and filling the cache.
    The masked mean gives the same vector as _embed() on a single text, so batching does not change scores."""
    keys = [hashlib.sha256(t.encode("utf-8", "ignore")).hexdigest() for t in texts]
    todo = [(k, t) for k, t in dict(zip(keys, texts)).items() if k not in _cache]
    if todo:
        import torch
        tok, model = _load()
        for i in range(0, len(todo), BATCH):
            chunk = todo[i:i + BATCH]
            inputs = tok([t for _, t in chunk], return_tensors="pt", truncation=True, max_length=256, padding=True)
            with torch.no_grad():
                hidden = model(**inputs).last_hidden_state
            mask = inputs["attention_mask"].unsqueeze(-1).to(hidden.dtype)
            vecs = (hidden * mask).sum(dim=1) / mask.sum(dim=1).clamp(min=1)
            for (k, _), v in zip(chunk, vecs):
                _cache[k] = v.numpy()
    return [_cache[k] for k in keys]


def centred_cosines(vecs: List[np.ndarray], profile: np.ndarray) -> List[float]:
    """Cosine between each advisory and the profile after subtracting the mean advisory vector from both.
    With a single advisory there is nothing to centre against, so the raw cosine is returned."""
    if len(vecs) < 2:
        return [_cos(v, profile) for v in vecs]
    mean = np.mean(np.stack(vecs), axis=0)
    p = profile - mean
    return [_cos(v - mean, p) for v in vecs]


def _cos(a: np.ndarray, b: np.ndarray) -> float:
    return float(a @ b / (np.linalg.norm(a) * np.linalg.norm(b) + 1e-12))


def score_advisories(profile: str, advisories: List[Dict], top_k_terms: int = 4, stack: dict = None,
                     parts: List[str] = None, variant: str = "centred") -> List[ScoredAdvisory]:
    """Text similarity from SecureBERT for every advisory (see the module docstring, steps a-c).
    similarity = best centred cosine against any failing control; similarity_raw = the uncentred cosine of that same
    pair; text_score = relevance = the within-feed z-score rescaled to 0-1. extra["matched_finding"] names the failing
    control the advisory matched best. parts defaults to the whole profile as one statement. The TF-IDF pass only
    supplies the rationale terms and the ordering used when more than MAX_ADVISORIES are stored. Advisories with too
    little text keep no text score. variant="csls" uses best_matches_csls() instead of best_matches()."""
    from modules.threat_intel import advisory_summary, normalise_within_feeds, prioritise
    if not advisories or not profile.strip():
        return []
    first = tfidf_score(profile, advisories, top_k_terms)
    if stack is not None:
        first = prioritise(first, advisories, stack)
    thin = [s for s in first if s.text_score is None]
    shortlist = [s for s in first if s.text_score is not None][:MAX_ADVISORIES]
    if not shortlist:
        return thin
    by_id = {a["advisory_id"]: a for a in advisories}
    statements = [p_ for p_ in (parts or [profile]) if p_.strip()] or [profile]
    adv_vecs = _embed_many([advisory_summary(by_id[s.advisory_id]) for s in shortlist])
    part_vecs = _embed_many(statements)
    flags = VARIANTS[variant]
    best = best_matches(adv_vecs, part_vecs) if flags is None else best_matches_variant(adv_vecs, part_vecs, *flags)
    z = normalise_within_feeds([b[0] for b in best], [s.source for s in shortlist])
    lo, hi = min(z), max(z)
    for s, (sim, raw, k), zi in zip(shortlist, best, z):
        s.similarity = round(sim, 4)
        s.similarity_raw = round(raw, 4)
        s.text_score = round((zi - lo) / (hi - lo), 4) if hi > lo else 0.0
        s.relevance = round(s.text_score, 2)
        s.extra["matched_finding"] = statements[k]
    return sorted(shortlist + thin, key=lambda s: s.relevance, reverse=True)


def best_matches(adv_vecs: List[np.ndarray], part_vecs: List[np.ndarray]):
    """For each advisory: (best centred cosine over the profile statements, the uncentred cosine of that same pair,
    index of that statement). Both sides are centred on the mean ADVISORY vector, the shared direction to remove."""
    if len(adv_vecs) >= 2:
        mean = np.mean(np.stack(adv_vecs), axis=0)
    else:
        mean = np.zeros_like(adv_vecs[0]) if adv_vecs else None
    parts_c = [p - mean for p in part_vecs]
    out = []
    for v in adv_vecs:
        vc = v - mean
        sims = [_cos(vc, pc) for pc in parts_c]
        k = int(np.argmax(sims))
        out.append((sims[k], _cos(v, part_vecs[k]), k))
    return out


def _unit(m: np.ndarray) -> np.ndarray:
    return m / np.maximum(np.linalg.norm(m, axis=1, keepdims=True), 1e-12)


def best_matches_variant(adv_vecs: List[np.ndarray], part_vecs: List[np.ndarray], own_centre: bool = True,
                        csls: bool = True, k: int = CSLS_K):
    """For each advisory: (best score, uncentred cosine of that same pair, index of that statement).
    own_centre: each side centred on its OWN mean (else both on the advisory mean, as best_matches() does).
    csls: CSLS(a, c) = 2 cos(a, c) - r(a) - r(c), r = mean cosine to its k nearest neighbours on the other side (else the
    plain cosine). With a single vector on a side it is not centred. Version 18 uses (own_centre, csls) as the variant engine
    and the other two combinations only to see which part changes the result."""
    adv, par = np.stack(adv_vecs), np.stack(part_vecs)
    adv_mean = adv.mean(axis=0) if len(adv) > 1 else np.zeros(adv.shape[1])
    par_mean = (par.mean(axis=0) if len(par) > 1 else np.zeros(par.shape[1])) if own_centre else adv_mean
    a, p = _unit(adv - adv_mean), _unit(par - par_mean)
    sim = a @ p.T
    if csls:
        ka, kp = min(k, sim.shape[1]), min(k, sim.shape[0])
        r_adv = np.sort(sim, axis=1)[:, -ka:].mean(axis=1)
        r_par = np.sort(sim, axis=0)[-kp:, :].mean(axis=0)
        sim = 2 * sim - r_adv[:, None] - r_par[None, :]
    best = sim.argmax(axis=1)
    return [(float(sim[i, j]), _cos(adv_vecs[i], part_vecs[j]), int(j)) for i, j in enumerate(best)]


def best_matches_csls(adv_vecs: List[np.ndarray], part_vecs: List[np.ndarray], k: int = CSLS_K):
    """The version 18 variant: each side centred on its own mean, plus CSLS (see the module docstring)."""
    return best_matches_variant(adv_vecs, part_vecs, own_centre=True, csls=True, k=k)


VARIANTS = {"centred": None, "csls": (True, True), "sepcentre": (True, False), "csls-sharedcentre": (False, True)}
