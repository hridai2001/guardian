"""
GUARDIAN -- Pillar 2: advisory prioritisation.

Two signals are combined, and both are shown next to every advisory:

1. Text similarity (the NLP signal). The detected-stack profile is built from what the scans found (clouds,
   service domains, failing controls) and each advisory's text is compared with it: TF-IDF cosine similarity
   here, or SecureBERT embeddings in threat_intel_securebert.py. The interface is identical, so the swap
   changes the vectoriser only. The rationale terms are the words present in BOTH the advisory and the profile.

2. Applicability (the stack signal). Text similarity alone rewards advisories that merely use the same security
   vocabulary ("authentication", "credentials") whatever product they are about: in the version 12 live run the
   top five were Spinnaker, Himmelblau, Vasion Print, draw.io and Prowler, none of which the scanned accounts
   run. Applicability asks a narrower question -- is the advisory about something this stack actually contains?
   -- using the advisory's vendor and product and the services found in the Inventory:

       1.00  about a cloud service that the scanned inventory contains (e.g. Amazon S3, with buckets present)
       0.80  no single product named, but it names a service the inventory contains
       0.60  no single product named, but it names a cloud provider you use (most threat campaigns)
       0.40  about a product of a cloud provider you use, not seen in the inventory (an SDK, client, or a
             service the account does not run, such as Wickr or Dialogflow)
       0.35  general advisory that names no cloud you use
       0.20  about a third-party product that was not found in the scanned inventory
       0.15  about a cloud provider that is not connected

   Priority = 0.5 x text similarity + 0.5 x applicability, so neither signal can rank an advisory on its own.
   The weights are a design choice, stated here so they can be reported and varied. Version 14 lowered "a product
   of your provider that you do not run" from 0.60 to 0.40: in the version 13 live run that band filled 13 of the
   15 high-priority places with services the account does not use. It stays just above a general advisory,
   because a provider-side flaw can still matter (shared SDKs, the console), but below a campaign aimed at the
   cloud you use. These values should be revisited once expert ratings exist.

Too little text (version 18): some OTX pulses are a name and nothing else ("Midwest Malware"), so there is no text to
compare. Such an advisory gets no text score, is marked "too little text", is left out of the length check and of the
feed normalisation, and its priority rests on applicability alone, so it can never reach high priority.

ATT&CK techniques: OTX pulses carry their own. NVD and CISA KEV entries carry none, so one is inferred from the
advisory text with the keyword rules in TECHNIQUE_RULES (first match wins) and labelled "inferred".
"""

import re
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Tuple

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

CLOUD_TERMS = {
    "AWS": "AWS Amazon Web Services EC2 S3 IAM CloudTrail security group",
    "GCP": "Google Cloud Platform GCP Compute Engine Cloud Storage service account",
    "Azure": "Microsoft Azure Entra ID storage account network security group Key Vault subscription",
}
DOMAIN_TERMS = {
    "IAM": "identity access management credentials privilege escalation MFA access keys authentication",
    "Storage": "storage bucket object data exfiltration public access encryption ransomware",
    "Logging": "logging audit logs monitoring CloudTrail evasion",
    "Network": "network firewall ingress remote administration RDP SSH exposure",
}
TEXT_WEIGHT, STACK_WEIGHT = 0.5, 0.5
HIGH_PRIORITY = 0.6
# An advisory is labelled high priority only when it is also about something the stack contains or a cloud it uses
# (applicability 0.6 or more). The text score is rescaled so the best match in every run is 1.0, so without this
# floor 0.5 x 1.0 + 0.5 x 0.2 reached 0.6 for any third-party product: in the version 16 live run every
# high-priority advisory (Amazon Harmonix, AWS VPN Client for macOS, the AWS SDK for Ruby, the OpenBao AWS plugin)
# concerned something the lab does not run, while the one pulse about a service it does run scored 0.58.
# Version 19 raises this to 0.8, so the advisory must concern a SERVICE the scanned inventory contains (0.8 names one, 1.0 is
# about one). Merely naming a cloud you use (0.6) no longer qualifies: in the first v18 cycle all three high-priority
# advisories were threat campaigns that only named a cloud, one of them a Chilean phishing campaign that mentioned Azure.
HIGH_APPLICABILITY = 0.8
HIGH_APPLICABILITY_V18 = 0.6       # kept only to report the before/after counts


def is_high(s, min_applicability: float = None) -> bool:
    """High priority: priority of at least HIGH_PRIORITY AND applicability of at least HIGH_APPLICABILITY."""
    floor = HIGH_APPLICABILITY if min_applicability is None else min_applicability
    return s.relevance >= HIGH_PRIORITY and (s.applicability or 0) >= floor


def text_status(s) -> str:
    """'scored', or 'too little text' for an advisory that has no text score."""
    return s.extra.get("text_status", "scored")


@dataclass
class ScoredAdvisory:
    advisory_id: str
    title: str
    source: str
    mitre_technique: str
    relevance: float                 # the ranking score: text similarity from an engine, priority after prioritise()
    rationale_terms: List[str]
    url: str = ""
    published: str = ""
    similarity: float = 0.0          # the similarity the ranking uses (TF-IDF cosine, or SecureBERT's centred cosine)
    similarity_raw: Optional[float] = None   # SecureBERT's uncentred cosine, kept for comparison (TF-IDF: same)
    text_score: Optional[float] = 0.0   # similarity rescaled to 0-1 within this run; None when there is too little text
    applicability: Optional[float] = None
    applicability_reason: str = ""
    subject: str = ""                # the product the advisory is about, when one could be identified
    mitre_origin: str = "feed"
    extra: Dict = field(default_factory=dict)


DEMO_ADVISORIES = [
    {"advisory_id": "DEMO:1", "title": "Ransomware targeting publicly exposed S3 buckets", "source": "DEMO",
     "mitre_technique": "T1537", "url": "", "published": "",
     "text": "Actors enumerate public S3 buckets, exfiltrate backup data and encrypt objects before demanding ransom."},
    {"advisory_id": "DEMO:2", "title": "IAM privilege escalation via permissive policies", "source": "DEMO",
     "mitre_technique": "T1098", "url": "", "published": "",
     "text": "Overly permissive IAM policies with PassRole let a low privilege user assume higher privilege roles."},
    {"advisory_id": "DEMO:3", "title": "Brute force against exposed RDP and SSH", "source": "DEMO",
     "mitre_technique": "T1110", "url": "", "published": "",
     "text": "Internet exposed remote administration ports are scanned and attacked with credential stuffing."},
]


def build_stack_profile(findings: List[dict]) -> str:
    """Failing controls come first (the most specific signal), then the cloud and domain vocabulary."""
    parts = sorted({f["description"] for f in findings if f["status"] == "fail"})
    for domain in sorted({f["domain"] for f in findings}):
        parts.append(DOMAIN_TERMS.get(domain, domain))
    for cloud in sorted({f["cloud"] for f in findings}):
        parts.append(CLOUD_TERMS.get(cloud, cloud))
    return " ".join(parts)


def profile_parts(findings: List[dict]) -> List[str]:
    """The stack profile as separate statements, one per failing control ("AWS: Security group open to the internet on
    admin ports"), for engines that compare an advisory with each weakness on its own (SecureBERT from version 16).
    Comparing with one long concatenated profile rewarded long advisories rather than relevant ones. With no failing
    control, the clouds' own vocabulary is used so there is still something to compare with."""
    parts = sorted({f"{f['cloud']}: {f['description']}" for f in findings if f["status"] == "fail"})
    return parts or [CLOUD_TERMS.get(c, c) for c in sorted({f["cloud"] for f in findings})]


_SENTENCE_END = re.compile(r"(?<=[.!?])\s+")


def advisory_summary(adv: dict, max_words: int = 60) -> str:
    """Title plus the first sentence of the text that is not just the title again, cut to max_words. Every advisory is
    compared at about the same length, so a long NVD description no longer scores higher just for being long
    (version 15: within NVD, SecureBERT similarity correlated 0.90 with description length)."""
    title = (adv.get("title") or "").strip()
    body = (adv.get("text") or "").strip()
    if body.lower().startswith(title.lower()):
        body = body[len(title):].strip(" .:-")
    first = _SENTENCE_END.split(body, maxsplit=1)[0] if body else ""
    words = f"{title}. {first}".split()
    return " ".join(words[:max_words])


MIN_TEXT_WORDS = 8     # words beyond the title; fewer than this is a name, not a description


def too_little_text(adv: dict) -> bool:
    """True when an advisory says almost nothing beyond its title."""
    title = (adv.get("title") or "").strip()
    body = (adv.get("text") or "").strip()
    if body.lower().startswith(title.lower()):
        body = body[len(title):]
    return len(re.findall(r"[^\W\d_]{2,}", body)) < MIN_TEXT_WORDS


def split_by_text(advisories: List[Dict]) -> Tuple[List[Dict], List["ScoredAdvisory"]]:
    """(advisories with enough text to score, ScoredAdvisory rows with no text score for the rest)."""
    usable, thin = [], []
    for a in advisories:
        if not too_little_text(a):
            usable.append(a)
            continue
        s = ScoredAdvisory(a["advisory_id"], a["title"], a["source"], a["mitre_technique"], 0.0, [], a.get("url", ""),
                           a.get("published", ""), similarity=0.0, similarity_raw=None, text_score=None)
        s.extra["text_status"] = "too little text"
        thin.append(s)
    return usable, thin


POOLED_SOURCES = ("PROBE", "DEMO")    # scored against the real feeds, never normalised as a feed of their own


def normalise_within_feeds(values: List[float], sources: List[str], min_size: int = 5) -> List[float]:
    """z-scores each value against the other advisories from the same feed (CISA KEV, NVD, OTX), so a feed's writing
    style cannot lift or sink all of its advisories (version 15: NVD averaged 0.22 and CISA KEV -0.14). Feeds with
    fewer than min_size advisories, and probe or demo items, are scored against all real advisories instead."""
    allv = np.array(values, dtype=float)
    real = [i for i, src in enumerate(sources) if src not in POOLED_SOURCES]
    pooled = allv[real] if real else allv
    groups: Dict[str, List[int]] = {}
    for i, src in enumerate(sources):
        groups.setdefault(src, []).append(i)
    z = np.zeros(len(values))
    for src, idx in groups.items():
        ref = allv[idx] if (len(idx) >= min_size and src not in POOLED_SOURCES) else pooled
        mu, sd = float(np.mean(ref)), float(np.std(ref)) or 1.0
        for i in idx:
            z[i] = (allv[i] - mu) / sd
    return [float(v) for v in z]


def length_bias(scored: List["ScoredAdvisory"], advisories: List[Dict]) -> Dict[str, Optional[float]]:
    """Pearson r between each advisory's text score and the length of its text, per feed and overall: a check that
    the text signal is about topic, not length. None where a feed has fewer than 5 advisories."""
    text_of = {a["advisory_id"]: a.get("text", "") or "" for a in advisories}
    groups: Dict[str, List[tuple]] = {"all": []}
    for s in scored:
        if s.text_score is None:              # too little text: nothing to correlate
            continue
        pair = (len(text_of.get(s.advisory_id, "")), s.text_score)
        groups["all"].append(pair)
        groups.setdefault(s.source, []).append(pair)
    out = {}
    for name, pairs in groups.items():
        if len(pairs) < 5:
            out[name] = None
            continue
        x, y = np.array([p[0] for p in pairs], float), np.array([p[1] for p in pairs], float)
        out[name] = None if x.std() == 0 or y.std() == 0 else round(float(np.corrcoef(x, y)[0, 1]), 2)
    return out


def score_advisories(profile: str, advisories: List[Dict], top_k_terms: int = 4) -> List[ScoredAdvisory]:
    """TF-IDF text similarity only. relevance = raw cosine; text_score = cosine / best cosine in this run."""
    if not advisories or not profile.strip():
        return []
    advisories, thin = split_by_text(advisories)
    if not advisories:
        return thin
    vec = TfidfVectorizer(stop_words="english", sublinear_tf=True)
    matrix = vec.fit_transform([a["text"] for a in advisories] + [profile])
    stack, adv = matrix[-1], matrix[:-1]
    sims = cosine_similarity(adv, stack).flatten()
    names = vec.get_feature_names_out()
    stack_row = stack.toarray().flatten()
    best = float(sims.max()) if len(sims) and sims.max() > 0 else 1.0
    out = []
    for a, sim, row in zip(advisories, sims, adv):
        contrib = row.toarray().flatten() * stack_row
        idx = [i for i in np.argsort(contrib)[::-1][:top_k_terms] if contrib[i] > 0]
        out.append(ScoredAdvisory(a["advisory_id"], a["title"], a["source"], a["mitre_technique"],
                                  round(float(sim), 2), [names[i] for i in idx],
                                  a.get("url", ""), a.get("published", ""),
                                  similarity=round(float(sim), 4), similarity_raw=round(float(sim), 4),
                                  text_score=round(float(sim) / best, 4)))
    return sorted(out + thin, key=lambda s: s.relevance, reverse=True)


def score_advisories_matched(parts: List[str], advisories: List[Dict], top_k_terms: int = 4) -> List[ScoredAdvisory]:
    """TF-IDF run through exactly the pipeline SecureBERT uses (threat_intel_securebert.score_advisories): each
    advisory's short summary (advisory_summary) is compared with each failing-control statement (profile_parts)
    separately, keeps its best match (recorded in extra["matched_finding"]), and that best-match cosine is z-scored
    within its own feed (normalise_within_feeds) and rescaled to 0-1. Only the vectoriser differs from SecureBERT,
    so comparing the two separates the effect of the MODEL from the effect of the PIPELINE. Engine tag
    "tfidf-matched". It is a comparison engine for the probe check, not the default ranking: matching short
    summaries word for word against short statements also rewards single-word coincidences (in the version 16 data,
    "Nx Console" matched "console password" and an Apache Tomcat "missing encryption" CVE matched "EBS encryption")."""
    statements = [p_ for p_ in (parts or []) if p_.strip()]
    if not advisories or not statements:
        return []
    advisories, thin = split_by_text(advisories)
    if not advisories:
        return thin
    summaries = [advisory_summary(a) for a in advisories]
    vec = TfidfVectorizer(stop_words="english", sublinear_tf=True).fit(summaries + statements)
    adv_m, part_m = vec.transform(summaries), vec.transform(statements)
    sims = cosine_similarity(adv_m, part_m)
    best_k = sims.argmax(axis=1)
    best = sims[np.arange(len(advisories)), best_k]
    z = normalise_within_feeds([float(b) for b in best], [a["source"] for a in advisories])
    lo, hi = min(z), max(z)
    names = vec.get_feature_names_out()
    out = []
    for i, a in enumerate(advisories):
        contrib = adv_m[i].toarray().flatten() * part_m[best_k[i]].toarray().flatten()
        idx = [j for j in np.argsort(contrib)[::-1][:top_k_terms] if contrib[j] > 0]
        ts = round((z[i] - lo) / (hi - lo), 4) if hi > lo else 0.0
        s = ScoredAdvisory(a["advisory_id"], a["title"], a["source"], a["mitre_technique"], round(ts, 2),
                           [names[j] for j in idx], a.get("url", ""), a.get("published", ""),
                           similarity=round(float(best[i]), 4), similarity_raw=round(float(best[i]), 4), text_score=ts)
        s.extra["matched_finding"] = statements[best_k[i]]
        out.append(s)
    return sorted(out + thin, key=lambda s: s.relevance, reverse=True)


# ------------------------------------------------------------------ the stack: which clouds and services exist

# provider -> service name -> (regex over advisory text, how to tell from the inventory that it exists)
SERVICE_PATTERNS = {
    "AWS": {
        "IAM": (r"\biam\b|identity and access management", ("IAM users", "IAM roles")),
        "S3": (r"\bs3\b|simple storage service", ("S3 buckets",)),
        "EC2": (r"\bec2\b|elastic compute cloud", ("EC2 instances",)),
        "EBS": (r"\bebs\b|elastic block store", ("EBS volumes",)),
        "Lambda": (r"\blambda\b", ("Lambda functions",)),
        "CloudTrail": (r"cloudtrail", ("CloudTrail trails",)),
        "SNS": (r"\bsns\b|simple notification service", ("SNS topics",)),
        "SQS": (r"\bsqs\b|simple queue service", ("SQS queues",)),
        "DynamoDB": (r"dynamodb", ("DynamoDB tables",)),
        "KMS": (r"\bkms\b|key management service", ("KMS keys (customer managed)",)),
        "VPC": (r"\bvpc\b|virtual private cloud|security group", ("VPCs", "Security groups")),
    },
    "GCP": {
        "IAM": (r"\biam\b|service account", ("Service accounts", "IAM principals")),
        "Cloud Storage": (r"cloud storage|\bgcs\b", ("Cloud Storage buckets",)),
        "Compute Engine": (r"compute engine|\bgce\b", ("api:compute.googleapis.com",)),
        "BigQuery": (r"bigquery", ("api:bigquery.googleapis.com",)),
        "Cloud SQL": (r"cloud sql", ("api:sqladmin.googleapis.com",)),
        "GKE": (r"\bgke\b|kubernetes engine", ("api:container.googleapis.com",)),
        "Cloud Run": (r"cloud run", ("api:run.googleapis.com",)),
        "Cloud Functions": (r"cloud functions", ("api:cloudfunctions.googleapis.com",)),
        "Pub/Sub": (r"pub/?sub", ("api:pubsub.googleapis.com",)),
        "Cloud Logging": (r"cloud logging", ("api:logging.googleapis.com",)),
        "Cloud Monitoring": (r"cloud monitoring", ("api:monitoring.googleapis.com",)),
        "Dataform": (r"dataform", ("api:dataform.googleapis.com",)),
        "Dataplex": (r"dataplex", ("api:dataplex.googleapis.com",)),
    },
}
PROVIDER_PATTERNS = {
    "AWS": r"\baws\b|amazon web services|\bamazon\b",
    "GCP": r"google cloud|\bgcp\b|google kubernetes|\bgke\b|bigquery|compute engine|cloud run|cloud sql|apigee|firebase",
    "Azure": r"\bazure\b|microsoft entra|\bentra id\b",
}


def build_stack(scans: Dict[str, list], inventory: Dict[str, dict]) -> dict:
    """{"clouds": {...}, "services": {cloud: {service names present}}} from saved scans and inventory."""
    stack = {"clouds": set(scans), "services": {}}
    for cloud, d in (inventory or {}).items():
        data = d.get("data", d)
        counts = data.get("counts", {})
        apis = set(data.get("enabled_services", []))
        present = set()
        for name, (_, signals) in SERVICE_PATTERNS.get(cloud, {}).items():
            for sig in signals:
                if sig.startswith("api:") and sig[4:] in apis:
                    present.add(name)
                elif isinstance(counts.get(sig), int) and counts[sig] > 0:
                    present.add(name)
        stack["services"][cloud] = present
    return stack


_NAME = r"[A-Z][\w.\-]*(?:'s)?"
_SUBJECT_PATTERNS = [
    # Microsoft-style titles: "Azure Networking Elevation of Privilege Vulnerability"
    re.compile(r"^\s*(.{2,60}?)\s+(?:Elevation of Privilege|Information Disclosure|Remote Code Execution|Denial of "
               r"Service|Spoofing|Security Feature Bypass|Tampering)\s+Vulnerability"),
    # "Camaleon CMS versions 2.4 ...", "Vasion Print (formerly PrinterLogic) Virtual Appliance Host prior to ..."
    re.compile(rf"^\s*(?:The\s+)?({_NAME}(?:\s+(?:\([^)]*\)|{_NAME}|on|for)){{0,6}}?)\s+(?:versions?\b|v?\d|before\b|"
               rf"prior\b|through\b|up to\b|<)"),
    # "Spinnaker is an open source ...", "draw.io is a ...", "go-witness and witness are Go modules ..."
    re.compile(r"^\s*(?:the\s+)?([\w][^,;:()]{1,60}?)\s+(?:\([^)]*\)\s+)?(?:is|are)\b"),
    # "OpenBao's AWS Plugin generates ...", "The Dyson MQTT server (2022 and possibly later) allows ..."
    re.compile(r"^\s*(?:The\s+)?([A-Z][\w.\-]*(?:'s)?(?:\s+(?:\([^)]*\)|[\w.\-]+)){0,5}?)\s+(?:\([^)]*\)\s+)?"
               r"(?:allows?|has|have|does|uses|contains|stores|exposes|lets|generates|implements|provides|may|can|could)\b"),
]
# "Improper Link Resolution ... in the AWS VPN Client for macOS ...", "A flaw was found in Undertow"
_SUBJECT_IN = re.compile(r"\b(?:in|of|within|affecting)\s+(?:the\s+)?([A-Z][^.,;:]{1,80}?)(?:\s+(?:before|prior|through|"
                         r"versions?|allows?|could|may|when|via|which|that|from|up to|on|to|is|are|has)\b|[.,;:(]|$)")
# a weakness name (CWE wording), not a product
_NOT_A_PRODUCT = re.compile(r"^(sensitive|input|privilege|resources|untrusted|file name|data|memory|an? )|vulnerabilit|"
                            r"improper|missing|incorrect|\bissue\b|\bflaw\b|neutrali[sz]ation|unverified|allocation|"
                            r"heap-based|buffer|throttling|exposure|authentication|authorization", re.I)


def subject_of(adv: dict) -> str:
    """The product an advisory is about: vendor + product when the feed gives them (CISA KEV, NVD CPE data),
    otherwise the subject of the first sentence ("X is a ...", "X versions ...", "... in the X before ...").
    '' for threat campaigns (OTX) and text with no recognisable subject."""
    vendor, product = (adv.get("vendor") or "").strip(), (adv.get("product") or "").strip()
    if vendor or product:
        return product if vendor and product.lower().startswith(vendor.lower()) else \
            " ".join(x for x in (vendor, product) if x)
    if adv.get("source") == "CISA KEV":                  # saved before version 13: "CVE-x: Vendor Product - Name"
        m = re.match(r"^CVE-\d{4}-\d+:\s*(.+?)\s+-\s+", adv.get("title", ""))
        if m:
            return m.group(1)
    if adv.get("source") != "NVD":
        return ""
    text = (adv.get("text") or "").strip()
    first = re.split(r"(?<=[a-z0-9)])\.\s", text, maxsplit=1)[0].rstrip(".")
    for rx in _SUBJECT_PATTERNS:
        m = rx.search(first)
        if m and len(m.group(1).split()) <= 10 and not _NOT_A_PRODUCT.search(m.group(1)):
            return m.group(1).strip()
    for m in _SUBJECT_IN.finditer(first):
        cand = m.group(1).strip()
        if len(cand.split()) <= 10 and not _NOT_A_PRODUCT.search(cand):
            return cand
    return ""


def _owner(subject: str) -> str:
    """'JavaScript Task in Google Cloud Application Integration' -> 'Google Cloud Application Integration'."""
    parts = re.split(r"\s+(?:in|of|within)\s+(?:the\s+)?", subject)
    return parts[-1] if parts else subject


def _provider_of_subject(subject: str) -> Optional[str]:
    """Which cloud provider makes the product, judged from the first words of its owner's name only, so
    'OpenBao's AWS Plugin' (OpenBao) or 'Harmonix on AWS' (Harmonix) are not mistaken for AWS products."""
    words = re.findall(r"[a-z0-9]+", _owner(subject).lower())
    if not words:
        return None
    head, nxt = words[0], (words[1] if len(words) > 1 else "")
    if head in ("aws", "amazon"):
        return "AWS"
    if head in ("gcp", "bigquery", "apigee", "firebase", "gke") or (head == "google" and nxt in ("cloud", "kubernetes")):
        return "GCP"
    if head == "cloud" and nxt in ("shell", "run", "sql", "storage", "functions", "build", "logging", "monitoring"):
        return "GCP"                                       # Google's own product names
    if "azure" in words[:3] or (head == "microsoft" and nxt == "entra"):
        return "Azure"
    return None


def _provider(text: str) -> Optional[str]:
    low = (text or "").lower()
    for prov, rx in PROVIDER_PATTERNS.items():
        if re.search(rx, low):
            return prov
    return None


def _services_named(text: str, cloud: str) -> List[str]:
    low = (text or "").lower()
    return [n for n, (rx, _) in SERVICE_PATTERNS.get(cloud, {}).items() if re.search(rx, low)]


def _a(word: str) -> str:
    """'a' or 'an' for the reason text ('an AWS product', 'an Azure product', 'a GCP product')."""
    return "an" if word[:1].lower() in "aeiou" else "a"


def applicability(adv: dict, stack: dict) -> Tuple[float, str, str]:
    """(score, reason, subject) -- see the module docstring for the scale."""
    clouds = stack.get("clouds", set())
    subject = subject_of(adv)
    if subject:
        prov = _provider_of_subject(subject)
        if prov and prov in clouds:
            have = [s for s in _services_named(subject, prov) if s in stack["services"].get(prov, set())]
            if have:
                return 1.0, f"about {subject}; your {prov} inventory contains {', '.join(have)}", subject
            return 0.4, f"about {subject}, {_a(prov)} {prov} product not found in your inventory", subject
        if prov:
            return 0.15, f"about {subject}, on {prov}, which is not connected", subject
        return 0.2, f"about {subject}, a third-party product not found in your inventory", subject
    text = f"{adv.get('title', '')} {adv.get('text', '')}"
    for prov in sorted(clouds):
        have = [s for s in _services_named(text, prov) if s in stack["services"].get(prov, set())]
        if have and re.search(PROVIDER_PATTERNS.get(prov, "$^"), text.lower()):
            return 0.8, f"names {prov} {', '.join(have)}, which your inventory contains", ""
    for prov in sorted(clouds):
        if re.search(PROVIDER_PATTERNS.get(prov, "$^"), text.lower()):
            return 0.6, f"names {prov}, a cloud you use", ""
    return 0.35, "general advisory; names no cloud you use", ""


# ------------------------------------------------------------------ ATT&CK technique inference

TECHNIQUE_RULES = [
    (r"bootkit|\buefi\b", "T1542.003"),
    (r"credentials? file|\.aws/credentials", "T1552.001"),
    (r"(ssrf|server-side request forgery).{0,200}(metadata|imds|169\.254)|(metadata|imds).{0,200}(ssrf|server-side request forgery)",
     "T1552.005"),
    (r"supply[- ]chain|(pypi|npm|package|docker image|dependency).{0,40}compromised|compromised (pypi|npm|package|"
     r"docker image)|malicious (package|version|update)|typosquat|embedded malicious code", "T1195.002"),
    (r"phish", "T1566"),
    (r"ransomware", "T1486"),
    (r"llmjacking|cryptojack|crypto ?min|resource hijack", "T1496"),
    (r"hard-?coded (password|credential|key|secret)|cleartext (storage|transmission)|plaintext password|"
     r"credential(s)? (exposure|leak|theft)|exposes? (credentials|secrets|tokens|keys)|steal (cloud )?credentials|"
     r"unsecured credentials", "T1552"),
    (r"overly[- ]permissive (iam|trust|role|policy)|iam trust policy|confused deputy", "T1078.004"),
    (r"privilege escalation|escalate privileges|elevate privileges?|elevation of privilege|improper privilege management|"
     r"incorrect default permissions|incorrect use of privileged|symlink|symbolic link|link following|link resolution|"
     r"linux kernel|kernel flaw|race condition", "T1068"),
    (r"uncontrolled search path|dll (search order|hijack)", "T1574"),
    (r"certificate validation|man-in-the-middle|adversary-in-the-middle", "T1557"),
    (r"malicious domains?|malware domain|scam domain|phishing (&|and) +scam|domain (feed|list)", "T1583.001"),
    (r"payload[_ ]delivery", "T1105"),
    (r"brute[- ]force|password spray|credential stuffing", "T1110"),
    (r"(chrom|internet explorer|firefox|safari|webkit|\bv8\b).{0,120}(use-after-free|out[- ]of[- ]bounds|type confusion|"
     r"memory corruption)", "T1189"),
    (r"cross-site scripting|\bxss\b", "T1189"),
    (r"(bucket|blob|object storage).{0,80}(public|exfiltrat|expos)", "T1530"),
    (r"authentication bypass|improper authentication|missing authentication|incorrect authorization|"
     r"authorization bypass|remote code execution|code injection|command injection|os command|deserialization|"
     r"sql injection|path traversal|directory traversal|server-side request forgery|\bssrf\b|arbitrary file|"
     r"file inclusion|unrestricted upload|missing authorization|improper access control|access control vulnerab|"
     r"files or directories accessible|pathname to a restricted directory|unsafe reflection|origin validation|"
     r"improper input validation|untrusted control sphere|weak authentication|cross-site request forgery|\bcsrf\b|"
     r"websocket hijacking|zero-day|actively exploited|exploited in (the wild|attacks)|exploitation|"
     r"targeting .{0,40}vulnerabilit", "T1190"),
    (r"use-after-free|out[- ]of[- ]bounds|memory corruption|type confusion|buffer overflow", "T1203"),
    (r"denial of service|\bdos\b|uncontrolled resource consumption|allocation of resources without limits",
     "T1499"),
]


def infer_technique(text: str) -> str:
    low = (text or "").lower()
    for rx, tech in TECHNIQUE_RULES:
        if re.search(rx, low):
            return tech
    return "-"


def prioritise(scored: List[ScoredAdvisory], advisories: List[Dict], stack: dict) -> List[ScoredAdvisory]:
    """Adds applicability and an inferred technique to each scored advisory, sets relevance to the priority
    (TEXT_WEIGHT x text_score + STACK_WEIGHT x applicability) and re-sorts. The engine's own numbers stay in
    similarity and text_score."""
    by_id = {a["advisory_id"]: a for a in advisories}
    for s in scored:
        a = by_id.get(s.advisory_id, {})
        s.applicability, s.applicability_reason, s.subject = applicability(a, stack)
        if s.mitre_technique in ("-", "", None):
            tech = infer_technique(f"{a.get('title', '')} {a.get('text', '')}")
            if tech != "-":
                s.mitre_technique, s.mitre_origin = tech, "inferred"
        s.relevance = round(TEXT_WEIGHT * (s.text_score or 0.0) + STACK_WEIGHT * s.applicability, 2)
    return sorted(scored, key=lambda s: (s.relevance, s.text_score or 0.0), reverse=True)


def precision_at_k(scored: List[ScoredAdvisory], verdicts: Dict[str, str], k: int = 10):
    """Returns (precision, rated_in_top_k). Unrated advisories count as not-yet-confirmed."""
    top = scored[:k]
    if not top:
        return 0.0, 0
    agreed = sum(1 for s in top if verdicts.get(s.advisory_id) == "agree")
    rated = sum(1 for s in top if s.advisory_id in verdicts)
    return round(agreed / len(top), 2), rated
