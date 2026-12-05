"""One-time corpus preparation for the 30-document evaluation (Dec 2026).

Reads the public source records and writes one normalized Markdown document
per source into eval/corpus/base30/, plus eval/corpus/corpus30.yaml (manifest:
segment, source type, URL, retrieval date, SHA-256 of the rendered text).

Sources: CVE Program records (cvelistV5, the records NVD ingests), CISA ICS
advisories in CSAF format (cisagov/CSAF), MITRE ATLAS case studies
(mitre-atlas/atlas-data), and a U.S. Maritime Administration GPS interference
advisory (public domain, copied from maritime.dot.gov).
"""
import hashlib, json, os, sys
import yaml

CVL, CSAF, ATLAS, RAW, OUT = sys.argv[1:6]
RETRIEVED = "2026-12-02"

SELECTION = {
    "space": [("cve", x) for x in ["CVE-2025-29909", "CVE-2025-30216", "CVE-2025-54878", "CVE-2025-64096",
                                   "CVE-2025-46672", "CVE-2025-25372", "CVE-2025-25373", "CVE-2026-5474",
                                   "CVE-2026-67969", "CVE-2026-92150"]],
    "ground": [("cve", x) for x in ["CVE-2024-43795", "CVE-2024-47529", "CVE-2025-28389", "CVE-2023-45279",
                                    "CVE-2023-47311", "CVE-2024-35056", "CVE-2024-35061", "CVE-2024-55030"]]
              + [("csaf", "2025/icsa-25-035-03"), ("atlas", "AML.CS0020")],
    "link": [("csaf", "2026/icsa-26-183-01"), ("csaf", "2014/icsa-14-345-01"), ("csaf", "2026/icsa-26-113-02"),
             ("csaf", "2022/icsa-22-200-01")]
            + [("cve", x) for x in ["CVE-2016-9497", "CVE-2017-3221", "CVE-2025-41378", "CVE-2019-11326",
                                    "CVE-2023-44852"]]
            + [("marad", "2023-005")],
}


def cve_path(cid):
    _, y, n = cid.split("-")
    return os.path.join(CVL, "cves", y, f"{int(n) // 1000}xxx", cid + ".json")


def render_cve(cid):
    d = json.load(open(cve_path(cid)))
    m, c = d["cveMetadata"], d["containers"]["cna"]
    desc = next(x["value"] for x in c["descriptions"] if x.get("lang", "").startswith("en")).strip()
    lines = [f"# {cid}" + (f": {c['title']}" if c.get("title") else ""), "",
             "Source type: CVE record (CVE Program; mirrored by the NIST National Vulnerability Database)",
             f"Published: {m['datePublished'][:10]}", f"Last updated: {m['dateUpdated'][:10]}",
             f"Assigning CNA: {m.get('assignerShortName', 'unknown')}"]
    for a in c.get("affected", []):
        if a.get("vendor") not in (None, "n/a") or a.get("product") not in (None, "n/a"):
            vers = "; ".join(v.get("version", "") + (f" (before {v['lessThan']})" if v.get("lessThan") else "")
                             for v in a.get("versions", []) if v.get("status") == "affected")
            lines.append(f"Affected: {a.get('vendor')} {a.get('product')}" + (f", versions {vers}" if vers else ""))
    for mt in c.get("metrics", []):
        for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
            if k in mt:
                s = mt[k]
                lines.append(f"Severity: CVSS {s['version']} base score {s['baseScore']} ({s['baseSeverity']})")
    for pt in c.get("problemTypes", []):
        for dd in pt.get("descriptions", []):
            if dd.get("cweId"):
                lines.append(f"Weakness: {dd.get('description')}")
    credits = [x["value"] for x in c.get("credits", []) if x.get("lang", "en").startswith("en")]
    if credits:
        lines.append("Credit: " + "; ".join(credits))
    lines += ["", "## Description", "", desc, "", "## References", ""]
    lines += [f"- {r['url']}" for r in c.get("references", [])[:5]]
    url = f"https://nvd.nist.gov/vuln/detail/{cid}"
    return "\n".join(lines) + "\n", url, "CVE record", m["datePublished"][:10]


def render_csaf(rel):
    d = json.load(open(os.path.join(CSAF, rel + ".json")))
    doc = d["document"]
    t = doc["tracking"]
    notes = {n.get("title"): n.get("text", "") for n in doc.get("notes", [])}
    lines = [f"# {t['id']}: {doc['title']}", "", "Source type: CISA ICS advisory",
             f"Initial release: {t['initial_release_date'][:10]}",
             f"Current release: {t['current_release_date'][:10]}"]
    for k in ("Critical infrastructure sectors", "Countries/areas deployed", "Company headquarters location"):
        if notes.get(k):
            lines.append(f"{k}: {notes[k].strip()}")
    ack = [", ".join(a.get("names", [])) + (f" ({a['organization']})" if a.get("organization") else "")
           for a in doc.get("acknowledgments", [])]
    if ack:
        lines.append("Reported by: " + "; ".join(x.strip() for x in ack))
    summary = notes.get("Risk evaluation") or notes.get("Advisory Summary") or ""
    if summary:
        lines += ["", "## Summary", "", summary.strip()]
    names = []

    def walk(b):
        for x in b.get("branches", []) or []:
            if x.get("category") == "product_name":
                names.append(x["name"])
            walk(x)
    walk(d.get("product_tree", {}))
    if names:
        lines += ["", "## Affected products", ""] + [f"- {n}" for n in dict.fromkeys(names)][:12]
    lines += ["", "## Vulnerabilities"]
    for v in d.get("vulnerabilities", []):
        lines += ["", f"### {v.get('cve', 'No CVE')}" + (f" ({v['cwe']['name']})" if v.get("cwe") else "")]
        for n in v.get("notes", []):
            if n.get("category") in ("summary", "description", "details"):
                lines += ["", n["text"].strip()]
        for s in v.get("scores", []):
            for k in ("cvss_v4", "cvss_v3"):
                if k in s:
                    lines.append(f"Severity: CVSS {s[k]['version']} base score {s[k]['baseScore']} ({s[k]['baseSeverity']})")
                    break
        for r in v.get("remediations", [])[:2]:
            lines.append(f"Remediation ({r.get('category')}): {r.get('details', '').strip()}")
    rec = [n.get("text", "").strip() for n in doc.get("notes", []) if n.get("title") == "Recommended Practices"]
    if rec:
        lines += ["", "## Recommended practices", ""] + [f"- {x}" for x in rec[:3]]
    url = "https://www.cisa.gov/news-events/ics-advisories/" + t["id"].lower()
    return "\n".join(lines) + "\n", url, "CISA ICS advisory", t["initial_release_date"][:10]


def render_atlas(cid):
    d = yaml.safe_load(open(os.path.join(ATLAS, "dist", "ATLAS-latest.yaml")))
    c = d["case-studies"][cid] if cid in d["case-studies"] else next(
        x for x in d["case-studies"].values() if x["id"] == cid)
    lines = [f"# {c['id']}: {c['name']}", "", "Source type: MITRE ATLAS case study",
             f"Incident date: {c.get('start-date')}", f"Case study created: {c.get('created-date')}",
             f"Type: {c.get('type', '')}"]
    if c.get("actor"):
        lines.append(f"Actor: {c['actor']}")
    if c.get("target"):
        lines.append(f"Target: {c['target']}")
    lines += ["", "## Summary", "", c["description"].strip(), "", "## References", ""]
    lines += [f"- {r.get('title', '')} {r.get('url', '')}".strip() for r in c.get("references", [])[:5]]
    return "\n".join(lines) + "\n", f"https://atlas.mitre.org/studies/{cid}", "MITRE ATLAS case study", str(c.get("created-date"))


def render_marad(num):
    body = open(os.path.join(RAW, f"marad_{num}.txt")).read().strip()
    head = ["# U.S. Maritime Advisory 2023-005: Various, GPS Interference and AIS Spoofing", "",
            "Source type: U.S. Maritime Administration (MARAD) maritime advisory", ""]
    return "\n".join(head) + body + "\n", "https://www.maritime.dot.gov/msci/2023-005-various-gps-interference-ais-spoofing", \
        "MARAD GPS interference advisory", "2023-03-08"


def main():
    os.makedirs(OUT, exist_ok=True)
    manifest = []
    for seg, items in SELECTION.items():
        for i, (kind, key) in enumerate(items, 1):
            text, url, stype, pub = {"cve": render_cve, "csaf": render_csaf, "atlas": render_atlas,
                                     "marad": render_marad}[kind](key)
            slug = key.split("/")[-1].lower().replace(".", "-")
            name = f"{seg}{i:02d}_{slug}.md"
            with open(os.path.join(OUT, name), "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            manifest.append({"doc": name, "segment": seg, "source_type": stype, "source_id": key.split("/")[-1].upper(),
                             "url": url, "published": pub, "retrieved": RETRIEVED,
                             "sha256": hashlib.sha256(text.encode()).hexdigest(), "chars": len(text)})
    assert len(manifest) == 30, len(manifest)
    with open(os.path.join(os.path.dirname(OUT), "corpus30.yaml"), "w") as f:
        yaml.safe_dump({"retrieved": RETRIEVED, "documents": manifest}, f, sort_keys=False, width=200)
    for m in manifest:
        print(m["doc"], m["chars"])


main()
