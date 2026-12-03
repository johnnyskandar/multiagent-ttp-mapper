# CISA demo excerpts

Each `<name>.txt` is a short excerpt from the Technical Details section of a public CISA cybersecurity advisory (a US government work, retrieved 2026-12-04). Each `<name>.truth.json` lists the MITRE ATT&CK technique IDs that the advisory itself writes inline (as `[T####]`) in the excerpted paragraphs.

How the files were made:
- The paragraphs are copied from the advisory page as written.
- The inline bracketed markers (`[T####]`, `[TA####]`, `[CWE-###]`, and footnote numbers) are removed from the text, so the system cannot read the answer from the input. The removed technique IDs are the truth labels.
- Editorial prefixes such as "(New, November 20, 2024)" are removed.
- Truth IDs are expressed in ATT&CK Enterprise 20.1, the version the system uses. An ID the advisory lists that is revoked in 20.1 is replaced by its recorded successor and listed under `remapped` (blacksuit: T1562.001 became T1685). An ID outside Enterprise is listed under `excluded_ids` (scattered_spider: T1660 Phishing is an ATT&CK for Mobile technique).
- Lines starting with `# ` at the top are metadata. `eval/cisa.py` strips them before the text goes to `run_report()`.

| File | Advisory | Title | URL |
|---|---|---|---|
| `bianlian.txt` | AA23-136A | #StopRansomware: BianLian Ransomware Group | https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-136a |
| `akira.txt` | AA24-109A | #StopRansomware: Akira Ransomware | https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a |
| `blacksuit.txt` | AA23-061A | #StopRansomware: Blacksuit (Royal) Ransomware | https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-061a |
| `scattered_spider.txt` | AA23-320A | Scattered Spider | https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a |
| `black_basta.txt` | AA24-131A | #StopRansomware: Black Basta | https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-131a |
