# PhishShield AI — Dataset Documentation

PhishShield AI trains on two publicly available, peer-reviewed academic cybersecurity datasets so the classifier learns both modern phishing indicators and realistic multi-path legitimate web structures.

## 1. PhiUSIIL Phishing URL Dataset (UCI Machine Learning Repository)
- **Source:** UCI Machine Learning Repository — Dataset ID 967  
  <https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset>
- **Direct CSV URL:** <https://archive.ics.uci.edu/static/public/967/data.csv>
- **Authors:** Arvind Prasad & Shalini Chandra (2024)
- **Citation:** Prasad, A., & Chandra, S. (2023). *PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning*. Computers & Security, 103545. DOI: `10.1016/j.cose.2023.103545`
- **License:** Creative Commons Attribution 4.0 International (**CC BY 4.0**)
- **Raw Records:** 235,795 URLs (134,850 legitimate `label=1`, 100,945 phishing `label=0`)
- **Role in Training:** Provides modern phishing URLs and legitimate HTTPS domains. Only raw `URL` strings and binary `label` values are used; webpage-scraping columns are excluded because PhishShield AI inspects URLs strictly without visiting target sites.

## 2. ISCX-URL2016 Benign URL Corpus (UNB Canadian Institute for Cybersecurity)
- **Source:** Canadian Institute for Cybersecurity (CIC), University of New Brunswick  
  <https://www.unb.ca/cic/datasets/url-2016.html>
- **Public Benign Subset Mirror:** <https://raw.githubusercontent.com/matf-ml/ml19-classifying-spam-urls/master/Benign_list_big_final.csv>
- **Citation:** Mamun, M. S. I., Rathore, M. A., Lashkari, A. H., Stakhanova, N., & Ghorbani, A. A. (2016). *Detecting Malicious URLs Using Lexical Analysis*. Network and System Security (NSS 2016).
- **Terms of Use:** Open academic and research dataset with attribution to UNB CIC.
- **Raw Records:** 35,378 legitimate URLs containing realistic deep paths and query parameters.
- **Role in Training:** Balances PhiUSIIL's legitimate class (which predominantly contains root domains) with real multi-segment benign URLs so legitimate deep links are not unfairly penalized.

## Cleaning & Validation Pipeline
1. Null, empty, and non-string entries are removed.
2. Every URL is validated and normalized statically via `src/url_validator.py` (no live HTTP requests).
3. Exact duplicate normalized URLs are deduplicated; any URL appearing with conflicting labels across sources is removed.
4. Labels are unified to `1 = Phishing`, `0 = Legitimate`.
5. Data is partitioned with a **stratified 80/20 train/test split** (`random_state=42`) prior to model fitting and evaluation.
