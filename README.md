# PhishShield AI

**PhishShield AI** is a full-stack cybersecurity platform for static phishing URL risk assessment. Submitted links are validated, normalized, and evaluated purely from lexical and structural URL properties—never fetched, opened, or executed—giving users transparent risk scores, plain-language threat explanations, persistent scan history, and actionable security guidance.

---

## Key Features

- **Isolated Zero-Touch URL Scanner**: Validates and normalizes URLs without making outbound HTTP requests. Computes a real ML phishing probability mapped to `Safe` (`< 30`), `Suspicious` (`30–69.9`), and `High Risk` (`>= 70`) classifications.
- **Threat Analysis**: Breaks down 35 lexical and structural indicators (domain length, subdomain depth, IP literal usage, HTTPS indicator, link shorteners, `@` / `//` obfuscation, punycode, credential-lure keywords, brand impersonation patterns, and special character distribution) with tailored recommendations.
- **Security Dashboard**: Real-time KPI summary cards, Plotly risk distribution donut chart, recent scan risk-score chart, and quick inspection links.
- **Persistent Scan History**: Per-user SQLite storage with keyword search, risk filtering, sorting, two-step confirmed history clearing, and CSV export.
- **User Authentication & Settings**: Account registration, sign-in, logout, strict password complexity enforcement, Argon2id password hashing, and profile/password management.
- **Security Insights**: Phishing warning signs, safe browsing practices, defanged educational examples, and an interactive spot-the-phish self-check.

---

## Dataset Sources & Licenses

PhishShield AI is trained on two publicly available, documented academic datasets:

1. **PhiUSIIL Phishing URL Dataset** (UCI Machine Learning Repository ID 967)  
   - **URL:** <https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset>  
   - **Authors:** Arvind Prasad & Shalini Chandra (2024)  
   - **Citation:** Prasad, A., & Chandra, S. (2023). *PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning*. Computers & Security, 103545.  
   - **License:** Creative Commons Attribution 4.0 International (**CC BY 4.0**)  
   - **Raw Rows:** 235,795 (134,850 legitimate, 100,945 phishing)

2. **ISCX-URL2016 Benign URL Corpus** (UNB Canadian Institute for Cybersecurity)  
   - **URL:** <https://www.unb.ca/cic/datasets/url-2016.html>  
   - **Citation:** Mamun, M. S. I., Rathore, M. A., Lashkari, A. H., Stakhanova, N., & Ghorbani, A. A. (2016). *Detecting Malicious URLs Using Lexical Analysis*. NSS 2016.  
   - **Terms:** Open academic research dataset with attribution to UNB CIC  
   - **Raw Rows:** 35,378 benign URLs with realistic multi-segment paths and query parameters

See [data/DATASET.md](data/DATASET.md) for full cleaning and deduplication details.

### Dataset Cleaning Summary (`data/dataset_summary.json`)
- Combined raw rows: **271,173**
- Invalid or malformed URLs dropped: **9**
- Conflicting-label rows dropped: **0**
- Duplicate normalized URLs removed: **437**
- Final clean dataset: **270,727** URLs (**170,227** legitimate, **100,500** phishing)

---

## Machine Learning Pipeline & Evaluation Metrics

- **Split:** Stratified 80/20 train/test split (`216,581` train / `54,146` test, `random_state=42`)
- **Features:** 35 static lexical and structural URL features (`src/features.py`) using offline `tldextract` (Public Suffix List bundled locally; `suffix_list_urls=()` ensures zero network calls)
- **Model Comparison on Stratified Held-Out Test Set (`models/model_metrics.json`):**

| Model | Accuracy | Precision | Recall | F1 Score | ROC-AUC | Out-of-Distribution Generalization Check |
|---|---:|---:|---:|---:|---:|---:|
| **LogisticRegression (StandardScaler + Balanced)** *(Selected)* | **0.9483** | **0.9326** | **0.9278** | **0.9302** | **0.9637** | **11 / 11** |
| RandomForestClassifier | 0.9962 | 0.9986 | 0.9911 | 0.9949 | 0.9985 | 6 / 11 |
| HistGradientBoostingClassifier | 0.9963 | 0.9985 | 0.9915 | 0.9950 | 0.9987 | 6 / 11 |

**Why LogisticRegression was selected:** While tree ensembles achieved higher in-distribution accuracy on the combined corpus, they overfit to dataset-specific source conventions (PhiUSIIL legitimate URLs are predominantly HTTPS root domains while ISCX benign URLs are mostly HTTP deep paths), causing false positives on legitimate HTTPS documentation and article links. The standardized `LogisticRegression` pipeline generalizes accurately (`11/11` reference check) while maintaining strong held-out test metrics (`94.83%` accuracy, `0.9637` ROC-AUC).

The selected pipeline is serialized with `joblib` at `models/phishshield_model.joblib`.

---

## Security & Privacy Controls

- **No Outbound Connections:** Submitted URLs are never visited, resolved via DNS, or fetched over HTTP. `tldextract` runs strictly in offline snapshot mode.
- **Strict Input Validation:** Rejects empty strings, whitespace/control characters, inputs exceeding 2,048 characters, malformed hostnames, and non-HTTP(S) schemes (`javascript:`, `data:`, `file:`, `vbscript:`, etc.).
- **Password Security:** Passwords require >= 8 characters with uppercase, lowercase, numeric, and special characters, and are hashed with salted **Argon2id** (`argon2-cffi`).
- **Parameterized Queries:** All SQLite reads and writes use `?` parameter binding with foreign-key enforcement (`PRAGMA foreign_keys = ON`).
- **Safe Error Handling:** Internal exceptions and stack traces are never exposed to the user interface.

---

## Project Structure

```text
PhishShield AI/
├── app.py                     # Streamlit entry point, routing, auth guard, sidebar
├── requirements.txt           # Python dependencies
├── README.md                  # Technical documentation
├── .gitignore
├── .streamlit/
│   └── config.toml            # Light enterprise theme configuration
├── assets/
│   └── logo.svg               # Brand mark
├── data/
│   ├── DATASET.md             # Dataset provenance and license documentation
│   └── dataset_summary.json   # Cleaning and class-balance metrics
├── models/
│   ├── phishshield_model.joblib
│   └── model_metrics.json     # Stratified split evaluation report
├── src/
│   ├── auth.py                # Validation, Argon2id hashing, user auth workflows
│   ├── database.py            # Parameterized SQLite persistence
│   ├── download_data.py       # Public dataset downloader
│   ├── explainer.py           # Risk classification and plain-language explanations
│   ├── features.py            # 35-feature static URL extractor
│   ├── predictor.py           # Inference service
│   ├── styles.py              # Enterprise light UI theme & components
│   ├── train_model.py         # Dataset cleaning, stratified training & evaluation
│   ├── url_validator.py       # Safe static URL validation & normalization
│   └── pages/
│       ├── auth_page.py       # Login / Signup page
│       ├── dashboard.py       # Security Dashboard
│       ├── history.py         # Scan History & CSV export
│       ├── insights.py        # Security Insights & self-check
│       ├── landing.py         # Landing page
│       ├── scanner.py         # URL Scanner
│       ├── settings.py        # Account Settings
│       └── threat_analysis.py # Detailed Threat Analysis
└── tests/                     # Pytest test suite
```

---

## Running Locally (Windows PowerShell)

1. **Activate the virtual environment** (or create one and install dependencies):
   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```
   *(If setting up from scratch:)*
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. **(Optional) Re-download dataset & retrain the model**:
   ```powershell
   python src\download_data.py
   python src\train_model.py
   ```

3. **Run the Streamlit application**:
   ```powershell
   streamlit run app.py
   ```

4. **Run the test suite**:
   ```powershell
   pytest -v
   ```

---

## Honest Limitations

- PhishShield AI performs **static lexical and structural URL inspection only**. It does not inspect live webpage HTML, SSL certificates, WHOIS domain age, or real-time threat blacklists.
- A legitimate brand domain that has been compromised, or a freshly registered phishing domain with a short, clean HTTPS URL, may score as low risk based on URL syntax alone.
- Similarly, legitimate websites with unusually long tracking parameters or login keywords in their path may occasionally trigger moderate risk warnings and should be verified by domain ownership.
