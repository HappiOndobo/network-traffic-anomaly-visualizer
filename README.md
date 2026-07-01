# 🛰️ Network Traffic Anomaly Visualizer

> Unsupervised anomaly detection for network flow data — no labeled attack data required.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)
![Streamlit](https://img.shields.io/badge/Streamlit-1.32%2B-FF4B4B?logo=streamlit)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.3%2B-F7931E?logo=scikit-learn)
![License](https://img.shields.io/badge/License-MIT-green)

An interactive dashboard that scores any network traffic CSV for suspicious
behavior using **Isolation Forest** — assigning each connection record an
anomaly score from 0 to 1 and a risk level (Low / Medium / High / Critical).

---

## ✨ Features

- **Upload any CSV** — the app auto-detects numeric and categorical columns, no fixed schema required
- **Isolation Forest detection** — unsupervised model trained on your data on the fly, no pre-labeled attacks needed
- **Risk scoring** — each record gets a normalized 0–1 anomaly score mapped to 4 risk levels
- **Interactive charts** — score distribution histogram, risk-level pie chart, and full traffic timeline
- **Adjustable sensitivity** — slide the contamination parameter to tune how aggressively the model flags traffic
- **CSV export** — download scored results to feed into your SIEM or further analysis

---

## 📸 Dashboard overview

```
┌─────────────────────────────────────────────────────────────┐
│  🛰️ Network Traffic Anomaly Visualizer                       │
├──────────────┬──────────────┬──────────────┬───────────────┤
│ Total records│  Anomalies   │ Anomaly rate │ Critical risk │
│    1,000     │     50       │    5.00%     │      12       │
├─────────────────────────────┬───────────────────────────────┤
│  Score distribution (hist.) │  Risk level breakdown (pie)   │
├─────────────────────────────┴───────────────────────────────┤
│  Traffic timeline (scatter — each dot = one connection)     │
├─────────────────────────────────────────────────────────────┤
│  Flagged records table (filterable by risk level)           │
│  [⬇️ Download scored results as CSV]                        │
└─────────────────────────────────────────────────────────────┘
```

---

## 🚀 Quick start

```bash
# 1. Clone
git clone https://github.com/yourusername/network-traffic-anomaly-visualizer.git
cd network-traffic-anomaly-visualizer

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run
streamlit run app.py
```

The app opens in your browser at `http://localhost:8501`.
Click **"Use sample dataset"** in the sidebar to see it in action immediately.

---

## 📂 Project structure

```
network-traffic-anomaly-visualizer/
│
├── app.py                  # Streamlit dashboard (entry point)
│
├── src/
│   ├── detector.py         # Isolation Forest wrapper + risk scoring
│   └── utils.py            # CSV loading & validation helpers
│
├── data/
│   └── sample_traffic.csv  # 1,000 synthetic records with ~50 embedded anomalies
│
├── .streamlit/
│   └── config.toml         # Dark theme configuration
│
├── requirements.txt
├── LICENSE
└── README.md
```

---

## 🔢 How the risk score works

Each record gets a normalized anomaly score **S ∈ [0, 1]**:

```
Raw score  = −score_samples(x)   # Isolation Forest internal score, flipped
S          = (raw − min) / (max − min)   # normalized to [0, 1]
```

Mapped to risk levels:

| Score range | Risk level | Suggested action         |
|-------------|------------|--------------------------|
| 0.00 – 0.40 | 🟢 Low     | Log only                 |
| 0.40 – 0.65 | 🟡 Medium  | Notify security team     |
| 0.65 – 0.85 | 🟠 High    | Restrict traffic         |
| 0.85 – 1.00 | 🔴 Critical| Immediate block          |

---

## 📋 Expected CSV format

The app works with **any** network flow CSV. It ignores columns named `timestamp`,
`src_ip`, `dst_ip`, etc. (identifiers) and builds the model from the remaining
numeric and categorical columns.

Example columns the sample dataset uses:

| Column       | Type        | Description                         |
|--------------|-------------|-------------------------------------|
| `timestamp`  | datetime    | When the connection occurred         |
| `src_ip`     | string      | Source IP (excluded from scoring)    |
| `dst_ip`     | string      | Destination IP (excluded from scoring)|
| `protocol`   | categorical | TCP / UDP / ICMP                     |
| `service`    | categorical | http, https, dns, ssh, ftp, ...      |
| `duration`   | float       | Connection duration in seconds       |
| `src_bytes`  | int         | Bytes sent from source               |
| `dst_bytes`  | int         | Bytes sent from destination          |
| `src_pkts`   | int         | Packets from source                  |
| `dst_pkts`   | int         | Packets from destination             |

TON_IoT, UNSW-NB15, CIC-IDS, and Zeek log exports all work directly.

---

## 🔬 Technical details

**Algorithm:** Isolation Forest (Liu et al., 2008)
- Trains only on the data you upload — no pre-trained weights
- Isolates anomalies by randomly partitioning the feature space
- Records that are easier to isolate (need fewer splits) get higher anomaly scores
- O(n log n) complexity — scales well to large traffic captures

**Preprocessing pipeline:**
1. Drop identifier columns (IPs, timestamps, ports)
2. Label-encode remaining categorical columns
3. Fill missing values with column medians
4. StandardScaler normalization before IF training

---

## 🔗 Related projects

This project is a standalone tool built as part of a broader IoT security
portfolio. It reuses concepts from the **RBSF (Risk-Based Security Framework)**
master's thesis project — a hybrid Random Forest + Isolation Forest system for
IoT device threat detection.

---

## 👤 Author

**Happi Ondobo Steve** — M.Sc. Information Security, MTUCI 2026

---

## 📄 License

MIT — see [LICENSE](LICENSE).
