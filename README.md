# SentinelAI 🛡️
### AI-Powered Cyber Threat Detection & Security Monitoring Dashboard

SentinelAI is a cybersecurity monitoring and threat detection project that combines rule-based detection techniques with Machine Learning to identify suspicious login activities and malicious network traffic.

The project provides a centralized Security Operations Center (SOC)-style dashboard for monitoring alerts, investigating suspicious activities, and managing security incidents.

## 🚀 Features

### 1. Rule-Based Threat Detection
Detects suspicious login activities using three detection mechanisms:

- **Brute Force Detection:** Identifies repeated failed login attempts.
- **Password Spraying Detection:** Identifies login attempts targeting multiple accounts.
- **Possible Account Compromise:** Detects successful logins following repeated failed attempts.

### 2. Machine Learning Detection
- Random Forest classification model.
- Trained using the CIC-IDS2017 dataset.
- Classifies network traffic as BENIGN or ATTACK.
- Uses a calibrated prediction threshold.

### 3. Security Alert Management
- Automatic alert generation.
- SHA-256-based alert fingerprinting.
- Duplicate alert prevention.
- Alert status management:
  - New
  - Acknowledged
  - Resolved

### 4. SOC Dashboard
- Total security alert statistics.
- Alert severity monitoring.
- Alert investigation popup.
- Security alert history.
- Machine Learning analysis results.
- Filtering and CSV export functionality.

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core programming |
| Flask | Backend web framework |
| Pandas | Data processing |
| Scikit-learn | Machine Learning |
| NumPy | Numerical operations |
| Joblib | Model storage |
| SQLite | Alert database |
| HTML & CSS | Dashboard interface |
| JavaScript | Dashboard functionality |
| Chart.js | Data visualization |

## 🧠 Machine Learning Model

SentinelAI uses a supervised Random Forest classifier trained on network traffic data from the CIC-IDS2017 dataset.

The model performs binary classification:

- BENIGN
- ATTACK

**Evaluation on the held-out test sample:**

| Metric | Result |
|---|---:|
| Accuracy | 79.94% |
| Precision | 97.58% |
| Recall | 61.40% |
| F1 Score | 0.7537 |
| False Positive Rate | 1.52% |

The evaluation used a 5,000-record Friday DDoS test sample with a calibrated threshold of 0.423876.

**Note:** These results represent a specific dataset evaluation, not guaranteed real-world detection performance. Independent network captures and broader validation are needed to establish generalization.

## 📂 Project Structure

```text
SentinelAI/
│
├── app.py
├── detection/
│   ├── analyzer.py
│   ├── rules.py
│   ├── alert_manager.py
│   └── ml_detector.py
│
├── database/
│   ├── db.py
│   └── sentinelai.db
│
├── dataset/
│   ├── sample_logs.csv
│   ├── ml_dataset/
│   └── processed/
│
├── models/
│   └── random_forest.joblib
│
├── templates/
│   └── index.html
│
├── static/
│   ├── css/
│   │   └── style.css
│   └── js/
│       └── dashboard.js
│
├── requirements.txt
└── README.md
```

## ⚙️ Installation and Setup

### Prerequisites
- Python 3.x
- pip
- Visual Studio Code (recommended)

### 1. Clone the repository

```bash
git clone https://github.com/mutant-hash/SentinelAI.git
```

### 2. Navigate to the project directory

```bash
cd SentinelAI
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

### 4. Activate the virtual environment

Windows CMD:

```cmd
venv\Scripts\activate
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

### 6. Run the application

```bash
python app.py
```

Open the local dashboard at:

```text
http://127.0.0.1:5000
```

## 🧪 Testing

The project includes testing and evaluation scripts for:

- Rule-based threat detection.
- Database operations.
- Machine Learning predictions.
- Model evaluation and threshold calibration.

Sample login logs are available in `dataset/sample_logs.csv`.

## 🔐 Project Purpose

SentinelAI was developed as a cybersecurity portfolio project to explore:

- Cyber threat detection.
- Security event monitoring.
- Machine Learning in cybersecurity.
- Network traffic classification.
- Security alert management.
- SOC dashboard development.

## ⚠️ Disclaimer

SentinelAI is an educational and experimental project. It is not a replacement for enterprise-grade security monitoring systems and should not be considered production-ready.

## 👨‍💻 Author

**Developed as a Cybersecurity / Cyber Forensics portfolio project.**