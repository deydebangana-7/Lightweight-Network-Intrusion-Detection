# NetGuard – Lightweight Network Intrusion Detection System

## About the Project
NetGuard is a lightweight Network Intrusion Detection System (NIDS) that uses Machine Learning and rule-based detection to identify suspicious network activity.

It analyses network connection records and classifies them as normal or potentially malicious. It also provides a dashboard to display alerts, attack categories, and security recommendations.

## Features
- Machine Learning-based intrusion detection using Random Forest.
- Rule-based detection for brute-force login attempts, traffic floods, and port scans.
- Classification of attacks into Normal, DoS, Probe, R2L, and U2R.
- Interactive Streamlit dashboard.
- Alert severity levels and suggested actions.
- Simulated live event feed using network records.

## Technologies Used
- Python
- Pandas
- Scikit-learn
- Streamlit
- Joblib

## Dataset
This project uses the NSL-KDD dataset:
- KDDTrain+.txt
- KDDTest+.txt

Place both files inside the `data` folder before running the project.

## Project Structure
```text
NetGuard/
├── app.py
├── common.py
├── train.py
├── rules.py
├── requirements.txt
├── .gitignore
├── README.md
└── data/
    ├── KDDTrain+.txt
    └── KDDTest+.txt
```

## Installation

Install the required libraries:

```bash
pip install -r requirements.txt
```

## How to Run

**Step 1: Train the Machine Learning model**

```bash
python train.py
```

**Step 2: Launch the dashboard**

```bash
python -m streamlit run app.py
```

## Important Note
NetGuard is a prototype developed for educational and hackathon purposes. It uses the NSL-KDD dataset and a simulated event feed. It does not perform actual live network packet monitoring or automatically block network traffic.

## Future Scope
- Integration with real-time network traffic capture.
- Improved detection accuracy.
- Real-time notifications and automated response mechanisms.
- Deployment as a web-based security monitoring platform.

## Prototype Status
**Status:** Prototype developed; testing and deployment pending.
**Deployment URL:** Not available yet.
**Note:** NetGuard is an educational prototype, not a live network monitoring system.

## Team Project
Developed for CodeVerse 2.0 Hackathon by Team Phoenix.
