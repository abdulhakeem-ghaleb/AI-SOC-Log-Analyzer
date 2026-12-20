# AI SOC Log Analyzer

**Machine learning for offline Linux security event analysis**

An academic Security Operations Center (SOC) analysis prototype combining supervised classification, unsupervised anomaly detection, and event clustering. Built as an individual artificial intelligence course project (Project 28).

![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-Web%20App-000000?logo=flask)
![scikit-learn](https://img.shields.io/badge/scikit--learn-Machine%20Learning-F7931E?logo=scikitlearn&logoColor=white)
![Mode](https://img.shields.io/badge/Mode-Offline%20Analysis-2563EB)

![Dashboard overview](screenshots/02-dashboard-overview.webp)

## Overview

SOC analysts often need to review large volumes of system activity. This project supports triage by assigning review priorities to recorded Linux process events, grouping similar records and showing model evidence. It is a decision-support tool, not a live monitoring system or a confirmed intrusion detector.

### Features

- CSV log ingestion and input validation.
- **Random Forest:** supervised normal/suspicious event classification.
- **Isolation Forest:** unsupervised anomaly scoring.
- **K-Means:** clustering of similar events.
- Review priorities based on agreement between the two detectors.
- Host-and-cluster grouping, event search, filters and investigation details.
- Exportable predictions and archived evaluation reports.
- English and Arabic (RTL) interfaces, with light and dark themes.
- Local execution using saved model artifacts; no external inference service.

## Application architecture

```mermaid
flowchart TD
    A[Recorded Linux CSV logs] --> B[Validate input and prepare features]
    B --> C[Random Forest classification]
    B --> D[Isolation Forest anomaly scoring]
    B --> E[K-Means clustering]
    C --> F[Review priority]
    D --> F
    E --> G[Host and cluster groups]
    F --> H[Flask dashboard and event investigation]
    G --> H
    H --> I[CSV export and evaluation reports]
```

The feature set consists of `processName`, `eventName`, `userId`, `argsNum` and `returnSign` (derived from the sign of `returnValue`). Ground-truth labels are not model input features.

## Models and evaluation

| Model | Learning method | Purpose |
| --- | --- | --- |
| Random Forest | Supervised | Classify normal and suspicious events |
| Isolation Forest | Unsupervised | Flag unusual event patterns |
| K-Means | Unsupervised | Group similar feature representations |

The Random Forest contains 60 trees. Isolation Forest was fitted on a 50,000-record sample of normal training events using 100 trees. K-Means uses 10 clusters after exploration of candidate cluster counts on a training sample.

### Prepared validation set (45,671 events)

| Method | Accuracy | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: |
| Random Forest | 99.95% | 97.86% | 99.11% | 98.48% |
| Isolation Forest (default threshold) | 97.44% | 0.00% | 0.00% | 0.00% |
| Isolation Forest (validation-tuned threshold) | 96.77% | 29.59% | 63.36% | 40.34% |

### Independent BETH test set (188,967 events, one host)

| Detector / review rule | Accuracy | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: |
| Random Forest | 9.70% | 90.75% | 0.53% | 1.06% |
| Isolation Forest | 88.08% | 99.68% | 87.14% | 92.99% |
| High priority only | 9.42% | 99.31% | 0.17% | 0.33% |
| Medium or High priority | 88.36% | 99.62% | 87.50% | 93.17% |

These historical results use the reference `sus` label. The independent test has a substantially different class distribution and contains 171,459 positive labels. The Random Forest's strong validation performance does not generalize well to this test. High-priority-only review misses most positive labels, and the high positive prevalence can inflate precision and F1 compared with low-prevalence settings. These measurements are not evidence of production readiness.

![Independent model evaluation](screenshots/08-model-evaluation.webp)

Review the archived experiment results in [reports/](reports/) and methodology in [docs/DATASET_AND_METHODOLOGY_AR.md](docs/DATASET_AND_METHODOLOGY_AR.md).

## Screenshots

| CSV ingestion | Event review |
| --- | --- |
| ![CSV ingestion](screenshots/01-log-analyzer.webp) | ![High priority events](screenshots/05-high-priority-events.webp) |

![Event investigation](screenshots/14-high-priority-investigation.webp)

See the [complete screenshot gallery](screenshots/), including the charts, grouping interface, reports and Arabic light mode.

## Getting started (Windows)

The original environment used Python 3.12.10. Open PowerShell in the project directory and create a new local environment; do not reuse or commit the original environment directory.

```powershell
py -3.12 -m venv .venv
& ".\.venv\Scripts\python.exe" -m pip install -r requirements.txt
```

If the Python launcher is unavailable, use a confirmed Python 3.12 installation to create the environment. The launcher requires trusted compatible model artifacts in `models/` and archived reports. If these are not distributed with the repository, obtain authorized artifacts or follow the methodology to reproduce them in a separate research copy.

```powershell
& ".\Start_AI_SOC_Log_Analyzer.bat"
```

Open [http://127.0.0.1:5050](http://127.0.0.1:5050), choose a compatible CSV and run the analysis. Use `data/demo.csv` if an authorized copy is available. Stop the server with Ctrl+C.

### Input contract

| Field | Type |
| --- | --- |
| `processName`, `eventName` | Required text |
| `userId`, `argsNum` | Integer; argument count is nonnegative |
| `returnValue` or `returnSign` | Integer return value, or negative/zero/positive sign |
| `hostName`, `timestamp` | Optional context for groups and timeline |

The interface displays an upload limit of 20,000 rows and 8 MiB per request.

## Project structure

```text
app.py                  Flask application
src/                    Analysis engine
models/                 Trusted model artifacts (local, subject to review)
templates/              Web page templates
static/                 CSS and JavaScript
tests/                  Automated tests
reports/                Historical experiment outputs
docs/                   Arabic documentation and screenshot gallery
screenshots/            Application screenshots
data/                   Locally supplied authorized data
*.ipynb                 Research notebooks
cluster.py              Clustering experiment
evaluate.py             Model evaluation
validate.py             Validation script
requirements.txt        Pinned dependencies
```

## Dataset and acknowledgments

Experiments used the kernel-level process-event subset of the **BETH Dataset** from Kate Highnam, Kai Arulkumaran, Zachary Hanif and Nicholas R. Jennings (2021).

- [Dataset source on Kaggle](https://www.kaggle.com/datasets/katehighnam/beth-dataset)
- [Research paper and citation](https://spiral.imperial.ac.uk/entities/publication/0fec0f27-e228-4bc2-8e12-00a0be75cc8d)
- [Dataset methodology (Arabic)](docs/DATASET_AND_METHODOLOGY_AR.md)

Raw and prepared training, validation and test data are not intended for repository publication. Obtain the dataset from its original source and follow its terms. Redistribution of any demo extract or model artifact must be reviewed before publication.

## Limitations and responsible use

- Offline analysis of compatible recorded logs, not arbitrary log formats or real-time SIEM monitoring.
- Models may fail on new hosts, environments or changing behavior.
- Scores are uncalibrated and must not be interpreted as the probability of a confirmed compromise.
- Clusters and review groups indicate similarity, not proven incident causality.
- No automatic blocking, remediation or attack confirmation.
- Load only trusted model files; do not deserialize untrusted joblib artifacts.
- Run the educational Flask app locally. Do not expose the development server as a production service.

## Author

**Abdulhakim Ghaleb Al-Qudsi — عبدالحكيم غالب القدسي**  
Individual academic project, Artificial Intelligence course.

