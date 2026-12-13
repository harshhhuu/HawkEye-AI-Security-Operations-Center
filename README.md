# HawkEye-AI

**A local security operations console for investigating network traffic and comparing detection models.**

HawkEye turns a batch of network flows into a prioritized incident queue. Analysts can inspect why a flow was flagged, find related activity, record a decision and simulate a response. The ML workbench shows how each model performs and where it makes mistakes.

[**Open the interactive demo**](https://harshhhuu.github.io/HawkEye-AI-Security-Operations-Center/) · [Quick start](#quick-start) · [Investigation walkthrough](#investigation-walkthrough) · [ML workbench](#ml-workbench) · [Developer guide](hawkeye/README.md)

![Operations overview showing detection results, severity distribution, incident activity and the review queue](docs/hawkeye-overview.png)

The public demo uses precomputed results for two sample datasets. Switch batches, review incidents and explore the ML charts. Notes stay in the current browser tab. Use the local app below for CSV imports, custom model inference, retraining and optional Gemini explanations.

## Quick start

With Docker running, start from the repository root. The image includes the frontend, API, sample data and saved models. No cloud credentials are needed for the walkthrough.

```sh
cd hawkeye
docker build -t hawkeye:local .
docker run -d --name hawkeye-local -p 127.0.0.1:8501:8501 -v hawkeye-reviews:/app/.review hawkeye:local
```

Open [HawkEye on localhost](http://127.0.0.1:8501). The named volume keeps saved batches, reviews and training runs across container replacements.

```sh
docker stop hawkeye-local
docker start hawkeye-local
```

For a Python and Node.js setup, see the [developer guide](hawkeye/README.md#run-without-docker).

## Investigation walkthrough

1. On **Overview**, choose **Analyze logs**, keep the 500-flow UNSW-NB15 sample and select **Run detection**.
2. Compare flagged flows, false positives and missed attacks. Open an incident to see the model votes, predicted attack family and unusual features.
3. Set the decision to **Investigating**, add a note and select **Save review**. Refresh the page and reopen the incident to see the history.
4. Mark a case **False positive** or **Resolved**. Find it under **Dismissed** and use **Restore incident** to reopen it.
5. Try the AWS sample to inspect a smaller feature set, or [import a flow CSV](hawkeye/README.md#import-a-flow-csv) and verify its SHA-256 digest under **Batch integrity**.

## How detection works

| Input | Detection method | What to review |
| --- | --- | --- |
| Complete 39-feature UNSW flows with bundled models | At least two of Random Forest, XGBoost and Isolation Forest must flag a flow | Classifier scores, outlier vote, feature deviations and predicted attack family |
| AWS sample or flows with fewer features | Isolation Forest fitted to the batch with a 15% outlier target | Unusual activity relative to other flows in the same batch |

Reference labels are used to evaluate decisions after scoring. Analyst notes and dispositions stay in the review history and do not automatically retrain the models.

### What changed on the 500-flow sample?

| Detector | Flagged | True positives | False positives | Missed attacks |
| --- | ---: | ---: | ---: | ---: |
| Batch Isolation Forest | 75 | 44 | 31 | 297 |
| Majority vote | 344 | 338 | 6 | 3 |

Voting caught more labelled attacks and reduced false positives, but the queue grew from 75 to 344 cases. The sample contains 341 attack records and may overlap training data. These figures describe this demo batch only.

## ML workbench

![ML workbench showing ROC curves for five models, a Random Forest confusion matrix and benchmark metrics](docs/hawkeye-workbench.png)

Explore ROC and precision–recall curves, confusion matrices, ten-class attack classification and PCA projections. Use **Flow sandbox** to change a flow and inspect predictions. **Retraining** saves a separate run for comparison.

The [bundled benchmark](hawkeye/models/benchmark_summary.json) uses 6,000 UNSW-NB15 flows with 1,500 held out. These individual model results are separate from the walkthrough above.

| Model | Accuracy | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: |
| Random Forest | 95.00% | 95.83% | 96.87% | 96.35% |
| XGBoost | 95.13% | 95.14% | 97.85% | 96.48% |
| Logistic Regression | 92.20% | 91.24% | 97.94% | 94.47% |
| Multi-Layer Perceptron | 92.80% | 91.69% | 98.33% | 94.90% |
| Isolation Forest | 33.73% | 55.65% | 13.03% | 21.11% |

## Architecture

```mermaid
flowchart LR
    A[Sample or CSV] --> B[Validate and hash]
    B --> C[Detect and score]
    C --> D[FastAPI]
    E[Pipeline export] --> D
    D <--> F[React analyst console]
    D <--> G[(SQLite review history)]
    H[Saved models] --> C
    H --> I[ML workbench]
    I --> F
```

The [React and TypeScript frontend](hawkeye/dashboard/web/) uses Vite and Apache ECharts. The [FastAPI service](hawkeye/dashboard/api.py) connects the [Python detection pipeline](hawkeye/pipeline/triage.py) to the [review ledger](hawkeye/dashboard/review.py).

## Scope and privacy

- Run locally with non-sensitive data. Admin and Viewer are demo roles in a shared workspace. There is no account isolation or session authentication.
- Dashboard AWS actions are dry runs. Map locations and reputation scores are simulated. UNSW timestamps and IP addresses are synthetic.
- Gemini explanations are optional. A request can send flow attributes to Google. See [configuration and data handling](hawkeye/README.md#optional-gemini-explanations).
