
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score
)


# Locate project folders
project_folder = Path(__file__).resolve().parent

model_file = (
    project_folder
    / "models"
    / "isolation_forest.joblib"
)

validation_file = (
    project_folder
    / "dataset"
    / "processed"
    / "ddos_threshold_validation.csv"
)


print("\n===== CALCULATING THRESHOLD =====")


# Load trained model
print("\nLoading trained model...")

model_bundle = joblib.load(model_file)

model = model_bundle["pipeline"]
features = model_bundle["features"]


# Load validation data
print("\nLoading threshold validation dataset...")

data = pd.read_csv(validation_file)

actual_labels = data["Label"].copy()

X_validation = data[features].copy()

X_validation = X_validation.apply(
    pd.to_numeric,
    errors="coerce"
)

X_validation = X_validation.replace(
    [np.inf, -np.inf],
    np.nan
)


# Calculate anomaly scores
print("\nCalculating anomaly scores...")

scores = model.decision_function(X_validation)

# Lower scores indicate more unusual traffic
# A record is flagged when its score is below the threshold

y_true = (actual_labels == "DDoS").astype(int).to_numpy()



# Separate scores by actual class
benign_scores = scores[y_true == 0]
ddos_scores = scores[y_true == 1]

# Test different false-positive targets
fpr_limits = [0.05, 0.10, 0.20, 0.30, 0.40, 0.50]

results = []

print("\n===== PRECISE THRESHOLD ANALYSIS =====")

for limit in fpr_limits:

    # Calculate threshold from BENIGN score distribution
    threshold = np.quantile(
        benign_scores,
        limit,
        method="higher"
    )

    # Lower scores are classified as attacks
    predictions = (scores < threshold).astype(int)

    precision = precision_score(
        y_true,
        predictions,
        zero_division=0
    )

    recall = recall_score(
        y_true,
        predictions,
        zero_division=0
    )

    f1 = f1_score(
        y_true,
        predictions,
        zero_division=0
    )

    tn, fp, fn, tp = confusion_matrix(
        y_true,
        predictions,
        labels=[0, 1]
    ).ravel()

    actual_fpr = fp / (fp + tn)

    results.append({
        "target_fpr": limit,
        "threshold": threshold,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "false_positive_rate": actual_fpr
    })

    print(f"\nTarget FPR: {limit * 100:.0f}%")
    print("Threshold:", round(threshold, 6))
    print("Actual FPR:", round(actual_fpr * 100, 2), "%")
    print("Precision:", round(precision * 100, 2), "%")
    print("Recall:", round(recall * 100, 2), "%")
    print("F1-score:", round(f1, 4))


# Save results
results_data = pd.DataFrame(results)

results_file = (
    project_folder
    / "dataset"
    / "processed"
    / "threshold_results.csv"
)

results_data.to_csv(results_file, index=False)

print("\nResults saved at:")
print(results_file)

print("\n===== CALIBRATION COMPLETE =====")
