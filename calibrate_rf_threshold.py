
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

project_folder = Path(__file__).resolve().parent

model_file = project_folder / "models" / "random_forest.joblib"

validation_file = (
    project_folder
    / "dataset"
    / "processed"
    / "ddos_threshold_validation.csv"
)

output_file = (
    project_folder
    / "dataset"
    / "processed"
    / "rf_threshold_results.csv"
)

print("===== SENTINELAI RANDOM FOREST THRESHOLD CALIBRATION =====")

# Load model
print("\nLoading Random Forest model...")

model_bundle = joblib.load(model_file)
model = model_bundle["pipeline"]
features = model_bundle["features"]

# Load validation dataset
print("\nLoading validation dataset...")

data = pd.read_csv(validation_file)

X = data[features]

y_true = (
    data["Label"].astype(str).str.strip() == "DDoS"
).astype(int).to_numpy()

# Calculate attack probabilities
print("\nCalculating attack probabilities...")

probabilities = model.predict_proba(X)[:, 1]

# Separate benign probabilities
benign_probabilities = probabilities[y_true == 0]

# Define target false-positive rates
fpr_limits = [0.01, 0.02, 0.05, 0.10]

results = []

print("\n===== THRESHOLD ANALYSIS =====")

for limit in fpr_limits:

    # Select threshold using only benign validation scores
    threshold = np.quantile(
        benign_probabilities,
        1 - limit,
        method="higher"
    )

    # Predict attacks
    predictions = (probabilities >= threshold).astype(int)

    # Calculate confusion matrix
    tn, fp, fn, tp = confusion_matrix(
        y_true,
        predictions,
        labels=[0, 1]
    ).ravel()

    # Calculate performance metrics
    precision = precision_score(
        y_true, predictions, zero_division=0
    )

    recall = recall_score(
        y_true, predictions, zero_division=0
    )

    f1 = f1_score(
        y_true, predictions, zero_division=0
    )

    actual_fpr = fp / (fp + tn)

    results.append({
        "target_fpr": limit,
        "threshold": threshold,
        "actual_fpr": actual_fpr,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "true_positives": tp
    })

    print(f"\nTarget FPR: {limit:.0%}")
    print(f"Threshold: {threshold:.6f}")
    print(f"Actual FPR: {actual_fpr:.2%}")
    print(f"Precision: {precision:.2%}")
    print(f"Recall: {recall:.2%}")
    print(f"F1-score: {f1:.4f}")

# Save results
results_df = pd.DataFrame(results)
results_df.to_csv(output_file, index=False)

print("\n===== CALIBRATION COMPLETE =====")
print("Results saved to:", output_file)
