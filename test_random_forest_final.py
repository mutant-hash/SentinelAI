
from pathlib import Path

import joblib
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

project_folder = Path(__file__).resolve().parent

model_file = project_folder / "models" / "random_forest.joblib"

test_file = (
    project_folder
    / "dataset"
    / "processed"
    / "ddos_final_test.csv"
)

threshold_file = (
    project_folder
    / "dataset"
    / "processed"
    / "rf_threshold_results.csv"
)

print("===== SENTINELAI FINAL RANDOM FOREST TEST =====")

# Load trained model
print("\nLoading Random Forest model...")

model_bundle = joblib.load(model_file)
model = model_bundle["pipeline"]
features = model_bundle["features"]

# Load calibrated threshold
print("\nLoading calibrated threshold...")

threshold_results = pd.read_csv(threshold_file)

selected_row = threshold_results.loc[
    threshold_results["target_fpr"] == 0.01
].iloc[0]

threshold = float(selected_row["threshold"])

print("Selected threshold:", round(threshold, 6))

# Load untouched final test dataset
print("\nLoading final test dataset...")

data = pd.read_csv(test_file)

import numpy as np

X = data[features].copy()

# Convert all features to numeric
X = X.apply(pd.to_numeric, errors="coerce")

# Replace infinity values with missing values
X = X.replace([np.inf, -np.inf], np.nan)

y_true = (
    data["Label"].astype(str).str.strip() == "DDoS"
).astype(int)

print("Total records:", len(data))
print("BENIGN:", int((y_true == 0).sum()))
print("DDoS:", int((y_true == 1).sum()))

# Calculate attack probabilities
print("\nCalculating predictions...")

probabilities = model.predict_proba(X)[:, 1]

predictions = (probabilities >= threshold).astype(int)

# Evaluate final performance
print("\n===== FINAL TEST RESULTS =====")

print("Threshold:", round(threshold, 6))

print(
    "Accuracy:",
    round(accuracy_score(y_true, predictions) * 100, 2),
    "%"
)

print("\nConfusion Matrix:")

print(
    confusion_matrix(
        y_true,
        predictions,
        labels=[0, 1]
    )
)

print("\nClassification Report:")

print(
    classification_report(
        y_true,
        predictions,
        target_names=["BENIGN", "DDoS"],
        zero_division=0
    )
)

print("\n===== FINAL TEST COMPLETE =====")
