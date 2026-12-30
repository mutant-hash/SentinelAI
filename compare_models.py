
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

project_folder = Path(__file__).resolve().parent
processed = project_folder / "dataset" / "processed"
models = project_folder / "models"

# Load both models
rf_bundle = joblib.load(models / "random_forest.joblib")
if_bundle = joblib.load(models / "isolation_forest.joblib")

rf_model = rf_bundle["pipeline"]
if_model = if_bundle["pipeline"]

features = rf_bundle["features"]

# Load validation and final test data
validation = pd.read_csv(processed / "ddos_threshold_validation.csv")
test = pd.read_csv(processed / "ddos_final_test.csv")

def prepare_features(data):
    X = data[features].copy()
    X = X.apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan)
    return X

X_validation = prepare_features(validation)
X_test = prepare_features(test)

y_validation = (
    validation["Label"].astype(str).str.strip() == "DDoS"
).astype(int).to_numpy()

y_test = (
    test["Label"].astype(str).str.strip() == "DDoS"
).astype(int).to_numpy()

# Calibrate Isolation Forest on benign validation traffic
if_validation_scores = if_model.decision_function(X_validation)

benign_scores = if_validation_scores[y_validation == 0]

if_threshold = np.quantile(
    benign_scores,
    0.01,
    method="higher"
)

# Load calibrated Random Forest threshold
rf_results = pd.read_csv(processed / "rf_threshold_results.csv")

rf_threshold = float(
    rf_results.loc[
        rf_results["target_fpr"] == 0.01,
        "threshold"
    ].iloc[0]
)

# Get final test predictions
rf_probabilities = rf_model.predict_proba(X_test)[:, 1]
rf_predictions = (rf_probabilities >= rf_threshold).astype(int)

if_test_scores = if_model.decision_function(X_test)
if_predictions = (if_test_scores < if_threshold).astype(int)

# Compare model performance
print("===== SENTINELAI MODEL COMPARISON =====")

print("\nIsolation Forest threshold:", round(if_threshold, 6))
print("Random Forest threshold:", round(rf_threshold, 6))

for name, predictions in [
    ("ISOLATION FOREST", if_predictions),
    ("RANDOM FOREST", rf_predictions)
]:

    tn, fp, fn, tp = confusion_matrix(
        y_test,
        predictions,
        labels=[0, 1]
    ).ravel()

    print(f"\n===== {name} =====")

    print("Accuracy:", round(accuracy_score(y_test, predictions) * 100, 2), "%")
    print("Precision:", round(precision_score(y_test, predictions, zero_division=0) * 100, 2), "%")
    print("Recall:", round(recall_score(y_test, predictions, zero_division=0) * 100, 2), "%")
    print("F1-score:", round(f1_score(y_test, predictions, zero_division=0), 4))

    print("\nConfusion Matrix:")
    print([[tn, fp], [fn, tp]])

print("\n===== COMPARISON COMPLETE =====")
