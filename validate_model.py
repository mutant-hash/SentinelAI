
from pathlib import Path

import joblib
import numpy as np
import pandas as pd


# Locate project folders
project_folder = Path(__file__).resolve().parent

validation_file = (
    project_folder
    / "dataset"
    / "processed"
    / "benign_validation.csv"
)

model_file = (
    project_folder
    / "models"
    / "isolation_forest.joblib"
)


print("\n===== SENTINELAI MODEL VALIDATION =====")


# Load trained model
print("\nLoading trained model...")

model_bundle = joblib.load(model_file)

model = model_bundle["pipeline"]
features = model_bundle["features"]


# Load validation dataset
print("\nLoading validation dataset...")

data = pd.read_csv(validation_file)

print("Validation records:", len(data))


# Ensure feature order matches training
data = data[features].copy()

# Replace infinite values
data = data.replace([np.inf, -np.inf], np.nan)


# Calculate anomaly scores
print("\nCalculating anomaly scores...")

scores = model.decision_function(data)


# Analyse validation scores
score_data = pd.Series(scores, name="Anomaly Score")

print("\n===== BENIGN SCORE ANALYSIS =====")

print(score_data.describe())


# Check default model predictions
predictions = model.predict(data)

normal_count = int((predictions == 1).sum())
anomaly_count = int((predictions == -1).sum())

false_positive_rate = (
    anomaly_count / len(data)
) * 100


# Display results
print("\n===== VALIDATION RESULTS =====")

print("Total records:", len(data))
print("Predicted normal:", normal_count)
print("Predicted anomalies:", anomaly_count)

print(
    "False positive rate:",
    round(false_positive_rate, 2),
    "%"
)

print("\n===== VALIDATION COMPLETE =====")
