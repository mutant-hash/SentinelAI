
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

validation_file = (
    project_folder
    / "dataset"
    / "processed"
    / "ddos_threshold_validation.csv"
)

print("===== SENTINELAI RANDOM FOREST DDoS EVALUATION =====")

# Load trained model
print("\nLoading Random Forest model...")

model_bundle = joblib.load(model_file)

model = model_bundle["pipeline"]
features = model_bundle["features"]

# Load unseen DDoS validation data
print("\nLoading DDoS validation dataset...")

data = pd.read_csv(validation_file)

# Separate features and actual labels
X = data[features]
y_true = (data["Label"].astype(str).str.strip() == "DDoS").astype(int)

print("Records:", len(data))
print("BENIGN:", int((y_true == 0).sum()))
print("DDoS:", int((y_true == 1).sum()))

# Calculate attack probabilities
print("\nCalculating attack probabilities...")

probabilities = model.predict_proba(X)[:, 1]

# Use default probability threshold
threshold = 0.50

predictions = (probabilities >= threshold).astype(int)

# Evaluate model
print("\n===== DDoS EVALUATION RESULTS =====")

print("Probability threshold:", threshold)
print("Accuracy:", round(accuracy_score(y_true, predictions) * 100, 2), "%")

print("\nConfusion Matrix:")
print(confusion_matrix(y_true, predictions))

print("\nClassification Report:")
print(
    classification_report(
        y_true,
        predictions,
        target_names=["BENIGN", "DDoS"],
        zero_division=0
    )
)

print("\n===== EVALUATION COMPLETE =====")
