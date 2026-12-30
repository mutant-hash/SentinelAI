
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import classification_report, confusion_matrix


# Locate project files
project_folder = Path(__file__).resolve().parent

model_file = project_folder / "models" / "isolation_forest.joblib"

test_file = (
    project_folder
    / "dataset"
    / "ml_dataset"
    / "MachineLearningCVE"
    / "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
)

print("\n===== SENTINELAI ATTACK DETECTION TEST =====")


# Load the trained model
print("\nLoading trained model...")

model_bundle = joblib.load(model_file)

model = model_bundle["pipeline"]
features = model_bundle["features"]


# Collect a balanced test sample
print("\nReading DDoS dataset...")

test_chunks = []

for chunk in pd.read_csv(test_file, chunksize=100_000):

    chunk.columns = chunk.columns.str.strip()

    chunk["Label"] = chunk["Label"].astype(str).str.strip()

    # Keep normal and DDoS traffic
    benign = chunk[chunk["Label"] == "BENIGN"].sample(
        n=min(2000, len(chunk[chunk["Label"] == "BENIGN"])),
        random_state=42
    )

    ddos = chunk[chunk["Label"] == "DDoS"].sample(
        n=min(2000, len(chunk[chunk["Label"] == "DDoS"])),
        random_state=42
    )

    test_chunks.extend([benign, ddos])


# Combine samples
test_data = pd.concat(test_chunks, ignore_index=True)

# Keep actual labels separate
actual_labels = test_data["Label"].copy()

# Select the same features used during training
X_test = test_data[features].copy()

# Clean invalid numerical values
X_test = X_test.apply(pd.to_numeric, errors="coerce")
X_test = X_test.replace([np.inf, -np.inf], np.nan)


# Generate predictions
print("\nRunning anomaly detection...")

predictions = model.predict(X_test)


# Calculate anomaly scores
scores = model.decision_function(X_test)

# Combine actual labels and anomaly scores
score_data = pd.DataFrame({
    "Actual Label": actual_labels.values,
    "Anomaly Score": scores
})

# Display score statistics
print("\n===== ANOMALY SCORE ANALYSIS =====")

print("\nBENIGN Traffic Scores:")

print(
    score_data[
        score_data["Actual Label"] == "BENIGN"
    ]["Anomaly Score"].describe()
)

print("\nDDoS Traffic Scores:")

print(
    score_data[
        score_data["Actual Label"] == "DDoS"
    ]["Anomaly Score"].describe()
)


# Convert predictions into readable categories
predicted_labels = [
    "ATTACK" if prediction == -1 else "BENIGN"
    for prediction in predictions
]

# Convert actual labels into the same format
expected_labels = [
    "ATTACK" if label == "DDoS" else "BENIGN"
    for label in actual_labels
]


# Display results
print("\n===== TEST RESULTS =====")

print("Total test records:", len(X_test))

print("\nConfusion Matrix:")
print(
    confusion_matrix(
        expected_labels,
        predicted_labels,
        labels=["BENIGN", "ATTACK"]
    )
)

print("\nClassification Report:")
print(
    classification_report(
        expected_labels,
        predicted_labels,
        labels=["BENIGN", "ATTACK"],
        zero_division=0
    )
)

print("\n===== TEST COMPLETE =====")
