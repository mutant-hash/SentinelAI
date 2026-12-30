
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline


# Locate project folders
project_folder = Path(__file__).resolve().parent

training_file = (
    project_folder
    / "dataset"
    / "processed"
    / "benign_training.csv"
)

model_folder = project_folder / "models"
model_folder.mkdir(parents=True, exist_ok=True)

model_file = model_folder / "isolation_forest.joblib"


print("\n===== SENTINELAI ML MODEL TRAINING =====")


# Load prepared training data
print("\nLoading training dataset...")

data = pd.read_csv(training_file)

print("Records:", len(data))
print("Features:", len(data.columns))


# Replace infinite values
data = data.replace([np.inf, -np.inf], np.nan)


# Build the machine learning pipeline
model_pipeline = Pipeline([
    (
        "imputer",
        SimpleImputer(strategy="median")
    ),
    (
        "isolation_forest",
        IsolationForest(
            n_estimators=150,
            contamination="auto",
            random_state=42,
            n_jobs=-1
        )
    )
])


# Train the model
print("\nTraining Isolation Forest...")

model_pipeline.fit(data)


# Save model and feature information
model_bundle = {
    "pipeline": model_pipeline,
    "features": data.columns.tolist(),
    "training_records": len(data),
    "training_type": "BENIGN network traffic",
    "model_name": "Isolation Forest"
}

joblib.dump(model_bundle, model_file)


# Display results
print("\n===== TRAINING RESULTS =====")

print("Training completed successfully!")

print("Total training records:", len(data))
print("Total features:", len(data.columns))

print("Algorithm: Isolation Forest")
print("Trees:", 150)

print("\nModel saved at:")
print(model_file)

print("\n===== SENTINELAI ML TRAINING COMPLETE =====")

