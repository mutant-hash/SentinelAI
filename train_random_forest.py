
from pathlib import Path

import joblib
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

# Locate project folders
project_folder = Path(__file__).resolve().parent

dataset_file = (
    project_folder
    / "dataset"
    / "processed"
    / "supervised_training.csv"
)

model_folder = project_folder / "models"
model_folder.mkdir(parents=True, exist_ok=True)

model_file = model_folder / "random_forest.joblib"

print("===== SENTINELAI RANDOM FOREST TRAINING =====")

# Load prepared dataset
print("\nLoading supervised dataset...")

data = pd.read_csv(dataset_file)

print("Records loaded:", len(data))

# Separate features and target
X = data.drop(columns=["Target", "AttackType"])
y = data["Target"]

print("Network features:", len(X.columns))

# Split data into training and internal testing
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\nTraining records:", len(X_train))
print("Testing records:", len(X_test))

# Create Random Forest pipeline
model_pipeline = Pipeline([
    (
        "imputer",
        SimpleImputer(
            strategy="median",
            keep_empty_features=True
        )
    ),
    (
        "random_forest",
        RandomForestClassifier(
            n_estimators=200,
            max_features="sqrt",
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=42,
            n_jobs=-1
        )
    )
])

# Train an evaluation model
print("\nTraining evaluation model...")

model_pipeline.fit(X_train, y_train)

# Evaluate on internal test data
print("\nRunning internal evaluation...")

predictions = model_pipeline.predict(X_test)

accuracy = accuracy_score(y_test, predictions)

print("\n===== INTERNAL EVALUATION RESULTS =====")

print("Accuracy:", round(accuracy * 100, 2), "%")

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        predictions,
        target_names=["BENIGN", "ATTACK"],
        zero_division=0
    )
)

# Train final model using all prepared records
print("\nTraining final model on complete dataset...")

model_pipeline.fit(X, y)

# Save model and metadata
model_bundle = {
    "pipeline": model_pipeline,
    "features": X.columns.tolist(),
    "training_records": len(X),
    "training_type": "BENIGN and multiple attack categories",
    "model_name": "Random Forest"
}

joblib.dump(model_bundle, model_file)

print("\n===== TRAINING COMPLETE =====")
print("Model:", model_bundle["model_name"])
print("Training records:", model_bundle["training_records"])
print("Features:", len(model_bundle["features"]))
print("Saved to:", model_file)
