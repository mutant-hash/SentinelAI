
from pathlib import Path

import joblib
import numpy as np
import pandas as pd


# Locate the SentinelAI project folder
PROJECT_FOLDER = Path(__file__).resolve().parent.parent

# Model and threshold file locations
MODEL_FILE = PROJECT_FOLDER / "models" / "random_forest.joblib"

THRESHOLD_FILE = (
    PROJECT_FOLDER
    / "dataset"
    / "processed"
    / "rf_threshold_results.csv"
)


class MLDetector:

    def __init__(self):

        # Load the trained Random Forest model
        model_bundle = joblib.load(MODEL_FILE)

        self.model = model_bundle["pipeline"]
        self.features = model_bundle["features"]

        # Load the calibrated threshold
        threshold_data = pd.read_csv(THRESHOLD_FILE)

        selected_threshold = threshold_data.loc[
            threshold_data["target_fpr"] == 0.01
        ]

        self.threshold = float(
            selected_threshold.iloc[0]["threshold"]
        )

    def analyze(self, network_data):

        # Convert input into a DataFrame
        data = pd.DataFrame(network_data)

        # Check required network features
        missing_features = [
            feature
            for feature in self.features
            if feature not in data.columns
        ]

        if missing_features:
            raise ValueError(
                f"Missing network features: {missing_features}"
            )

        # Keep features in the exact training order
        X = data[self.features].copy()

        # Convert values into numeric format
        X = X.apply(pd.to_numeric, errors="coerce")

        # Replace infinite values
        X = X.replace([np.inf, -np.inf], np.nan)

        # Calculate attack probabilities
        probabilities = self.model.predict_proba(X)[:, 1]

        results = []

        # Classify each network flow
        for index, probability in enumerate(probabilities):

            is_attack = probability >= self.threshold

            result = {
                "record_index": index,
                "prediction": "ATTACK" if is_attack else "BENIGN",
                "attack_probability": round(float(probability), 4),
                "threshold": round(self.threshold, 6),
                "severity": (
                    "HIGH" if is_attack else "LOW"
                )
            }

            results.append(result)

        return results
